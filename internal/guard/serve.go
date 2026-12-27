// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"cooperpear/internal/protocol"
	"cooperpear/internal/version"
)

// Version is set when a release is built. The linker can only set a variable
// that has no value of its own yet, so the default comes later.
var Version string

func init() {
	if Version == "" {
		Version = version.Dev()
	}
}

// Guard answers requests under one policy.
type Guard struct {
	Paths  Paths
	Policy *Policy
	// Client is the gateway's address, as sshd saw it.
	Client string
	// jobRun gives the command that carries on a job in the background.
	jobRun func(id string) []string
}

// New loads the policy and returns a guard.
func New(p Paths) (*Guard, error) {
	pol, err := LoadPolicy(p)
	if err != nil {
		return nil, err
	}
	return &Guard{
		Paths: p, Policy: pol, Client: clientIP(),
		jobRun: func(id string) []string { return []string{p.Self, "job-run", id} },
	}, nil
}

// Serve is the forced command. It reads one request, writes one reply and
// returns. It never says why the policy failed to load, because the caller
// may be hostile.
func Serve(p Paths, in io.Reader, out io.Writer, sshCommand string) {
	reply := serve(p, in, sshCommand)
	if reply.V == 0 {
		reply.V = protocol.Version // The request could not be read.
	}
	data, err := json.Marshal(reply)
	if err != nil {
		return
	}
	_, _ = out.Write(append(data, '\n'))
}

func fail(code protocol.Code, format string, args ...any) protocol.Reply {
	return protocol.Reply{Error: protocol.Errorf(code, format, args...)}
}

func serve(p Paths, in io.Reader, sshCommand string) protocol.Reply {
	lockedReply := fail(protocol.CodeLocked, "this server is locked, an administrator must unlock it")
	locked := p.locked()
	g, err := New(p)
	if err != nil {
		if locked {
			return lockedReply
		}
		return fail(protocol.CodeInternal, "the policy on this server is missing or not safe to use, run cooperpear-guard check there")
	}
	refuse := func(r protocol.Reply) protocol.Reply {
		_ = g.Paths.audit(entry{Event: "refused", Client: g.Client, Result: string(r.Error.Code)})
		return r
	}
	// Count before anything else, so unfinished and bad requests are limited
	// too, and the audit log cannot be flooded with refusals.
	switch over, err := g.overLimit(time.Now()); {
	case err != nil:
		return fail(protocol.CodeInternal, "could not check the request limit")
	case over > 0:
		r := fail(protocol.CodeRateLimited, "more than %d requests in a minute, wait and try again", g.Policy.Limits.RequestsPerMinute)
		if over == 1 {
			return refuse(r)
		}
		return r
	}
	if locked {
		return refuse(lockedReply)
	}
	if sshCommand != "" && sshCommand != protocol.SSHCommand {
		return refuse(fail(protocol.CodeBadRequest, "this key can only talk to the guard"))
	}
	session, ok := g.takeSession()
	if !ok {
		return fail(protocol.CodeBusy, "too many requests are open at once")
	}
	defer session.Close()
	data, err := readRequest(in, requestWait)
	if err != nil {
		return refuse(fail(protocol.CodeBadRequest, "could not read the request"))
	}
	r, perr := protocol.ParseRequest(data)
	if perr != nil {
		return refuse(protocol.Reply{Error: perr})
	}
	reply := g.handle(r)
	reply.V = r.V
	return reply
}

const (
	maxSessions = 16
	requestWait = 5 * time.Second
)

// takeSession limits how many copies of the guard wait or work at once.
func (g *Guard) takeSession() (*os.File, bool) {
	for i := range maxSessions {
		if f, err := flock(filepath.Join(g.Paths.State, "session-"+strconv.Itoa(i))); err == nil {
			return f, true
		}
	}
	return nil, false
}

// readRequest gives up on a connection that sends nothing, so idle ones do not
// pile up. The reader is left behind, but the process is about to end.
func readRequest(in io.Reader, wait time.Duration) ([]byte, error) {
	type result struct {
		data []byte
		err  error
	}
	c := make(chan result, 1)
	go func() {
		data, err := io.ReadAll(io.LimitReader(in, protocol.MaxRequestBytes+1))
		c <- result{data, err}
	}()
	select {
	case r := <-c:
		return r.data, r.err
	case <-time.After(wait):
		return nil, os.ErrDeadlineExceeded
	}
}

func (g *Guard) handle(r *protocol.Request) protocol.Reply {
	base := entry{ID: r.ID, Actor: r.Actor, Client: g.Client, Op: string(r.Op), What: what(r), Argv: g.argvOf(r)}
	e := base
	e.Event = "start"
	if err := g.Paths.audit(e); err != nil {
		return protocol.Reply{ID: r.ID, Error: protocol.Errorf(protocol.CodeInternal, "the audit log on this server is not working, so nothing was run")}
	}
	begin := time.Now()
	reply := g.do(r)
	reply.ID = r.ID

	e = base
	e.Event, e.What, e.Argv, e.Result, e.DurationMS = "end", "", "", "ok", time.Since(begin).Milliseconds()
	switch {
	case reply.Error != nil:
		e.Result = string(reply.Error.Code)
		if reply.Error.Code != protocol.CodeInternal {
			e.Event = "refused"
		}
	case reply.Run != nil:
		e.ExitCode = &reply.Run.ExitCode
		e.Result = resultWord(outcome{exit: reply.Run.ExitCode, timedOut: reply.Run.TimedOut}, false)
	case r.Op == protocol.OpStartJob:
		e.Event, e.Job = "job_started", reply.Job.ID
	}
	if err := g.Paths.audit(e); err != nil {
		reply.Warning = "this ran, but the audit log on the server did not record the result"
	}
	return reply
}

// what is the subject of a request, for the audit log.
func what(r *protocol.Request) string {
	for _, s := range []string{r.Path, r.Source, r.Action, r.Command, r.Job} {
		if s != "" {
			return s
		}
	}
	return ""
}

// argvOf records what an action name stood for at the time.
func (g *Guard) argvOf(r *protocol.Request) string {
	a := g.Policy.action(r.Action)
	if a == nil {
		return ""
	}
	b, _ := json.Marshal(a.Argv)
	return string(b)
}

// allowAction checks the policy and prepares a named action.
func (g *Guard) allowAction(r *protocol.Request) (task, *protocol.Error) {
	if g.Policy.Mode == ModeReadOnly {
		return task{}, protocol.Errorf(protocol.CodeDenied, "this server is read-only")
	}
	a := g.Policy.action(r.Action)
	if a == nil {
		return task{}, protocol.Errorf(protocol.CodeDenied, "the policy on this server has no action called %s", r.Action)
	}
	if a.jobOnly() && r.Op != protocol.OpStartJob {
		return task{}, protocol.Errorf(protocol.CodeDenied, "this action can take a long time, start it as a job")
	}
	if a.AlwaysAsk && !r.Approved {
		return task{}, protocol.Errorf(protocol.CodeDenied, "this server runs this action only with an approval each time")
	}
	return g.actionTask(a)
}

// allowCommand checks the policy and prepares a free command.
func (g *Guard) allowCommand(command string, timeout time.Duration) (task, *protocol.Error) {
	if g.Policy.Mode != ModeShell {
		return task{}, protocol.Errorf(protocol.CodeDenied, "free commands are not turned on for this server")
	}
	return g.commandTask(command, timeout), nil
}

func (g *Guard) do(r *protocol.Request) (reply protocol.Reply) {
	switch r.Op {
	case protocol.OpInfo:
		reply.Info = g.info(r.V)
	case protocol.OpStatus:
		reply.Status = g.status()
	case protocol.OpReadLogs:
		reply.Text, reply.Error = g.readLogs(r)
	case protocol.OpReadFile:
		reply.Text, reply.Error = g.readFile(r)
	case protocol.OpRunAction:
		var t task
		if t, reply.Error = g.allowAction(r); reply.Error == nil {
			reply.Run, reply.Error = g.runNow(t, false)
		}
	case protocol.OpRunCommand:
		var t task
		limit := time.Duration(g.Policy.Limits.CommandSeconds) * time.Second
		if t, reply.Error = g.allowCommand(r.Command, limit); reply.Error == nil {
			reply.Run, reply.Error = g.runNow(t, true)
		}
	case protocol.OpStartJob:
		if r.Action != "" {
			_, reply.Error = g.allowAction(r)
		} else {
			_, reply.Error = g.allowCommand(r.Command, time.Second)
		}
		if reply.Error == nil {
			reply.Job, reply.Error = g.startJob(r)
		}
	case protocol.OpJobStatus:
		reply.Job, reply.Error = g.jobState(r.Job)
	case protocol.OpJobOutput:
		reply.Job, reply.Text, reply.Error = g.jobOutput(r)
	default:
		reply.Error = protocol.Errorf(protocol.CodeBadRequest, "unknown operation")
	}
	return reply
}

func (g *Guard) info(v int) *protocol.Info {
	i := &protocol.Info{
		GuardVersion: Version, Mode: string(g.Policy.Mode),
		ReadPaths: append([]string{}, g.Policy.ReadPaths...),
		Logs:      []string{}, Services: append([]string{}, g.Policy.Services...), Actions: []protocol.Action{},
	}
	for _, l := range g.Policy.Logs {
		i.Logs = append(i.Logs, l.Name)
	}
	if g.Policy.Mode != ModeReadOnly {
		for _, a := range g.Policy.Actions {
			i.Actions = append(i.Actions, protocol.Action{Name: a.Name, Title: a.Title, JobOnly: a.jobOnly(), AlwaysAsk: a.AlwaysAsk && v >= protocol.VersionApprovals})
		}
	}
	return i
}

type window struct {
	Minute int64 `json:"minute"`
	Count  int   `json:"count"`
}

// overLimit counts this request. It returns how far over the limit it is.
func (g *Guard) overLimit(now time.Time) (int, error) {
	f, err := os.OpenFile(filepath.Join(g.Paths.State, "rate.json"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return 0, err
	}
	data, err := io.ReadAll(io.LimitReader(f, 1024))
	if err != nil {
		return 0, err
	}
	w := window{}
	minute := now.Unix() / 60
	if err := protocol.StrictUnmarshal(data, &w); err != nil || w.Minute != minute {
		w = window{Minute: minute}
	}
	w.Count++
	if data, err = json.Marshal(w); err != nil {
		return 0, err
	}
	if err := f.Truncate(0); err != nil {
		return 0, err
	}
	if _, err := f.WriteAt(data, 0); err != nil {
		return 0, err
	}
	return max(0, w.Count-g.Policy.Limits.RequestsPerMinute), nil
}
