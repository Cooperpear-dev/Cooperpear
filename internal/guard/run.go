// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"cooperpear/internal/protocol"
)

const (
	exitTimeout    = 124
	exitNotStarted = 127
	prSetSubreaper = 36
	// stopGrace is how long a program gets between SIGTERM and SIGKILL.
	stopGrace = 3 * time.Second
)

// cleanEnv is the whole environment a program gets. Nothing from the SSH
// session reaches it.
func cleanEnv(home, user string) []string {
	return []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + home, "USER=" + user, "LOGNAME=" + user,
		"SHELL=/bin/sh", "LANG=C.UTF-8", "TERM=dumb",
	}
}

// task is what to run, once the policy has allowed it.
type task struct {
	argv    []string
	stdin   []byte
	timeout time.Duration
	// outer is a little longer than timeout when the program enforces timeout
	// itself, as shell-exec does.
	outer time.Duration
}

type outcome struct {
	exit     int
	timedOut bool
	duration time.Duration
}

func (g *Guard) sudo(user string, argv ...string) []string {
	return append([]string{g.Paths.Sudo, "-n", "-u", user, "--"}, argv...)
}

// actionTask prepares a named action. It runs in a second copy of the guard,
// as root when the action needs that. Only the name crosses over, and the copy
// looks it up in the policy again.
func (g *Guard) actionTask(a *Action) (task, *protocol.Error) {
	if err := g.Paths.checkProgram(a.Argv[0]); err != nil {
		return task{}, protocol.Errorf(protocol.CodeDenied, "the program for this action is not safe to run: %v", err)
	}
	argv := []string{g.Paths.Self, "run-action", a.Name}
	if a.Sudo {
		argv = g.sudo("root", argv...)
	}
	return task{argv: argv, timeout: a.timeout(), outer: a.timeout() + stopGrace + 2*time.Second}, nil
}

type shellRequest struct {
	Command        string `json:"command,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
	// Sweep kills everything the run user still has running.
	Sweep bool `json:"sweep,omitempty"`
}

func (g *Guard) commandTask(command string, timeout time.Duration) task {
	in, _ := json.Marshal(shellRequest{Command: command, TimeoutSeconds: int(timeout / time.Second)})
	return task{
		argv:    g.sudo(g.Paths.RunUser, g.Paths.Self, "shell-exec"),
		stdin:   in,
		timeout: timeout,
		outer:   timeout + stopGrace + 2*time.Second,
	}
}

// run starts a program directly, with no shell, and waits for it.
func run(parent context.Context, t task, env []string, dir string, out io.Writer) (outcome, error) {
	ctx, cancel := context.WithTimeout(parent, t.outer)
	defer cancel()
	cmd := exec.CommandContext(ctx, t.argv[0], t.argv[1:]...)
	cmd.Env = env
	cmd.Dir = dir
	cmd.Stdin = bytes.NewReader(t.stdin)
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	cmd.WaitDelay = stopGrace

	begin := time.Now()
	if err := cmd.Start(); err != nil {
		return outcome{exit: exitNotStarted}, err
	}
	err := cmd.Wait()
	// Sweep up anything left in the group. This fails harmlessly for root.
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)

	o := outcome{duration: time.Since(begin), exit: exitNotStarted}
	if st := cmd.ProcessState; st != nil {
		o.exit = st.ExitCode()
		if ws, ok := st.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			o.exit = 128 + int(ws.Signal())
		}
	}
	o.timedOut = errors.Is(ctx.Err(), context.DeadlineExceeded) || (o.exit != 0 && o.duration >= t.timeout)
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) && !errors.Is(err, exec.ErrWaitDelay) && ctx.Err() == nil {
		return o, err
	}
	return o, nil
}

// headTail keeps the start and the end of a stream and drops the middle.
type headTail struct {
	mu         sync.Mutex
	limit      int
	head, tail []byte
	dropped    int64
}

func (w *headTail) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(p)
	if room := w.limit/2 - len(w.head); room > 0 {
		k := min(room, len(p))
		w.head = append(w.head, p[:k]...)
		p = p[k:]
	}
	w.tail = append(w.tail, p...)
	if over := len(w.tail) - w.limit; over > 0 { // Trim now and then, not on every write.
		cut := len(w.tail) - w.limit/2
		w.dropped += int64(cut)
		w.tail = append(w.tail[:0], w.tail[cut:]...)
	}
	return n, nil
}

// result joins the two parts at line ends, so no line is shown in half.
func (w *headTail) result() (out []byte, truncated bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	head, tail := w.head, w.tail
	if over := len(tail) - (w.limit - w.limit/2); over > 0 {
		w.dropped += int64(over)
		tail = tail[over:]
	}
	if w.dropped == 0 {
		return append(bytes.Clone(head), tail...), false
	}
	if i := bytes.LastIndexByte(head, '\n'); i >= 0 {
		head = head[:i+1]
	}
	if i := bytes.IndexByte(tail, '\n'); i >= 0 {
		tail = tail[i+1:]
	}
	out = append(bytes.Clone(head), "\n[... output left out ...]\n"...)
	return append(out, tail...), true
}

// runNow carries out an action or command inside this request.
func (g *Guard) runNow(t task, shell bool) (*protocol.Run, *protocol.Error) {
	slot, perr := g.takeSlot()
	if perr != nil {
		return nil, perr
	}
	defer slot.Close()
	if shell {
		defer g.sweepIfIdle(slot)
	}
	w := &headTail{limit: g.Policy.Limits.OutputBytes}
	o, err := run(context.Background(), t, g.env(), "/", w)
	if err != nil {
		return nil, protocol.Errorf(protocol.CodeInternal, "the program could not be run")
	}
	raw, cut := w.result()
	text := cleanText(raw)
	return &protocol.Run{
		ExitCode: o.exit, TimedOut: o.timedOut, DurationMS: o.duration.Milliseconds(),
		Output: text.Content, Truncated: cut, Redacted: text.Redacted,
	}, nil
}

func (g *Guard) env() []string { return cleanEnv(g.Paths.State, g.Paths.LoginUser) }

// sweep kills whatever the run user has left. Call it only while holding every
// slot, or it would kill another request's work.
func (g *Guard) sweep() {
	in, _ := json.Marshal(shellRequest{Sweep: true})
	t := task{argv: g.sudo(g.Paths.RunUser, g.Paths.Self, "shell-exec"), stdin: in, timeout: 5 * time.Second, outer: 5 * time.Second}
	_, _ = run(context.Background(), t, g.env(), "/", io.Discard)
}

// ShellExec runs as the run user, started by sudo. It is the only thing the
// sudo rule for that user allows. It returns the exit code.
func ShellExec(p Paths, in io.Reader, out io.Writer) int {
	data, err := io.ReadAll(io.LimitReader(in, protocol.MaxRequestBytes+1))
	if err != nil || len(data) > protocol.MaxRequestBytes {
		return exitNotStarted
	}
	var r shellRequest
	if err := protocol.StrictUnmarshal(data, &r); err != nil {
		return exitNotStarted
	}
	if r.Sweep {
		killEverythingOwned()
		return 0
	}
	if p.locked() || r.Command == "" || r.TimeoutSeconds < 1 || r.TimeoutSeconds > maxJobSeconds {
		return exitNotStarted
	}
	home := "/"
	if h, err := os.Stat(p.State + "-run"); err == nil && h.IsDir() {
		home = p.State + "-run"
	}
	return p.supervise([]string{p.Shell, "-c", r.Command}, time.Duration(r.TimeoutSeconds)*time.Second,
		cleanEnv(home, p.RunUser), home, out)
}

// RunAction carries out a named action, as root if sudo started it. The policy
// is checked again here, so an old sudo rule cannot run a removed action.
func RunAction(p Paths, name string, out io.Writer) int {
	pol, err := LoadPolicy(p)
	if err != nil || p.locked() || pol.Mode == ModeReadOnly {
		return exitNotStarted
	}
	a := pol.action(name)
	if a == nil || p.checkProgram(a.Argv[0]) != nil {
		return exitNotStarted
	}
	return p.supervise(a.Argv, a.timeout(), p.ownEnv(), "/", out)
}

// ReadLog prints the end of one unit's journal, as root.
func ReadLog(p Paths, name string, out io.Writer) int {
	pol, err := LoadPolicy(p)
	if err != nil || p.locked() {
		return exitNotStarted
	}
	unit := pol.logUnit(name)
	if unit == "" {
		return exitNotStarted
	}
	return p.supervise([]string{p.Journalctl, "--unit=" + unit, "--lines=" + strconv.Itoa(maxLogLines),
		"--no-pager", "--output=short-iso", "--quiet"}, logTimeout, p.ownEnv(), "/", out)
}

func (p Paths) ownEnv() []string {
	if os.Geteuid() == 0 && p.TrustTop == "/" {
		return cleanEnv("/root", "root")
	}
	return cleanEnv(p.State, p.LoginUser)
}

// supervise runs one program and leaves nothing behind. It stops the program
// at the time limit, or as soon as the server is locked.
func (p Paths) supervise(argv []string, limit time.Duration, env []string, dir string, out io.Writer) int {
	// Orphans become our children, so a program cannot leave some behind by
	// starting a new session.
	_, _, _ = syscall.RawSyscall(syscall.SYS_PRCTL, prSetSubreaper, 1, 0)
	_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			if p.locked() {
				cancel()
			}
			time.Sleep(200 * time.Millisecond)
		}
	}()
	o, err := run(ctx, task{argv: argv, timeout: limit, outer: limit}, env, dir, out)
	killDescendants()
	if err != nil {
		return exitNotStarted
	}
	if o.timedOut {
		return exitTimeout
	}
	return o.exit
}

// killEverythingOwned kills every process this user owns except this one.
func killEverythingOwned() {
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		return // As root this would stop the whole server.
	}
	for range 3 {
		if err := syscall.Kill(-1, syscall.SIGKILL); err != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// killDescendants kills every process below this one.
func killDescendants() {
	self := os.Getpid()
	for range 50 {
		parents := map[int]int{}
		dirs, err := os.ReadDir("/proc")
		if err != nil {
			return
		}
		for _, d := range dirs {
			pid, err := strconv.Atoi(d.Name())
			if err != nil {
				continue
			}
			if ppid, ok := parentOf(pid); ok {
				parents[pid] = ppid
			}
		}
		found := false
		for pid := range parents {
			for up, steps := pid, 0; steps < 1000; steps++ {
				up = parents[up]
				if up == 0 {
					break
				}
				if up == self {
					_ = syscall.Kill(pid, syscall.SIGKILL)
					found = true
					break
				}
			}
		}
		if !found {
			return
		}
		for { // Collect the dead, or they would count as still here.
			pid, err := syscall.Wait4(-1, nil, syscall.WNOHANG, nil)
			if pid <= 0 || err != nil {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func parentOf(pid int) (int, bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, false
	}
	// The name is in brackets and can contain anything, so start after it.
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0, false
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 2 {
		return 0, false
	}
	ppid, err := strconv.Atoi(f[1])
	return ppid, err == nil
}
