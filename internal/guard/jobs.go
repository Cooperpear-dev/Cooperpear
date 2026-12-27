// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"

	"cooperpear/internal/protocol"
)

const (
	maxJobOutput = 4 << 20
	keepJobs     = 50
	keepJobsFor  = 7 * 24 * time.Hour
)

type jobMeta struct {
	Actor   string `json:"actor"`
	Client  string `json:"client"`
	Request string `json:"request"`
	Action  string `json:"action,omitempty"`
	Command string `json:"command,omitempty"`
	// Approved is what the gateway said when the job was asked for.
	Approved bool   `json:"approved,omitempty"`
	Started  string `json:"started"`
}

type jobResult struct {
	Ended     string `json:"ended"`
	ExitCode  int    `json:"exit_code"`
	TimedOut  bool   `json:"timed_out"`
	Truncated bool   `json:"truncated"`
}

func (p Paths) jobs() string            { return filepath.Join(p.State, "jobs") }
func (p Paths) jobDir(id string) string { return filepath.Join(p.jobs(), id) }

// flock opens path and takes an exclusive lock on it without waiting. The lock
// lasts until every copy of the file is closed, including one in a child.
func flock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func (p Paths) slotPath(i int) string { return filepath.Join(p.State, "slot-"+strconv.Itoa(i)) }

// takeSlot claims one of the places for running work. It waits a moment first,
// because sweepIfIdle holds every place briefly.
func (g *Guard) takeSlot() (*os.File, *protocol.Error) {
	for try := range 10 {
		if try > 0 {
			time.Sleep(100 * time.Millisecond)
		}
		for i := range g.Policy.Limits.Concurrent {
			f, err := flock(g.Paths.slotPath(i))
			if err == nil {
				return f, nil
			}
			if !errors.Is(err, syscall.EWOULDBLOCK) {
				return nil, protocol.Errorf(protocol.CodeInternal, "could not check what is running")
			}
		}
	}
	return nil, protocol.Errorf(protocol.CodeBusy, "%d commands or jobs are already running", g.Policy.Limits.Concurrent)
}

// sweepIfIdle runs after shell work. If nothing else is running, it kills
// anything the run user left behind. mine is the place the caller still holds.
func (g *Guard) sweepIfIdle(mine *os.File) {
	held, err := mine.Stat()
	if err != nil {
		return
	}
	for i := range maxSlots {
		path := g.Paths.slotPath(i)
		if fi, err := os.Stat(path); err == nil && os.SameFile(fi, held) {
			continue
		}
		f, err := flock(path)
		if err != nil {
			return
		}
		defer f.Close()
	}
	g.sweep()
}

// startJob starts work that carries on after this request ends.
func (g *Guard) startJob(r *protocol.Request) (*protocol.Job, *protocol.Error) {
	internal := protocol.Errorf(protocol.CodeInternal, "could not start the job")
	slot, perr := g.takeSlot()
	if perr != nil {
		return nil, perr
	}
	defer slot.Close()
	if err := os.MkdirAll(g.Paths.jobs(), 0o700); err != nil {
		return nil, internal
	}
	g.pruneJobs()

	var raw [16]byte
	_, _ = rand.Read(raw[:]) // It never fails. It stops the program instead.
	id := hex.EncodeToString(raw[:])
	dir := g.Paths.jobDir(id)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, internal
	}
	lock, err := flock(filepath.Join(dir, "lock"))
	if err != nil {
		return nil, internal
	}
	defer lock.Close()
	meta := jobMeta{Actor: r.Actor, Client: g.Client, Request: r.ID, Action: r.Action, Command: r.Command, Approved: r.Approved, Started: stamp(time.Now())}
	if err := writeJSON(filepath.Join(dir, "meta.json"), meta); err != nil {
		return nil, internal
	}
	argv := g.jobRun(id)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = g.env()
	cmd.Dir = "/"
	cmd.ExtraFiles = []*os.File{lock, slot} // Descriptors 3 and 4.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(dir)
		return nil, internal
	}
	return &protocol.Job{ID: id, State: "running", Started: meta.Started}, nil
}

// JobRun is the background half of startJob. It holds the job's lock and slot
// until the work is done.
func (g *Guard) JobRun(id string) error {
	if !protocol.ValidJob(id) {
		return errors.New("not a job ID")
	}
	lock := os.NewFile(3, "lock")
	slot := os.NewFile(4, "slot")
	if lock == nil || slot == nil {
		return errors.New("job-run is only for the guard's own use")
	}
	defer lock.Close()
	defer slot.Close()
	// Keep these out of the program we are about to start.
	syscall.CloseOnExec(3)
	syscall.CloseOnExec(4)

	dir := g.Paths.jobDir(id)
	var meta jobMeta
	if err := readJSON(filepath.Join(dir, "meta.json"), &meta); err != nil {
		return err
	}
	out, err := os.OpenFile(filepath.Join(dir, "output"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()

	var t task
	var perr *protocol.Error
	if meta.Action != "" {
		t, perr = g.allowAction(&protocol.Request{Op: protocol.OpStartJob, Action: meta.Action, Approved: meta.Approved})
	} else {
		t, perr = g.allowCommand(meta.Command, time.Duration(g.Policy.Limits.JobSeconds)*time.Second)
	}
	w := &capped{f: out, left: maxJobOutput}
	o := outcome{exit: exitNotStarted}
	begin := time.Now()
	if perr == nil && !g.Paths.locked() {
		o, err = run(context.Background(), t, g.env(), "/", w)
	}
	if meta.Command != "" {
		g.sweepIfIdle(slot)
	}
	res := jobResult{Ended: stamp(time.Now()), ExitCode: o.exit, TimedOut: o.timedOut, Truncated: w.full}
	werr := writeJSON(filepath.Join(dir, "result.json"), res)
	aerr := g.Paths.audit(entry{
		Event: "end", ID: meta.Request, Actor: meta.Actor, Client: meta.Client, Op: string(protocol.OpStartJob),
		Job: id, Result: resultWord(o, err != nil || perr != nil), ExitCode: &o.exit, DurationMS: time.Since(begin).Milliseconds(),
	})
	return errors.Join(err, werr, aerr)
}

func resultWord(o outcome, failed bool) string {
	switch {
	case failed:
		return "not_run"
	case o.timedOut:
		return "timed_out"
	case o.exit != 0:
		return "failed"
	}
	return "ok"
}

type capped struct {
	f    *os.File
	left int
	full bool
}

func (w *capped) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) > w.left {
		p, w.full = p[:w.left], true
	}
	k, err := w.f.Write(p)
	w.left -= k
	if err != nil {
		w.full, w.left = true, 0 // A full disk must not kill the job.
	}
	return n, nil
}

func (g *Guard) jobState(id string) (*protocol.Job, *protocol.Error) {
	dir := g.Paths.jobDir(id)
	var meta jobMeta
	if err := readJSON(filepath.Join(dir, "meta.json"), &meta); err != nil {
		return nil, protocol.Errorf(protocol.CodeNotFound, "no such job")
	}
	j := &protocol.Job{ID: id, Started: meta.Started}
	// Look at the lock first. The job writes its result before letting go.
	lock, err := flock(filepath.Join(dir, "lock"))
	if err == nil {
		lock.Close()
	}
	var res jobResult
	if rerr := readJSON(filepath.Join(dir, "result.json"), &res); rerr == nil {
		j.State, j.Ended, j.ExitCode = "finished", res.Ended, &res.ExitCode
		j.TimedOut, j.Truncated = res.TimedOut, res.Truncated
	} else if err != nil {
		j.State = "running"
	} else {
		j.State = "lost"
	}
	return j, nil
}

func (g *Guard) jobOutput(r *protocol.Request) (*protocol.Job, *protocol.Text, *protocol.Error) {
	j, perr := g.jobState(r.Job)
	if perr != nil {
		return nil, nil, perr
	}
	f, err := os.Open(filepath.Join(g.Paths.jobDir(r.Job), "output"))
	if errors.Is(err, fs.ErrNotExist) {
		return j, &protocol.Text{}, nil
	}
	if err != nil {
		return nil, nil, protocol.Errorf(protocol.CodeInternal, "could not read the output")
	}
	defer f.Close()
	t, perr := g.window(nulFree{f}, r.Offset, r.Limit, j.State != "running")
	return j, t, perr
}

// nulFree reads a job's output with NUL bytes swapped for spaces, so binary
// output does not hide the rest.
type nulFree struct{ f *os.File }

func (n nulFree) ReadAt(p []byte, off int64) (int, error) {
	k, err := n.f.ReadAt(p, off)
	for i := range p[:k] {
		if p[i] == 0 {
			p[i] = ' '
		}
	}
	return k, err
}

// pruneJobs deletes finished jobs that are old or surplus.
func (g *Guard) pruneJobs() {
	dirs, err := os.ReadDir(g.Paths.jobs())
	if err != nil {
		return
	}
	type old struct {
		id   string
		when time.Time
	}
	var list []old
	for _, d := range dirs {
		if fi, err := d.Info(); err == nil && protocol.ValidJob(d.Name()) {
			list = append(list, old{d.Name(), fi.ModTime()})
		}
	}
	slices.SortFunc(list, func(a, b old) int { return cmp.Compare(b.when.UnixNano(), a.when.UnixNano()) })
	for i, o := range list {
		if i < keepJobs-1 && time.Since(o.when) < keepJobsFor {
			continue
		}
		if j, err := g.jobState(o.id); err == nil && j.State == "running" {
			continue
		}
		_ = os.RemoveAll(g.Paths.jobDir(o.id))
	}
}

func writeJSON(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return protocol.StrictUnmarshal(data, v)
}
