// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"cooperpear/internal/protocol"
)

// The test binary stands in for the installed guard. A shim stands in for
// sudo, so nothing here changes user. The container test covers the real ones.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "shell-exec":
			os.Exit(ShellExec(testPaths(os.Getenv("HOME")), os.Stdin, os.Stdout))
		case "run-action":
			os.Exit(RunAction(testPaths(filepath.Dir(os.Getenv("HOME"))), os.Args[2], os.Stdout))
		case "read-log":
			os.Exit(ReadLog(testPaths(filepath.Dir(os.Getenv("HOME"))), os.Args[2], os.Stdout))
		case "job-run":
			g, err := New(testPaths(filepath.Dir(os.Getenv("HOME"))))
			if err == nil {
				err = g.JobRun(os.Args[2])
			}
			if err != nil {
				os.Exit(1)
			}
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func testPaths(top string) Paths {
	p := DefaultPaths()
	p.Policy = top + "/guard.json"
	p.Lock = top + "/LOCKED"
	p.State = top + "/state"
	p.AuditSocket = top + "/audit.sock"
	p.AuditLog = top + "/audit.log"
	p.Self, _ = os.Executable()
	p.Sudo = top + "/sudo"
	p.Journalctl = top + "/journalctl"
	p.Systemctl = top + "/systemctl"
	p.TrustedUID = os.Getuid()
	p.TrustTop = top
	return p
}

func write(t *testing.T, path, text string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// newTest builds a small install in a temporary folder.
func newTest(t *testing.T, policy string) (Paths, string) {
	t.Helper()
	// After a free command the guard kills every process its user owns. As
	// root it does not, so only root can test that without losing its session.
	if strings.Contains(policy, `"mode":"shell"`) && os.Getuid() != 0 {
		t.Fatal("run this as root on a machine you can throw away. As you, it would end all your programs")
	}
	top, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(top, 0o755); err != nil {
		t.Fatal(err)
	}
	p := testPaths(top)
	for _, d := range []string{p.State, top + "/data"} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write(t, p.Policy, strings.ReplaceAll(policy, "TOP", top), 0o644)
	write(t, p.Sudo, "#!/bin/sh\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n", 0o755)
	write(t, p.Journalctl, "#!/bin/sh\nseq 1 3000 | sed 's/^/line /'\n", 0o755)
	write(t, p.Systemctl, "#!/bin/sh\necho active\n", 0o755)
	serveAudit(t, p)
	return p, top
}

// serveAudit does what the systemd socket does: one writer per connection.
func serveAudit(t *testing.T, p Paths) {
	l, err := net.Listen("unix", p.AuditSocket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			f, err := c.(*net.UnixConn).File()
			c.Close()
			if err == nil {
				_ = AuditAppend(p, f, []uint32{uint32(os.Getuid())})
				f.Close()
			}
		}
	}()
}

func ask(t *testing.T, p Paths, fields string) protocol.Reply {
	t.Helper()
	var out strings.Builder
	Serve(p, strings.NewReader(`{"v":1,"id":"t1","actor":"will@example.com",`+fields+`}`), &out, "guard")
	var r protocol.Reply
	if err := protocol.StrictUnmarshal([]byte(out.String()), &r); err != nil {
		t.Fatalf("reply %q: %v", out.String(), err)
	}
	return r
}

func wantCode(t *testing.T, r protocol.Reply, c protocol.Code) {
	t.Helper()
	if r.Error == nil || r.Error.Code != c {
		t.Fatalf("want %s, got %+v", c, r)
	}
}

func auditLog(t *testing.T, p Paths) []entry {
	t.Helper()
	data, err := os.ReadFile(p.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	var list []entry
	for line := range strings.Lines(string(data)) {
		var e entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("audit line %q: %v", line, err)
		}
		list = append(list, e)
	}
	return list
}

const (
	readOnly = `{"version":1,"read_paths":["TOP/data"],"logs":[{"name":"web","unit":"nginx.service"}],"services":["nginx.service"],` + actions + `}`
	allow    = `{"version":1,"mode":"allowlist",` + actions + `}`
	shell    = `{"version":1,"mode":"shell",` + actions + `,"limits":{"command_seconds":2,"job_seconds":5}}`
	actions  = `"actions":[
		{"name":"echo","title":"Echo","argv":["/bin/echo","$(id); a b","*"]},
		{"name":"rooty","title":"Echo as root","argv":["/bin/echo","hi"],"sudo":true},
		{"name":"slow","title":"Slow","argv":["/bin/sleep","60"],"timeout_seconds":1},
		{"name":"deploy","title":"Deploy","argv":["/bin/echo","deployed"],"timeout_seconds":600}]`
)

func TestReadOnlyMode(t *testing.T) {
	p, top := newTest(t, readOnly)
	write(t, top+"/data/a.txt", "hello\n", 0o644)

	if r := ask(t, p, `"op":"read_file","path":"`+top+`/data/a.txt"`); r.Text == nil || r.Text.Content != "hello\n" {
		t.Fatalf("read: %+v", r)
	}
	if r := ask(t, p, `"op":"info"`); r.Info == nil || r.Info.Mode != "read-only" || len(r.Info.Actions) != 0 {
		t.Fatalf("info: %+v", r)
	}
	r := ask(t, p, `"op":"status"`)
	if r.Status == nil || r.Status.MemoryTotal == 0 || len(r.Status.Disks) == 0 || r.Status.Services[0].State != "active" {
		t.Fatalf("status: %+v", r.Status)
	}
	for _, op := range []string{
		`"op":"run_action","action":"echo"`, `"op":"start_job","action":"echo"`,
		`"op":"run_command","command":"id"`, `"op":"start_job","command":"id"`,
	} {
		wantCode(t, ask(t, p, op), protocol.CodeDenied)
	}
}

func TestReadLogs(t *testing.T) {
	p, _ := newTest(t, readOnly)
	r := ask(t, p, `"op":"read_logs","source":"web","lines":3`)
	if r.Text == nil || r.Text.Content != "line 2998\nline 2999\nline 3000\n" || !r.Text.Truncated {
		t.Fatalf("got %+v", r)
	}
	wantCode(t, ask(t, p, `"op":"read_logs","source":"ssh"`), protocol.CodeDenied)
}

func TestReadFileBlocks(t *testing.T) {
	p, top := newTest(t, readOnly)
	d := top + "/data"
	write(t, top+"/outside", "secret", 0o644)
	write(t, d+"/.env", "A=b", 0o644)
	write(t, d+"/server.key", "x", 0o644)
	write(t, d+"/bin", "a\x00b", 0o644)
	write(t, d+"/linked", "x", 0o644)
	for _, err := range []error{
		os.Mkdir(d+"/dir", 0o755),
		os.Symlink(top+"/outside", d+"/link"),
		os.Symlink(top, d+"/up"),
		os.Link(d+"/linked", d+"/linked2"),
		syscall.Mkfifo(d+"/pipe", 0o644),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	for path, code := range map[string]protocol.Code{
		d + "/../outside":       protocol.CodeBadRequest,
		"data/a":                protocol.CodeBadRequest,
		d + "//a":               protocol.CodeBadRequest,
		top + "/outside":        protocol.CodeDenied,
		top + "/data2":          protocol.CodeDenied,
		p.Policy:                protocol.CodeDenied,
		d + "/link":             protocol.CodeDenied,
		d + "/up/outside":       protocol.CodeDenied,
		d + "/.env":             protocol.CodeDenied,
		d + "/server.key":       protocol.CodeDenied,
		d + "/dir":              protocol.CodeDenied,
		d + "/pipe":             protocol.CodeDenied,
		d + "/linked":           protocol.CodeDenied,
		d + "/bin":              protocol.CodeDenied,
		"/proc/self/environ":    protocol.CodeDenied,
		"/etc/shadow":           protocol.CodeDenied,
		d + "/missing":          protocol.CodeNotFound,
		"/root/.ssh/id_ed25519": protocol.CodeDenied,
	} {
		r := ask(t, p, `"op":"read_file","path":"`+path+`"`)
		if r.Error == nil || r.Error.Code != code {
			t.Errorf("%s: want %s, got %+v", path, code, r.Error)
		}
	}
}

// A link swapped in while requests are running must never expose the target.
func TestReadFileSymlinkRace(t *testing.T) {
	_, top := newTest(t, readOnly)
	d := top + "/data"
	if err := os.MkdirAll(top+"/away/sub", 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, top+"/away/sub/f", "SECRET", 0o644)
	if err := os.Mkdir(d+"/sub", 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, d+"/sub/f", "fine", 0o644)
	stop, done := make(chan bool), make(chan bool)
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				_ = os.Rename(d+"/sub", d+"/kept")
				_ = os.Symlink(top+"/away/sub", d+"/sub")
				_ = os.Remove(d + "/sub")
				_ = os.Rename(d+"/kept", d+"/sub")
			}
		}
	}()
	pol, err := ParsePolicy([]byte(`{"version":1,"read_paths":["` + d + `"]}`))
	if err != nil {
		t.Fatal(err)
	}
	g := &Guard{Paths: testPaths(top), Policy: pol}
	opened, blocked := 0, 0
	for range 20000 {
		text, perr := g.readFile(&protocol.Request{Path: d + "/sub/f"})
		switch {
		case perr == nil && text.Content != "fine":
			t.Errorf("read %q through a link", text.Content)
		case perr == nil:
			opened++
		case perr.Code == protocol.CodeDenied:
			blocked++
		}
	}
	close(stop)
	<-done
	if opened == 0 || blocked == 0 {
		t.Fatalf("the race never happened: %d opened, %d blocked", opened, blocked)
	}
}

func TestReadFileHardLinkRace(t *testing.T) {
	_, top := newTest(t, readOnly)
	d := top + "/data"
	write(t, top+"/outside", "SECRET", 0o644)
	stop, done := make(chan bool), make(chan bool)
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				_ = os.Link(top+"/outside", d+"/f")
				_ = os.Remove(d + "/f")
			}
		}
	}()
	pol, err := ParsePolicy([]byte(`{"version":1,"read_paths":["` + d + `"]}`))
	if err != nil {
		t.Fatal(err)
	}
	g := &Guard{Paths: testPaths(top), Policy: pol}
	caught := 0
	for range 30000 {
		_, perr := g.readFile(&protocol.Request{Path: d + "/f"})
		if perr == nil {
			t.Fatal("read a file from outside the folder")
		}
		if perr.Code == protocol.CodeBusy {
			caught++
		}
	}
	close(stop)
	<-done
	if caught == 0 {
		t.Fatal("the race never happened")
	}
}

func TestReadFileLease(t *testing.T) {
	p, top := newTest(t, readOnly)
	write(t, top+"/data/f", "x", 0o644)
	f, err := os.OpenFile(top+"/data/f", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	signal.Ignore(syscall.SIGIO) // The kernel tells the holder to let go.
	defer signal.Reset(syscall.SIGIO)
	const setLease = 1024
	if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), setLease, syscall.F_WRLCK); errno != 0 {
		t.Skip("no leases here:", errno)
	}
	begin := time.Now()
	wantCode(t, ask(t, p, `"op":"read_file","path":"`+top+`/data/f"`), protocol.CodeBusy)
	if time.Since(begin) > 2*time.Second {
		t.Fatal("it waited too long")
	}
}

func TestTooManySessions(t *testing.T) {
	p, _ := newTest(t, readOnly)
	g, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	for range maxSessions {
		f, ok := g.takeSession()
		if !ok {
			t.Fatal("refused too early")
		}
		defer f.Close()
	}
	wantCode(t, ask(t, p, `"op":"info"`), protocol.CodeBusy)
}

func TestReadFilePages(t *testing.T) {
	p, top := newTest(t, readOnly)
	var want strings.Builder
	for i := range 5000 {
		want.WriteString(strings.Repeat("x", i%40) + "\n")
	}
	write(t, top+"/data/big", want.String(), 0o644)
	var got strings.Builder
	offset := int64(0)
	for range 100 {
		b, _ := json.Marshal(offset)
		r := ask(t, p, `"op":"read_file","limit":9000,"path":"`+top+`/data/big","offset":`+string(b))
		if r.Text == nil || !strings.HasSuffix(r.Text.Content, "\n") {
			t.Fatalf("page: %+v", r.Error)
		}
		got.WriteString(r.Text.Content)
		if offset = r.Text.NextOffset; offset == 0 {
			break
		}
	}
	if got.String() != want.String() {
		t.Fatal("the pages do not add up to the file")
	}
}

func TestActions(t *testing.T) {
	p, _ := newTest(t, allow)
	r := ask(t, p, `"op":"run_action","action":"echo"`)
	if r.Run == nil || r.Run.Output != "$(id); a b *\n" || r.Run.ExitCode != 0 {
		t.Fatalf("arguments were not passed as they are: %+v", r)
	}
	if r := ask(t, p, `"op":"run_action","action":"rooty"`); r.Run == nil || r.Run.Output != "hi\n" {
		t.Fatalf("sudo action: %+v", r)
	}
	if r := ask(t, p, `"op":"run_action","action":"slow"`); r.Run == nil || !r.Run.TimedOut || r.Run.DurationMS > 3000 {
		t.Fatalf("timeout: %+v", r.Run)
	}
	wantCode(t, ask(t, p, `"op":"run_action","action":"deploy"`), protocol.CodeDenied)
	wantCode(t, ask(t, p, `"op":"run_action","action":"nope"`), protocol.CodeDenied)
	wantCode(t, ask(t, p, `"op":"run_command","command":"id"`), protocol.CodeDenied)
	wantCode(t, ask(t, p, `"op":"start_job","command":"id"`), protocol.CodeDenied)
}

// A marked action runs only when the gateway says the owner approved it.
func TestAlwaysAsk(t *testing.T) {
	p, top := newTest(t, `{"version":1,"mode":"allowlist","actions":[
		{"name":"deploy","title":"Deploy","argv":["/bin/sh","-c","echo x >>TOP/data/ran"],"always_ask":true},
		{"name":"health","title":"Health","argv":["/bin/true"]}]}`)
	send := func(v, fields string) protocol.Reply {
		t.Helper()
		var out bytes.Buffer
		Serve(p, strings.NewReader(`{"v":`+v+`,"id":"r1","actor":"user@example.com",`+fields+`}`), &out, protocol.SSHCommand)
		var r protocol.Reply
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		if strconv.Itoa(r.V) != v && r.Error == nil {
			t.Errorf("answered version %s in %d", v, r.V)
		}
		if v == "1" && strings.Contains(out.String(), "always_ask") {
			t.Errorf("version 1 has a new field: %s", out.String())
		}
		return r
	}
	if r := send("1", `"op":"info"`); r.Info == nil || len(r.Info.Actions) != 2 {
		t.Errorf("%+v", r)
	}
	if r := send("2", `"op":"info"`); r.Info == nil || !r.Info.Actions[0].AlwaysAsk || r.Info.Actions[1].AlwaysAsk {
		t.Errorf("%+v", r.Info)
	}
	for _, v := range []string{"1", "2"} {
		wantCode(t, send(v, `"op":"run_action","action":"deploy"`), protocol.CodeDenied)
		wantCode(t, send(v, `"op":"start_job","action":"deploy"`), protocol.CodeDenied)
		if r := send(v, `"op":"run_action","action":"health"`); r.Error != nil {
			t.Error(r.Error)
		}
	}
	wantCode(t, send("1", `"op":"run_action","action":"deploy","approved":true`), protocol.CodeBadRequest)
	if _, err := os.Stat(top + "/data/ran"); err == nil {
		t.Fatal("it ran")
	}
	if r := send("2", `"op":"run_action","action":"deploy","approved":true`); r.Error != nil || r.Run.ExitCode != 0 {
		t.Errorf("%+v", r)
	}
	r := send("2", `"op":"start_job","action":"deploy","approved":true`)
	if r.Error != nil {
		t.Fatal(r.Error)
	}
	if j := waitJob(t, p, r.Job.ID); j.ExitCode == nil || *j.ExitCode != 0 {
		t.Errorf("%+v", j)
	}
	if ran, _ := os.ReadFile(top + "/data/ran"); string(ran) != "x\nx\n" {
		t.Errorf("%q", ran)
	}
}

func TestActionLeavesNothingRunning(t *testing.T) {
	p, top := newTest(t, `{"version":1,"mode":"allowlist","actions":[{"name":"s","title":"S","argv":["TOP/s"],"timeout_seconds":1}]}`)
	write(t, top+"/s", "#!/bin/sh\nsetsid sleep 98765 &\nsleep 98765\n", 0o755)
	if r := ask(t, p, `"op":"run_action","action":"s"`); r.Run == nil || !r.Run.TimedOut {
		t.Fatalf("got %+v", r)
	}
	if alive("\x0098765") {
		t.Fatal("something is still running")
	}
}

func TestOldSudoRuleIsHarmless(t *testing.T) {
	p, _ := newTest(t, readOnly)
	var out strings.Builder
	for name, code := range map[string]int{
		"action in read-only mode": RunAction(p, "rooty", &out),
		"unknown action":           RunAction(p, "gone", &out),
		"unknown log":              ReadLog(p, "gone", &out),
	} {
		if code != exitNotStarted || out.Len() != 0 {
			t.Errorf("%s: exit %d, output %q", name, code, out.String())
		}
	}
}

func TestLockStopsAnAction(t *testing.T) {
	p, top := newTest(t, `{"version":1,"mode":"allowlist","actions":[{"name":"s","title":"S","argv":["/bin/sleep","98766"]}]}`)
	time.AfterFunc(500*time.Millisecond, func() { _ = os.WriteFile(top+"/LOCKED", nil, 0o644) })
	begin := time.Now()
	r := ask(t, p, `"op":"run_action","action":"s"`)
	if r.Run == nil || r.Run.ExitCode == 0 || time.Since(begin) > 5*time.Second || alive("\x0098766") {
		t.Fatalf("got %+v after %v", r, time.Since(begin))
	}
}

func TestActionProgramMustBeRootOnly(t *testing.T) {
	p, top := newTest(t, `{"version":1,"mode":"allowlist","actions":[{"name":"s","title":"S","argv":["TOP/s"]}]}`)
	write(t, top+"/s", "#!/bin/sh\necho ran\n", 0o755)
	if r := ask(t, p, `"op":"run_action","action":"s"`); r.Run == nil || r.Run.Output != "ran\n" {
		t.Fatalf("got %+v", r)
	}
	if err := os.Chmod(top+"/s", 0o777); err != nil {
		t.Fatal(err)
	}
	wantCode(t, ask(t, p, `"op":"run_action","action":"s"`), protocol.CodeDenied)
	if _, _, err := Check(p); err == nil {
		t.Fatal("check accepted a program anyone can change")
	}
}

func TestCommand(t *testing.T) {
	t.Setenv("LEAKED", "from-ssh")
	p, _ := newTest(t, shell)
	r := ask(t, p, `"op":"run_command","command":"echo out; echo err >&2; echo $LEAKED; exit 3"`)
	if r.Run == nil || r.Run.ExitCode != 3 || r.Run.Output != "out\nerr\n\n" {
		t.Fatalf("got %+v", r.Run)
	}
	r = ask(t, p, `"op":"run_command","command":"yes | head -c 3000000"`)
	if r.Run == nil || !r.Run.Truncated || len(r.Run.Output) > 70<<10 {
		t.Fatalf("large output was not cut")
	}
}

func alive(marker string) bool {
	dirs, _ := os.ReadDir("/proc")
	for _, d := range dirs {
		b, _ := os.ReadFile("/proc/" + d.Name() + "/cmdline")
		if strings.Contains(string(b), marker) {
			return true
		}
	}
	return false
}

func TestCommandLeavesNothingRunning(t *testing.T) {
	p, _ := newTest(t, shell)
	begin := time.Now()
	r := ask(t, p, `"op":"run_command","command":"setsid sleep 98761 >/dev/null 2>&1 & (setsid sh -c 'setsid sleep 98762 &') & sleep 98763"`)
	if r.Run == nil || !r.Run.TimedOut || r.Run.ExitCode != exitTimeout {
		t.Fatalf("got %+v", r)
	}
	if d := time.Since(begin); d > 8*time.Second {
		t.Fatalf("took %v", d)
	}
	if alive("\x009876") {
		t.Fatal("something is still running")
	}
}

func waitJob(t *testing.T, p Paths, id string) *protocol.Job {
	t.Helper()
	for range 100 {
		r := ask(t, p, `"op":"job_status","job":"`+id+`"`)
		if r.Job == nil {
			t.Fatalf("status: %+v", r.Error)
		}
		if r.Job.State != "running" {
			return r.Job
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the job never ended")
	return nil
}

func TestJobs(t *testing.T) {
	policy := strings.Replace(shell, `"job_seconds":5`, `"job_seconds":5,"requests_per_minute":600`, 1)
	p, _ := newTest(t, policy)
	r := ask(t, p, `"op":"start_job","command":"echo one; sleep 1; echo two; exit 4"`)
	if r.Job == nil {
		t.Fatalf("start: %+v", r.Error)
	}
	j := waitJob(t, p, r.Job.ID)
	if j.State != "finished" || j.ExitCode == nil || *j.ExitCode != 4 {
		t.Fatalf("got %+v", j)
	}
	if o := ask(t, p, `"op":"job_output","job":"`+r.Job.ID+`"`); o.Text == nil || o.Text.Content != "one\ntwo\n" {
		t.Fatalf("output: %+v", o)
	}
	if r = ask(t, p, `"op":"start_job","action":"deploy"`); r.Job == nil {
		t.Fatalf("action job: %+v", r.Error)
	}
	if j := waitJob(t, p, r.Job.ID); *j.ExitCode != 0 {
		t.Fatalf("got %+v", j)
	}
	r = ask(t, p, `"op":"start_job","command":"sleep 98764"`)
	if j := waitJob(t, p, r.Job.ID); !j.TimedOut {
		t.Fatalf("job was not stopped: %+v", j)
	}
	wantCode(t, ask(t, p, `"op":"job_status","job":"`+strings.Repeat("0", 32)+`"`), protocol.CodeNotFound)

	ends := 0
	for _, e := range auditLog(t, p) {
		if e.Event == "end" && e.Op == "start_job" && e.Job != "" && e.Actor == "will@example.com" {
			ends++
		}
	}
	if ends != 3 {
		t.Fatalf("%d of 3 jobs recorded their end", ends)
	}
}

func TestConcurrentLimit(t *testing.T) {
	p, _ := newTest(t, shell)
	a := ask(t, p, `"op":"start_job","command":"sleep 3"`)
	b := ask(t, p, `"op":"start_job","command":"sleep 3"`)
	if a.Job == nil || b.Job == nil {
		t.Fatalf("%+v %+v", a, b)
	}
	wantCode(t, ask(t, p, `"op":"run_command","command":"id"`), protocol.CodeBusy)
	waitJob(t, p, a.Job.ID)
	waitJob(t, p, b.Job.ID)
	if r := ask(t, p, `"op":"run_command","command":"echo ok"`); r.Run == nil {
		t.Fatalf("still busy: %+v", r.Error)
	}
}

func TestLostJob(t *testing.T) {
	p, _ := newTest(t, shell)
	id := strings.Repeat("a", 32)
	if err := os.MkdirAll(p.jobDir(id), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(p.jobDir(id)+"/meta.json", jobMeta{Started: "x"}); err != nil {
		t.Fatal(err)
	}
	if r := ask(t, p, `"op":"job_status","job":"`+id+`"`); r.Job == nil || r.Job.State != "lost" {
		t.Fatalf("got %+v", r)
	}
}

func TestLocked(t *testing.T) {
	p, _ := newTest(t, shell)
	write(t, p.Lock, "", 0o644)
	wantCode(t, ask(t, p, `"op":"info"`), protocol.CodeLocked)
	if log := auditLog(t, p); len(log) != 1 || log[0].Result != "locked" {
		t.Fatalf("audit: %+v", log)
	}
	if code := ShellExec(p, strings.NewReader(`{"command":"id","timeout_seconds":1}`), &strings.Builder{}); code != exitNotStarted {
		t.Fatalf("shell-exec ran while locked: %d", code)
	}
}

func TestRateLimit(t *testing.T) {
	p, _ := newTest(t, `{"version":1,"limits":{"requests_per_minute":3}}`)
	g, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(6000, 0)
	for i, want := range []int{0, 0, 0, 1, 2} {
		if got, err := g.overLimit(now); err != nil || got != want {
			t.Fatalf("request %d: %d over, %v", i, got, err)
		}
	}
	if got, _ := g.overLimit(now.Add(time.Minute)); got != 0 {
		t.Fatal("the limit did not reset")
	}
}

func TestAudit(t *testing.T) {
	p, _ := newTest(t, allow)
	ask(t, p, `"op":"run_action","action":"echo"`)
	ask(t, p, `"op":"run_command","command":"x\n{\"event\":\"end\"}"`)
	log := auditLog(t, p)
	if len(log) != 4 {
		t.Fatalf("%d entries: %+v", len(log), log)
	}
	if log[0].Event != "start" || log[0].Actor != "will@example.com" || !strings.Contains(log[0].Argv, "$(id)") {
		t.Fatalf("start: %+v", log[0])
	}
	if log[1].Event != "end" || log[1].Result != "ok" || log[1].ExitCode == nil {
		t.Fatalf("end: %+v", log[1])
	}
	if log[3].Event != "refused" || log[3].Result != "denied" {
		t.Fatalf("refused: %+v", log[3])
	}
}

func TestNothingRunsWithoutAudit(t *testing.T) {
	p, top := newTest(t, `{"version":1,"mode":"shell"}`)
	if err := os.Remove(p.AuditSocket); err != nil {
		t.Fatal(err)
	}
	wantCode(t, ask(t, p, `"op":"run_command","command":"touch `+top+`/ran"`), protocol.CodeInternal)
	if _, err := os.Stat(top + "/ran"); err == nil {
		t.Fatal("it ran")
	}
}

func TestAuditWriterRefusesOthers(t *testing.T) {
	p, _ := newTest(t, allow)
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fds[0]), "")
	defer f.Close()
	defer syscall.Close(fds[1])
	if err := AuditAppend(p, f, []uint32{uint32(os.Getuid()) + 1}); err == nil {
		t.Fatal("accepted")
	}
}

func TestPolicyMustBeRootOnly(t *testing.T) {
	p, top := newTest(t, readOnly)
	for name, spoil := range map[string]func(){
		"writable file":   func() { _ = os.Chmod(p.Policy, 0o666) },
		"writable folder": func() { _ = os.Chmod(top, 0o777) },
		"symbolic link":   func() { _ = os.Rename(p.Policy, top+"/real"); _ = os.Symlink(top+"/real", p.Policy) },
	} {
		_ = os.Chmod(top, 0o755)
		_ = os.Chmod(p.Policy, 0o644)
		if _, err := LoadPolicy(p); err != nil {
			t.Fatalf("before %s: %v", name, err)
		}
		spoil()
		if _, err := LoadPolicy(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if name == "symbolic link" {
			_ = os.Rename(top+"/real", p.Policy)
		}
	}
	p.TrustedUID++
	if _, err := LoadPolicy(p); err == nil {
		t.Error("wrong owner: accepted")
	}
}

func TestPolicyRefuses(t *testing.T) {
	for name, s := range map[string]string{
		"empty":            ``,
		"no version":       `{}`,
		"unknown field":    `{"version":1,"modes":"shell"}`,
		"unknown mode":     `{"version":1,"mode":"root"}`,
		"everything":       `{"version":1,"read_paths":["/"]}`,
		"relative path":    `{"version":1,"read_paths":["var/log"]}`,
		"unclean path":     `{"version":1,"read_paths":["/var/../etc"]}`,
		"blocked path":     `{"version":1,"read_paths":["/etc/cooperpear"]}`,
		"unit pattern":     `{"version":1,"logs":[{"name":"a","unit":"*.service"}]}`,
		"unit option":      `{"version":1,"logs":[{"name":"a","unit":"--file=x.service"}]}`,
		"service option":   `{"version":1,"services":["-H.service"]}`,
		"no argv":          `{"version":1,"actions":[{"name":"a","title":"A"}]}`,
		"relative program": `{"version":1,"actions":[{"name":"a","title":"A","argv":["ls"]}]}`,
		"twice":            `{"version":1,"actions":[{"name":"a","title":"A","argv":["/bin/ls"]},{"name":"a","title":"A","argv":["/bin/ls"]}]}`,
		"limit too high":   `{"version":1,"limits":{"command_seconds":60}}`,
		"negative limit":   `{"version":1,"limits":{"concurrent":-1}}`,
	} {
		if _, err := ParsePolicy([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	p, err := ParsePolicy([]byte(`{"version":1}`))
	if err != nil || p.Mode != ModeReadOnly {
		t.Fatalf("the default is not read-only: %+v %v", p, err)
	}
}

func TestSudoers(t *testing.T) {
	pol, err := ParsePolicy([]byte(`{"version":1,"mode":"shell","logs":[{"name":"w","unit":"nginx.service"}],
		"actions":[{"name":"r","title":"R","sudo":true,"argv":["/usr/bin/systemctl","restart","nginx.service"]},
		{"name":"d","title":"D","sudo":true,"argv":["/srv/deploy"],"timeout_seconds":600},
		{"name":"n","title":"N","argv":["/bin/ls"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	got := Sudoers(DefaultPaths(), pol)
	for _, want := range []string{
		`cooperpear ALL=(root) NOPASSWD: /usr/local/bin/cooperpear-guard read-log w`,
		`cooperpear ALL=(root) NOPASSWD: /usr/local/bin/cooperpear-guard run-action r`,
		`cooperpear ALL=(root) NOPASSWD: /usr/local/bin/cooperpear-guard run-action d`,
		`cooperpear ALL=(cooperpear-run) NOPASSWD: /usr/local/bin/cooperpear-guard shell-exec`,
	} {
		if !strings.Contains(got, want+"\n") {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "run-action n") {
		t.Error("an action without sudo got a rule")
	}
	pol.Mode = ModeReadOnly
	if got := Sudoers(DefaultPaths(), pol); strings.Contains(got, "run-action") || strings.Contains(got, "shell-exec") {
		t.Errorf("read-only mode got write rules:\n%s", got)
	}
}

func TestServeRefusesOtherCommands(t *testing.T) {
	p, _ := newTest(t, readOnly)
	var out strings.Builder
	Serve(p, strings.NewReader(""), &out, "bash -i")
	if !strings.Contains(out.String(), "bad_request") {
		t.Fatal(out.String())
	}
	if log := auditLog(t, p); len(log) != 1 || log[0].Event != "refused" {
		t.Fatalf("audit: %+v", log)
	}
}

func TestReadRequestGivesUp(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	defer r.Close()
	if _, err := readRequest(r, 50*time.Millisecond); err == nil {
		t.Fatal("waited for ever, then said yes")
	}
}

func FuzzParsePolicy(f *testing.F) {
	f.Add([]byte(readOnly))
	f.Add([]byte(allow))
	f.Add([]byte(shell))
	f.Add([]byte(`{"version":1,"mode":"allowlist","actions":[{"name":"a","title":"A","sudo":true,"argv":["/bin/ls","a=b:c,d"]}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := ParsePolicy(data)
		if err != nil {
			return
		}
		if p.Limits.CommandSeconds > maxDirectSeconds || p.Limits.Concurrent < 1 || p.Limits.OutputBytes > maxOutputBytes {
			t.Fatalf("limits out of range: %+v", p.Limits)
		}
		// However odd the policy, the sudo rules must have one line per rule
		// and no patterns.
		rules := Sudoers(DefaultPaths(), p)
		n := 1 + len(p.Logs)
		if p.Mode != ModeReadOnly {
			for _, a := range p.Actions {
				if a.Sudo {
					n++
				}
			}
		}
		if p.Mode == ModeShell {
			n++
		}
		_, body, _ := strings.Cut(rules, "again.\n")
		if strings.Count(rules, "\n") != n || strings.ContainsAny(body, "*?[]!") {
			t.Fatalf("unexpected sudo rules:\n%s", rules)
		}
	})
}

func TestDeniedNames(t *testing.T) {
	for _, name := range []string{".env", ".ENV", ".env_backup", ".env~", "credentials.bak", "server.key.old", "server.key.old.1", "wp-config.php.save",
		".wp-config.php.swp", "..env.swp", "id_rsa.1", "x.pem~", "secrets.yml", "Server.KEY.BAK", "app.tfstate.backup"} {
		if deniedPath("/srv/app/"+name) == "" || deniedPath("/srv/app/"+name+"/x") == "" {
			t.Errorf("%s is not blocked", name)
		}
	}
	for _, name := range []string{"app.log", "app.log.1", "app.log.old", "keys.md", "environment.txt", "notes.bak", "a..1", ".1", "~", ".", "monkey"} {
		if why := deniedPath("/srv/app/" + name); why != "" {
			t.Errorf("%s is blocked: %s", name, why)
		}
	}
}

func FuzzAllowRead(f *testing.F) {
	for _, s := range []string{"/srv/app/a", "/srv/app/../../etc/shadow", "/srv/apple", "/srv/app/.env", "/srv/app/.env0", "/srv/app/\x00", "/srv/app/./x"} {
		f.Add(s)
	}
	pol := &Policy{ReadPaths: []string{"/srv/app"}}
	f.Fuzz(func(t *testing.T, path string) {
		if pol.allowRead(path) != nil {
			return
		}
		if path != "/srv/app" && !strings.HasPrefix(path, "/srv/app/") {
			t.Fatalf("%q is outside the allowed folder", path)
		}
		if filepath.Clean(path) != path || strings.Contains(path+"/", "/../") || strings.Contains(strings.ToLower(path), "/.env") {
			t.Fatalf("%q should be blocked", path)
		}
	})
}
