// SPDX-License-Identifier: AGPL-3.0-only
package heartbeat

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"cooperpear/internal/gateway/audit"
	"cooperpear/internal/gateway/lock"
	"cooperpear/internal/gateway/sshtest"
	"cooperpear/internal/gateway/targets"
)

type rig struct {
	*Monitor
	t       *testing.T
	now     time.Time
	mu      sync.Mutex
	problem map[string]string
	checks  map[string]int
	mails   []string
	sendErr error
	audit   string
}

func newRig(t *testing.T, names ...string) *rig {
	dir := t.TempDir()
	r := &rig{t: t, now: time.Now(), problem: map[string]string{}, checks: map[string]int{}, audit: filepath.Join(dir, "audit")}
	trail, err := audit.Open(r.audit, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Monitor = &Monitor{Servers: targets.File(filepath.Join(dir, "servers")), Lock: lock.File(filepath.Join(dir, "lock")),
		Audit: trail, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Every: 5 * time.Minute,
		Check: func(_ context.Context, s *targets.Server) (string, bool) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.checks[s.Name]++
			return r.problem[s.Name], true
		},
		Send: func(_ context.Context, subject, body string) error {
			if r.sendErr == nil {
				r.mails = append(r.mails, subject+"\n"+body)
			}
			return r.sendErr
		}}
	r.save(names...)
	if err := r.Lock.Unlock(); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) save(names ...string) {
	r.t.Helper()
	line := string(ssh.MarshalAuthorizedKey(sshtest.Signer(r.t).PublicKey()))
	var list []*targets.Server
	for _, n := range names {
		list = append(list, &targets.Server{Name: n, Address: "192.0.2.10", Port: 22, HostKey: line})
	}
	if err := r.Servers.Save(list); err != nil {
		r.t.Fatal(err)
	}
}

// minutes runs that many ticks.
func (r *rig) minutes(n int) {
	for range n {
		r.now = r.now.Add(tickEvery)
		r.step(r.t.Context(), r.now)
	}
}

func (r *rig) want(n int, parts ...string) {
	r.t.Helper()
	if len(r.mails) != n {
		r.t.Fatalf("%d emails, want %d: %q", len(r.mails), n, r.mails)
	}
	for _, p := range parts {
		if !strings.Contains(r.mails[n-1], p) {
			r.t.Errorf("email lacks %q: %q", p, r.mails[n-1])
		}
	}
}

func TestDownAndBack(t *testing.T) {
	r := newRig(t, "web-1", "web-2")
	r.minutes(30)
	r.want(0)
	if n := r.checks["web-1"]; n < 6 || n > 9 {
		t.Errorf("%d checks in 30 minutes", n)
	}
	r.problem["web-1"] = "it can't be reached"
	r.minutes(8)
	r.want(1, "CooperPear: web-1 has a problem\n", "web-1: it can't be reached")
	if strings.Contains(r.mails[0], "web-2") {
		t.Error("the email names a server that is fine")
	}
	r.minutes(60)
	r.want(1)
	r.problem["web-1"] = ""
	r.minutes(8)
	r.want(2, "web-1 is back to normal")
	r.minutes(60)
	r.want(2)
	data, _ := os.ReadFile(r.audit)
	if got := strings.Count(string(data), `"event":"heartbeat"`); got != 2 {
		t.Errorf("%d audit entries: %s", got, data)
	}
}

func TestShortFailureIsQuiet(t *testing.T) {
	r := newRig(t, "web-1")
	r.minutes(1)
	for range 10 {
		n := r.checks["web-1"]
		r.problem["web-1"] = "it can't be reached"
		for r.checks["web-1"] < n+2 {
			r.minutes(1)
		}
		r.problem["web-1"] = ""
		r.minutes(5)
	}
	r.want(0)
}

func TestChangingReasonsStillAlert(t *testing.T) {
	r := newRig(t, "web-1")
	r.minutes(6)
	for i := range 12 {
		r.problem["web-1"] = []string{"one", "two"}[i%2]
		r.minutes(1)
	}
	r.want(1)
	// A new problem that lasts is worth a second email.
	r.problem["web-1"] = "its host key has changed"
	r.minutes(8)
	r.want(2, "host key")
}

func TestFailedEmailIsTriedAgain(t *testing.T) {
	r := newRig(t, "web-1", "web-2")
	r.problem["web-1"], r.problem["web-2"] = "x", "y"
	r.sendErr = errors.New("no")
	r.minutes(10)
	r.sendErr = nil
	r.minutes(6)
	r.want(1, "web-1 has a problem, and 1 more", "web-1: x", "web-2: y")
}

func TestLockPauses(t *testing.T) {
	r := newRig(t, "web-1")
	r.minutes(1)
	if err := r.Lock.Lock(); err != nil {
		t.Fatal(err)
	}
	n := r.checks["web-1"]
	r.minutes(30)
	if r.checks["web-1"] != n {
		t.Error("checked a server while locked")
	}
	r.want(1, "heartbeat paused")
	if err := r.Lock.Unlock(); err != nil {
		t.Fatal(err)
	}
	r.minutes(1)
	r.want(2, "running again")
}

func TestRemovedServerIsForgotten(t *testing.T) {
	r := newRig(t, "web-1")
	r.problem["web-1"] = "x"
	r.minutes(2)
	r.save()
	r.minutes(20)
	r.want(0)
	if len(r.servers) != 0 || r.checks["web-1"] != 2 {
		t.Error("still checking a removed server")
	}
}

func TestNoResultIsNotAProblem(t *testing.T) {
	r := newRig(t, "web-1")
	r.Check = func(context.Context, *targets.Server) (string, bool) { return "x", false }
	r.minutes(20)
	r.want(0)
}

func TestSessions(t *testing.T) {
	r := newRig(t, "a", "b", "c", "d", "e", "f")
	var texts []string
	var fail error
	r.StartSession = func(_ context.Context, text string) (string, error) {
		texts = append(texts, text)
		return "https://claude.ai/code/session_1", fail
	}
	r.Fixable = func(p string) bool { return strings.HasPrefix(p, "fix") }
	r.minutes(1)

	r.problem["a"] = "it can't be reached"
	r.minutes(10)
	if len(texts) != 0 {
		t.Fatal("started a session that could not reach the server")
	}
	r.want(1)

	r.problem["b"] = "fix nginx"
	r.minutes(60)
	if len(texts) != 1 || !strings.Contains(texts[0], "Server b: fix nginx.") {
		t.Fatalf("%q", texts)
	}
	r.want(2, "https://claude.ai/code/session_1")

	// The same server failing again soon after does not start another.
	r.problem["b"] = ""
	r.minutes(10)
	r.problem["b"] = "fix nginx"
	r.minutes(10)
	r.want(4, "had one in the last 6 hours")
	if len(texts) != 1 {
		t.Fatalf("%d sessions", len(texts))
	}

	// One that fails to start is not tried again, and counts.
	fail = errors.New("no")
	r.problem["c"] = "fix x"
	r.minutes(30)
	r.want(5, "could not be started")
	if len(texts) != 2 {
		t.Fatalf("%d sessions", len(texts))
	}
	fail = nil
	r.problem["d"], r.problem["e"], r.problem["f"] = "fix x", "fix x", "fix x"
	r.minutes(10)
	r.want(6, "because 4 have started in the last day")
	if len(texts) != sessionsPerDay {
		t.Fatalf("%d sessions", len(texts))
	}

	// A day later there is room again.
	r.problem["f"] = ""
	r.minutes(25 * 60)
	r.problem["f"] = "fix x"
	r.minutes(10)
	if len(texts) != sessionsPerDay+1 {
		t.Fatalf("%d sessions", len(texts))
	}
}

func TestLockHoldsUpSessions(t *testing.T) {
	r := newRig(t, "a", "b", "c")
	var texts []string
	r.StartSession = func(_ context.Context, text string) (string, error) {
		texts = append(texts, text)
		return "https://claude.ai/code/session_1", r.Lock.Lock()
	}
	r.Fixable = func(string) bool { return true }
	for _, n := range []string{"a", "b", "c"} {
		r.problem[n] = "fix nginx"
	}
	r.minutes(10)
	if len(texts) != 1 {
		t.Fatalf("%d sessions, the lock came on during the first", len(texts))
	}
	r.want(1, "heartbeat paused")

	// Once unlocked, only what is still wrong gets a session.
	r.problem["b"] = ""
	r.StartSession = func(_ context.Context, text string) (string, error) {
		texts = append(texts, text)
		return "https://claude.ai/code/session_2", nil
	}
	if err := r.Lock.Unlock(); err != nil {
		t.Fatal(err)
	}
	r.minutes(10)
	if len(texts) != 2 || !strings.Contains(texts[1], "Server c:") {
		t.Fatalf("%q", texts)
	}
}

func TestSessionStart(t *testing.T) {
	secret := "sk-ant-oat01-" + strings.Repeat("s", 40)
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(secret+"\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	var status int
	var reply string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		var got map[string]string
		if err := json.NewDecoder(q.Body).Decode(&got); err != nil || got["text"] != "hello" || q.Method != "POST" ||
			q.Header.Get("Authorization") != "Bearer "+secret || q.Header.Get("anthropic-version") == "" {
			t.Errorf("%s %v %v %v", q.Method, q.Header, got, err)
		}
		w.WriteHeader(status)
		io.WriteString(w, reply)
	}))
	defer srv.Close()
	s, err := NewSession(srv.URL, file)
	if err != nil {
		t.Fatal(err)
	}
	s.client.Transport = srv.Client().Transport
	for _, c := range []struct {
		status int
		reply  string
		ok     bool
	}{
		{200, `{"type":"routine_fire","claude_code_session_url":"https://claude.ai/code/session_01Example"}`, true},
		{200, `{"claude_code_session_url":"https://example.com/code/session_01Example"}`, false},
		{200, `{}`, false}, {200, ``, false},
		{429, `{"type":"error","error":{"type":"rate_limit_error","message":"x"}}`, false},
	} {
		status, reply = c.status, c.reply
		got, err := s.Start(t.Context(), "hello")
		if (err == nil) != c.ok || (got != "") != c.ok {
			t.Errorf("%d %s: %q %v", c.status, c.reply, got, err)
		}
		if err != nil && strings.Contains(err.Error(), secret) {
			t.Error("the error holds the token")
		}
	}
	for _, other := range []string{strings.Repeat("s", 40), "sk-ant-api03-" + strings.Repeat("s", 40)} {
		if _, err := ParseSessionToken(other); err == nil {
			t.Errorf("accepted another kind of token: %s", other)
		}
	}
}
