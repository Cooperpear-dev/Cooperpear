// SPDX-License-Identifier: AGPL-3.0-only

package mcpserver

import (
	"cooperpear/internal/gateway/approvals"

	"context"
	"errors"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"cooperpear/internal/protocol"
)

var accessRE = regexp.MustCompile(`https://approve\.example\.com(/access/[A-Z2-7]{26})`)

type mail struct{ subject, text, html string }

type accessRig struct {
	approvalRig
	mails *[]mail
}

func newAccessRig(t *testing.T) accessRig {
	r := accessRig{newApprovalRig(t), &[]mail{}}
	r.g.Approvals.Email = func(_ context.Context, a approvals.Access, link string) error {
		subject, text, html := a.Message(link)
		*r.mails = append(*r.mails, mail{subject, text, html})
		return nil
	}
	return r
}

func (r accessRig) answer(t *testing.T, path, answer string) (int, string) {
	t.Helper()
	return r.visit(t, tokenFor(t, pageAud, email), path, "https://"+pageHost, url.Values{"answer": {answer}})
}

func pathFrom(t *testing.T, text string) string {
	t.Helper()
	m := accessRE.FindStringSubmatch(text)
	if m == nil {
		t.Fatalf("no link in %q", text)
	}
	return m[1]
}

func TestAccessRequest(t *testing.T) {
	info = shellGuard
	defer func() { info = nil }()
	r := newAccessRig(t)
	s := connect(t, r.rig)
	r.set(t, "read-only", "yes")
	command := map[string]any{"server": "web-1", "command": "id"}
	if out, _ := use(t, s, "run_command", command); !strings.Contains(out, "request_access") {
		t.Error(out)
	}
	ask := map[string]any{"server": "web-1", "access": "shell", "reason": "Fix nginx.\n\nSee https://evil.example <b>now</b> \u202e"}
	out, failed := use(t, s, "request_access", ask)
	if failed || !strings.Contains(out, "has been sent an email") {
		t.Fatal(out)
	}
	path := pathFrom(t, out)
	if len(*r.mails) != 1 {
		t.Fatalf("%d emails", len(*r.mails))
	}
	m := (*r.mails)[0]
	for _, body := range []string{m.text, m.html} {
		if !strings.Contains(body, path) || !strings.Contains(body, "Any command") || strings.Contains(m.subject+body, "evil") {
			t.Errorf("%s %s", m.subject, body)
		}
	}
	// The same again sends nothing. A different one has to wait.
	if out, _ := use(t, s, "request_access", ask); pathFrom(t, out) != path || len(*r.mails) != 1 {
		t.Error(out)
	}
	if out, failed := use(t, s, "request_access", map[string]any{"server": "web-1", "access": "allowlist", "reason": "x"}); !failed || !strings.Contains(out, "not_asked") {
		t.Error(out)
	}

	// Opening the link changes nothing, and Claude's own token can't open it.
	code, page := r.visit(t, tokenFor(t, pageAud, email), path, "", nil)
	if code != 200 || !strings.Contains(page, "still asks you before each change") || strings.Contains(page, "<b>now") || !strings.Contains(page, "202E]") || strings.Contains(page, "cooperpear-guard") {
		t.Errorf("%d %s", code, page)
	}
	if code, _ := r.visit(t, tokenFor(t, aud, email), path, "https://"+pageHost, url.Values{"answer": {"always"}}); code != 403 {
		t.Errorf("Claude's token: %d", code)
	}
	if code, _ := r.visit(t, tokenFor(t, pageAud, email), path, "https://evil.example", url.Values{"answer": {"always"}}); code != 403 {
		t.Errorf("another site: %d", code)
	}
	if code, _ := r.answer(t, path, "yes"); code != 400 {
		t.Errorf("odd answer: %d", code)
	}
	if out, _ := use(t, s, "run_command", command); !strings.Contains(out, "not_allowed") {
		t.Error(out)
	}
	if code, page := r.answer(t, path, "always"); code != 200 || !strings.Contains(page, "Approved: Any command on web-1.") {
		t.Errorf("%d %s", code, page)
	}
	// The level changed. The question before each change did not.
	if out, _ := use(t, s, "run_command", command); !strings.Contains(out, "needs_approval") {
		t.Error(out)
	}
	if code, _ := r.answer(t, path, "always"); code != 409 {
		t.Errorf("answered twice: %d", code)
	}
	if out, _ := use(t, s, "request_access", ask); !strings.Contains(out, "already_allowed") {
		t.Error(out)
	}
	log, err := os.ReadFile(r.audit)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []string{"access_asked", "access_given"} {
		if strings.Count(string(log), `"`+e+`"`) != 1 {
			t.Errorf("%s is not in the audit log once", e)
		}
	}
}

func TestAccessForAnHour(t *testing.T) {
	info = shellGuard
	defer func() { info = nil }()
	r := newAccessRig(t)
	s := connect(t, r.rig)
	r.set(t, "read-only", "")
	out, _ := use(t, s, "request_access", map[string]any{"server": "web-1", "access": "shell", "reason": "x"})
	if code, page := r.answer(t, pathFrom(t, out), "brief"); code != 200 || !strings.Contains(page, "until") {
		t.Fatalf("%d %s", code, page)
	}
	command := map[string]any{"server": "web-1", "command": "id"}
	if out, failed := use(t, s, "run_command", command); failed {
		t.Fatal(out)
	}
	if _, page := r.visit(t, tokenFor(t, pageAud, email), "/servers/web-1", "", nil); !strings.Contains(page, "After that it is Look only") {
		t.Error(page)
	}
	server, err := r.g.Servers.Find("web-1")
	if err != nil {
		t.Fatal(err)
	}
	c, err := r.g.choice(server)
	if err != nil || c.Until == nil || time.Until(*c.Until) > time.Hour {
		t.Fatalf("%+v %v", c, err)
	}
	past := time.Now().Add(-time.Second)
	c.Until = &past
	if err := r.g.Approvals.Settings.Save(c, []string{"web-1"}); err != nil {
		t.Fatal(err)
	}
	if out, _ := use(t, s, "run_command", command); !strings.Contains(out, "not_allowed") {
		t.Error(out)
	}
}

// The command raises the server's limit for good, so an hour would mislead.
func TestAccessPastTheLimit(t *testing.T) {
	r := newAccessRig(t) // Its guard is in allowlist mode.
	s := connect(t, r.rig)
	out, _ := use(t, s, "request_access", map[string]any{"server": "web-1", "access": "shell", "folders": []string{"/srv/new"}, "logs": []string{"b.service", "a.service", "b.service"}, "reason": "x"})
	path := pathFrom(t, out)
	if !strings.Contains(out, "past the limit") || strings.Contains((*r.mails)[0].text, "/srv/new") {
		t.Error(out, (*r.mails)[0].text)
	}
	if _, page := r.visit(t, tokenFor(t, pageAud, email), path, "", nil); strings.Contains(page, "1 hour") {
		t.Error("offered an hour")
	}
	for _, bad := range []string{"brief", "done"} {
		if code, _ := r.answer(t, path, bad); code != 409 {
			t.Errorf("%s: %d", bad, code)
		}
	}
	code, page := r.answer(t, path, "always")
	if code != 200 || !strings.Contains(page, "<pre>sudo cooperpear-guard limit shell</pre>") ||
		!strings.Contains(page, "<pre>sudo cooperpear-guard allow -folder /srv/new -log a.service -log b.service</pre>") || !strings.Contains(page, "Update it first") {
		t.Errorf("%d %s", code, page)
	}
	if out, _ := use(t, s, "run_command", map[string]any{"server": "web-1", "command": "id"}); !strings.Contains(out, "denied") {
		t.Error(out)
	}
}

// A folder needs no yes here. Once the owner has run the command, the request
// must not hold up the next one.
func TestAccessToFolders(t *testing.T) {
	r := newAccessRig(t)
	s := connect(t, r.rig)
	ask := func(folder string) string {
		out, _ := use(t, s, "request_access", map[string]any{"server": "web-1", "folders": []string{folder}, "reason": "x"})
		return pathFrom(t, out)
	}
	first := ask("/srv/one")
	if _, page := r.visit(t, tokenFor(t, pageAud, email), first, "", nil); !strings.Contains(page, `value="done"`) || strings.Contains(page, `value="always"`) {
		t.Error(page)
	}
	second := ask("/srv/two")
	if second == first {
		t.Error("two requests share a link")
	}
	if code, page := r.answer(t, second, "done"); code != 200 || !strings.Contains(page, "Closed.") {
		t.Errorf("%d %s", code, page)
	}
	if ask("/srv/two") == second {
		t.Error("an answered request came back")
	}
}

func TestAccessRefusals(t *testing.T) {
	info = shellGuard
	defer func() { info = nil }()
	r := newAccessRig(t)
	s := connect(t, r.rig)
	r.set(t, "read-only", "")
	for name, in := range map[string]map[string]any{
		"nothing":        {"reason": "x"},
		"no reason":      {"access": "shell", "reason": " "},
		"long reason":    {"access": "shell", "reason": strings.Repeat("x", 401)},
		"off":            {"access": "off", "reason": "x"},
		"shell in path":  {"folders": []string{"/srv/a;id"}, "reason": "x"},
		"space in path":  {"folders": []string{"/srv/a b"}, "reason": "x"},
		"newline":        {"folders": []string{"/srv/a\nid"}, "reason": "x"},
		"top":            {"folders": []string{"/"}, "reason": "x"},
		"dots":           {"folders": []string{"/srv/../etc"}, "reason": "x"},
		"always blocked": {"folders": []string{"/root/.ssh"}, "reason": "x"},
		"odd unit":       {"logs": []string{"$(id).service"}, "reason": "x"},
		"unit pattern":   {"logs": []string{"*.service"}, "reason": "x"},
		"too many":       {"folders": []string{"/a", "/b", "/c", "/d", "/e", "/f"}, "reason": "x"},
	} {
		in["server"] = "web-1"
		if out, failed := use(t, s, "request_access", in); !failed || !strings.Contains(out, "bad_request") {
			t.Errorf("%s: %s", name, out)
		}
	}
	if len(*r.mails) != 0 {
		t.Errorf("%d emails", len(*r.mails))
	}

	// A no stays a no, and there is a limit for a day.
	want := func(access string) (string, bool) {
		return use(t, s, "request_access", map[string]any{"server": "web-1", "access": access, "reason": "x"})
	}
	out, _ := want("shell")
	r.answer(t, pathFrom(t, out), "refuse")
	if out, failed := want("shell"); !failed || !strings.Contains(out, "refused") {
		t.Error(out)
	}
	out, _ = want("allowlist")
	r.answer(t, pathFrom(t, out), "refuse")
	out, _ = use(t, s, "request_access", map[string]any{"server": "web-1", "logs": []string{"a.service"}, "reason": "x"})
	path := pathFrom(t, out)
	if code, _ := r.answer(t, path, "always"); code != 409 {
		t.Errorf("approved a log from the page: %d", code)
	}
	r.answer(t, path, "refuse")
	if out, failed := use(t, s, "request_access", map[string]any{"server": "web-1", "logs": []string{"b.service"}, "reason": "x"}); !failed || !strings.Contains(out, "too many") {
		t.Error(out)
	}
	if len(*r.mails) != 3 {
		t.Errorf("%d emails", len(*r.mails))
	}
	r.set(t, "off", "")
	r.ran()
	if out, _ := want("shell"); !strings.Contains(out, "server_off") {
		t.Error(out)
	}
	if ops := r.ran(); len(ops) != 0 {
		t.Errorf("sent %v", ops)
	}
}

func TestAccessWithoutEmail(t *testing.T) {
	info = shellGuard
	defer func() { info = nil }()
	r := newAccessRig(t)
	s := connect(t, r.rig)
	r.set(t, "read-only", "")
	r.g.Approvals.Email = func(context.Context, approvals.Access, string) error { return errors.New("secret detail") }
	out, failed := use(t, s, "request_access", map[string]any{"server": "web-1", "access": "shell", "reason": "x"})
	if failed || !strings.Contains(out, "not been emailed") || strings.Contains(out, "secret detail") {
		t.Error(out)
	}
	path := pathFrom(t, out)
	// Neither a locked gateway nor a revoked server can be given access.
	if err := os.WriteFile(string(r.g.Lock), []byte("locked"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ := r.answer(t, path, "always"); code != 403 {
		t.Errorf("locked: %d", code)
	}
	if err := os.WriteFile(string(r.g.Lock), []byte("unlocked"), 0o600); err != nil {
		t.Fatal(err)
	}
	all, err := r.g.Servers.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range all {
		s.Revoked = true
	}
	if err := r.g.Servers.Save(all); err != nil {
		t.Fatal(err)
	}
	if code, page := r.answer(t, path, "always"); code != 409 || !strings.Contains(page, "removed") {
		t.Errorf("revoked: %d %s", code, page)
	}
}

// A yes on the page can leave steps on the server, and a level brings no
// actions. Neither the page nor Claude may take the access as ready before then.
func TestAccessNotReadyYet(t *testing.T) {
	guard := func(mode string, actions ...protocol.Action) func(*protocol.Request) *protocol.Info {
		return func(*protocol.Request) *protocol.Info {
			return &protocol.Info{GuardVersion: "test", Mode: mode, ReadPaths: []string{}, Logs: []string{}, Services: []string{}, Actions: actions}
		}
	}
	info = guard("read-only")
	defer func() { info = nil }()
	r := newAccessRig(t)
	s := connect(t, r.rig)
	out, _ := use(t, s, "request_access", map[string]any{"server": "web-1", "access": "allowlist", "reason": "x"})
	for _, want := range []string{"not enough by itself", "has no actions now", "Do not say it works"} {
		if !strings.Contains(out, want) {
			t.Errorf("Claude is not told %q: %s", want, out)
		}
	}
	if !strings.Contains((*r.mails)[0].text, "not enough by itself") {
		t.Error((*r.mails)[0].text)
	}
	path := pathFrom(t, out)
	look := func(when string, want, not []string) {
		t.Helper()
		_, page := r.visit(t, tokenFor(t, pageAud, email), path, "", nil)
		for _, w := range want {
			if !strings.Contains(page, w) {
				t.Errorf("%s: no %q", when, w)
			}
		}
		for _, n := range not {
			if strings.Contains(page, n) {
				t.Errorf("%s: %q", when, n)
			}
		}
	}
	limit := "<pre>sudo cooperpear-guard limit allowlist</pre>"
	look("before", []string{"not enough by itself", limit, "This server has none"}, []string{"This works now"})
	if code, page := r.answer(t, path, "always"); code != 200 || !strings.Contains(page, "does not work yet") || strings.Contains(page, "tell it to carry on") {
		t.Errorf("%d %s", code, page)
	}
	look("limit not raised", []string{"Not working yet", "still <b>Look only</b>", limit, "This server has none"}, []string{"This works now"})
	info = guard("allowlist")
	look("no actions", []string{"Your AI agent has no actions to run here", "allow -action NAME"}, []string{"This works now", limit})
	info = guard("allowlist", protocol.Action{Name: "restart-web", Title: "x"}, protocol.Action{Name: "<b>bad", Title: "x"})
	look("ready", []string{"This works now", "<code>restart-web</code>"}, []string{"Not working yet", limit, "bad", "no actions"})
	r.set(t, "read-only", "")
	look("lowered since", nil, []string{"This works now"})
}

// A level can work while the folders asked for with it still don't.
func TestAccessWithFoldersLeft(t *testing.T) {
	paths := []string{}
	info = func(*protocol.Request) *protocol.Info {
		return &protocol.Info{GuardVersion: "test", Mode: "shell", ReadPaths: paths, Logs: []string{}, Services: []string{}, Actions: []protocol.Action{}}
	}
	defer func() { info = nil }()
	r := newAccessRig(t)
	r.set(t, "read-only", "")
	out, _ := use(t, connect(t, r.rig), "request_access", map[string]any{"server": "web-1", "access": "shell", "folders": []string{"/srv/new"}, "reason": "x"})
	path, left := pathFrom(t, out), "<pre>sudo cooperpear-guard allow -folder /srv/new</pre>"
	if _, page := r.answer(t, path, "always"); !strings.Contains(page, left) || strings.Contains(page, "This works now") || strings.Contains(page, "carry on") {
		t.Error(page)
	}
	paths = []string{"/srv"}
	if _, page := r.visit(t, tokenFor(t, pageAud, email), path, "", nil); strings.Contains(page, left) || !strings.Contains(page, "This works now") {
		t.Error(page)
	}
}
