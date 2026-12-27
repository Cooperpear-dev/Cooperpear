// SPDX-License-Identifier: AGPL-3.0-only

package mcpserver

import (
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"cooperpear/internal/gateway/settings"
	"cooperpear/internal/gateway/sshtest"
	"cooperpear/internal/protocol"
)

func pick(level, ask string) url.Values { return url.Values{"level": {level}, "ask": {ask}} }

func (r approvalRig) set(t *testing.T, level, ask string) {
	t.Helper()
	code, page := r.visit(t, tokenFor(t, pageAud, email), "/servers/web-1", "https://"+pageHost, pick(level, ask))
	if code != 200 || !strings.Contains(page, "Saved for web-1") {
		t.Fatalf("%d %s", code, page)
	}
}

func TestAccessLevels(t *testing.T) {
	info = shellGuard
	defer func() { info = nil }()
	r := newApprovalRig(t)
	s := connect(t, r.rig)
	read := map[string]any{"server": "web-1", "source": "web"}
	action := map[string]any{"server": "web-1", "action": "deploy"}
	command := map[string]any{"server": "web-1", "command": "id"}
	for _, c := range []struct {
		level, ask                         string
		read, action, command, job, listed string
	}{
		{"off", "", "server_off", "server_off", "server_off", "server_off", `"off"`},
		{"read-only", "", "", "not_allowed", "not_allowed", "not_allowed", `"read-only"`},
		{"allowlist", "", "", "", "not_allowed", "not_allowed", `"allowlist"`},
		{"allowlist", "yes", "", "needs_approval", "not_allowed", "not_allowed", `"allowlist"`},
		{"shell", "", "", "", "", "", `"shell"`},
		{"shell", "yes", "", "needs_approval", "needs_approval", "needs_approval", `"shell"`},
	} {
		r.set(t, c.level, c.ask)
		r.ran()
		allowed := 0
		for _, call := range []struct {
			tool string
			args map[string]any
			want string
		}{{"read_logs", read, c.read}, {"run_action", action, c.action}, {"run_command", command, c.command}, {"start_job", command, c.job}} {
			out, failed := use(t, s, call.tool, call.args)
			if failed != (call.want != "") || !strings.Contains(out, call.want) {
				t.Errorf("%s %q, %s: %s", c.level, c.ask, call.tool, out)
			}
			if call.want == "" {
				allowed++
			}
		}
		if ops := r.ran(); len(ops) != allowed {
			t.Errorf("%s %q: the server was sent %v", c.level, c.ask, ops)
		}
		if out, _ := use(t, s, "list_servers", nil); !strings.Contains(out, `"mode":`+c.listed) {
			t.Errorf("%s: %s", c.level, out)
		}
	}
	r.set(t, "read-only", "")
	if out, _ := use(t, s, "server_status", map[string]any{"server": "web-1"}); !strings.Contains(out, `"mode":"read-only"`) || strings.Contains(out, "deploy") {
		t.Error(out)
	}
}

// The server's own limit wins, whatever the page says.
func TestLevelCannotPassTheLimit(t *testing.T) {
	r := newApprovalRig(t) // Its guard is in allowlist mode.
	s := connect(t, r.rig)
	r.set(t, "shell", "")
	if out, _ := use(t, s, "list_servers", nil); !strings.Contains(out, `"mode":"allowlist"`) {
		t.Error(out)
	}
	_, page := r.visit(t, tokenFor(t, pageAud, email), "/servers/web-1", "", nil)
	if !strings.Contains(page, "cooperpear-guard limit shell") || strings.Count(page, " disabled") != 1 || !strings.Contains(page, `value="allowlist" checked`) {
		t.Error(page)
	}
}

// An approval given earlier is no use once the level is lowered.
func TestLoweringBeatsAnApproval(t *testing.T) {
	info = shellGuard
	defer func() { info = nil }()
	r := newApprovalRig(t)
	s := connect(t, r.rig)
	args := map[string]any{"server": "web-1", "command": "id"}
	out, _ := use(t, s, "run_command", args)
	id := idFrom(t, out)
	if code, _ := r.visit(t, tokenFor(t, pageAud, email), "/r/"+id, "https://"+pageHost, approve); code != 200 {
		t.Fatal(code)
	}
	r.set(t, "read-only", "yes")
	args["approval"] = id
	if out, failed := use(t, s, "run_command", args); !failed || !strings.Contains(out, "not_allowed") {
		t.Fatal(out)
	}
	if ops := r.ran(); len(ops) != 0 {
		t.Fatalf("ran %v", ops)
	}
}

func TestLoweringStopsARunningCall(t *testing.T) {
	r := newApprovalRig(t)
	s := connect(t, r.rig)
	r.set(t, "shell", "")
	started := make(chan struct{}, 1)
	usual := r.target.Handle
	r.target.Handle = func(req []byte, ch ssh.Channel) {
		if q, _ := protocol.ParseRequest(req); q != nil && q.Op == protocol.OpRunCommand {
			started <- struct{}{}
			time.Sleep(3 * time.Second)
			return
		}
		usual(req, ch)
	}
	go func() {
		<-started
		_ = r.g.Approvals.Settings.Save(choiceFor(r, "read-only"), []string{"web-1"})
	}()
	if out, failed := use(t, s, "run_command", map[string]any{"server": "web-1", "command": "sleep 9"}); !failed || !strings.Contains(out, "stopped") {
		t.Fatal(out)
	}
}

func TestSettingsPageRefuses(t *testing.T) {
	r := newApprovalRig(t)
	home, mine := "https://"+pageHost, tokenFor(t, pageAud, email)
	for name, c := range map[string]struct {
		token, origin, path string
		form                url.Values
		code                int
	}{
		"Claude's own token": {tokenFor(t, aud, email), home, "/servers/web-1", pick("shell", ""), 403},
		"Claude looking":     {tokenFor(t, aud, email), "", "/servers", nil, 403},
		"another person":     {tokenFor(t, pageAud, "other@example.com"), home, "/servers/web-1", pick("shell", ""), 403},
		"no token":           {"", home, "/servers/web-1", pick("shell", ""), 403},
		"another site":       {mine, "https://evil.example.net", "/servers/web-1", pick("shell", ""), 403},
		"no origin":          {mine, "", "/servers/web-1", pick("shell", ""), 403},
		"no level":           {mine, home, "/servers/web-1", pick("", ""), 400},
		"made-up level":      {mine, home, "/servers/web-1", pick("root", ""), 400},
		"made-up answer":     {mine, home, "/servers/web-1", pick("shell", "maybe"), 400},
		"no such server":     {mine, home, "/servers/web-9", pick("shell", ""), 404},
		"revoked server":     {mine, home, "/servers/old-1", pick("shell", ""), 404},
		"looking":            {mine, "", "/servers", nil, 200},
		"looking at one":     {mine, "", "/servers/web-1", nil, 200},
		"looking at none":    {mine, "", "/servers/web-9", nil, 404},
		"at a revoked one":   {mine, "", "/servers/old-1", nil, 404},
		"level in a link":    {mine, "", "/servers/web-1?level=shell", nil, 200},
		"a typeface":         {mine, "", "/assets/text.woff2", nil, 200},
		"no token, typeface": {"", "", "/assets/text.woff2", nil, 403},
		"the licence file":   {mine, "", "/assets/LICENSES.txt", nil, 404},
		"out of the folder":  {mine, "", "/assets/..%2fpage.html", nil, 404},
	} {
		if code, _ := r.visit(t, c.token, c.path, c.origin, c.form); code != c.code {
			t.Errorf("%s: %d", name, code)
		}
	}
	if _, err := os.Stat(r.g.Approvals.Settings.Path); err == nil {
		t.Error("something was saved")
	}
	r.set(t, "read-only", "")
	found := false
	for _, e := range r.entries(t) {
		found = found || (e.Event == "settings_changed" && e.Email == email && e.Server == "web-1")
	}
	if !found {
		t.Error("the change is not in the audit log")
	}
}

func TestDamagedSettingsRefuseEverything(t *testing.T) {
	r := newApprovalRig(t)
	s := connect(t, r.rig)
	if err := os.WriteFile(r.g.Approvals.Settings.Path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, failed := use(t, s, "read_logs", map[string]any{"server": "web-1", "source": "web"}); !failed || !strings.Contains(out, "gateway_error") {
		t.Error(out)
	}
	if ops := r.ran(); len(ops) != 0 {
		t.Errorf("ran %v", ops)
	}
	if code, _ := r.visit(t, tokenFor(t, pageAud, email), "/servers", "", nil); code != 500 {
		t.Error(code)
	}
}

func choiceFor(r approvalRig, level settings.Level) settings.Choice {
	s, err := r.g.Servers.Find("web-1")
	if err != nil {
		panic(err)
	}
	return settings.Choice{Server: s.Name, HostKey: s.HostKey, Level: level}
}

// The owner lets one action run without asking. Everything else still asks.
func TestQuietActions(t *testing.T) {
	info = shellGuard
	defer func() { info = nil }()
	r := newApprovalRig(t)
	s := connect(t, r.rig)
	mine := tokenFor(t, pageAud, email)
	health, deploy := map[string]any{"server": "web-1", "action": "health"}, map[string]any{"server": "web-1", "action": "deploy"}
	info = func(*protocol.Request) *protocol.Info {
		return &protocol.Info{Mode: "shell", Actions: []protocol.Action{{Name: "health", Title: "Health"}, {Name: "deploy", Title: "Deploy <b>now</b>"}}}
	}
	if out, _ := use(t, s, "run_action", health); !strings.Contains(out, "needs_approval") {
		t.Fatal("it runs before the owner chose it:", out)
	}
	form := pick("allowlist", "yes")
	form["quiet"] = []string{"health"}
	code, page := r.visit(t, mine, "/servers/web-1", "https://"+pageHost, form)
	if code != 200 || !strings.Contains(page, `name="quiet" value="health" checked>`) || !strings.Contains(page, `name="quiet" value="deploy">`) || strings.Contains(page, "<b>now") {
		t.Fatalf("%d %s", code, page)
	}
	r.ran()
	for _, tool := range []string{"run_action", "start_job"} {
		if out, failed := use(t, s, tool, health); failed {
			t.Errorf("%s health: %s", tool, out)
		}
		if out, _ := use(t, s, tool, deploy); !strings.Contains(out, "needs_approval") {
			t.Errorf("%s deploy: %s", tool, out)
		}
	}
	if ops := r.ran(); len(ops) != 2 {
		t.Errorf("ran %v", ops)
	}
	// A name can't hide a command, or lift the level.
	r.setQuiet(t, "shell", "health", "id")
	if out, _ := use(t, s, "run_command", map[string]any{"server": "web-1", "command": "id"}); !strings.Contains(out, "needs_approval") {
		t.Error(out)
	}
	if out, _ := use(t, s, "start_job", map[string]any{"server": "web-1", "action": "health", "command": "id"}); !strings.Contains(out, "bad_request") {
		t.Error(out)
	}
	r.setQuiet(t, "read-only", "health")
	if out, _ := use(t, s, "run_action", health); !strings.Contains(out, "not_allowed") {
		t.Error(out)
	}
	// A server that doesn't answer loses nothing when the owner saves.
	info = func(*protocol.Request) *protocol.Info { return &protocol.Info{Mode: "shell"} }
	if _, page := r.visit(t, mine, "/servers/web-1", "", nil); !strings.Contains(page, `value="health" checked>`) {
		t.Error("the choice is out of sight")
	}
	for _, bad := range [][]string{{"a b"}, {"../x"}, {""}, strings.Split(strings.Repeat("a,", settings.MaxQuiet)+"a", ",")} {
		form["quiet"] = bad
		if code, _ := r.visit(t, mine, "/servers/web-1", "https://"+pageHost, form); code != 400 {
			t.Errorf("%q: %d", bad, code)
		}
	}
}

// The owner types a word to approve an action and stop being asked about it.
func TestApproveForGood(t *testing.T) {
	info = func(*protocol.Request) *protocol.Info {
		return &protocol.Info{Mode: "shell", Actions: []protocol.Action{{Name: "health", Title: "Health"}, {Name: "deploy", Title: "Deploy"}}}
	}
	defer func() { info = nil }()
	r := newApprovalRig(t)
	s := connect(t, r.rig)
	mine, home := tokenFor(t, pageAud, email), "https://"+pageHost
	health, deploy := map[string]any{"server": "web-1", "action": "health"}, map[string]any{"server": "web-1", "action": "deploy"}
	ask := func(tool string, args map[string]any) string {
		t.Helper()
		out, _ := use(t, s, tool, args)
		return idFrom(t, out)
	}
	always := func(word string) url.Values { return url.Values{"answer": {"always"}, "word": {word}} }
	quiet := func() []string {
		t.Helper()
		c, err := r.g.Approvals.Settings.For("web-1", choiceFor(r, settings.Shell).HostKey)
		if err != nil {
			t.Fatal(err)
		}
		return c.Quiet
	}
	until := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	c := choiceFor(r, settings.Shell)
	c.Ask, c.Quiet, c.Until, c.After = true, []string{"backup"}, &until, settings.Allowlist
	if err := r.g.Approvals.Settings.Save(c, []string{"web-1"}); err != nil {
		t.Fatal(err)
	}

	id := ask("run_action", health)
	if _, page := r.visit(t, mine, "/r/"+id, "", nil); !strings.Contains(page, `value="always"`) || !strings.Contains(page, `name="word"`) {
		t.Fatal(page)
	}
	for _, word := range []string{"", "yes", "approve it", "health"} {
		if code, page := r.visit(t, mine, "/r/"+id, home, always(word)); code != 400 || !strings.Contains(page, `value="approve"`) {
			t.Errorf("%q: %d", word, code)
		}
	}
	for name, v := range map[string]struct{ token, origin string }{
		"Claude's own token": {tokenFor(t, aud, email), home},
		"another person":     {tokenFor(t, pageAud, "other@example.com"), home},
		"another site":       {mine, "https://evil.example.net"},
	} {
		if code, _ := r.visit(t, v.token, "/r/"+id, v.origin, always("approve")); code != 403 {
			t.Errorf("%s: %d", name, code)
		}
	}
	if got := quiet(); !slices.Equal(got, []string{"backup"}) {
		t.Fatalf("a refused answer changed the setting: %v", got)
	}

	// Approving once is not for good.
	if code, _ := r.visit(t, mine, "/r/"+id, home, approve); code != 200 || len(quiet()) != 1 {
		t.Fatal(code, quiet())
	}
	id = ask("run_action", health)
	if code, page := r.visit(t, mine, "/r/"+id, home, always(" Approve ")); code != 200 || !strings.Contains(page, "without asking you") {
		t.Fatalf("%d %s", code, page)
	}
	if got := quiet(); !slices.Equal(got, []string{"backup", "health"}) {
		t.Fatal(got)
	}
	// Everything else about the server stays, such as a level that ends.
	c, err := r.g.Approvals.Settings.For("web-1", choiceFor(r, settings.Shell).HostKey)
	if err != nil || c.Level != settings.Shell || !c.Ask || c.Until == nil || !c.Until.Equal(until) || c.After != settings.Allowlist {
		t.Errorf("%+v %v", c, err)
	}
	with := map[string]any{"server": "web-1", "action": "health", "approval": id}
	for _, args := range []map[string]any{with, health} {
		if out, failed := use(t, s, "run_action", args); failed {
			t.Error(out)
		}
	}
	if out, _ := use(t, s, "run_action", deploy); !strings.Contains(out, "needs_approval") {
		t.Error("another action runs too:", out)
	}
	if code, _ := r.visit(t, mine, "/r/"+id, home, always("approve")); code != 409 {
		t.Error("answered twice:", code)
	}

	// A free command can't have it.
	for tool, args := range map[string]map[string]any{
		"run_command": {"server": "web-1", "command": "id"},
		"start_job":   {"server": "web-1", "command": "id"},
	} {
		id := ask(tool, args)
		if _, page := r.visit(t, mine, "/r/"+id, "", nil); strings.Contains(page, `value="always"`) {
			t.Error(tool, "offers it")
		}
		if code, _ := r.visit(t, mine, "/r/"+id, home, always("approve")); code != 409 || len(quiet()) != 2 {
			t.Error(tool, code, quiet())
		}
	}

	// The list is full.
	id = ask("run_action", deploy)
	full := c
	full.Quiet = nil
	for i := range settings.MaxQuiet {
		full.Quiet = append(full.Quiet, fmt.Sprintf("a%d", i))
	}
	if err := r.g.Approvals.Settings.Save(full, []string{"web-1"}); err != nil {
		t.Fatal(err)
	}
	if code, page := r.visit(t, mine, "/r/"+id, home, always("approve")); code != 409 || !strings.Contains(page, "too many") {
		t.Error(code, page)
	}
	c.Quiet = nil
	if err := r.g.Approvals.Settings.Save(c, []string{"web-1"}); err != nil {
		t.Fatal(err)
	}

	var saved int
	for _, e := range r.entries(t) {
		if e.Event == "settings_changed" && e.Tool == "approval_page" {
			saved++
		}
	}
	if saved != 1 {
		t.Errorf("%d changes in the log", saved)
	}

	// Another machine took the name after Claude asked.
	all, err := r.g.Servers.Load()
	if err != nil {
		t.Fatal(err)
	}
	all[0].HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshtest.Signer(t).PublicKey())))
	if err := r.g.Servers.Save(all); err != nil {
		t.Fatal(err)
	}
	if code, page := r.visit(t, mine, "/r/"+id, home, always("approve")); code != 409 || !strings.Contains(page, "removed or has changed") {
		t.Error(code, page)
	}
}

// A server can mark an action so that nothing here lets it run unasked.
func TestAlwaysAsk(t *testing.T) {
	info = func(*protocol.Request) *protocol.Info {
		return &protocol.Info{GuardVersion: "v0.1.0", Mode: "shell", Actions: []protocol.Action{{Name: "health", Title: "Health"}, {Name: "deploy", Title: "Deploy", JobOnly: true}}}
	}
	marked = "deploy"
	defer func() { info, marked = nil, "" }()
	r := newApprovalRig(t)
	s := connect(t, r.rig)
	mine, home := tokenFor(t, pageAud, email), "https://"+pageHost
	deploy := map[string]any{"server": "web-1", "action": "deploy"}

	if out, failed := use(t, s, "server_status", map[string]any{"server": "web-1"}); failed || strings.Count(out, `"always_ask":true`) != 1 {
		t.Error(out)
	}
	for name, form := range map[string]url.Values{
		"asking on":          pick("shell", "yes"),
		"ticked on the page": {"level": {"shell"}, "ask": {"yes"}, "quiet": {"deploy"}},
		"asking off":         pick("shell", ""),
	} {
		code, page := r.visit(t, mine, "/servers/web-1", home, form)
		if code != 200 || strings.Contains(page, `value="deploy"`) || !strings.Contains(page, "Always asks.") {
			t.Errorf("%s: %d %s", name, code, page)
		}
		out, _ := use(t, s, "start_job", deploy)
		if !strings.Contains(out, "needs_approval") {
			t.Fatalf("%s: %s", name, out)
		}
		id := idFrom(t, out)
		if _, page := r.visit(t, mine, "/r/"+id, "", nil); strings.Contains(page, `value="always"`) || !strings.Contains(page, `value="approve"`) {
			t.Error(name, "offers it for good")
		}
		if code, _ := r.visit(t, mine, "/r/"+id, home, url.Values{"answer": {"always"}, "word": {"approve"}}); code != 409 {
			t.Error(name, code)
		}
		with := map[string]any{"server": "web-1", "action": "deploy", "approval": id}
		if out, failed := use(t, s, "start_job", with); !failed || !strings.Contains(out, "not been approved") {
			t.Errorf("%s, waiting: %s", name, out)
		}
		if code, _ := r.visit(t, mine, "/r/"+id, home, approve); code != 200 {
			t.Error(name, code)
		}
		if out, failed := use(t, s, "start_job", with); failed {
			t.Errorf("%s, approved: %s", name, out)
		}
		if out, failed := use(t, s, "start_job", with); !failed || !strings.Contains(out, "already been used") {
			t.Errorf("%s, again: %s", name, out)
		}
	}
	// Other actions are as before.
	r.setQuiet(t, "shell", "health")
	if out, failed := use(t, s, "run_action", map[string]any{"server": "web-1", "action": "health"}); failed {
		t.Error(out)
	}
}

func (r approvalRig) setQuiet(t *testing.T, level string, names ...string) {
	t.Helper()
	form := pick(level, "yes")
	form["quiet"] = names
	if code, page := r.visit(t, tokenFor(t, pageAud, email), "/servers/web-1", "https://"+pageHost, form); code != 200 {
		t.Fatalf("%d %s", code, page)
	}
}
