// SPDX-License-Identifier: AGPL-3.0-only

package mcpserver

import (
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"cooperpear/internal/gateway/settings"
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
