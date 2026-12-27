// SPDX-License-Identifier: AGPL-3.0-only

package mcpserver

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"cooperpear/internal/gateway/access"
	"cooperpear/internal/gateway/approvals"
	"cooperpear/internal/gateway/settings"
	"cooperpear/internal/protocol"
)

const pageHost = "approve.example.com"

var pageAud = strings.Repeat("b", 64)

type approvalRig struct {
	*rig
	page string
}

func newApprovalRig(t *testing.T) approvalRig {
	t.Helper()
	r := newRig(t, 100, 4)
	store := approvals.NewStore()
	choices := &settings.File{Path: filepath.Join(t.TempDir(), "settings.json")}
	r.g.Approvals = &Approvals{Store: store, PublicHost: pageHost, Without: []string{"web-1/safe"}, Settings: choices, Access: approvals.NewAccessStore()}
	checker, err := access.New(issuer, pageAud, []string{email})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer((&approvals.Page{Store: store, Audit: r.g.Audit, Lock: r.g.Lock, Log: r.g.Log,
		Servers: r.g.Servers, Settings: choices, Access: r.g.Approvals.Access, Modes: r.g.Modes, Info: r.g.Info, GuardNotice: r.g.GuardNotice}).Handler(checker, pageHost))
	t.Cleanup(srv.Close)
	return approvalRig{r, srv.URL}
}

func tokenFor(t *testing.T, audience, who string) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": issuer, "aud": audience, "type": "app", "email": who,
		"iat": time.Now().Add(-time.Second).Unix(), "exp": time.Now().Add(time.Minute).Unix()})
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(signKey)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// visit opens the page. A nil form means GET.
func (r approvalRig) visit(t *testing.T, token, path, origin string, form url.Values) (int, string) {
	t.Helper()
	method, body := http.MethodGet, io.Reader(nil)
	if form != nil {
		method, body = http.MethodPost, strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(t.Context(), method, r.page+path, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = pageHost
	if token != "" {
		req.Header.Set(access.Header, token)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(data)
}

var idRE = regexp.MustCompile(`https://approve\.example\.com/r/([A-Z2-7]{26})`)

func idFrom(t *testing.T, text string) string {
	t.Helper()
	m := idRE.FindStringSubmatch(text)
	if m == nil {
		t.Fatalf("no link in %q", text)
	}
	return m[1]
}

var approve = url.Values{"answer": {"approve"}}

// ran returns the operations the guard was asked for, apart from info.
func (r approvalRig) ran() (ops []protocol.Op) {
	for {
		select {
		case q := <-r.seen:
			if q.Op != protocol.OpInfo {
				ops = append(ops, q.Op)
			}
		default:
			return ops
		}
	}
}

func shellGuard(q *protocol.Request) *protocol.Info {
	return &protocol.Info{Mode: "shell", Actions: []protocol.Action{{Name: "safe", Title: "Safe"}, {Name: "deploy", Title: "Deploy <b>now</b>\u202e"}}}
}

func TestApproval(t *testing.T) {
	info = shellGuard
	defer func() { info = nil }()
	r := newApprovalRig(t)
	s := connect(t, r.rig)
	mine := tokenFor(t, pageAud, email)
	args := map[string]any{"server": "web-1", "command": "echo '<script>'\nid"}

	out, failed := use(t, s, "run_command", args)
	if !failed || !strings.Contains(out, "Nothing has run") {
		t.Fatal(out)
	}
	id := idFrom(t, out)
	args["approval"] = id
	if out, failed := use(t, s, "run_command", args); !failed || !strings.Contains(out, "not been approved") {
		t.Fatal(out)
	}
	if ops := r.ran(); len(ops) != 0 {
		t.Fatalf("ran without approval: %v", ops)
	}

	code, page := r.visit(t, mine, "/r/"+id, "", nil)
	if code != 200 || !strings.Contains(page, "&lt;script&gt;") || strings.Count(page, "<script>") != 1 || !strings.Contains(page, "Approve once") {
		t.Fatalf("%d %s", code, page)
	}
	if code, page := r.visit(t, mine, "/r/"+id, "https://"+pageHost, approve); code != 200 || !strings.Contains(page, "Approved.") {
		t.Fatalf("%d %s", code, page)
	}

	// A changed request, then the real one, then the same again.
	changed := map[string]any{"server": "web-1", "command": "reboot", "approval": id}
	if out, failed := use(t, s, "run_command", changed); !failed || !strings.Contains(out, "different request") {
		t.Fatal(out)
	}
	if out, failed := use(t, s, "start_job", args); !failed || !strings.Contains(out, "different request") {
		t.Fatal(out)
	}
	if out, failed := use(t, s, "run_command", args); failed {
		t.Fatal(out)
	}
	if out, failed := use(t, s, "run_command", args); !failed || !strings.Contains(out, "already been used") {
		t.Fatal(out)
	}
	if ops := r.ran(); len(ops) != 1 || ops[0] != protocol.OpRunCommand {
		t.Fatalf("the server ran %v", ops)
	}
	var events []string
	for _, e := range r.entries(t) {
		events = append(events, e.Event)
		if e.Event == "started" && (e.ApprovedBy != email || e.Approval != id) {
			t.Errorf("the log does not say who approved it: %+v", e)
		}
	}
	if got := strings.Join(events, " "); got != "approval_asked refused approval_given refused refused started finished refused" {
		t.Errorf("events: %s", got)
	}
}

func TestApprovalPageRefuses(t *testing.T) {
	info = shellGuard
	defer func() { info = nil }()
	r := newApprovalRig(t)
	s := connect(t, r.rig)
	out, _ := use(t, s, "run_command", map[string]any{"server": "web-1", "command": "id"})
	id := idFrom(t, out)
	path, home := "/r/"+id, "https://"+pageHost
	mine := tokenFor(t, pageAud, email)
	for name, c := range map[string]struct {
		token, origin string
		form          url.Values
		code          int
	}{
		"no token":           {"", home, approve, 403},
		"Claude's own token": {tokenFor(t, aud, email), home, approve, 403},
		"another person":     {tokenFor(t, pageAud, "other@example.com"), home, approve, 403},
		"another site":       {mine, "https://evil.example.net", approve, 403},
		"Claude's hostname":  {mine, "https://" + publicHost, approve, 403},
		"no origin":          {mine, "", approve, 403},
		"null origin":        {mine, "null", approve, 403},
		"no answer":          {mine, home, url.Values{}, 400},
		"looking only":       {mine, "", nil, 200},
	} {
		if code, _ := r.visit(t, c.token, path, c.origin, c.form); code != c.code {
			t.Errorf("%s: %d", name, code)
		}
		if it, _ := r.g.Approvals.Store.Get(id); it.State != approvals.Waiting {
			t.Fatalf("%s: the request is now %s", name, it.State)
		}
	}
	// The approval token must not work for MCP either.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.url, strings.NewReader("{}"))
	req.Host = publicHost
	req.Header.Set(access.Header, mine)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Errorf("the approval token opened MCP: %d", res.StatusCode)
	}

	if err := r.g.Lock.Lock(); err != nil {
		t.Fatal(err)
	}
	if code, _ := r.visit(t, mine, path, home, approve); code != 403 {
		t.Errorf("approved while locked: %d", code)
	}
}

func TestWhatNeedsApproval(t *testing.T) {
	info = shellGuard
	defer func() { info = nil }()
	r := newApprovalRig(t)
	s := connect(t, r.rig)
	for _, c := range []struct {
		tool string
		args map[string]any
		want string // Part of the refusal, or empty if it should run.
	}{
		{"read_logs", map[string]any{"server": "web-1", "source": "web"}, ""},
		{"job_status", map[string]any{"server": "web-1", "job": jobID}, ""},
		{"run_action", map[string]any{"server": "web-1", "action": "safe"}, ""},
		{"start_job", map[string]any{"server": "web-1", "action": "safe"}, ""},
		{"run_action", map[string]any{"server": "web-1", "action": "deploy"}, "needs_approval"},
		{"start_job", map[string]any{"server": "web-1", "action": "deploy"}, "needs_approval"},
		{"start_job", map[string]any{"server": "web-1", "command": "id"}, "needs_approval"},
		{"run_action", map[string]any{"server": "web-1", "action": "gone"}, "denied"},
		{"start_job", map[string]any{"server": "web-1", "action": "safe", "command": "id"}, "bad_request"},
	} {
		out, failed := use(t, s, c.tool, c.args)
		if failed != (c.want != "") || !strings.Contains(out, c.want) {
			t.Errorf("%s %v: %s", c.tool, c.args, out)
		}
	}
	// The server's title is untrusted.
	mine := tokenFor(t, pageAud, email)
	for _, it := range r.g.Approvals.Store.List() {
		if _, page := r.visit(t, mine, "/r/"+it.ID, "", nil); strings.Contains(page, "<b>now") || strings.Contains(page, "\u202e") {
			t.Error("the page shows a server's text as it came")
		}
	}
}
