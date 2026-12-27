// SPDX-License-Identifier: AGPL-3.0-only

package mcpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"cooperpear/internal/gateway/approvals"
	"cooperpear/internal/protocol"
)

func init() { waitText, waitCard, waitEvery = 0, 0, 5*time.Millisecond }

func setWaits(t *testing.T, text, card, run time.Duration) {
	t.Helper()
	a, b, c := waitText, waitCard, waitRun
	waitText, waitCard, waitRun = text, card, run
	t.Cleanup(func() { waitText, waitCard, waitRun = a, b, c })
}

// app connects an app that can show cards. Its user does what reply says.
func app(t *testing.T, r approvalRig, can *mcp.ElicitationCapabilities, reply func(*mcp.ElicitParams) *mcp.ElicitResult) *mcp.ClientSession {
	return named(t, r, "test", can, reply)
}

func named(t *testing.T, r approvalRig, name string, can *mcp.ElicitationCapabilities, reply func(*mcp.ElicitParams) *mcp.ElicitResult) *mcp.ClientSession {
	t.Helper()
	c := mcp.NewClient(&mcp.Implementation{Name: name, Version: "0"}, &mcp.ClientOptions{
		Capabilities:       &mcp.ClientCapabilities{Elicitation: can},
		ElicitationHandler: func(_ context.Context, q *mcp.ElicitRequest) (*mcp.ElicitResult, error) { return reply(q.Params), nil },
	})
	s, err := c.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: r.url, DisableStandaloneSSE: true, MaxRetries: -1,
		HTTPClient: &http.Client{Transport: headers{token(t, email), publicHost}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

var (
	both     = &mcp.ElicitationCapabilities{Form: &mcp.FormElicitationCapabilities{}, URL: &mcp.URLElicitationCapabilities{}}
	formOnly = &mcp.ElicitationCapabilities{}
	allow    = &mcp.ElicitResult{Action: "accept", Content: map[string]any{"answer": "allow"}}
)

func (r approvalRig) press(t *testing.T, link, answer string) {
	t.Helper()
	path := "/r/" + idFrom(t, link)
	if code, page := r.visit(t, tokenFor(t, pageAud, email), path, "https://"+pageHost, url.Values{"answer": {answer}}); code != 200 {
		t.Errorf("%d %s", code, page)
	}
}

func (r approvalRig) setChat(t *testing.T, names ...string) {
	t.Helper()
	form := pick("shell", "yes")
	form["chat"] = names
	if code, page := r.visit(t, tokenFor(t, pageAud, email), "/servers/web-1", "https://"+pageHost, form); code != 200 {
		t.Fatalf("%d %s", code, page)
	}
}

var deploy = map[string]any{"server": "web-1", "action": "deploy"}

func TestLinkCard(t *testing.T) {
	info = shellGuard
	defer func() { info = nil }()
	r := newApprovalRig(t)

	// The user approves on the page. The same call then runs.
	shown := 0
	s := app(t, r, both, func(p *mcp.ElicitParams) *mcp.ElicitResult {
		shown++
		if p.Mode != "url" || !strings.Contains(p.Message, "run deploy on web-1") || strings.Contains(p.Message, "now") {
			t.Errorf("%+v", p)
		}
		r.press(t, p.URL, "approve")
		return &mcp.ElicitResult{Action: "accept"}
	})
	if out, failed := use(t, s, "run_action", deploy); failed || shown != 1 {
		t.Fatal(shown, out)
	}
	if ops := r.ran(); len(ops) != 1 {
		t.Fatalf("ran %v", ops)
	}

	// The app says yes, but nobody pressed Approve. A form's answer is no use either.
	for _, lie := range []*mcp.ElicitResult{{Action: "accept"}, allow, {Action: "cancel"}} {
		s = app(t, r, both, func(*mcp.ElicitParams) *mcp.ElicitResult { return lie })
		if out, failed := use(t, s, "run_action", deploy); !failed || !strings.Contains(out, "not been approved") {
			t.Errorf("%+v: %s", lie, out)
		}
	}
	s = app(t, r, both, func(*mcp.ElicitParams) *mcp.ElicitResult { return &mcp.ElicitResult{Action: "decline"} })
	if out, failed := use(t, s, "run_action", deploy); !failed || !strings.Contains(out, "refused") {
		t.Error(out)
	}
	if ops := r.ran(); len(ops) != 0 {
		t.Fatalf("ran without approval: %v", ops)
	}
}

func TestAllowInChat(t *testing.T) {
	info = shellGuard
	defer func() { info = nil }()
	r := newApprovalRig(t)
	mode := ""
	s := app(t, r, both, func(p *mcp.ElicitParams) *mcp.ElicitResult { mode = p.Mode; return allow })
	if out, failed := use(t, s, "run_action", deploy); !failed || mode != "url" {
		t.Fatal("a form before the owner chose it:", mode, out)
	}
	r.setChat(t, "deploy")
	if out, failed := use(t, s, "run_action", deploy); failed || mode != "form" {
		t.Fatal(mode, out)
	}
	if ops := r.ran(); len(ops) != 1 {
		t.Fatalf("ran %v", ops)
	}
	found := false
	for _, e := range r.entries(t) {
		found = found || e.Event == "started" && e.ApprovedBy == email+" (in the chat)"
	}
	if !found {
		t.Error("the log does not say it was allowed in the chat")
	}

	// Other answers don't run it.
	for _, no := range []*mcp.ElicitResult{
		{Action: "accept"}, {Action: "accept", Content: map[string]any{"answer": "refuse"}},
		{Action: "decline", Content: map[string]any{"answer": "allow"}}, {Action: "cancel", Content: map[string]any{"answer": "allow"}},
	} {
		s := app(t, r, formOnly, func(*mcp.ElicitParams) *mcp.ElicitResult { return no })
		if out, failed := use(t, s, "run_action", deploy); !failed {
			t.Errorf("%+v: %s", no, out)
		}
	}
	// Claude's own Accept button is enough. Nobody else's is.
	accept := func(p *mcp.ElicitParams) *mcp.ElicitResult { mode = p.Mode; return &mcp.ElicitResult{Action: "accept"} }
	claude := named(t, r, "claude-code", both, accept)
	if out, failed := use(t, claude, "run_action", deploy); failed || mode != "form" {
		t.Fatal(mode, out)
	}
	if ops := r.ran(); len(ops) != 1 {
		t.Fatalf("ran %v", ops)
	}
	if out, failed := use(t, named(t, r, "other", both, accept), "run_action", deploy); !failed {
		t.Error(out)
	}
	// Pressing continue on a link is not Allow, even if the owner picks the
	// action while the card is up.
	r.setChat(t)
	link := named(t, r, "claude-code", both, func(p *mcp.ElicitParams) *mcp.ElicitResult {
		r.setChat(t, "deploy")
		return accept(p)
	})
	if out, failed := use(t, link, "run_action", deploy); !failed || mode != "url" {
		t.Error(mode, out)
	}
	// A free command never can, whatever the owner chose.
	r.setChat(t, "deploy", "id")
	if out, failed := use(t, s, "run_command", map[string]any{"server": "web-1", "command": "id"}); !failed || mode != "url" {
		t.Error(mode, out)
	}
	if ops := r.ran(); len(ops) != 0 {
		t.Fatalf("ran without approval: %v", ops)
	}
}

// forge makes one call with an answer of the caller's choosing, as a program
// with the agent's token could.
func forge(t *testing.T, s *mcp.ClientSession, tool string, args map[string]any, state string) (string, bool) {
	t.Helper()
	res, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args, RequestState: state,
		InputResponses: mcp.InputResponseMap{chatCard: allow}})
	if err != nil {
		return err.Error(), true
	}
	return res.Content[len(res.Content)-1].(*mcp.TextContent).Text, res.IsError
}

func TestForgedAnswers(t *testing.T) {
	info = func(*protocol.Request) *protocol.Info {
		return &protocol.Info{GuardVersion: "v0.1.0", Mode: "shell", Actions: []protocol.Action{{Name: "restart", Title: "R"}, {Name: "deploy", Title: "D"}}}
	}
	marked = "deploy"
	defer func() { info, marked = nil, "" }()
	r := newApprovalRig(t)
	s := connect(t, r.rig)
	r.setChat(t, "restart", "deploy")
	restart := map[string]any{"server": "web-1", "action": "restart"}

	out, _ := use(t, s, "run_action", deploy)
	id := idFrom(t, out)
	out, _ = use(t, s, "run_action", restart)
	other := idFrom(t, out)
	for name, c := range map[string]struct {
		tool  string
		args  map[string]any
		state string
	}{
		"an action that always asks": {"run_action", deploy, id},
		"another request's ID":       {"run_action", deploy, other},
		"another tool":               {"start_job", restart, other},
		"a made up ID":               {"run_action", restart, "AAAA"},
	} {
		if out, failed := forge(t, s, c.tool, c.args, c.state); !failed {
			t.Errorf("%s: %s", name, out)
		}
	}
	if ops := r.ran(); len(ops) != 0 {
		t.Fatalf("ran without approval: %v", ops)
	}
	// The owner takes the choice back while a card is up.
	r.setChat(t)
	if out, failed := forge(t, s, "run_action", restart, other); !failed {
		t.Error(out)
	}
	// The gateway is locked.
	r.setChat(t, "restart")
	if err := r.g.Lock.Lock(); err != nil {
		t.Fatal(err)
	}
	if out, failed := forge(t, s, "run_action", restart, other); !failed {
		t.Error(out)
	}
	if it, _ := r.g.Approvals.Store.Get(other); it.State != approvals.Waiting {
		t.Errorf("answered while locked: %s", it.State)
	}
	if ops := r.ran(); len(ops) != 0 {
		t.Fatalf("ran without approval: %v", ops)
	}
}

func TestWaitForAnswer(t *testing.T) {
	info = shellGuard
	defer func() { info = nil }()
	r := newApprovalRig(t)
	s := connect(t, r.rig)
	hold := func() map[string]any {
		out, _ := use(t, s, "run_action", deploy)
		return map[string]any{"server": "web-1", "action": "deploy", "approval": idFrom(t, out)}
	}
	later := func(args map[string]any, answer string) {
		time.AfterFunc(60*time.Millisecond, func() { r.press(t, "https://approve.example.com/r/"+args["approval"].(string), answer) })
	}

	setWaits(t, 5*time.Second, 5*time.Second, time.Second)
	args := hold()
	later(args, "approve")
	if out, failed := use(t, s, "run_action", args); failed {
		t.Fatal(out)
	}
	args = hold()
	later(args, "refuse")
	if out, failed := use(t, s, "run_action", args); !failed || !strings.Contains(out, "refused") {
		t.Fatal(out)
	}
	if ops := r.ran(); len(ops) != 1 {
		t.Fatalf("ran %v", ops)
	}

	// After a long wait, it must be called again.
	waitRun = 0
	args = hold()
	later(args, "approve")
	if out, failed := use(t, s, "run_action", args); !failed || !strings.Contains(out, "again now") {
		t.Fatal(out)
	}
	if ops := r.ran(); len(ops) != 0 {
		t.Fatalf("ran %v", ops)
	}
	// An app with cards never shows the agent the ID, so it can be left out, once.
	late := app(t, r, both, func(*mcp.ElicitParams) *mcp.ElicitResult { return &mcp.ElicitResult{Action: "decline"} })
	if out, failed := use(t, s, "run_action", deploy); !failed || !strings.Contains(out, "needs_approval") {
		t.Fatal(out)
	}
	if out, failed := use(t, late, "run_action", deploy); failed {
		t.Fatal(out)
	}
	if out, failed := use(t, late, "run_action", deploy); !failed || !strings.Contains(out, "refused") {
		t.Fatal(out)
	}
	if ops := r.ran(); len(ops) != 1 {
		t.Fatalf("ran %v", ops)
	}

	// An app with cards does that by itself, and shows only one.
	shown := 0
	a := app(t, r, both, func(p *mcp.ElicitParams) *mcp.ElicitResult {
		shown++
		time.AfterFunc(60*time.Millisecond, func() { r.press(t, p.URL, "approve") })
		return &mcp.ElicitResult{Action: "accept"}
	})
	if out, failed := use(t, a, "run_action", deploy); failed || shown != 1 {
		t.Fatal(shown, out)
	}

	// Waiting calls don't use up the slots for running ones.
	args = hold()
	done := make(chan struct{})
	for range 6 {
		go func() { defer func() { done <- struct{}{} }(); use(t, s, "run_action", args) }()
	}
	time.Sleep(100 * time.Millisecond)
	if out, failed := use(t, s, "read_logs", map[string]any{"server": "web-1", "source": "web"}); failed {
		t.Error(out)
	}
	r.press(t, "https://approve.example.com/r/"+args["approval"].(string), "refuse")
	for range 6 {
		<-done
	}
	if n := r.g.waiting.Load(); n != 0 {
		t.Errorf("%d still waiting", n)
	}
}
