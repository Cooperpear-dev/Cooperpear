// SPDX-License-Identifier: AGPL-3.0-only

package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"cooperpear/internal/gateway/approvals"
	"cooperpear/internal/gateway/audit"
	"cooperpear/internal/gateway/settings"
)

// An AI agent's app can show the user a card while a tool call waits. MCP calls
// this elicitation. There are two cards here:
//
//   - A link to the approval page. What the app says about it proves nothing,
//     so only the page's own answer counts.
//   - Allow and Refuse buttons, for actions the owner picked. The app's word is
//     all we get, so a program that holds the agent's token can say yes itself.

const (
	// cardVersion is the first MCP version whose cards work without a session.
	cardVersion = "2026-07-28"
	// The two cards have their own names, so that pressing continue on a link
	// never counts as Allow.
	linkCard  = "link"
	chatCard  = "allow"
	allowOnce = "allow"
	refuseIt  = "refuse"
	// maxWaits bounds the calls that wait for an answer at once.
	maxWaits = 10
)

// These are variables so that tests don't have to wait.
var (
	// waitText is how long a call waits when the agent has shown the link itself.
	// Some apps give up on a call after 60 seconds.
	waitText = 45 * time.Second
	// waitCard is how long it waits after the user pressed continue on a card.
	waitCard = 25 * time.Second
	// waitEvery is how often it looks for the answer.
	waitEvery = 500 * time.Millisecond
	// waitRun is the longest wait that leaves enough time to run the request in
	// the same call.
	waitRun = 5 * time.Second
)

// cards says which cards the caller can show. plain means its form needs no
// fields, because the app's own Accept and Decline buttons are the answer.
type cards struct{ link, form, plain bool }

func cardsOf(r *mcp.CallToolRequest) cards {
	caps := r.ClientCapabilities()
	if r.ProtocolVersion() < cardVersion || caps == nil || caps.Elicitation == nil {
		return cards{}
	}
	e := caps.Elicitation
	// An empty declaration means forms only.
	can := cards{link: e.URL != nil, form: e.Form != nil || e.URL == nil}
	// Some other agents accept a form with no fields by themselves, so only
	// Claude's apps get one. The name proves nothing. It only avoids accidents.
	if info := r.ClientInfo(); info != nil {
		can.plain = can.form && strings.HasPrefix(strings.ToLower(info.Name), "claude")
	}
	return can
}

// asking is the refusal of a call that waits for the user, with a card.
type asking struct {
	*refusal
	card *mcp.CallToolResult
}

func (a *asking) Unwrap() error { return a.refusal }

// buttons is the form with Allow and Refuse in it, for other apps. No default is set, so an app
// that sends an untouched form does not say yes.
var buttons = json.RawMessage(`{"type":"object","properties":{"answer":{"type":"string","title":"Your answer","oneOf":[` +
	`{"const":"` + allowOnce + `","title":"Allow once"},{"const":"` + refuseIt + `","title":"Refuse"}]}},"required":["answer"]}`)

// noFields is the form for an app whose own buttons are enough.
var noFields = json.RawMessage(`{"type":"object","properties":{}}`)

// inChat reports whether the user may allow an item on a card in the chat.
func inChat(choice settings.Choice, it approvals.Item) bool {
	return it.Request.Command == "" && it.Request.Action != "" && !it.AlwaysAsk && slices.Contains(choice.Chat, it.Request.Action)
}

// ask tells the caller that the user must approve an item, with a card if the
// caller can show one. The server's own words are not on it.
func (g *Gateway) ask(c call, choice settings.Choice, it approvals.Item) error {
	r := &refusal{"needs_approval", "the user must approve this first. Nothing has run. " + g.howToWait(c.tool, it.ID) +
		". The request expires at " + it.Expires.UTC().Format("15:04") + " UTC"}
	what := "run " + it.Request.Action
	if it.Request.Command != "" {
		what = "run a command"
	}
	what = fmt.Sprintf("Your AI agent wants to %s on %s.", what, it.Request.Server)
	var p *mcp.ElicitParams
	name := linkCard
	switch {
	case c.cards.form && inChat(choice, it):
		name = chatCard
		p = &mcp.ElicitParams{Mode: "form", Message: what + " Allow it only if you asked for this.", RequestedSchema: buttons}
		if c.cards.plain {
			p.RequestedSchema = noFields
		}
	case c.cards.link:
		p = &mcp.ElicitParams{Mode: "url", Message: what + " Open the link to approve or refuse it, then come back here and continue.", URL: g.link(it.ID)}
	default:
		return r
	}
	// The state is only the ID. Changing it can't do more than sending another
	// ID as the approval.
	return &asking{r, &mcp.CallToolResult{InputRequests: mcp.InputRequestMap{name: p}, RequestState: it.ID}}
}

func (g *Gateway) howToWait(tool, id string) string {
	return fmt.Sprintf("Show the user this link: %s . Then call %s again straight away, with exactly the same arguments and approval set to %s. "+
		"That call waits for their answer, so they don't have to tell you. If they have not answered after 5 such calls, stop and ask them to tell you when they have",
		g.link(id), tool, id)
}

// answer takes the user's answer to a card, or waits for it. It fills in the
// approval to use. A result means the caller must call again. It approves
// nothing: every check comes after it, in run.
func (g *Gateway) answer(ctx context.Context, c *call, p *mcp.CallToolParamsRaw) *mcp.CallToolResult {
	same := func(r approvals.Request) bool {
		q := c.request
		return r.Email == c.email && r.Tool == c.tool && r.Server == c.server && r.Op == q.Op && r.Action == q.Action && r.Command == q.Command
	}
	store, limit := g.Approvals.Store, waitText
	if p.RequestState != "" {
		c.approval, limit = p.RequestState, waitCard
	}
	if c.approval == "" {
		// The app may have given up on a card before the user approved, and the
		// agent never sees a card's ID.
		if c.cards != (cards{}) {
			c.approval = store.Approved(same)
		}
		return nil
	}
	it, ok := store.Get(c.approval)
	if !ok || it.State != approvals.Waiting || !same(it.Request) {
		return nil
	}
	reply, chat := p.InputResponses[chatCard].(*mcp.ElicitResult)
	if !chat {
		reply, _ = p.InputResponses[linkCard].(*mcp.ElicitResult)
	}
	if reply != nil {
		said, _ := reply.Content["answer"].(string)
		if chat && c.cards.plain && len(reply.Content) == 0 {
			said = allowOnce
		}
		switch {
		case reply.Action == "decline" || (reply.Action == "accept" && said == refuseIt):
			// Anyone who holds the token can say no. That only stops things.
			if _, err := store.Decide(it.ID, c.email, false, g.recordChat(audit.ApprovalRefused, c.email)); err != nil {
				g.Log.Error("a refusal in the chat was not saved", "error", err)
			}
			return nil
		case reply.Action != "accept":
			return nil // Nobody answered. The request still waits on the page.
		case chat:
			c.allowed = said == allowOnce
			return nil
		}
	}

	if g.waiting.Add(1) > maxWaits {
		g.waiting.Add(-1)
		return nil
	}
	defer g.waiting.Add(-1)
	began := time.Now()
	tick := time.NewTicker(waitEvery)
	defer tick.Stop()
	for it.State == approvals.Waiting && time.Since(began) < limit && g.closed() == nil {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		if it, ok = store.Get(c.approval); !ok {
			return nil
		}
	}
	if it.State != approvals.Approved || time.Since(began) < waitRun {
		return nil
	}
	// The app may soon give up on this call, so run it in a new one.
	if p.RequestState != "" {
		return &mcp.CallToolResult{RequestState: it.ID}
	}
	return failed(&refusal{"approved", "the user approved this, and it has not run yet. Call " + c.tool +
		" again now, with exactly the same arguments and approval set to " + it.ID}, "")
}

// recordChat writes an answer given in the chat to the audit log.
func (g *Gateway) recordChat(event, email string) func(approvals.Item) error {
	return func(it approvals.Item) error {
		return g.Audit.Write(audit.Entry{Event: event, Email: email, Tool: it.Request.Tool, Server: it.Request.Server, Approval: it.ID, Reason: "in_chat"})
	}
}

// allowInChat approves an item because the user pressed Allow on a card. It does
// nothing unless the owner picked that action for it.
func (g *Gateway) allowInChat(c call, choice settings.Choice, exact approvals.Request) error {
	it, ok := g.Approvals.Store.Get(c.approval)
	if !c.allowed || !ok || it.Request != exact || !inChat(choice, it) {
		return nil
	}
	_, err := g.Approvals.Store.Decide(it.ID, c.email+" (in the chat)", true, g.recordChat(audit.ApprovalGiven, c.email))
	if errors.Is(err, approvals.ErrNotRecorded) {
		g.Log.Error("audit log failed, request refused", "error", err)
		return errAudit
	}
	return nil // Any other problem shows when the approval is used.
}
