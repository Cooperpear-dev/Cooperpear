// SPDX-License-Identifier: AGPL-3.0-only

package mcpserver

import (
	"context"
	"errors"
	"slices"

	"cooperpear/internal/gateway/approvals"
	"cooperpear/internal/gateway/audit"
	"cooperpear/internal/gateway/settings"
	"cooperpear/internal/gateway/targets"
	"cooperpear/internal/protocol"
)

// Approvals makes changes wait for a person, and holds what the owner chose for
// each server. Both come from the same page.
type Approvals struct {
	Store *approvals.Store
	// PublicHost serves the approval page.
	PublicHost string
	// Without lists "server/action" pairs that need no approval.
	Without []string
	// Settings holds the access level of each server.
	Settings *settings.File
	// Access holds requests for more access.
	Access *approvals.AccessStore
	// Email tells the owner about one. It is nil when email isn't set up.
	Email func(ctx context.Context, a approvals.Access, link string) error
}

func (a approvalInput) approvalID() string { return a.Approval }

// choice returns the owner's choice for a server. Without the page there are no
// choices, and the server's own policy is the only limit.
func (g *Gateway) choice(s *targets.Server) (settings.Choice, error) {
	c := settings.Default(s.Name, s.HostKey)
	if g.Approvals != nil {
		var err error
		if c, err = g.Approvals.Settings.For(s.Name, s.HostKey); err != nil {
			return c, err
		}
	}
	if g.Ceiling != "" {
		c.Level = settings.Lower(c.Level, g.Ceiling)
	}
	return c, nil
}

// permits checks a request against the access level the owner chose.
func (g *Gateway) permits(s *targets.Server, r protocol.Request) (settings.Choice, error) {
	c, err := g.choice(s)
	if err != nil {
		g.Log.Error("access settings failed, request refused", "error", err)
		return c, errSettings
	}
	if c.Level == settings.Off {
		return c, errOff
	}
	if !c.Level.Covers(settings.Needs(r)) {
		return c, errLevel
	}
	return c, nil
}

// needsApproval names what is exempt. Anything new needs approval until it is
// added here.
func (g *Gateway) needsApproval(c call, choice settings.Choice) bool {
	if g.Approvals == nil || c.request == nil {
		return false
	}
	if it, ok := g.Approvals.Store.Get(c.approval); ok && it.AlwaysAsk {
		return true
	}
	if !choice.Ask {
		return false
	}
	switch c.request.Op {
	case protocol.OpInfo, protocol.OpStatus, protocol.OpReadLogs, protocol.OpReadFile, protocol.OpJobStatus, protocol.OpJobOutput:
		return false
	case protocol.OpRunAction, protocol.OpStartJob:
		if c.request.Command == "" && (slices.Contains(choice.Quiet, c.request.Action) || slices.Contains(g.Approvals.Without, c.server+"/"+c.request.Action)) {
			return false
		}
	}
	return true
}

// approve spends an approval, or asks for one. It returns who approved it.
// Every other outcome is an error, so the call can't go on.
func (g *Gateway) approve(ctx context.Context, c call, choice settings.Choice, s *targets.Server, entry *audit.Entry) (string, error) {
	r := c.request
	exact := approvals.Request{
		Email: c.email, Tool: c.tool, Server: s.Name, Address: s.Address, Port: s.Port, HostKey: s.HostKey,
		Op: r.Op, Action: r.Action, Command: r.Command,
	}
	refuse := func(err error) (string, error) {
		e := *entry
		e.Event, e.Reason = audit.Refused, reasonOf(err)
		if auditErr := g.Audit.Refusal(e); auditErr != nil {
			g.Log.Error("audit log failed", "error", auditErr)
		}
		return "", err
	}
	if err := checkRequest(*r); err != nil {
		return refuse(err)
	}
	if c.approval != "" {
		if err := g.allowInChat(c, choice, exact); err != nil {
			return refuse(err)
		}
		by, err := g.Approvals.Store.Use(c.approval, exact)
		if err != nil {
			again := "Call the tool again without approval to ask again"
			if errors.Is(err, approvals.ErrWaiting) {
				again = g.howToWait(c.tool, c.approval)
			}
			if errors.Is(err, approvals.ErrRefused) {
				again = "Do not ask again unless the user tells you to"
			}
			return refuse(&refusal{"not_approved", err.Error() + ", so nothing was run. " + again})
		}
		if it, ok := g.Approvals.Store.Get(c.approval); ok && it.AlwaysAsk {
			r.V, r.Approved = protocol.VersionApprovals, true
		}
		return by, nil
	}

	// Ask the server first, so nobody is asked to approve what it would refuse.
	action, err := g.wouldAllow(ctx, *r, s)
	if err != nil {
		return refuse(err)
	}
	item, err := g.Approvals.Store.Ask(exact, action.Title, action.AlwaysAsk)
	if err != nil {
		return refuse(&refusal{"too_many_waiting", err.Error() + ". Ask the user to answer them at https://" + g.Approvals.PublicHost + "/"})
	}
	e := *entry
	e.Event, e.Approval = audit.ApprovalAsked, item.ID
	if err := g.Audit.Write(e); err != nil {
		g.Log.Error("audit log failed, request refused", "error", err)
		return "", errAudit
	}
	return "", g.ask(c, choice, item)
}

// alwaysAsks reports whether the server refused an action because it runs it
// only with an approval. The owner may have let it run without one here, or
// turned asking off.
func (g *Gateway) alwaysAsks(ctx context.Context, c call, s *targets.Server, err error) bool {
	var refused *protocol.Error
	if g.Approvals == nil || c.request == nil || c.request.Action == "" || !errors.As(err, &refused) || refused.Code != protocol.CodeDenied {
		return false
	}
	action, err := g.wouldAllow(ctx, *c.request, s)
	return err == nil && action.AlwaysAsk
}

func (g *Gateway) link(id string) string {
	return "https://" + g.Approvals.PublicHost + "/r/" + id
}

// wouldAllow checks a request against what the server says its policy allows.
// It returns what the server says about a named action. The guard still makes the
// real decision when the request runs.
func (g *Gateway) wouldAllow(ctx context.Context, r protocol.Request, s *targets.Server) (none protocol.Action, err error) {
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	ctx, stop := g.watch(ctx, s, &r)
	defer stop()
	reply, err := g.send(ctx, s, protocol.Request{V: r.V, ID: r.ID, Actor: r.Actor, Op: protocol.OpInfo})
	if errors.Is(context.Cause(ctx), errStopped) {
		return none, errStopped
	}
	if err != nil {
		return none, err
	}
	if r.Command != "" {
		if reply.Info.Mode != "shell" {
			return none, &refusal{"denied", "free commands are not turned on for this server"}
		}
		return none, nil
	}
	for _, a := range reply.Info.Actions {
		if a.Name == r.Action {
			if a.JobOnly && r.Op == protocol.OpRunAction {
				return none, &refusal{"denied", "this action can take a long time, use start_job"}
			}
			return a, nil
		}
	}
	return none, &refusal{"denied", "this server's policy has no such action. Use server_status to see the names"}
}
