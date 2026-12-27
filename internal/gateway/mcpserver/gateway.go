// SPDX-License-Identifier: AGPL-3.0-only

// Package mcpserver serves the MCP tools.
//
// Every call goes through run, which checks the lock, the caller's limits and
// the server list, and writes the audit log. The guard on the target checks
// the request again under its own policy.
package mcpserver

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"cooperpear/internal/clean"
	"cooperpear/internal/gateway/audit"
	"cooperpear/internal/gateway/limits"
	"cooperpear/internal/gateway/lock"
	"cooperpear/internal/gateway/settings"
	"cooperpear/internal/gateway/sshx"
	"cooperpear/internal/gateway/targets"
	"cooperpear/internal/gateway/updates"
	"cooperpear/internal/protocol"
)

// Gateway holds what the tools need.
type Gateway struct {
	// waiting counts the calls that wait for the user's answer.
	waiting     atomic.Int32
	Lock        lock.File
	Servers     targets.File
	Audit       *audit.Log
	Limits      *limits.Limiter
	Dialer      *sshx.Dialer
	CallTimeout time.Duration
	Log         *slog.Logger
	Version     string
	// ShowSelf adds the gateway's own health to the list. Leave it off where the
	// callers must not see the health of the machine.
	ShowSelf bool
	// Approvals is nil when approvals are turned off.
	Approvals *Approvals
	// Websites holds the web address that Probe also checks, by server name.
	Websites map[string]string
	// Updates says when a guard or this gateway is out of date. It is nil when
	// notices are turned off.
	Updates *updates.Checker
	guards  guardVersions

	// The rest is for the hosted version and is empty on a self-hosted gateway.

	// Paused gives a reason to refuse every call, or "" to carry on. It is asked
	// again while calls run.
	Paused func() string
	// Ceiling is the most any server may be used for, whatever its own limit.
	// Empty means no ceiling.
	Ceiling settings.Level
	// Used hears that a call ended: its tool, whether it worked and how long it
	// took. It never hears a server's name, what was asked or what came back.
	Used func(tool string, worked bool, took time.Duration)
}

// closed returns why nothing can run, or nil.
func (g *Gateway) closed() error {
	if g.Lock.Locked() {
		return errLocked
	}
	if g.Paused != nil {
		if why := g.Paused(); why != "" {
			return &refusal{"paused", why}
		}
	}
	return nil
}

const (
	// watchEvery is how soon a lock or a revoked server ends running calls.
	watchEvery = 500 * time.Millisecond
	// listTimeout bounds list_servers, which asks every server its mode.
	listTimeout = 15 * time.Second
	listAtOnce  = 8
	// modesTimeout bounds how long the settings page waits for servers.
	modesTimeout = 6 * time.Second
)

// refusal is an error made by the gateway. Its text is fixed and safe to show.
type refusal struct{ code, text string }

func (r *refusal) Error() string { return r.code + ": " + r.text }

var (
	errLocked   = &refusal{"gateway_locked", "an administrator has locked the gateway. Nothing can run until they unlock it"}
	errRate     = &refusal{"rate_limited", "too many requests. Wait a minute and try again"}
	errBusy     = &refusal{"busy", "too many calls are running. Wait for one to finish"}
	errUnknown  = &refusal{"unknown_server", "no server with that name is available. Use list_servers to see the names"}
	errList     = &refusal{"gateway_error", "the gateway could not read its server list"}
	errAudit    = &refusal{"gateway_error", "the gateway could not write its audit log, so nothing was run"}
	errSettings = &refusal{"gateway_error", "the gateway could not read its access settings, so nothing was run"}
	errOff      = &refusal{"server_off", "the owner has turned access to this server off. Only they can change that, on the CooperPear settings page. Do not ask for access to it"}
	errLevel    = &refusal{"not_allowed", "the owner's access setting for this server does not allow this. If the user's task needs it, ask the owner, with request_access if you have it"}
	errStopped  = &refusal{"stopped", "access was locked, or access to this server changed, while this was running. It may still have run"}
)

// call is one tool call.
type call struct {
	id, email, tool, server string
	request                 *protocol.Request
	// approval is the ID of an approval, for tools that can need one.
	approval string
	// cards says which cards the caller can show the user.
	cards cards
	// allowed means the caller says the user pressed Allow on a card.
	allowed bool
}

// outcome is what the audit log records at the end.
type outcome struct {
	exit *int
	job  string
}

// run applies every gateway check, then calls work. A nil request means the
// call is not about one server.
func (g *Gateway) run(ctx context.Context, c call, work func(context.Context, *targets.Server) (outcome, error)) (warning string, err error) {
	if g.Used != nil {
		called := time.Now()
		defer func() { g.used(c.tool, err, time.Since(called)) }()
	}
	c.id = rand.Text()
	entry := audit.Entry{RequestID: c.id, Email: c.email, Tool: c.tool, Server: c.server, Request: describe(c.request)}

	server, done, err := g.admit(c)
	if err != nil {
		entry.Event, entry.Reason = audit.Refused, reasonOf(err)
		if auditErr := g.Audit.Refusal(entry); auditErr != nil {
			g.Log.Error("audit log failed", "error", auditErr)
		}
		return "", err
	}
	defer done()
	var choice settings.Choice
	if c.request != nil {
		c.request.V, c.request.ID, c.request.Actor = protocol.Version, c.id, c.email
		if choice, err = g.permits(server, *c.request); err != nil {
			entry.Event, entry.Reason = audit.Refused, reasonOf(err)
			if auditErr := g.Audit.Refusal(entry); auditErr != nil {
				g.Log.Error("audit log failed", "error", auditErr)
			}
			return "", err
		}
	}
	if g.needsApproval(c, choice) {
		if len(c.approval) <= 64 {
			entry.Approval = c.approval
		}
		if entry.ApprovedBy, err = g.approve(ctx, c, choice, server, &entry); err != nil {
			return "", err
		}
	}

	start := entry
	start.Event = audit.Started
	if err := g.Audit.Write(start); err != nil {
		g.Log.Error("audit log failed, request refused", "error", err)
		return "", errAudit
	}

	began := time.Now()
	ctx, cancel := context.WithTimeoutCause(ctx, g.CallTimeout, context.DeadlineExceeded)
	defer cancel()
	ctx, stop := g.watch(ctx, server, c.request)
	defer stop()

	result, err := work(ctx, server)
	if errors.Is(context.Cause(ctx), errStopped) {
		// Do not hand over output that arrived after access ended.
		result, err = outcome{}, errStopped
	}

	end := entry
	ms := time.Since(began).Milliseconds()
	end.Event, end.Request, end.DurationMS = audit.Finished, nil, &ms
	end.Result, end.ExitCode, end.Job = "ok", result.exit, result.job
	if err != nil {
		end.Result, end.Reason = "failed", reasonOf(err)
		var se *sshx.Error
		if errors.As(err, &se) {
			g.Log.Warn("call failed", "request_id", c.id, "server", c.server, "code", se.Code, "detail", se.Detail)
		}
	}
	if auditErr := g.Audit.Write(end); auditErr != nil {
		g.Log.Error("audit log failed after the call", "request_id", c.id, "error", auditErr)
		warning = "this ran, but the gateway's audit log did not record the result"
	}
	if entry.ApprovedBy == "" && g.alwaysAsks(ctx, c, server, err) {
		c.approval, entry.Approval = "", ""
		_, err = g.approve(ctx, c, choice, server, &entry)
	}
	return warning, err
}

// used leaves out calls that wait for an approval, because they are made again.
// It also leaves out calls above the limits, so a loop can't make endless news.
func (g *Gateway) used(tool string, err error, took time.Duration) {
	if err != nil {
		switch reasonOf(err) {
		case "needs_approval", "not_approved", errRate.code, errBusy.code:
			return
		}
	}
	g.Used(tool, err == nil, took)
}

// admit decides whether a call may start, and takes a slot for it.
func (g *Gateway) admit(c call) (*targets.Server, func(), error) {
	if err := g.closed(); err != nil {
		return nil, nil, err
	}
	if err := g.Limits.Allow(c.email); err != nil {
		return nil, nil, errRate
	}
	var server *targets.Server
	if c.request != nil {
		var err error
		if server, err = g.Servers.Find(c.server); err != nil {
			if errors.Is(err, targets.ErrUnknown) {
				if self, _ := g.isSelf(c.server); self {
					return nil, nil, errSelf
				}
				return nil, nil, errUnknown
			}
			g.Log.Error("server list failed", "error", err)
			return nil, nil, errList
		}
	}
	done, err := g.Limits.Start()
	if err != nil {
		return nil, nil, errBusy
	}
	return server, done, nil
}

// watch ends ctx soon after the gateway is locked or the server is revoked,
// removed or changed. Given a request, it also ends ctx once the owner's access
// level no longer allows it.
func (g *Gateway) watch(ctx context.Context, server *targets.Server, request *protocol.Request) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(ctx)
	go func() {
		tick := time.NewTicker(watchEvery)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				stop := g.closed() != nil || (server != nil && !g.Servers.StillAllowed(server))
				if !stop && server != nil && request != nil {
					_, err := g.permits(server, *request)
					stop = err != nil
				}
				if stop {
					cancel(errStopped)
					return
				}
			}
		}
	}()
	return ctx, func() { cancel(nil) }
}

func reasonOf(err error) string {
	var r *refusal
	var s *sshx.Error
	var p *protocol.Error
	switch {
	case errors.As(err, &r):
		return r.code
	case errors.As(err, &s):
		return s.Code
	case errors.As(err, &p):
		return "guard_" + string(p.Code)
	}
	return "error"
}

// describe lists the fields of a request for the audit log.
func describe(r *protocol.Request) any {
	if r == nil {
		return nil
	}
	m := map[string]any{"op": r.Op}
	for k, v := range map[string]string{"path": r.Path, "source": r.Source, "action": r.Action, "job": r.Job} {
		if v != "" {
			m[k] = clip(v)
		}
	}
	if r.Command != "" {
		// Not sanitised: the log escapes odd characters, and they are evidence.
		command, _ := clean.Redact(r.Command)
		m["command"] = clip(command)
	}
	for k, v := range map[string]int64{"offset": r.Offset, "limit": int64(r.Limit), "lines": int64(r.Lines)} {
		if v != 0 {
			m[k] = v
		}
	}
	return m
}

// clip bounds a value that has not been checked yet.
func clip(s string) string {
	if len(s) > protocol.MaxCommandBytes {
		return s[:protocol.MaxCommandBytes] + "[cut]"
	}
	return s
}
