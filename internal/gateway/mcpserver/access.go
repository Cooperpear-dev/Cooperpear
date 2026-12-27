// SPDX-License-Identifier: AGPL-3.0-only

package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"cooperpear/internal/gateway/access"
	"cooperpear/internal/gateway/approvals"
	"cooperpear/internal/gateway/audit"
	"cooperpear/internal/gateway/settings"
	"cooperpear/internal/gateway/targets"
	"cooperpear/internal/guard"
	"cooperpear/internal/protocol"
)

type accessInput struct {
	Server  string   `json:"server" jsonschema:"server name from list_servers"`
	Access  string   `json:"access,omitempty" jsonschema:"level you need: allowlist to run named actions, or shell to run any command. Leave it out if you only need folders or logs"`
	Folders []string `json:"folders,omitempty" jsonschema:"full paths of folders you need to read"`
	Logs    []string `json:"logs,omitempty" jsonschema:"systemd units whose logs you need, such as nginx.service"`
	Reason  string   `json:"reason" jsonschema:"why you need this, in one or two plain sentences for the owner"`
}

// accessCeilingInput is the same without the level that a ceiling rules out.
type accessCeilingInput struct {
	Server  string   `json:"server" jsonschema:"server name from list_servers"`
	Access  string   `json:"access,omitempty" jsonschema:"level you need: allowlist to run named actions. Leave it out if you only need folders or logs"`
	Folders []string `json:"folders,omitempty" jsonschema:"full paths of folders you need to read"`
	Logs    []string `json:"logs,omitempty" jsonschema:"systemd units whose logs you need, such as nginx.service"`
	Reason  string   `json:"reason" jsonschema:"why you need this, in one or two plain sentences for the owner"`
}

const (
	maxReason = 400 // Characters.
	maxAsked  = 5   // Folders, and logs.
)

// plainPath is stricter than the guard, because the path goes in a command that
// the owner pastes into a shell.
var plainPath = regexp.MustCompile(`^(/[A-Za-z0-9._@+-]+)+$`)

// checkAccess checks what Claude asked for, using the guard's own rules.
func checkAccess(in accessInput) error {
	bad := func(text string) error { return &refusal{"bad_request", text} }
	if in.Access != "" && !slices.Contains([]settings.Level{settings.ReadOnly, settings.Allowlist, settings.Shell}, settings.Level(in.Access)) {
		return bad("access must be read-only, allowlist or shell")
	}
	if in.Access == "" && len(in.Folders)+len(in.Logs) == 0 {
		return bad("say what you need: access, folders or logs")
	}
	if len(in.Folders) > maxAsked || len(in.Logs) > maxAsked {
		return bad(fmt.Sprintf("ask for up to %d folders and %d logs at a time", maxAsked, maxAsked))
	}
	if strings.TrimSpace(in.Reason) == "" || !utf8.ValidString(in.Reason) || utf8.RuneCountInString(in.Reason) > maxReason {
		return bad(fmt.Sprintf("give a reason of up to %d characters", maxReason))
	}
	pol := guard.Policy{Version: 1, ReadPaths: in.Folders}
	for i, f := range in.Folders {
		if !plainPath.MatchString(f) || len(f) > protocol.MaxPathBytes {
			return bad(fmt.Sprintf("folder %d is not a plain full path. The owner can still add it by hand", i+1))
		}
	}
	for i, u := range in.Logs {
		pol.Logs = append(pol.Logs, guard.LogSource{Name: fmt.Sprintf("l%d", i), Unit: u})
	}
	data, err := json.Marshal(pol)
	if err != nil {
		return bad("that could not be read")
	}
	if _, err := guard.ParsePolicy(data); err != nil {
		return bad("the server would refuse this: " + err.Error())
	}
	return nil
}

// requestAccess asks the owner for more access. It changes nothing itself.
func (g *Gateway) requestAccess(ctx context.Context, who access.Identity, in accessInput) *mcp.CallToolResult {
	var item approvals.Access
	var fresh bool
	var mailErr error
	var actions []string
	info := protocol.Request{Op: protocol.OpInfo}
	warning, err := g.run(ctx, call{email: who.Email, tool: "request_access", server: in.Server, request: &info},
		func(ctx context.Context, s *targets.Server) (o outcome, err error) {
			if err := checkAccess(in); err != nil {
				return o, err
			}
			if l := settings.Level(in.Access); l != "" && g.Ceiling != "" && !g.Ceiling.Covers(l) {
				return o, &refusal{"bad_request", "that level is not available here"}
			}
			reply, err := g.send(ctx, s, info)
			if err != nil {
				return o, err
			}
			choice, err := g.choice(s)
			if err != nil {
				return o, errSettings
			}
			limit := settings.Level(reply.Info.Mode)
			actions = approvals.ActionNames(reply.Info)
			want := approvals.Access{Email: who.Email, Server: s.Name, HostKey: s.HostKey, Limit: limit,
				Now: settings.Lower(choice.Level, limit), Logs: tidy(in.Logs), Reason: strings.Join(strings.Fields(in.Reason), " ")}
			if l := settings.Level(in.Access); l != "" && !want.Now.Covers(l) {
				want.Level = l
			}
			want.Folders = approvals.NewFolders(tidy(in.Folders), reply.Info.ReadPaths)
			if want.Level == "" && len(want.Folders)+len(want.Logs) == 0 {
				return o, &refusal{"already_allowed", "this server already allows that. Use server_status to see what you can do"}
			}
			item, fresh, err = g.Approvals.Access.Ask(want, func(a approvals.Access) error {
				return g.Audit.Write(audit.Entry{Event: audit.AccessAsked, Email: who.Email, Tool: "request_access", Server: s.Name, Approval: a.ID,
					Request: map[string]any{"level": a.Level, "folders": a.Folders, "logs": a.Logs, "reason": a.Reason}})
			})
			switch {
			case errors.Is(err, approvals.ErrOneWaiting), errors.Is(err, approvals.ErrTooOften), errors.Is(err, approvals.ErrSaidNo):
				return o, &refusal{"not_asked", err.Error() + ", so nothing was sent. Tell the user. They can change access themselves at https://" + g.Approvals.PublicHost + "/servers"}
			case err != nil:
				g.Log.Error("audit log failed, request refused", "error", err)
				return o, errAudit
			}
			if fresh && g.Approvals.Email != nil {
				if mailErr = g.Approvals.Email(ctx, item, g.accessLink(item.ID)); mailErr != nil {
					g.Log.Error("could not email everyone about a request for access", "error", mailErr)
				}
			}
			return o, nil
		})
	if err != nil {
		return failed(err, warning)
	}
	said := "The owner has not been emailed, because email is not set up on this gateway or could not be sent to everyone."
	switch {
	case !fresh:
		said = "This request is already waiting, so no new email was sent. If the user says they have dealt with it, check server_status."
	case g.Approvals.Email != nil && mailErr == nil:
		said = "The owner has been sent an email."
	}
	var next []string
	if len(item.Commands()) > 0 {
		next = append(next, "A yes is not enough by itself. Some of this is past the limit set on the server, so the page also gives them a command to run there. Until they run it, nothing changes.")
	}
	if item.Level == settings.Allowlist {
		has := "This server has no actions now, so there would still be nothing to run. Tell the user which action you need. Only they can add it, on the server."
		if len(actions) > 0 {
			has = "This server has these now: " + strings.Join(actions, ", ") + ". Only the owner can add others, on the server."
		}
		next = append(next, "This level adds no actions. "+has)
	}
	next = append(next, "When the user says it is done, use server_status to check that the access is really there. Do not say it works before that.")
	r := &mcp.CallToolResult{}
	if warning != "" {
		r.Content = append(r.Content, text("Warning: "+warning))
	}
	r.Content = append(r.Content, text(fmt.Sprintf("Asked. Nothing has changed yet. %s Give the user this link, where they can say yes or no: %s\n%s The request expires in a day. Do not ask again in the meantime.",
		said, g.accessLink(item.ID), strings.Join(next, " "))))
	return r
}

// canAsk says whether Claude can ask for access.
func (g *Gateway) canAsk() bool { return g.Approvals != nil && g.Approvals.Access != nil }

func (g *Gateway) accessLink(id string) string {
	return "https://" + g.Approvals.PublicHost + "/access/" + id
}

// tidy sorts a list and drops repeats, so the same request always looks the same.
func tidy(list []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(list)))
}
