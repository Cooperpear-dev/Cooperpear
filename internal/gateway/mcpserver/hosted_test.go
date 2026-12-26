// SPDX-License-Identifier: AGPL-3.0-only

package mcpserver

import (
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"cooperpear/internal/gateway/access"
	"cooperpear/internal/gateway/approvals"
	"cooperpear/internal/gateway/settings"
	"cooperpear/internal/protocol"
)

// Both of these are used by the hosted version only.

func TestCeiling(t *testing.T) {
	info = shellGuard
	defer func() { info = nil }()
	r := newApprovalRig(t)
	r.g.Ceiling = settings.Allowlist
	r.g.Approvals.Access = nil // The hosted version doesn't offer requests yet.
	r.set(t, "shell", "")
	r.ran()
	s := connect(t, r.rig)
	// Claude isn't offered free commands, nor told about them.
	tools, err := s.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools.Tools {
		text, _ := json.Marshal(tool)
		if tool.Name == "run_command" || strings.Contains(strings.ToLower(string(text)), "shell") || strings.Contains(string(text), `"command"`) {
			t.Errorf("%s", text)
		}
	}
	if len(tools.Tools) != 8 {
		t.Errorf("%d tools", len(tools.Tools))
	}
	// The ceiling holds under the tools too.
	for _, op := range []protocol.Op{protocol.OpRunCommand, protocol.OpStartJob} {
		out := r.g.one(t.Context(), access.Identity{Email: email}, "test", "web-1", protocol.Request{Op: op, Command: "id"}, "")
		if text, _ := json.Marshal(out); !out.IsError || !strings.Contains(string(text), "not_allowed") {
			t.Errorf("%s: %s", op, text)
		}
	}
	if ops := r.ran(); len(ops) != 0 {
		t.Errorf("the server was sent %v", ops)
	}
	if out, _ := use(t, s, "list_servers", nil); !strings.Contains(out, `"mode":"allowlist"`) {
		t.Error(out)
	}
	if out, failed := use(t, s, "run_action", map[string]any{"server": "web-1", "action": "deploy"}); failed {
		t.Error(out)
	}
}

// A request can't pass the ceiling.
func TestCeilingAccess(t *testing.T) {
	info = shellGuard
	defer func() { info = nil }()
	r := newAccessRig(t)
	r.set(t, "read-only", "")
	s := connect(t, r.rig)
	ask := map[string]any{"server": "web-1", "access": "shell", "reason": "x"}
	r.g.Ceiling = settings.Allowlist
	if out, failed := use(t, s, "request_access", ask); !failed || !strings.Contains(out, "not available here") || len(*r.mails) != 0 {
		t.Error(out)
	}
	ask["access"] = "allowlist"
	if out, failed := use(t, s, "request_access", ask); failed {
		t.Error(out)
	}
}

// Without a store there is no tool, and its pages find nothing.
func TestNoAccessRequests(t *testing.T) {
	r := newApprovalRig(t)
	r.g.Approvals.Access = nil
	tools, err := connect(t, r.rig).ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools.Tools {
		if tool.Name == "request_access" {
			t.Error("request_access is offered")
		}
	}
	page := &approvals.Page{Store: r.g.Approvals.Store, Audit: r.g.Audit, Lock: r.g.Lock, Log: r.g.Log, Servers: r.g.Servers, Settings: r.g.Approvals.Settings, Modes: r.g.Modes}
	if page.Access.List() != nil {
		t.Error("requests listed")
	}
	if _, ok := page.Access.Get("x"); ok {
		t.Error("request found")
	}
	if _, err := page.Access.Decide("x", email, true, nil); !errors.Is(err, approvals.ErrUnknown) {
		t.Error(err)
	}
}

func TestPaused(t *testing.T) {
	r := newApprovalRig(t)
	var paused atomic.Bool
	r.g.Paused = func() string {
		if paused.Load() {
			return "the free month is over"
		}
		return ""
	}
	s := connect(t, r.rig)
	read := map[string]any{"server": "web-1", "source": "web"}
	if out, failed := use(t, s, "read_logs", read); failed {
		t.Fatal(out)
	}
	paused.Store(true)
	r.ran()
	if out, failed := use(t, s, "read_logs", read); !failed || !strings.Contains(out, "the free month is over") {
		t.Error(out)
	}
	if ops := r.ran(); len(ops) != 0 {
		t.Errorf("the server was sent %v", ops)
	}
}
