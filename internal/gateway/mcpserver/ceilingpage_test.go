// SPDX-License-Identifier: AGPL-3.0-only

package mcpserver

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cooperpear/internal/gateway/access"
	"cooperpear/internal/gateway/approvals"
	"cooperpear/internal/gateway/settings"
)

// The page checks the ceiling itself, whatever a request holds.
func TestCeilingOnAccessPage(t *testing.T) {
	info = shellGuard
	defer func() { info = nil }()
	r := newAccessRig(t)
	r.set(t, "read-only", "")
	out, _ := use(t, connect(t, r.rig), "request_access", map[string]any{"server": "web-1", "access": "shell", "reason": "x"})
	path := pathFrom(t, out)
	checker, err := access.New(issuer, pageAud, []string{email})
	if err != nil {
		t.Fatal(err)
	}
	a := r.g.Approvals
	srv := httptest.NewServer((&approvals.Page{Store: a.Store, Audit: r.g.Audit, Lock: r.g.Lock, Log: r.g.Log, Servers: r.g.Servers,
		Settings: a.Settings, Access: a.Access, Modes: r.g.Modes, Ceiling: settings.Allowlist}).Handler(checker, pageHost))
	defer srv.Close()
	r.page = srv.URL
	for _, answer := range []string{"always", "brief"} {
		if code, body := r.answer(t, path, answer); code != http.StatusConflict || !strings.Contains(body, "Nothing was changed") {
			t.Errorf("%s: %d %s", answer, code, body)
		}
	}
	if s, err := r.g.Servers.Load(); err != nil {
		t.Fatal(err)
	} else if c, err := a.Settings.For("web-1", s[0].HostKey); err != nil || c.Level != settings.ReadOnly {
		t.Errorf("%+v %v", c, err)
	}
	if code, body := r.answer(t, path, "refuse"); code != http.StatusOK {
		t.Errorf("%d %s", code, body)
	}
}
