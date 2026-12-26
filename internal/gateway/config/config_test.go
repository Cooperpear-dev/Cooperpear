// SPDX-License-Identifier: AGPL-3.0-only
package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func valid() map[string]any {
	return map[string]any{
		"listen":      "127.0.0.1:8717",
		"public_host": "mcp.example.com",
		"access": map[string]any{
			"team_domain":    "example-team.cloudflareaccess.com",
			"audience":       strings.Repeat("a", 64),
			"allowed_emails": []any{"User@Example.com"},
		},
		"ssh":          map[string]any{"user": "cooperpear", "key_file": "/etc/cooperpear-gateway/key"},
		"servers_file": "/etc/cooperpear-gateway/servers.json",
		"lock_file":    "/etc/cooperpear-gateway/lock",
		"audit_log":    "/var/log/cooperpear-gateway/audit.jsonl",
	}
}

func parse(t *testing.T, m map[string]any) (*Config, error) {
	t.Helper()
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return Parse(data)
}

func TestValid(t *testing.T) {
	c, err := parse(t, valid())
	if err != nil {
		t.Fatal(err)
	}
	if c.Access.AllowedEmails[0] != "user@example.com" {
		t.Errorf("email not normalised: %q", c.Access.AllowedEmails[0])
	}
	if c.Access.Issuer() != "https://example-team.cloudflareaccess.com" {
		t.Errorf("issuer = %q", c.Access.Issuer())
	}
	if c.Limits.RequestsPerMinute != defaultRequestsPerMinute || c.Limits.CallTimeoutSeconds != 55 {
		t.Errorf("defaults not applied: %+v", c.Limits)
	}
}

func withApprovals() (map[string]any, map[string]any) {
	m := valid()
	a := map[string]any{"listen": "127.0.0.1:8718", "public_host": "approve.example.com", "audience": strings.Repeat("b", 64),
		"allowed_emails": []any{"User@example.com"}, "without_approval": []any{"web-1/restart-web"}}
	m["approvals"] = a
	return m, a
}

func TestApprovals(t *testing.T) {
	m, _ := withApprovals()
	if c, err := parse(t, m); err != nil || c.Approvals.AllowedEmails[0] != "user@example.com" {
		t.Fatalf("%+v %v", c, err)
	}
	for name, change := range map[string]func(a map[string]any){
		"Claude's audience":  func(a map[string]any) { a["audience"] = strings.Repeat("a", 64) },
		"no audience":        func(a map[string]any) { delete(a, "audience") },
		"same host":          func(a map[string]any) { a["public_host"] = "MCP.example.com" },
		"same port":          func(a map[string]any) { a["listen"] = "127.0.0.1:8717" },
		"listens everywhere": func(a map[string]any) { a["listen"] = "0.0.0.0:8718" },
		"no emails":          func(a map[string]any) { delete(a, "allowed_emails") },
		"wildcard":           func(a map[string]any) { a["without_approval"] = []any{"web-1/*"} },
	} {
		m, a := withApprovals()
		change(a)
		if _, err := parse(t, m); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRefuses(t *testing.T) {
	access := func(m map[string]any) map[string]any { return m["access"].(map[string]any) }
	cases := map[string]func(map[string]any){
		"no access section":      func(m map[string]any) { delete(m, "access") },
		"no team domain":         func(m map[string]any) { delete(access(m), "team_domain") },
		"other issuer":           func(m map[string]any) { access(m)["team_domain"] = "login.example.com" },
		"team domain with path":  func(m map[string]any) { access(m)["team_domain"] = "a.cloudflareaccess.com/x" },
		"no audience":            func(m map[string]any) { delete(access(m), "audience") },
		"short audience":         func(m map[string]any) { access(m)["audience"] = "abc" },
		"no emails":              func(m map[string]any) { access(m)["allowed_emails"] = []any{} },
		"blank email":            func(m map[string]any) { access(m)["allowed_emails"] = []any{" "} },
		"wildcard domain":        func(m map[string]any) { access(m)["allowed_emails"] = []any{"@example.com"} },
		"non-ASCII email":        func(m map[string]any) { access(m)["allowed_emails"] = []any{"us\u00e9r@example.com"} },
		"no auth switch":         func(m map[string]any) { m["no_auth"] = true },
		"auth disabled in block": func(m map[string]any) { access(m)["enabled"] = false },
		"listens everywhere":     func(m map[string]any) { m["listen"] = "0.0.0.0:8717" },
		"listens on empty host":  func(m map[string]any) { m["listen"] = ":8717" },
		"listens on a name":      func(m map[string]any) { m["listen"] = "localhost:8717" },
		"port zero":              func(m map[string]any) { m["listen"] = "127.0.0.1:0" },
		"named port":             func(m map[string]any) { m["listen"] = "127.0.0.1:http" },
		"port too high":          func(m map[string]any) { m["listen"] = "127.0.0.1:65536" },
		"public address":         func(m map[string]any) { m["listen"] = "192.0.2.1:8717" },
		"public host with port":  func(m map[string]any) { m["public_host"] = "mcp.example.com:443" },
		"root user":              func(m map[string]any) { m["ssh"].(map[string]any)["user"] = "root" },
		"relative key path":      func(m map[string]any) { m["ssh"].(map[string]any)["key_file"] = "key" },
		"no audit log":           func(m map[string]any) { delete(m, "audit_log") },
		"no lock file":           func(m map[string]any) { delete(m, "lock_file") },
		"timeout too long":       func(m map[string]any) { m["limits"] = map[string]any{"call_timeout_seconds": 56} },
		"negative rate":          func(m map[string]any) { m["limits"] = map[string]any{"requests_per_minute": -1} },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			m := valid()
			change(m)
			if _, err := parse(t, m); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	for _, text := range []string{"", "{}", "null", "[]"} {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("accepted %q", text)
		}
	}
	data, _ := json.Marshal(valid())
	repeated := strings.Replace(string(data), `"listen":`, `"listen":"127.0.0.1:1","listen":`, 1)
	if _, err := Parse([]byte(repeated)); err == nil {
		t.Error("accepted a repeated setting")
	}
	if _, err := Parse(append(data, data...)); err == nil {
		t.Error("accepted trailing data")
	}
}

func TestHeartbeat(t *testing.T) {
	with := func(change func(map[string]any)) map[string]any {
		m := valid()
		h := map[string]any{"cloudflare_account_id": strings.Repeat("a", 32), "token_file": "/etc/cooperpear-gateway/email_token",
			"from": "cooperpear@example.com", "to": []any{"User@example.com"}}
		change(h)
		m["heartbeat"] = h
		return m
	}
	c, err := parse(t, with(func(map[string]any) {}))
	if err != nil || c.Heartbeat.Every().Minutes() != 5 || c.Heartbeat.To[0] != "user@example.com" {
		t.Fatalf("%+v %v", c, err)
	}
	for name, change := range map[string]func(map[string]any){
		"no account":      func(h map[string]any) { delete(h, "cloudflare_account_id") },
		"path in account": func(h map[string]any) { h["cloudflare_account_id"] = "../" + strings.Repeat("a", 29) },
		"no token file":   func(h map[string]any) { delete(h, "token_file") },
		"token in place":  func(h map[string]any) { h["token"] = "x" },
		"no from":         func(h map[string]any) { delete(h, "from") },
		"no to":           func(h map[string]any) { h["to"] = []any{} },
		"bad to":          func(h map[string]any) { h["to"] = []any{"a@example.com\r\nBcc: b@example.com"} },
		"plain http website": func(h map[string]any) {
			h["websites"] = []any{map[string]any{"server": "web-1", "url": "http://app.example.com/"}}
		},
		"password in website": func(h map[string]any) {
			h["websites"] = []any{map[string]any{"server": "web-1", "url": "https://a:b@app.example.com/"}}
		},
		"session elsewhere": func(h map[string]any) {
			h["session"] = map[string]any{"url": "https://example.com/v1/claude_code/routines/x/fire", "token_file": "/x"}
		},
		"session without a token file": func(h map[string]any) {
			h["session"] = map[string]any{"url": "https://api.anthropic.com/v1/claude_code/routines/trig_1/fire"}
		},
		"too often":  func(h map[string]any) { h["every_minutes"] = -1 },
		"too rarely": func(h map[string]any) { h["every_minutes"] = 61 },
	} {
		if _, err := parse(t, with(change)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
