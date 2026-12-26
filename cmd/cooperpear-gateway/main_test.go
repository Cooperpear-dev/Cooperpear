// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crypto/ed25519"
	"crypto/rand"

	"golang.org/x/crypto/ssh"

	"cooperpear/internal/gateway/config"
	"cooperpear/internal/gateway/sshtest"
	"cooperpear/internal/gateway/targets"
)

func setup(t *testing.T) (path string, c *config.Config) {
	t.Helper()
	old := record
	record = func(string) error { return nil }
	t.Cleanup(func() { record = old })
	dir := t.TempDir()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(k, "")
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	settings := map[string]any{
		"listen": "127.0.0.1:8717", "public_host": "mcp.example.com",
		"access":       map[string]any{"team_domain": "example-team.cloudflareaccess.com", "audience": strings.Repeat("a", 64), "allowed_emails": []string{"user@example.com"}},
		"ssh":          map[string]any{"user": "cooperpear", "key_file": write("key", pem.EncodeToMemory(block))},
		"servers_file": write("servers.json", []byte(`{"servers":[]}`)),
		"lock_file":    filepath.Join(dir, "lock"), "audit_log": filepath.Join(dir, "audit.jsonl"),
	}
	data, _ := json.Marshal(settings)
	path = write("config.json", data)
	if c, err = config.Load(path); err != nil {
		t.Fatal(err)
	}
	return path, c
}

func command(t *testing.T, path string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(t.Context(), append([]string{"-config", path}, args...), &out)
	return out.String(), err
}

func TestBuildNeedsEverything(t *testing.T) {
	_, good := setup(t)
	self, err := targets.NewSelf([]netip.Addr{}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, page, monitor, err := build(good, self, nil, nil); err != nil || page != nil || monitor != nil {
		t.Fatal(page, monitor, err)
	}
	with := *good
	with.Approvals = &config.Approvals{PublicHost: "approve.example.com", Audience: strings.Repeat("b", 64), AllowedEmails: []string{"user@example.com"}}
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte(strings.Repeat("t", 40)+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	with.Heartbeat = &config.Heartbeat{EveryMinutes: 5, AccountID: strings.Repeat("a", 32), TokenFile: token, From: "a@example.com", To: []string{"b@example.com"}}
	if _, page, monitor, err := build(&with, self, nil, nil); err != nil || page == nil || monitor == nil {
		t.Fatal("no approval page or no heartbeat", err)
	}
	for name, change := range map[string]func(*config.Config){
		"no audience": func(c *config.Config) { c.Access.Audience = "" },
		"no emails":   func(c *config.Config) { c.Access.AllowedEmails = nil },
		"no key":      func(c *config.Config) { c.SSH.KeyFile += ".gone" },
		"no servers":  func(c *config.Config) { c.ServersFile += ".gone" },
		"approvals without an audience": func(c *config.Config) {
			c.Approvals = &config.Approvals{PublicHost: "approve.example.com", AllowedEmails: []string{"user@example.com"}}
		},
		"approvals without emails": func(c *config.Config) {
			c.Approvals = &config.Approvals{PublicHost: "approve.example.com", Audience: strings.Repeat("b", 64)}
		},
		"heartbeat without a token": func(c *config.Config) { c.Heartbeat = &config.Heartbeat{TokenFile: token + ".gone"} },
		"no audit log":              func(c *config.Config) { c.AuditLog = "/nonexistent/audit.jsonl" },
	} {
		c := *good
		change(&c)
		if _, _, _, err := build(&c, self, nil, nil); err == nil {
			t.Errorf("started with %s", name)
		}
	}
}

func TestLockCommands(t *testing.T) {
	path, _ := setup(t)
	for _, step := range []struct{ command, want string }{
		{"status", "Locked."}, {"unlock", "Unlocked."}, {"status", "Unlocked."}, {"lock", "Locked."}, {"status", "Locked."},
	} {
		if out, err := command(t, path, step.command); err != nil || !strings.HasPrefix(out, step.want) {
			t.Errorf("%s: %q %v", step.command, out, err)
		}
	}
}

func TestPin(t *testing.T) {
	_, c := setup(t)
	file := targets.File(c.ServersFile)
	key := sshtest.Signer(t).PublicKey()
	scan := func(context.Context, string, int) (ssh.PublicKey, error) { return key, nil }
	do := func(command string, args ...string) (string, error) {
		servers, err := file.Load()
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err = pin(t.Context(), file, servers, command, args, scan, &out)
		return out.String(), err
	}
	count := func() int {
		s, err := file.Load()
		if err != nil {
			t.Fatal(err)
		}
		return len(s)
	}
	first := ssh.FingerprintSHA256(key)
	if out, err := do("add", "web-1", "192.0.2.10"); err != nil || !strings.Contains(out, first) || !strings.Contains(out, "Nothing has been changed") || count() != 0 {
		t.Fatalf("%v, %d saved: %s", err, count(), out)
	}
	if _, err := do("add", "-fingerprint", "SHA256:wrong", "web-1", "192.0.2.10"); err == nil || count() != 0 {
		t.Fatal("saved with the wrong fingerprint")
	}
	if _, err := do("add", "-port", "2222", "-fingerprint", first, "web-1", "192.0.2.10"); err != nil || count() != 1 {
		t.Fatal(err)
	}
	if _, err := do("add", "-fingerprint", first, "web-1", "192.0.2.11"); err == nil {
		t.Fatal("replaced a server with add")
	}
	key = sshtest.Signer(t).PublicKey()
	second := ssh.FingerprintSHA256(key)
	if out, err := do("repin", "web-1"); err != nil || !strings.Contains(out, first) || !strings.Contains(out, second) {
		t.Fatalf("%v: %s", err, out)
	}
	if s, _ := file.Find("web-1"); s.Fingerprint() != first {
		t.Fatal("a new key was accepted without a fingerprint")
	}
	if _, err := do("repin", "-fingerprint", second, "web-1"); err != nil {
		t.Fatal(err)
	}
	if s, _ := file.Find("web-1"); s.Fingerprint() != second || s.Port != 2222 {
		t.Fatalf("got %+v", s)
	}
}

func TestServerCommands(t *testing.T) {
	path, c := setup(t)
	file := targets.File(c.ServersFile)
	line := string(ssh.MarshalAuthorizedKey(sshtest.Signer(t).PublicKey()))
	if err := file.Save([]*targets.Server{{Name: "web-1", Address: "192.0.2.10", Port: 22, HostKey: line}}); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		command string
		usable  bool
	}{{"revoke", false}, {"restore", true}, {"remove", false}} {
		if _, err := command(t, path, "server", step.command, "web-1"); err != nil {
			t.Fatal(err)
		}
		if _, err := file.Find("web-1"); (err == nil) != step.usable {
			t.Errorf("after %s: %v", step.command, err)
		}
	}
	if _, err := command(t, path, "server", "revoke", "web-1"); err == nil {
		t.Error("revoked a server that is not there")
	}
	for _, a := range []string{"localhost", "127.0.0.1", "::1"} {
		if _, err := command(t, path, "server", "add", "me", a); err == nil || !strings.Contains(err.Error(), "self_target") {
			t.Errorf("%s: %v", a, err)
		}
	}
	for _, args := range [][]string{{}, {"nope"}, {"serve", "-no-auth"}, {"server"}, {"server", "add", "x"}, {"lock", "now"}} {
		if _, err := command(t, path, args...); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}
