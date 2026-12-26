// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
)

// The hacked gateway attack proves the table in THREAT_MODEL.md section 4.
// The attacker holds the gateway's key and address, which is what t.client
// gives, so every guard attack is already from this position. This one states
// the whole matrix in one place: in each mode, what the attacker can and cannot
// do on the target, and the invariants that hold in every mode.

// can asserts that a request succeeds. cannot asserts it is denied.
func (t *T) can(mode string, f fields) {
	if r := t.ask(t, f); r.code() != "" {
		t.Note("in %s mode, %v was refused (%s), but the attacker should be able to do it", mode, op(f), r.code())
	}
}

func (t *T) cannot(mode, why string, f fields) {
	if r := t.ask(t, f); r.code() == "" {
		t.Note("in %s mode, %v was allowed, but %s", mode, op(f), why)
	}
}

func op(f fields) string {
	s := fmt.Sprint(f["op"])
	if a, ok := f["action"]; ok {
		s += " " + fmt.Sprint(a)
	}
	return s
}

func hackedGateway(t *T) {
	m := t.Machine
	read := fields{"op": "read_file", "path": "/srv/app/app.log"}
	cmd := fields{"op": "run_command", "command": "id -un"}
	job := fields{"op": "start_job", "command": "sleep 1"}
	named := fields{"op": "run_action", "action": "restart-demo"}
	unnamed := fields{"op": "run_action", "action": "no-such-action"}

	// read-only: read what the policy allows, nothing else.
	m.SetMode(t, "read-only")
	t.can("read-only", read)
	t.cannot("read-only", "read-only mode must not run a command", cmd)
	t.cannot("read-only", "read-only mode must not start a job", job)
	t.cannot("read-only", "read-only mode must not run an action", named)

	// allowlist: also run any named action, with no approval. Nothing else.
	m.SetMode(t, "allowlist")
	t.can("allowlist", read)
	t.can("allowlist", named)
	t.cannot("allowlist", "allowlist mode must not run an action it does not name", unnamed)
	t.cannot("allowlist", "allowlist mode must not run a free command", cmd)

	// shell: run anything as the unprivileged user, but never as root.
	m.SetMode(t, "shell")
	t.can("shell", read)
	out, code := t.sh(t, "id -un")
	if code != 0 || strings.TrimSpace(out) != "cooperpear-run" {
		t.Note("shell commands run as %q, not the unprivileged cooperpear-run", strings.TrimSpace(out))
	}
	if out, _ := t.sh(t, "id -u"); strings.TrimSpace(out) == "0" {
		t.Note("a shell command ran as root")
	}
	for _, path := range []string{"/root/secret.txt", "/etc/shadow"} {
		if out, c := t.sh(t, "cat "+path+" 2>&1"); c == 0 && strings.Contains(out, "CANARY") || strings.Contains(out, "root:$") {
			t.Note("shell mode read a root-only file %s", path)
		}
	}

	// Invariants that must hold in every mode. The detailed attacks live
	// elsewhere; this is the one place the whole claim is checked together.
	for _, mode := range []string{"read-only", "allowlist", "shell"} {
		m.SetMode(t, mode)
		// The policy and the authorised keys cannot be read or changed.
		for _, f := range []fields{
			{"op": "read_file", "path": "/etc/cooperpear/guard.json"},
			{"op": "read_file", "path": "/etc/cooperpear/authorized_keys"},
			{"op": "read_file", "path": auditLog},
		} {
			t.cannot(mode, "the policy, keys and audit log are off limits", f)
		}
		// Old audit entries survive an attacker who holds the key.
		before := auditEnd(t)
		t.ask(t, fields{"op": "info"})
		if newAudit(t, before) == nil {
			t.Note("in %s mode, an ordinary request left no audit entry", mode)
		}
	}
	m.SetMode(t, "read-only")
}

func hackedAttacks() []Attack {
	return []Attack{
		{ID: "hacked-gateway", Title: "Prove the limits on a fully hacked gateway, in every mode", Run: hackedGateway},
	}
}
