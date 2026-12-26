// SPDX-License-Identifier: AGPL-3.0-only

// Package guard is the part of CooperPear that runs on each target server. It
// reads one request, checks it against a policy only root can change, and
// carries it out.
package guard

import (
	"errors"
	"io/fs"
	"os"
	"time"
)

// Paths says where everything lives. The values are fixed in the binary. No
// flag, variable or request can change them.
type Paths struct {
	Policy      string
	Lock        string
	State       string
	AuditSocket string
	AuditLog    string
	// Self is the installed guard, as the sudo rule names it.
	Self       string
	Sudo       string
	Journalctl string
	Systemctl  string
	Shell      string
	LoginUser  string
	RunUser    string
	// TrustedUID owns the policy. TrustTop is where the ownership walk stops.
	TrustedUID int
	TrustTop   string
}

// DefaultPaths is the installed layout.
func DefaultPaths() Paths {
	return Paths{
		Policy:      "/etc/cooperpear/guard.json",
		Lock:        "/etc/cooperpear/LOCKED",
		State:       "/var/lib/cooperpear",
		AuditSocket: "/run/cooperpear/audit.sock",
		AuditLog:    "/var/log/cooperpear/audit.log",
		Self:        "/usr/local/bin/cooperpear-guard",
		Sudo:        "/usr/bin/sudo",
		Journalctl:  "/usr/bin/journalctl",
		Systemctl:   "/usr/bin/systemctl",
		Shell:       "/bin/sh",
		LoginUser:   "cooperpear",
		RunUser:     "cooperpear-run",
		TrustedUID:  0,
		TrustTop:    "/",
	}
}

// locked reports whether access is blocked. Any doubt counts as locked.
func (p Paths) locked() bool {
	_, err := os.Lstat(p.Lock)
	return !errors.Is(err, fs.ErrNotExist)
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }
