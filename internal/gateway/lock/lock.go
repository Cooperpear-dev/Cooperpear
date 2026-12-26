// SPDX-License-Identifier: AGPL-3.0-only

// Package lock is the switch that blocks all access at once.
//
// The gateway is open only while the lock file says "unlocked". A missing,
// damaged or unreadable file means locked.
package lock

import (
	"bytes"
	"io"
	"os"

	"cooperpear/internal/gateway/fsutil"
)

const open = "unlocked"

// File is the lock file. The service can read it. Only root can change it.
type File string

// Locked reports whether access is blocked.
func (f File) Locked() bool {
	h, err := os.Open(string(f))
	if err != nil {
		return true
	}
	defer h.Close()
	data, err := io.ReadAll(io.LimitReader(h, 64))
	return err != nil || string(bytes.TrimSpace(data)) != open
}

// Lock blocks all access. Calls that are running are cut off within a second.
func (f File) Lock() error { return fsutil.WriteFile(string(f), []byte("locked\n"), 0o644) }

// Unlock allows access again.
func (f File) Unlock() error { return fsutil.WriteFile(string(f), []byte(open+"\n"), 0o644) }
