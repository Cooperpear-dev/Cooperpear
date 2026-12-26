// SPDX-License-Identifier: AGPL-3.0-only
package lock

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	f := File(path)
	if !f.Locked() {
		t.Error("a missing file must mean locked")
	}
	if err := f.Unlock(); err != nil || f.Locked() {
		t.Fatalf("still locked after unlock: %v", err)
	}
	if err := f.Lock(); err != nil || !f.Locked() {
		t.Fatalf("still open after lock: %v", err)
	}
	for _, text := range []string{"", "locked", "UNLOCKED", "unlocked?", "not unlocked"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if !f.Locked() {
			t.Errorf("open with %q", text)
		}
	}
	if !File(t.TempDir()).Locked() {
		t.Error("a directory must mean locked")
	}
}
