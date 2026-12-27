// SPDX-License-Identifier: AGPL-3.0-only

package guard

import "testing"

func TestIsDisk(t *testing.T) {
	for _, c := range []struct {
		device, mount, kind string
		want                bool
	}{
		{"/dev/vda1", "/", "ext4", true},
		{"overlay", "/", "overlay", true},
		{"/dev/vda16", "/boot", "ext4", true},
		{"/dev/loop9", "/srv/image", "ext4", true},
		{"/dev/loop0", "/snap/core22/1380", "squashfs", false},
		{"/dev/sr0", "/media/cd", "iso9660", false},
		{"tmpfs", "/run", "tmpfs", false},
	} {
		if got := isDisk(c.device, c.mount, c.kind); got != c.want {
			t.Errorf("%s on %s as %s: %v", c.device, c.mount, c.kind, got)
		}
	}
}
