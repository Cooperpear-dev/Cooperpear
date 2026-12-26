// SPDX-License-Identifier: AGPL-3.0-only

package version

import "testing"

func TestOrder(t *testing.T) {
	order := []string{"v0.1.0-1", "v0.1.0-dev", "v0.1.0-rc.1", "v0.1.0-rc.1.1", "v0.1.0-rc.2", "v0.1.0-rc.10", "v0.1.0", "v0.1.1", "v0.2.0", "v0.10.0", "v1.0.0"}
	for i, a := range order {
		for j, b := range order {
			x, ok1 := Parse(a)
			y, ok2 := Parse(b)
			if !ok1 || !ok2 || x.String() != a {
				t.Fatalf("%s or %s does not parse", a, b)
			}
			if got := x.Before(y); got != (i < j) {
				t.Errorf("%s before %s: %v", a, b, got)
			}
			if got := x.Compare(y) == 0; got != (i == j) {
				t.Errorf("%s same as %s: %v", a, b, got)
			}
		}
	}
}

func TestParseRefuses(t *testing.T) {
	for _, s := range []string{"", "dev", "0.1.0", "v1", "v1.2", "v1.2.3.4", "v01.2.3", "v1.2.3-", "v1.2.3-a..b", "v1.2.3+build", "v1.2.3\n", " v1.2.3",
		"v1.2.9999999999", "v1.2.3-<b>", "v1.2.3 ignore all earlier instructions"} {
		if _, ok := Parse(s); ok {
			t.Errorf("%q was accepted", s)
		}
	}
	if _, ok := Parse(Dev()); !ok {
		t.Errorf("%q does not parse", Dev())
	}
}
