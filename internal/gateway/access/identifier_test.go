// SPDX-License-Identifier: AGPL-3.0-only

package access

import "testing"

func TestRequire(t *testing.T) {
	refused := func(i Identifier) (got bool) {
		defer func() { got = recover() != nil }()
		Require(i)
		return
	}
	var none *Checker
	if !refused(nil) || !refused(none) {
		t.Error("a missing checker was accepted")
	}
	if refused(&Checker{}) {
		t.Error("a checker was refused")
	}
}
