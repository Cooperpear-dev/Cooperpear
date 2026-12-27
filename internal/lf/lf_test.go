// SPDX-License-Identifier: AGPL-3.0-only

package lf_test

import (
	"strings"
	"testing"

	"cooperpear"
	gateway "cooperpear/deploy/gateway"
	guard "cooperpear/deploy/guard"
	"cooperpear/internal/lf"
)

func TestFix(t *testing.T) {
	a, b := "one\r\ntwo\n", "\r\n"
	lf.Fix(&a, &b)
	if a != "one\ntwo\n" || b != "\n" {
		t.Errorf("%q %q", a, b)
	}
}

// This can only fail in a checkout with CRLF endings.
func TestEmbedded(t *testing.T) {
	for name, text := range map[string]string{
		"install.sh": cooperpear.InstallScript, "gateway service": gateway.Service, "logrotate": gateway.Logrotate,
		"audit socket": guard.AuditSocket, "audit service": guard.AuditService, "sshd": guard.SSHD, "user slice": guard.UserSlice,
		"update service": guard.UpdateService, "update timer": guard.UpdateTimer,
	} {
		if text == "" || strings.Contains(text, "\r") {
			t.Errorf("%s is empty or has CRLF endings", name)
		}
	}
}
