// SPDX-License-Identifier: AGPL-3.0-only

package mcpserver

import (
	"crypto/rand"
	"errors"

	"cooperpear/internal/gateway/sshx"
)

func newID() string { return rand.Text() }

// publicText is what Claude sees for an error made by the gateway.
func publicText(err error) string {
	var r *refusal
	if errors.As(err, &r) {
		return r.Error()
	}
	var s *sshx.Error
	if errors.As(err, &s) {
		if s.MayHaveRun {
			return s.Error() + ". The request may have run. Check before you try again"
		}
		return s.Error()
	}
	return "gateway_error: something went wrong on the gateway"
}
