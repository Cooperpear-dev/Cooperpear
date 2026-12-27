// SPDX-License-Identifier: AGPL-3.0-only

package mcpserver

import (
	"errors"
	"testing"
	"time"
)

func TestUsedLeavesOutCallsThatAreMadeAgain(t *testing.T) {
	var heard []bool
	g := &Gateway{Used: func(_ string, worked bool, _ time.Duration) { heard = append(heard, worked) }}
	for _, err := range []error{nil, &refusal{"needs_approval", ""}, errRate, errBusy, errLevel, errors.New("x")} {
		g.used("read_logs", err, time.Second)
	}
	if len(heard) != 3 || !heard[0] || heard[1] || heard[2] {
		t.Error(heard)
	}
}
