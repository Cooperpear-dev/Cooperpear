// SPDX-License-Identifier: AGPL-3.0-only

// Package lf gives embedded text Unix line endings. Git on Windows can check
// files out with CRLF, and a program built there would carry them to Linux.
package lf

import "strings"

// Text turns every CRLF into LF.
func Text(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }

// Fix does the same in place.
func Fix(texts ...*string) {
	for _, t := range texts {
		*t = Text(*t)
	}
}
