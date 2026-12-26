// SPDX-License-Identifier: AGPL-3.0-only

// Package clean makes untrusted text safer to show. The guard and the gateway
// both use it, because a hacked guard could skip it.
package clean

import (
	"regexp"
	"strings"
	"unicode"
)

// An unfinished escape code is left as text. Dropping it would let one line of
// a log hide the lines after it.
var escapeRE = regexp.MustCompile("\x1b(?:\\[[0-?]{0,32}[ -/]{0,4}[@-~]|\\][^\x07\x1b\n]*(?:\x07|\x1b\\\\)|[@-Z\\\\-_])")

// Unsafe matches characters that can hide text or drive a terminal.
func Unsafe(r rune) bool {
	if r == '\n' || r == '\t' {
		return false
	}
	// Cc is control characters. Cf covers zero-width, right-to-left and
	// invisible tag characters, which can hide instructions from a reader.
	// The last two cover fillers and variation selectors, which show nothing.
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co,
		unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// Sanitise removes escape codes and invisible characters. It runs before
// Redact, so an escape code cannot split a secret in two.
func Sanitise(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = escapeRE.ReplaceAllString(s, "")
	s = newlines.Replace(s)
	return strings.Map(func(r rune) rune {
		if Unsafe(r) {
			return -1
		}
		return r
	}, s)
}

var newlines = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\u2028", "\n", "\u2029", "\n")

const hidden = "[REDACTED]"

type rule struct {
	re   *regexp.Regexp
	with string
}

// Best effort only. A secret in a form not listed here will get through.
var rules = []rule{
	// A key's body has to look like one. Otherwise a fake first line in a log
	// would hide everything after it.
	{regexp.MustCompile(`(?m)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:\\n|\\r|[A-Za-z0-9+/=])*` +
		`(?:\n[ \t]*(?:[A-Za-z0-9+/=]{0,80}|(?:Proc-Type|DEK-Info|Version|Comment):[^\n]{0,200})[ \t]*$)*` +
		`(?:\n?[ \t]*-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)?`), hidden},
	// The end of a key whose start was on an earlier page.
	{regexp.MustCompile(`(?m)(?:^[A-Za-z0-9+/=]{16,}\n)+-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`), hidden},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*`), hidden},
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`), hidden},
	{regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{16,})`), hidden},
	{regexp.MustCompile(`\b(?:sk|rk|pk|whsec)[-_][A-Za-z0-9_-]{16,}`), hidden},
	{regexp.MustCompile(`\b(?:xox[abeoprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{30,}|npm_[A-Za-z0-9]{30,}|dop_v1_[a-f0-9]{40,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})`), hidden},
	{regexp.MustCompile(`(?i)\b((?:proxy-)?authorization["']?\s*[:=]\s*["']?(?:bearer|basic|token)\s+)[^\s"']+`), "${1}" + hidden},
	{regexp.MustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{16,}`), "${1}" + hidden},
	{regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]{0,30}://[^\s:/@"']{0,256}:)[^\s@"']+@`), "${1}" + hidden + "@"},
	{regexp.MustCompile(`(?i)((?:[a-z0-9]+[_.-]){0,6}(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|secret[_-]?key|client[_-]?secret|credentials?)["']?\s*(?:=>|[:=])\s*)("[^"\n]*"|'[^'\n]*'|[^\s"',;&]+)`), "${1}" + hidden},
	{regexp.MustCompile(`(?i)(\s--?(?:password|passwd|token|secret|api-key)[ =])[^\s]+`), "${1}" + hidden},
}

var keyLineRE = regexp.MustCompile(`[A-Za-z0-9+/]{60,}={0,2}`)

// Redact hides values that look like secrets and counts them. It is best effort
// and never a guarantee.
func Redact(s string) (string, int) {
	before := strings.Count(s, hidden)
	hasKey := strings.Contains(s, "PRIVATE KEY")
	for _, r := range rules {
		s = r.re.ReplaceAllString(s, r.with)
	}
	if hasKey {
		// Logs can put a prefix on each line, so the key rules miss it.
		s = keyLineRE.ReplaceAllString(s, hidden)
	}
	return s, max(0, strings.Count(s, hidden)-before)
}
