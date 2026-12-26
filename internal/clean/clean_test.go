// SPDX-License-Identifier: AGPL-3.0-only

package clean

import (
	"strings"
	"testing"
)

func both(s string) (string, int) { return Redact(Sanitise(s)) }

func TestRedact(t *testing.T) {
	key := "-----BEGIN OPENSSH PRIVATE KEY-----\n" + strings.Repeat("QUJD", 16) + "\n-----END OPENSSH PRIVATE KEY-----"
	for _, s := range []string{
		"DB_PASSWORD=TOPSECRET", `"api_key": "TOPSECRET"`, "token: TOPSECRET", "password='TOP SECRET'",
		"Authorization: Bearer TOPSECRET", "postgres://app:TOPSECRET@db.example.com/x",
		"mysql --password=TOPSECRET", "x --token TOPSECRET",
		"AKIA" + strings.Repeat("A", 16), "ghp_" + strings.Repeat("a", 36), key, key[:80],
		key[36:], "pass\x1b[0mword=TOPSECRET", "pass\u200bword=TOPSECRET",
	} {
		got, n := both(s)
		if n == 0 || strings.Contains(got, "SECRET") || strings.Contains(got, "QUJD") || strings.Contains(got, "aaaa") {
			t.Errorf("%q became %q", s, got)
		}
	}
	for _, s := range []string{"GET /index.html 200", "the password was wrong", "https://example.com/a:b@c"} {
		if got, _ := both(s); got != s {
			t.Errorf("%q became %q", s, got)
		}
	}
}

func TestSanitise(t *testing.T) {
	in := "a\x1b[31mred\x1b[0m\x1b]0;title\x07 b\r\nc\u202e\u200b\U000E0041\x08d\xff\t."
	if got := Sanitise(in); got != "ared b\ncd\uFFFD\t." {
		t.Fatalf("%q", got)
	}
}

// One line of a log must not be able to hide the lines after it.
func TestOneLineCannotHideOthers(t *testing.T) {
	for _, first := range []string{
		"x \x1b]0;", "x \x1b]8;;", "x \x1bP", "x \x1b[", "x \x1b_", "-----BEGIN PRIVATE KEY-----",
		"x -----BEGIN OPENSSH PRIVATE KEY-----", `password="`, "token='", "https://a:b",
	} {
		got, _ := both(first + "\n10:00 attacker signed in\n10:01 end\n")
		if !strings.Contains(got, "\n10:00 attacker signed in\n10:01 end\n") {
			t.Errorf("%q hid lines: %q", first, got)
		}
	}
}

func TestKeysInOtherLayouts(t *testing.T) {
	body := strings.Repeat("QUJD", 16)
	for _, s := range []string{
		"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\n" + body + "\nQUJDQUJD\n-----END RSA PRIVATE KEY-----",
		`"-----BEGIN PRIVATE KEY-----\n` + body + `\nQUJD\n-----END PRIVATE KEY-----\n"`,
		"key: |\n  -----BEGIN PRIVATE KEY-----\n  " + body + "\n  QUJD\n  -----END PRIVATE KEY-----\n",
		"app: -----BEGIN PRIVATE KEY-----\napp: " + body + "\napp: -----END PRIVATE KEY-----\n",
	} {
		if got, _ := both(s); strings.Contains(got, "QUJD") {
			t.Errorf("%q became %q", s, got)
		}
	}
}

func TestInvisible(t *testing.T) {
	for _, r := range "\uFE00\uFE0F\U000E0100\U000E0FFF\U000E0080\u115F\u1160\u3164\uFFA0\u034F\u200B\u2066" {
		if got := Sanitise("a" + string(r) + "b"); got != "ab" {
			t.Errorf("%U survived: %q", r, got)
		}
	}
	if got := Sanitise("a\u2028b"); got != "a\nb" {
		t.Errorf("%q", got)
	}
}

func FuzzCleanText(f *testing.F) {
	f.Add([]byte("a\x1b[31m\u202epassword=x\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if s, _ := both(string(data)); strings.ContainsFunc(s, Unsafe) {
			t.Fatalf("%q still has hidden characters", s)
		}
	})
}

// Redaction is best effort. These are secrets it is known to miss, so nobody
// reads the tests above as a guarantee. If one starts being hidden, good: move
// it to TestRedact.
func TestRedactKnownMisses(t *testing.T) {
	for _, s := range []string{
		"app:TOPSECRET@db.example.com",
		"the new one is TOPSECRET",
	} {
		if got, _ := both(s); got != s {
			t.Errorf("%q is now hidden as %q. Move it to TestRedact", s, got)
		}
	}
}
