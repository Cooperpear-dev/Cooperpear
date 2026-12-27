// SPDX-License-Identifier: AGPL-3.0-only

package siteguard

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
)

var list = purpose + "\nversion v0.2.0\nsafe v0.1.0\nday 2026-12-27\namd64 " + a + "\narm64 " + b + "\n"

var (
	a = strings.Repeat("a1", 32)
	b = strings.Repeat("b2", 32)
)

func key(n byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed([]byte(strings.Repeat(string(rune('a'+n)), 32)))
}

func public(n byte) string {
	return base64.StdEncoding.EncodeToString(key(n).Public().(ed25519.PublicKey))
}

func TestOpen(t *testing.T) {
	keys, err := Keys(public(1) + "\n" + public(2) + "\n")
	if err != nil {
		t.Fatal(err)
	}
	// The spare key works too.
	for _, n := range []byte{1, 2} {
		l, err := Open(Seal(list, ed25519.Sign(key(n), []byte(list))), keys)
		if err != nil || l.Version.String() != "v0.2.0" || l.Safe.String() != "v0.1.0" || l.Sum("amd64") != a || l.Sum("arm64") != b || l.Sum("riscv64") != "" {
			t.Fatal(l, err)
		}
	}
	good := string(Seal(list, ed25519.Sign(key(1), []byte(list))))
	for name, data := range map[string]string{
		"another key":     string(Seal(list, ed25519.Sign(key(3), []byte(list)))),
		"a changed sum":   strings.Replace(good, "a1a1", "a1a2", 1),
		"a newer version": strings.Replace(good, "v0.2.0", "v0.3.0", 1),
		"more at the end": good + "amd64 x\n",
		"no signature":    list,
		"empty":           "",
		"a second line":   "signature AAAA\n" + good,
		"too large":       good + strings.Repeat("\n", MaxSize),
	} {
		if l, err := Open([]byte(data), keys); err == nil {
			t.Errorf("%s was accepted: %v", name, l)
		}
	}
}

// Signed, but not what Text writes.
func TestParseIsStrict(t *testing.T) {
	keys, _ := Keys(public(1))
	for name, text := range map[string]string{
		"another purpose": strings.Replace(list, "list 1", "list 2", 1),
		"another order":   strings.Replace(strings.Replace(strings.Replace(list, "amd64", "x", 1), "arm64", "amd64", 1), "x", "arm64", 1),
		"older than safe": strings.Replace(list, "safe v0.1.0", "safe v0.3.0", 1),
		"a short sum":     strings.Replace(list, "a1a1", "a1", 1),
		"capitals":        strings.Replace(list, "a1a1", "A1A1", 1),
		"a bad day":       strings.Replace(list, "12-27", "13-27", 1),
		"an odd version":  strings.Replace(list, "v0.2.0", "v0.2.0;id", 1),
		"a missing line":  strings.Replace(list, "day 2026-12-27\n", "", 1),
		"spaces":          strings.Replace(list, "day ", "day  ", 1),
	} {
		if l, err := Open(Seal(text, ed25519.Sign(key(1), []byte(text))), keys); err == nil {
			t.Errorf("%s was accepted: %v", name, l)
		}
	}
}

func TestKeys(t *testing.T) {
	for _, text := range []string{"", " \n", ",", "AAAA", public(1) + "\nhello"} {
		if keys, err := Keys(text); err == nil {
			t.Errorf("%q was accepted: %v", text, keys)
		}
	}
}

func FuzzOpen(f *testing.F) {
	keys, _ := Keys(public(1))
	f.Add(Seal(list, ed25519.Sign(key(1), []byte(list))), list)
	f.Fuzz(func(t *testing.T, data []byte, text string) {
		if l, err := Open(data, keys); err == nil && l.Text() != list {
			t.Fatal("a forged list was accepted")
		}
		if l, err := Parse(text); err == nil && l.Text() != text {
			t.Fatal("two texts for one list")
		}
	})
}
