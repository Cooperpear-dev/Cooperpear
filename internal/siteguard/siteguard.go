// SPDX-License-Identifier: AGPL-3.0-only

// Package siteguard reads the signed list that says which guard our own site
// serves. The key that signs it is not at Cloudflare, so whoever takes over the
// site can't make a guard that an installed one accepts. docs/RELEASES.md says
// how that differs from a release on GitHub.
package siteguard

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"cooperpear/internal/version"
)

// Name is the list's file, in the folder that the guards are in.
const Name = "latest"

// MaxSize is far more than a list needs.
const MaxSize = 4 << 10

// purpose is the first signed line, so that a signature made for anything else
// is no use here, and the other way round.
const purpose = "CooperPear guard for the hosted version, list 1"

// List names one version of the guard.
type List struct {
	Version version.Version
	// Safe is the oldest version with no known serious security hole.
	Safe version.Version
	// Day is when it was made.
	Day time.Time
	// AMD64 and ARM64 are the SHA-256 of each program, in hex.
	AMD64, ARM64 string
}

// Text is what the key signs.
func (l *List) Text() string {
	return fmt.Sprintf("%s\nversion %s\nsafe %s\nday %s\namd64 %s\narm64 %s\n",
		purpose, l.Version, l.Safe, l.Day.Format(time.DateOnly), l.AMD64, l.ARM64)
}

// Sum is the checksum for a kind of processor, in Go's name for it, or "".
func (l *List) Sum(arch string) string {
	return map[string]string{"amd64": l.AMD64, "arm64": l.ARM64}[arch]
}

// Parse reads the text of a list. It takes only what Text writes.
func Parse(text string) (*List, error) {
	bad := errors.New("the list of guards is not one this program understands")
	lines := strings.Split(text, "\n")
	if len(lines) != 7 {
		return nil, bad
	}
	value := func(i int) string { _, v, _ := strings.Cut(lines[i], " "); return v }
	v, ok := version.Parse(value(1))
	safe, ok2 := version.Parse(value(2))
	day, err := time.Parse(time.DateOnly, value(3))
	l := &List{Version: v, Safe: safe, Day: day, AMD64: value(4), ARM64: value(5)}
	if !ok || !ok2 || err != nil || v.Before(safe) || !isSum(l.AMD64) || !isSum(l.ARM64) || l.Text() != text {
		return nil, bad
	}
	return l, nil
}

func isSum(s string) bool {
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == 32 && strings.ToLower(s) == s
}

// Keys reads the public keys that may sign a list: base64, with a comma
// or a new line between them.
func Keys(text string) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for line := range strings.FieldsFuncSeq(text, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
		raw, err := base64.StdEncoding.Strict().DecodeString(line)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("a key for signing guards is not valid")
		}
		keys = append(keys, raw)
	}
	if len(keys) == 0 {
		return nil, errors.New("this program has no key to check a guard with")
	}
	return keys, nil
}

// Seal puts the signature in front of the text.
func Seal(text string, signature []byte) []byte {
	return []byte("signature " + base64.StdEncoding.EncodeToString(signature) + "\n" + text)
}

// Open checks the signature against each key, and only then reads the list.
func Open(data []byte, keys []ed25519.PublicKey) (*List, error) {
	bad := errors.New("the signature on the list of guards is not ours")
	first, text, ok := strings.Cut(string(data), "\n")
	encoded, ok2 := strings.CutPrefix(first, "signature ")
	signature, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if len(data) > MaxSize || !ok || !ok2 || err != nil {
		return nil, bad
	}
	for _, key := range keys {
		if ed25519.Verify(key, []byte(text), signature) {
			return Parse(text)
		}
	}
	return nil, bad
}
