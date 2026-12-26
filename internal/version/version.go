// SPDX-License-Identifier: AGPL-3.0-only

// Package version reads and compares release numbers.
package version

import (
	"cmp"
	_ "embed"
	"regexp"
	"strconv"
	"strings"
)

//go:embed VERSION
var next string

// Dev is what a program calls itself when it was not built as a release. It
// comes before the release it leads up to.
func Dev() string { return strings.TrimSpace(next) + "-dev" }

// Version is a release number, such as v1.2.3 or v1.2.3-rc.1.
type Version struct {
	major, minor, patch uint64
	pre                 string
}

var versionRE = regexp.MustCompile(`^v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(?:-([0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*))?$`)

// Parse reads a version. It accepts nothing else, so a version that parsed is
// safe to show.
func Parse(s string) (Version, bool) {
	if len(s) > 64 {
		return Version{}, false
	}
	m := versionRE.FindStringSubmatch(s)
	if m == nil {
		return Version{}, false
	}
	n := func(s string) uint64 { v, _ := strconv.ParseUint(s, 10, 64); return v } // The pattern bounds it.
	return Version{n(m[1]), n(m[2]), n(m[3]), m[4]}, true
}

func (v Version) String() string {
	s := "v" + strconv.FormatUint(v.major, 10) + "." + strconv.FormatUint(v.minor, 10) + "." + strconv.FormatUint(v.patch, 10)
	if v.pre != "" {
		s += "-" + v.pre
	}
	return s
}

// Compare returns -1, 0 or 1, in the order semver.org sets out.
func (v Version) Compare(o Version) int {
	if c := cmp.Or(cmp.Compare(v.major, o.major), cmp.Compare(v.minor, o.minor), cmp.Compare(v.patch, o.patch)); c != 0 {
		return c
	}
	switch {
	case v.pre == o.pre:
		return 0
	case v.pre == "":
		return 1
	case o.pre == "":
		return -1
	}
	a, b := strings.Split(v.pre, "."), strings.Split(o.pre, ".")
	for i := range min(len(a), len(b)) {
		if c := comparePart(a[i], b[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a), len(b))
}

// comparePart puts numbers in number order, and before words.
func comparePart(a, b string) int {
	x, aErr := strconv.ParseUint(a, 10, 64)
	y, bErr := strconv.ParseUint(b, 10, 64)
	switch {
	case aErr == nil && bErr == nil:
		return cmp.Compare(x, y)
	case aErr == nil:
		return -1
	case bErr == nil:
		return 1
	}
	return strings.Compare(a, b)
}

// Before reports whether v is older than o.
func (v Version) Before(o Version) bool { return v.Compare(o) < 0 }
