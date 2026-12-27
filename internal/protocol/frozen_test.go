// SPDX-License-Identifier: AGPL-3.0-only

package protocol

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Gateways and guards of different ages talk to each other, and each refuses a
// field it does not know. So version 1 can never change. If this test fails, do
// not edit the list: add a protocol version. docs/UPDATES.md says how.
func TestVersion1IsFrozen(t *testing.T) {
	want, err := os.ReadFile("testdata/version-1.txt")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	var walk func(prefix string, ty reflect.Type)
	walk = func(prefix string, ty reflect.Type) {
		for ty.Kind() == reflect.Pointer || ty.Kind() == reflect.Slice {
			if ty.Kind() == reflect.Slice {
				prefix += "[]"
			}
			ty = ty.Elem()
		}
		if ty.Kind() != reflect.Struct {
			got = append(got, prefix+" "+ty.Kind().String())
			return
		}
		for f := range ty.Fields() {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			walk(prefix+"."+name, f.Type)
		}
	}
	walk("request", reflect.TypeFor[Request]())
	walk("reply", reflect.TypeFor[Reply]())
	for _, op := range []Op{OpInfo, OpStatus, OpReadLogs, OpReadFile, OpRunAction, OpRunCommand, OpStartJob, OpJobStatus, OpJobOutput} {
		got = append(got, "op "+string(op))
	}
	for _, c := range []Code{CodeBadRequest, CodeDenied, CodeLocked, CodeRateLimited, CodeNotFound, CodeBusy, CodeInternal} {
		got = append(got, "code "+string(c))
	}
	// What version 2 added. A guard never uses these when it answers version 1.
	for _, added := range []string{"request.approved bool", "reply.info.actions[].always_ask bool"} {
		i := slices.Index(got, added)
		if i < 0 {
			t.Fatalf("gone or changed: %s", added)
		}
		got = slices.Delete(got, i, i+1)
	}
	frozen := strings.Split(strings.TrimSpace(string(want)), "\n")
	for _, g := range got {
		if !slices.Contains(frozen, g) {
			t.Errorf("new or changed: %s", g)
		}
	}
	for _, f := range frozen {
		if !slices.Contains(got, f) {
			t.Errorf("gone or changed: %s", f)
		}
	}
	if t.Failed() {
		t.Logf("what the code has now:\n%s", strings.Join(got, "\n"))
	}
}
