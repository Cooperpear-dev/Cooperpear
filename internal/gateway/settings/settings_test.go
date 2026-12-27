// SPDX-License-Identifier: AGPL-3.0-only

package settings

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"cooperpear/internal/protocol"
)

func TestChoices(t *testing.T) {
	f := &File{Path: filepath.Join(t.TempDir(), "settings.json")}
	known := []string{"web-1", "web-2"}
	if c, err := f.For("web-1", "k"); err != nil || !reflect.DeepEqual(c, Default("web-1", "k")) || !c.Ask {
		t.Fatalf("%+v %v", c, err)
	}
	want := Choice{Server: "web-1", HostKey: "k", Level: Allowlist, Quiet: []string{"health"}}
	if err := f.Save(want, known); err != nil {
		t.Fatal(err)
	}
	if c, err := f.For("web-1", "k"); err != nil || !reflect.DeepEqual(c, want) {
		t.Fatalf("%+v %v", c, err)
	}
	// The same name with another key keeps the limit but asks again.
	if c, err := f.For("web-1", "other"); err != nil || c.Level != Allowlist || !c.Ask || c.Quiet != nil {
		t.Fatalf("%+v %v", c, err)
	}
	// A server that has gone is forgotten.
	if err := f.Save(Choice{Server: "web-2", HostKey: "k", Level: Off}, []string{"web-2"}); err != nil {
		t.Fatal(err)
	}
	if c, _ := f.For("web-1", "k"); !reflect.DeepEqual(c, Default("web-1", "k")) {
		t.Fatalf("%+v", c)
	}
	for _, bad := range []Choice{{Server: "web-1", Level: "root"}, {Server: "web-9", Level: Off}, {Server: "web-1", Level: Off, Quiet: []string{"a b"}}} {
		if f.Save(bad, known) == nil {
			t.Errorf("saved %+v", bad)
		}
	}
}

func TestDamagedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	f := &File{Path: path}
	for _, s := range []string{
		"", "{", `{"servers":[{"server":"a","level":"root"}]}`, `{"servers":[{"server":"a","level":"off"},{"server":"a","level":"shell"}]}`,
		`{"servers":[],"extra":1}`,
	} {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := f.For("a", "k"); err == nil {
			t.Errorf("accepted %q", s)
		}
		if f.Save(Choice{Server: "a", Level: Off}, []string{"a"}) == nil {
			t.Errorf("wrote over %q", s)
		}
	}
}

func TestLevels(t *testing.T) {
	for i, a := range Levels {
		for j, b := range Levels {
			if a.Covers(b) != (i >= j) || Lower(a, b) != Levels[min(i, j)] {
				t.Errorf("%s %s", a, b)
			}
		}
		if a.Covers("root") || Level("root").Covers(a) {
			t.Error("an unknown level covers something")
		}
	}
	for want, list := range map[Level][]protocol.Request{
		ReadOnly:  {{Op: protocol.OpStatus}, {Op: protocol.OpReadFile}, {Op: protocol.OpJobOutput}},
		Allowlist: {{Op: protocol.OpRunAction, Action: "a"}, {Op: protocol.OpStartJob, Action: "a"}},
		Shell:     {{Op: protocol.OpRunCommand, Command: "id"}, {Op: protocol.OpStartJob, Command: "id"}, {Op: protocol.OpStartJob, Action: "a", Command: "id"}, {Op: "new"}},
	} {
		for _, r := range list {
			if got := Needs(r); got != want {
				t.Errorf("%+v needs %s", r, got)
			}
		}
	}
}
