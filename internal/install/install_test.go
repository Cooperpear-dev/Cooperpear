// SPDX-License-Identifier: AGPL-3.0-only

package install

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestPlanAsksFirst(t *testing.T) {
	for answer, want := range map[string]bool{"yes\n": true, "YES\n": true, "y\n": false, "\n": false, "": false, "no\n": false} {
		ran := false
		var p Plan
		p.Add("Do it", func() error { ran = true; return nil })
		var out strings.Builder
		err := p.Run(strings.NewReader(answer), &out, false)
		if ran != want || (err == nil) != want || (!want && !errors.Is(err, ErrDeclined)) {
			t.Errorf("%q: ran %v, %v", answer, ran, err)
		}
		if !strings.Contains(out.String(), "1. Do it") {
			t.Error("the change was not shown")
		}
	}
}

func TestShortPlan(t *testing.T) {
	for _, c := range []struct {
		answer           string
		yes, ran, detail bool
	}{
		{"yes\n", false, true, false},
		{"show\nyes\n", false, true, true},
		{"show\nno\n", false, false, true},
		{"show\nshow\n", false, false, true},
		{"show\n", false, false, true},
		{"", false, false, false},
		// Nobody can ask, so it shows everything.
		{"", true, true, true},
	} {
		ran := false
		p := Plan{Short: true, Changes: []Change{{Text: "Write it", Detail: "the contents\n", Do: func() error { ran = true; return nil }}}}
		var out strings.Builder
		err := p.Run(strings.NewReader(c.answer), &out, c.yes)
		if ran != c.ran || (err == nil) != c.ran || strings.Contains(out.String(), "| the contents") != c.detail || !strings.Contains(out.String(), "1. Write it") {
			t.Errorf("%+v: ran %v, %v\n%s", c, ran, err, out.String())
		}
	}
}

func TestPlanStopsAtAFailure(t *testing.T) {
	var p Plan
	p.Add("Break", func() error { return errors.New("broken") })
	p.Add("Carry on", func() error { t.Error("it carried on"); return nil })
	if err := p.Run(nil, &strings.Builder{}, true); err == nil || !strings.Contains(err.Error(), "step 1 of 2") {
		t.Fatal(err)
	}
}

func TestDenyLineAndBack(t *testing.T) {
	path := t.TempDir() + "/cron.deny"
	for _, before := range []string{"", "bob\n", "# note\nbob"} {
		_ = os.Remove(path)
		if before != "" {
			if err := os.WriteFile(path, []byte(before), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		var add, again, drop Plan
		add.DenyLine(path, "a", "b")
		if err := add.Run(nil, &strings.Builder{}, true); err != nil {
			t.Fatal(err)
		}
		if again.DenyLine(path, "a", "b"); len(again.Changes) != 0 {
			t.Error("added twice")
		}
		drop.DropLine(path, "a", "b")
		if err := drop.Run(nil, &strings.Builder{}, true); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(path)
		if strings.TrimSuffix(string(data), "\n") != strings.TrimSuffix(before, "\n") {
			t.Errorf("%q became %q", before, data)
		}
	}
}
