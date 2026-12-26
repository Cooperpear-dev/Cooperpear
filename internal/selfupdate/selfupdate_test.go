// SPDX-License-Identifier: AGPL-3.0-only

package selfupdate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newUpdater uses a stand-in for install.sh that "downloads" a small script.
// test/release/run.sh tests the real one.
func newUpdater(t *testing.T, latest, program string) (*updater, string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	script := `case "$1" in latest) echo ` + latest + ` ;; *) echo "fetch $1 $2" >> ` + log + `
cat > "cooperpear-$1" <<'P'
#!/bin/sh
echo "run $*" >> ` + log + `
` + program + `
P
chmod 0755 "cooperpear-$1" ;; esac`
	return &updater{Options: Options{Part: "guard", Current: "v0.1.0", Yes: true}, dir: filepath.Join(dir, "state"), script: script,
		env: []string{"PATH=/usr/bin:/bin"}, now: time.Now()}, log
}

const good = `case "$1" in version) echo "cooperpear-guard v0.2.0, protocol 1" ;; esac`

func did(log string) string {
	data, _ := os.ReadFile(log)
	return strings.ReplaceAll(strings.TrimSpace(string(data)), "\n", ", ")
}

func TestUpdate(t *testing.T) {
	const all = "fetch guard v0.2.0, run version, run check, run install -yes"
	for _, c := range []struct {
		name, current, latest, program, did, err string
	}{
		{"newer", "v0.1.0", "v0.2.0", good, all, ""},
		{"same", "v0.2.0", "v0.2.0", good, "", ""},
		{"never back", "v0.3.0", "v0.2.0", good, "", ""},
		{"from a build with no version", "dev", "v0.2.0", good, all, ""},
		{"an odd version", "v0.1.0", "'v0.2.0;id'", good, "", "no valid version"},
		{"another version inside", "v0.1.0", "v0.2.0", `echo "cooperpear-guard v0.1.5, protocol 1"`, "fetch guard v0.2.0, run version", "does not say it is v0.2.0"},
		{"settings it can't read", "v0.1.0", "v0.2.0", good + `; [ "$1" != check ] || { echo "bad policy"; exit 1; }`, "fetch guard v0.2.0, run version, run check", "bad policy"},
		{"a failed install", "v0.1.0", "v0.2.0", good + `; [ "$1" != install ] || exit 1`, all, "was not finished"},
	} {
		u, log := newUpdater(t, c.latest, c.program)
		u.Current = c.current
		err := u.run(strings.NewReader(""), &bytes.Buffer{})
		if (err == nil) != (c.err == "") || (err != nil && !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%s: %v", c.name, err)
		}
		if got := did(log); got != c.did {
			t.Errorf("%s: %s", c.name, got)
		}
		if left, _ := filepath.Glob(u.dir + "/new-*"); len(left) > 0 {
			t.Errorf("%s: left %v", c.name, left)
		}
	}
}

func TestUnattendedWaits(t *testing.T) {
	u, log := newUpdater(t, "v0.2.0", good)
	u.Yes, u.Unattended = false, true
	start := u.now
	step := func(after time.Duration, want bool) {
		t.Helper()
		_ = os.Remove(log)
		u.now = start.Add(after)
		if err := u.run(strings.NewReader(""), &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(did(log), "install -yes"); got != want {
			t.Errorf("after %v: %s", after, did(log))
		}
	}
	step(0, false)
	step(Wait-time.Minute, false)
	step(Wait, true)
	// Another release starts the wait again.
	u.script = strings.ReplaceAll(u.script, "v0.2.0", "v0.2.1")
	step(Wait+time.Hour, false)
	step(2*Wait+time.Hour, true)
}

// A person can say no, so the question must reach them.
func TestAsks(t *testing.T) {
	u, log := newUpdater(t, "v0.2.0", good+`; [ "$1" != install ] || { read -r a; echo "answer $a"; }`)
	u.Yes = false
	var out bytes.Buffer
	if err := u.run(strings.NewReader("no\n"), &out); err != nil || !strings.Contains(out.String(), "answer no") || !strings.HasSuffix(did(log), "run install") {
		t.Error(err, out.String(), did(log))
	}
}

func TestRefusesSharedFolder(t *testing.T) {
	u, log := newUpdater(t, "v0.2.0", good)
	if err := os.Mkdir(u.dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(u.dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := u.run(strings.NewReader(""), &bytes.Buffer{}); err == nil || did(log) != "" {
		t.Error(err, did(log))
	}
}
