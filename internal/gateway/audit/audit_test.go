// SPDX-License-Identifier: AGPL-3.0-only
package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestInjectedTextStaysOnOneLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	var copy bytes.Buffer
	l, err := Open(path, &copy)
	if err != nil {
		t.Fatal(err)
	}
	evil := "x\n{\"event\":\"finished\"}\r\x1b[2J\u009b1m\u202e\u2028\x7f\U0001F350\xff"
	if err := l.Write(Entry{Event: Started, Request: map[string]string{"command": evil}}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if n := bytes.Count(data, []byte("\n")); n != 1 {
		t.Fatalf("%d lines", n)
	}
	for _, c := range bytes.TrimSuffix(data, []byte("\n")) {
		if c < ' ' || c > '~' {
			t.Fatalf("raw byte %#x in log", c)
		}
	}
	var got struct{ Request map[string]string }
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if want := strings.ToValidUTF8(evil, "\ufffd"); got.Request["command"] != want {
		t.Errorf("got %q", got.Request["command"])
	}
	if !bytes.Equal(copy.Bytes(), data) {
		t.Error("the second copy differs")
	}
}

func TestAppendsAndSurvivesRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if err := l.Write(Entry{Event: Started}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := l.Write(Entry{Event: Finished}); err != nil {
		t.Fatal(err)
	}
	old, _ := os.ReadFile(path + ".1")
	cur, _ := os.ReadFile(path)
	if bytes.Count(old, []byte("\n")) != 20 || bytes.Count(cur, []byte("\n")) != 1 {
		t.Errorf("wrong line counts: %d and %d", bytes.Count(old, []byte("\n")), bytes.Count(cur, []byte("\n")))
	}
}

func TestReportsFailure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "gone")
	if _, err := Open(filepath.Join(dir, "a"), nil); err == nil {
		t.Error("opened a log in a missing folder")
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := Open(filepath.Join(dir, "a"), nil)
	if err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(dir)
	if err := l.Write(Entry{Event: Started}); err == nil {
		t.Error("a lost log must be an error")
	}
}

func TestFloodOfRefusalsIsCounted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for range 500 {
		if err := l.Refusal(Entry{Event: SignIn}); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := os.ReadFile(path)
	if n := bytes.Count(data, []byte("\n")); n < refusalsPerMinute || n > refusalsPerMinute+5 {
		t.Errorf("%d lines", n)
	}
	l.refusals.SetBurst(1000)
	l.refusals.SetLimit(1e6)
	for l.skipped.Load() > 0 {
		if err := l.Refusal(Entry{Event: SignIn}); err != nil {
			t.Fatal(err)
		}
	}
	data, _ = os.ReadFile(path)
	if !bytes.Contains(data, []byte(`"skipped":`)) {
		t.Error("the skipped count is missing")
	}
}
