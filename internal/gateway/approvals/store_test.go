// SPDX-License-Identifier: AGPL-3.0-only

package approvals

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cooperpear/internal/protocol"
)

var base = Request{Email: "user@example.com", Tool: "run_command", Server: "web-1", Address: "192.0.2.10", Port: 22,
	HostKey: "ssh-ed25519 AAAA", Op: protocol.OpRunCommand, Command: "uptime"}

func logged(Item) error { return nil }

func newStore() (*Store, *time.Time) {
	now := time.Unix(1_800_000_000, 0)
	s := NewStore()
	s.now = func() time.Time { return now }
	return s, &now
}

func ask(t *testing.T, s *Store, r Request) string {
	t.Helper()
	it, err := s.Ask(r, "", false)
	if err != nil {
		t.Fatal(err)
	}
	return it.ID
}

func TestApprovalWorksOnce(t *testing.T) {
	s, _ := newStore()
	id := ask(t, s, base)
	if _, err := s.Use(id, base); !errors.Is(err, ErrWaiting) {
		t.Fatalf("used before approval: %v", err)
	}
	if _, err := s.Decide(id, "boss@example.com", true, logged); err != nil {
		t.Fatal(err)
	}
	if by, err := s.Use(id, base); err != nil || by != "boss@example.com" {
		t.Fatalf("%q %v", by, err)
	}
	if _, err := s.Use(id, base); !errors.Is(err, ErrUsed) {
		t.Fatalf("used twice: %v", err)
	}
	if _, err := s.Decide(id, "boss@example.com", true, logged); !errors.Is(err, ErrDecided) {
		t.Fatalf("approved again: %v", err)
	}
}

func TestApprovalWorksOnceUnderLoad(t *testing.T) {
	s, _ := newStore()
	id := ask(t, s, base)
	if _, err := s.Decide(id, "x", true, logged); err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			if _, err := s.Use(id, base); err == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("used %d times", wins.Load())
	}
}

func TestApprovalCoversOnlyThatRequest(t *testing.T) {
	s, _ := newStore()
	id := ask(t, s, base)
	if _, err := s.Decide(id, "x", true, logged); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Request){
		"command":  func(r *Request) { r.Command += " " },
		"server":   func(r *Request) { r.Server = "web-2" },
		"address":  func(r *Request) { r.Address = "192.0.2.11" },
		"port":     func(r *Request) { r.Port = 2222 },
		"host key": func(r *Request) { r.HostKey += "B" },
		"person":   func(r *Request) { r.Email = "other@example.com" },
		"job":      func(r *Request) { r.Op, r.Tool = protocol.OpStartJob, "start_job" },
		"action":   func(r *Request) { r.Action, r.Command = "uptime", "" },
	} {
		r := base
		change(&r)
		if _, err := s.Use(id, r); !errors.Is(err, ErrDifferent) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := s.Use(id, base); err != nil {
		t.Errorf("the original no longer works: %v", err)
	}
}

func TestExpiry(t *testing.T) {
	s, now := newStore()
	late := ask(t, s, base)
	*now = now.Add(waitFor)
	if _, err := s.Decide(late, "x", true, logged); !errors.Is(err, ErrExpired) {
		t.Fatalf("approved after it expired: %v", err)
	}
	id := ask(t, s, base)
	if _, err := s.Decide(id, "x", true, logged); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(useWithin)
	if _, err := s.Use(id, base); !errors.Is(err, ErrExpired) {
		t.Fatalf("used after it expired: %v", err)
	}
	// Answered at the last moment, it still lasts as long as any other.
	last := ask(t, s, base)
	*now = now.Add(waitFor - time.Second)
	if _, err := s.Decide(last, "x", true, logged); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(useWithin - time.Second)
	if _, err := s.Use(last, base); err != nil {
		t.Fatalf("a late answer was lost: %v", err)
	}
	*now = now.Add(2 * time.Hour)
	if len(s.List()) != 0 {
		t.Fatal("old items were kept")
	}
}

func TestRefusedAndUnknown(t *testing.T) {
	s, _ := newStore()
	id := ask(t, s, base)
	if _, err := s.Decide(id, "x", false, logged); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Use(id, base); !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
	if _, err := s.Use("nope", base); !errors.Is(err, ErrUnknown) {
		t.Fatal(err)
	}
}

func TestFlood(t *testing.T) {
	s, _ := newStore()
	first := ask(t, s, base)
	if ask(t, s, base) != first {
		t.Fatal("the same request was added twice")
	}
	for i := 1; i < maxWaiting; i++ {
		r := base
		r.Command = strings.Repeat("x", i)
		ask(t, s, r)
	}
	r := base
	r.Command = "one more"
	if _, err := s.Ask(r, "", false); !errors.Is(err, ErrTooMany) {
		t.Fatal(err)
	}
}

func TestPieces(t *testing.T) {
	join := func(s string) string {
		var b strings.Builder
		for _, l := range showLines(s) {
			for _, p := range l.Pieces {
				b.WriteString(p.Text)
			}
			b.WriteString("/")
		}
		return b.String()
	}
	for in, want := range map[string]string{
		"ls -la":       "ls -la/",
		"a\n\nb":       "a//b/",
		"a\u202eb":     "a[? U+202E]b/",
		"a\u200bb":     "a[? U+200B]b/",
		"p\u0430th":    "p[\u0430 U+0430]th/",
		"a\tb\r":       "a[tab]b[U+000D]/",
		"a\u00a0b":     "a[U+00A0]b/",
		"<b>x</b>":     "<b>x</b>/",
		"\U000E0041ok": "[? U+E0041]ok/",
		"e\u0301":      "e[? U+0301]/",
	} {
		if got := join(in); got != want {
			t.Errorf("%q shown as %q, want %q", in, got, want)
		}
	}
}

func TestOnlyTheAnswerThatCountsIsRecorded(t *testing.T) {
	s, _ := newStore()
	id := ask(t, s, base)
	broken := errors.New("disk full")
	if _, err := s.Decide(id, "x", true, func(Item) error { return broken }); !errors.Is(err, ErrNotRecorded) {
		t.Fatal(err)
	}
	if it, _ := s.Get(id); it.State != Waiting {
		t.Fatalf("approved without a record: %s", it.State)
	}
	var records, wins atomic.Int32
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() {
			if _, err := s.Decide(id, "x", i%2 == 0, func(Item) error { records.Add(1); return nil }); err == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if records.Load() != 1 || wins.Load() != 1 {
		t.Fatalf("%d records, %d accepted", records.Load(), wins.Load())
	}
}
