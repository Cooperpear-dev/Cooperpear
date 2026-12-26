// SPDX-License-Identifier: AGPL-3.0-only
package limits

import (
	"errors"
	"testing"
)

func TestRatePerCaller(t *testing.T) {
	l := New(3, 1)
	for range 3 {
		if err := l.Allow("a@example.com"); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Allow("a@example.com"); !errors.Is(err, ErrRate) {
		t.Errorf("got %v", err)
	}
	if err := l.Allow("b@example.com"); err != nil {
		t.Errorf("one caller used another's allowance: %v", err)
	}
}

func TestConcurrent(t *testing.T) {
	l := New(1, 2)
	a, err1 := l.Start()
	_, err2 := l.Start()
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	if _, err := l.Start(); !errors.Is(err, ErrBusy) {
		t.Fatalf("got %v", err)
	}
	a()
	a() // Releasing twice must not free somebody else's slot.
	if _, err := l.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Start(); !errors.Is(err, ErrBusy) {
		t.Fatalf("got %v", err)
	}
}
