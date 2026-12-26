// SPDX-License-Identifier: AGPL-3.0-only

package approvals

import (
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"cooperpear/internal/gateway/settings"
)

const (
	// accessWaits is how long a request for access waits. It is long because
	// the owner may only see the email hours later.
	accessWaits = 24 * time.Hour
	// brief is how long access lasts when the owner gives it for a short time.
	brief = time.Hour
	// Each request sends an email, so there can't be many in a day.
	accessPerServer = 3
	accessPerDay    = 10
)

// Access is what Claude asked the owner for on one server.
type Access struct {
	ID, Email       string
	Server, HostKey string
	// Limit is the mode in the server's own policy when Claude asked, and Now
	// the level that applied. Level is what it wants, or empty if it only wants
	// folders or logs.
	Limit, Now, Level settings.Level
	// Folders and Logs are not in the server's policy, so only a command on the
	// server can add them. Both have passed the guard's own checks.
	Folders, Logs []string
	// Reason is Claude's own text. It is untrusted.
	Reason string

	State            State
	By               string
	Created, Expires time.Time
}

func (a Access) same(b Access) bool {
	return a.Email == b.Email && a.Server == b.Server && a.HostKey == b.HostKey && a.Level == b.Level &&
		slices.Equal(a.Folders, b.Folders) && slices.Equal(a.Logs, b.Logs)
}

// pastLimit reports whether the level needs a higher limit on the server. That
// limit does not end by itself, so the level can't be offered for an hour.
func (a Access) pastLimit() bool { return a.Level != "" && !a.Limit.Covers(a.Level) }

// Commands are what the owner must run on the server, because the gateway can't
// go past the server's own limit. Every value in them was checked first and has
// no character that means something to a shell.
func (a Access) Commands() []string {
	var out []string
	if a.pastLimit() {
		out = append(out, "sudo cooperpear-guard limit "+string(a.Level))
	}
	if len(a.Folders)+len(a.Logs) > 0 {
		var b strings.Builder
		b.WriteString("sudo cooperpear-guard allow")
		for _, f := range a.Folders {
			b.WriteString(" -folder " + f)
		}
		for _, l := range a.Logs {
			b.WriteString(" -log " + l)
		}
		out = append(out, b.String())
	}
	return out
}

// Errors from AccessStore.Ask.
var (
	ErrOneWaiting = errors.New("another request for access to this server is still waiting for the owner")
	ErrTooOften   = errors.New("there have been too many requests for access today")
	ErrSaidNo     = errors.New("the owner refused this in the last day")
)

// AccessStore keeps requests for access in memory. A restart forgets them.
type AccessStore struct {
	mu    sync.Mutex
	items map[string]*Access
	now   func() time.Time
}

// NewAccessStore returns an empty AccessStore.
func NewAccessStore() *AccessStore {
	return &AccessStore{items: map[string]*Access{}, now: time.Now}
}

// tidy marks what has expired and drops what no longer counts towards a day.
// The caller holds mu.
func (s *AccessStore) tidy() {
	now := s.now()
	for id, a := range s.items {
		if now.Before(a.Expires) {
			continue
		}
		if a.State == Waiting {
			a.State = Expired
		}
		if now.Sub(a.Expires) > accessWaits {
			delete(s.items, id)
		}
	}
}

// Ask adds a request. Asking again for one that is still waiting returns the
// same request and false, so it sends no second email. It calls record first,
// with the lock held. If record fails, nothing is added.
func (s *AccessStore) Ask(a Access, record func(Access) error) (Access, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tidy()
	now := s.now()
	today, here := 0, 0
	for _, old := range s.items {
		if old.Server == a.Server && old.State == Waiting && old.HostKey == a.HostKey {
			if old.same(a) {
				return *old, false, nil
			}
			// With no level, there is nothing to approve. The owner may have run
			// the command and never come back to the page.
			if old.Level != "" {
				return Access{}, false, ErrOneWaiting
			}
		}
		if now.Sub(old.Created) >= accessWaits {
			continue
		}
		if old.State == Refused && old.same(a) {
			return Access{}, false, ErrSaidNo
		}
		today++
		if old.Server == a.Server {
			here++
		}
	}
	if here >= accessPerServer || today >= accessPerDay {
		return Access{}, false, ErrTooOften
	}
	a.ID, a.State, a.Created, a.Expires = rand.Text(), Waiting, now, now.Add(accessWaits)
	if err := record(a); err != nil {
		return Access{}, false, err
	}
	s.items[a.ID] = &a
	return a, true, nil
}

// Decide accepts the owner's answer. Each request can be answered once. It
// calls apply first, with the lock held. If apply fails, nothing changes.
func (s *AccessStore) Decide(id, by string, give bool, apply func(Access) error) (Access, error) {
	if s == nil {
		return Access{}, ErrUnknown
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tidy()
	a := s.items[id]
	switch {
	case a == nil:
		return Access{}, ErrUnknown
	case a.State == Expired:
		return *a, ErrExpired
	case a.State != Waiting:
		return *a, ErrDecided
	}
	if err := apply(*a); err != nil {
		return *a, err
	}
	a.By, a.State = by, Refused
	if give {
		a.State = Approved
	}
	return *a, nil
}

// Get returns one request.
func (s *AccessStore) Get(id string) (Access, bool) {
	if s == nil {
		return Access{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tidy()
	a := s.items[id]
	if a == nil {
		return Access{}, false
	}
	return *a, true
}

// List returns every request, newest first.
func (s *AccessStore) List() []Access {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tidy()
	var out []Access
	for _, a := range s.items {
		out = append(out, *a)
	}
	slices.SortFunc(out, func(a, b Access) int { return b.Created.Compare(a.Created) })
	return out
}
