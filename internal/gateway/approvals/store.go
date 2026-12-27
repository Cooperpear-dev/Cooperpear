// SPDX-License-Identifier: AGPL-3.0-only

// Package approvals holds risky requests until a person approves them on a
// page with its own sign-in.
//
// This stops Claude, or someone with Claude's token, approving their own
// requests. It does not stop a hacked gateway, which could skip the page.
package approvals

import (
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"cooperpear/internal/protocol"
)

const (
	// waitFor is how long a request waits for an answer.
	waitFor = time.Hour
	// useWithin is how long an approval lasts once given.
	useWithin = 5 * time.Minute
	// keepFor is longer than both together, so an approval given in the last
	// minute can still be used.
	keepFor = 2 * time.Hour
	// maxWaiting stops a flood of requests burying the real one.
	maxWaiting = 10
	maxKept    = 100
)

// Request is exactly what an approval covers. If any part differs, the
// approval does not apply.
type Request struct {
	Email, Tool string
	// The server as it was when asked. A changed address or host key makes it
	// a different server.
	Server, Address, HostKey string
	Port                     int
	Op                       protocol.Op
	Action, Command          string
}

// State is where an item has got to.
type State string

// The states. A used item is one that has run.
const (
	Waiting  State = "waiting"
	Approved State = "approved"
	Refused  State = "refused"
	Used     State = "used"
	Expired  State = "expired"
)

// Item is one request for approval.
type Item struct {
	ID      string
	Request Request
	// Title is how the server describes a named action. It is untrusted.
	Title string
	// AlwaysAsk is set when the server runs the action only with an approval.
	AlwaysAsk bool
	State     State
	By        string
	Created   time.Time
	Expires   time.Time
}

// Errors from the store.
var (
	ErrTooMany     = errors.New("too many requests are waiting for approval")
	ErrUnknown     = errors.New("there is no such request")
	ErrDifferent   = errors.New("the approval is for a different request")
	ErrWaiting     = errors.New("the request has not been approved yet")
	ErrRefused     = errors.New("the request was refused")
	ErrUsed        = errors.New("the approval has already been used")
	ErrExpired     = errors.New("the request or its approval has expired")
	ErrNotRecorded = errors.New("the audit log is not working")
	ErrDecided     = errors.New("the request has already been answered")
)

// Store keeps requests in memory. A restart forgets them all, which is safe.
type Store struct {
	mu    sync.Mutex
	items map[string]*Item
	now   func() time.Time
}

// NewStore returns an empty Store.
func NewStore() *Store { return &Store{items: map[string]*Item{}, now: time.Now} }

// tidy marks what has expired and drops old items. The caller holds mu.
func (s *Store) tidy() {
	now := s.now()
	for id, it := range s.items {
		if (it.State == Waiting || it.State == Approved) && !now.Before(it.Expires) {
			it.State = Expired
		}
		if now.Sub(it.Created) > keepFor {
			delete(s.items, id)
		}
	}
	if len(s.items) > maxKept {
		list := s.sorted()
		for _, it := range list[maxKept:] {
			if it.State != Waiting && it.State != Approved {
				delete(s.items, it.ID)
			}
		}
	}
}

// sorted returns the items, newest first.
func (s *Store) sorted() []*Item {
	list := make([]*Item, 0, len(s.items))
	for _, it := range s.items {
		list = append(list, it)
	}
	slices.SortFunc(list, func(a, b *Item) int { return b.Created.Compare(a.Created) })
	return list
}

// Ask adds a request. Asking again for one that is still waiting returns the
// same item, so repeats do not pile up.
func (s *Store) Ask(r Request, title string, alwaysAsk bool) (Item, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tidy()
	waiting := 0
	for _, it := range s.items {
		if it.State != Waiting {
			continue
		}
		if it.Request == r && it.AlwaysAsk == alwaysAsk {
			return *it, nil
		}
		waiting++
	}
	if waiting >= maxWaiting {
		return Item{}, ErrTooMany
	}
	now := s.now()
	it := &Item{ID: rand.Text(), Request: r, Title: title, AlwaysAsk: alwaysAsk, State: Waiting, Created: now, Expires: now.Add(waitFor)}
	s.items[it.ID] = it
	return *it, nil
}

// Decide accepts a person's answer. Each request can be answered once. It
// calls record first, with the lock held, so the audit log holds only the
// answer that counted. If record fails, nothing changes.
func (s *Store) Decide(id, by string, approve bool, record func(Item) error) (Item, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tidy()
	it := s.items[id]
	switch {
	case it == nil:
		return Item{}, ErrUnknown
	case it.State == Expired:
		return *it, ErrExpired
	case it.State != Waiting:
		return *it, ErrDecided
	}
	if err := record(*it); err != nil {
		return *it, fmt.Errorf("%w: %w", ErrNotRecorded, err)
	}
	it.By = by
	if approve {
		it.State, it.Expires = Approved, s.now().Add(useWithin)
	} else {
		it.State = Refused
	}
	return *it, nil
}

// Use spends an approval on r. It returns who approved it. It works once, and
// only for exactly the request that was shown.
func (s *Store) Use(id string, r Request) (by string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tidy()
	it := s.items[id]
	if it == nil {
		return "", ErrUnknown
	}
	if it.Request != r {
		return "", ErrDifferent
	}
	switch it.State {
	case Approved:
		it.State = Used
		return it.By, nil
	case Waiting:
		return "", ErrWaiting
	case Refused:
		return "", ErrRefused
	case Used:
		return "", ErrUsed
	}
	return "", ErrExpired
}

// Get returns one item.
func (s *Store) Get(id string) (Item, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tidy()
	it := s.items[id]
	if it == nil {
		return Item{}, false
	}
	return *it, true
}

// List returns every item, newest first.
func (s *Store) List() []Item {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tidy()
	var out []Item
	for _, it := range s.sorted() {
		out = append(out, *it)
	}
	return out
}

// Approved finds an approval that was given and not used yet, for a request
// that same accepts. It returns an empty ID if there is none.
func (s *Store) Approved(same func(Request) bool) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tidy()
	for _, it := range s.items {
		if it.State == Approved && same(it.Request) {
			return it.ID
		}
	}
	return ""
}
