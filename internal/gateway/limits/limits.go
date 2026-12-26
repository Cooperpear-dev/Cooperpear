// SPDX-License-Identifier: AGPL-3.0-only

// Package limits bounds how often and how much one caller can use at once.
package limits

import (
	"errors"
	"sync"

	"golang.org/x/time/rate"
)

var (
	ErrRate = errors.New("too many requests in the last minute")
	ErrBusy = errors.New("too many calls are running")
)

// Limiter tracks each caller's rate and the total number of running calls.
type Limiter struct {
	perMinute int
	slots     chan struct{}
	mu        sync.Mutex
	callers   map[string]*rate.Limiter
}

// New returns a Limiter. Callers are signed in, so their number is bounded by
// the list of allowed emails.
func New(perMinute, concurrent int) *Limiter {
	return &Limiter{perMinute: perMinute, slots: make(chan struct{}, concurrent), callers: map[string]*rate.Limiter{}}
}

// Allow counts one request against the caller's rate.
func (l *Limiter) Allow(caller string) error {
	l.mu.Lock()
	r := l.callers[caller]
	if r == nil {
		r = rate.NewLimiter(rate.Limit(float64(l.perMinute)/60), l.perMinute)
		l.callers[caller] = r
	}
	l.mu.Unlock()
	if !r.Allow() {
		return ErrRate
	}
	return nil
}

// Start takes a slot for a running call. It refuses rather than queues.
func (l *Limiter) Start() (done func(), err error) {
	select {
	case l.slots <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-l.slots }) }, nil
	default:
		return nil, ErrBusy
	}
}
