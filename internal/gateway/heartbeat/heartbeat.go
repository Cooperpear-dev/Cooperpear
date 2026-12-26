// SPDX-License-Identifier: AGPL-3.0-only

// Package heartbeat checks each server regularly and sends an email when one
// stops answering, or when one comes back.
package heartbeat

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"cooperpear/internal/gateway/audit"
	"cooperpear/internal/gateway/lock"
	"cooperpear/internal/gateway/targets"
)

const (
	// tickEvery is how often the monitor looks for work. A server that has just
	// changed is checked again on the next tick.
	tickEvery = time.Minute
	// settle is how many checks in a row must agree before an email goes out.
	settle = 3
	// sendGap is the wait after an email that could not be sent.
	sendGap      = 5 * time.Minute
	checkTimeout = 30 * time.Second
	checksAtOnce = 8
	// sessionGap is the wait before a server can start another session, and
	// sessionsPerDay the most that all servers can start in a day.
	sessionGap     = 6 * time.Hour
	sessionsPerDay = 4
)

// Monitor checks servers and reports changes.
type Monitor struct {
	Servers targets.File
	Lock    lock.File
	Audit   *audit.Log
	Log     *slog.Logger
	Every   time.Duration
	// Check returns what is wrong with a server, or "" if nothing is. ok is
	// false if access ended during the check, so there is no result.
	Check func(ctx context.Context, s *targets.Server) (problem string, ok bool)
	Send  func(ctx context.Context, subject, body string) error
	// StartSession starts a Claude Code session and returns its address. It is
	// nil when that is turned off. Fixable says which problems it is for.
	StartSession func(ctx context.Context, text string) (string, error)
	Fixable      func(problem string) bool

	servers      map[string]*state
	pausedTold   bool
	sendNotUntil time.Time
	// sessions holds when each recent session started, by server.
	sessions []started
}

type started struct {
	server string
	at     time.Time
}

// state is what the monitor knows about one server. An empty problem means the
// server is fine, and a new server starts out as fine.
type state struct {
	last string // The latest result.
	same int    // How many checks in a row gave that result.
	bad  int    // How many checks in a row found any problem.
	next time.Time

	settled string    // The result that enough checks agree on.
	since   time.Time // When settled last changed.
	told    string    // The last result an email reported.
	fresh   bool      // The settled result has not been looked at for a session.
	note    string    // What the email says about a session.
}

// Run checks until ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	tick := time.NewTicker(tickEvery)
	defer tick.Stop()
	for {
		m.step(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// step checks the servers that are due, then reports what changed.
func (m *Monitor) step(ctx context.Context, now time.Time) {
	paused := m.Lock.Locked()
	if !paused {
		servers, err := m.Servers.Active()
		if err != nil {
			m.Log.Error("heartbeat could not read the server list", "error", err)
			return
		}
		m.checkDue(ctx, servers, now)
		m.startSessions(ctx, now)
		// The lock may have come on in the meantime.
		paused = m.Lock.Locked()
	}
	m.report(ctx, paused, now)
}

func (m *Monitor) checkDue(ctx context.Context, servers []*targets.Server, now time.Time) {
	// Rebuilding the map forgets servers that were revoked or removed.
	old := m.servers
	m.servers = make(map[string]*state, len(servers))
	slots := make(chan struct{}, checksAtOnce)
	var wg sync.WaitGroup
	for _, s := range servers {
		st := old[s.Name]
		if st == nil {
			st = &state{since: now}
		}
		m.servers[s.Name] = st
		if now.Before(st.next) {
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			ctx, cancel := context.WithTimeout(ctx, checkTimeout)
			defer cancel()
			if problem, ok := m.Check(ctx, s); ok {
				m.record(s.Name, st, problem, now)
			}
		})
	}
	wg.Wait()
}

// record adds one result. One goroutine uses each state at a time.
func (m *Monitor) record(name string, st *state, problem string, now time.Time) {
	if problem != st.last {
		st.last, st.same = problem, 0
	}
	st.same++
	if problem == "" {
		st.bad = 0
	} else {
		st.bad++
	}
	// A server can fail in a different way each time and still be down.
	if problem != st.settled && (st.same >= settle || (st.settled == "" && st.bad >= settle)) {
		st.settled, st.since, st.fresh, st.note = problem, now, true, ""
		e := audit.Entry{Event: audit.Heartbeat, Server: name, Result: "ok"}
		if problem != "" {
			e.Result, e.Reason = "problem", problem
		}
		if err := m.Audit.Write(e); err != nil {
			m.Log.Error("audit log failed", "error", err)
		}
	}
	if problem == st.settled {
		// Half a tick early, so a late tick doesn't skip a turn.
		st.next = now.Add(m.Every - tickEvery/2)
	}
}

// startSessions starts a session for each new problem that one could fix. Each
// problem gets one try.
func (m *Monitor) startSessions(ctx context.Context, now time.Time) {
	for _, name := range slices.Sorted(maps.Keys(m.servers)) {
		st := m.servers[name]
		// A server can recover while a lock holds this up, so go by the last check too.
		if !st.fresh || st.last != st.settled {
			continue
		}
		// Each start takes a while, so the lock may have come on. The rest wait
		// until it is off.
		if m.Lock.Locked() {
			return
		}
		st.fresh = false
		if m.StartSession == nil || st.settled == "" || !m.Fixable(st.settled) {
			continue
		}
		m.sessions = slices.DeleteFunc(m.sessions, func(s started) bool { return now.Sub(s.at) >= 24*time.Hour })
		switch {
		case slices.ContainsFunc(m.sessions, func(s started) bool { return s.server == name && now.Sub(s.at) < sessionGap }):
			st.note = "No new Claude session was started, because this server had one in the last 6 hours."
			continue
		case len(m.sessions) >= sessionsPerDay:
			st.note = fmt.Sprintf("No Claude session was started, because %d have started in the last day.", sessionsPerDay)
			continue
		}
		// It counts even if it fails, since it may have started all the same.
		m.sessions = append(m.sessions, started{name, now})
		e := audit.Entry{Event: audit.Session, Server: name, Result: "ok"}
		address, err := m.StartSession(ctx, fmt.Sprintf("CooperPear heartbeat. Server %s: %s.", name, st.settled))
		if err != nil {
			e.Result = "failed"
			st.note = "A Claude session could not be started. The gateway's log says why."
			m.Log.Error("could not start a Claude session", "server", name, "error", err)
		} else {
			e.Reason = address
			st.note = "A Claude session is looking at it: " + address
		}
		if err := m.Audit.Write(e); err != nil {
			m.Log.Error("audit log failed", "error", err)
		}
	}
}

// report sends one email with everything that changed. What it reported is
// remembered only once the email is accepted, so a failed one is tried again.
func (m *Monitor) report(ctx context.Context, paused bool, now time.Time) {
	var subjects, lines []string
	var changed []*state
	if paused != m.pausedTold {
		if paused {
			subjects = append(subjects, "heartbeat paused")
			lines = append(lines, "The gateway is locked, so no server is being checked. Checks start again when you unlock it.")
		} else {
			subjects = append(subjects, "heartbeat running again")
			lines = append(lines, "The gateway is unlocked and servers are being checked again.")
		}
	}
	if !paused {
		for _, name := range slices.Sorted(maps.Keys(m.servers)) {
			st := m.servers[name]
			if st.settled == st.told {
				continue
			}
			changed = append(changed, st)
			at := st.since.UTC().Format("15:04 UTC on 2 January")
			if st.settled == "" {
				subjects = append(subjects, name+" is back to normal")
				lines = append(lines, fmt.Sprintf("%s is back to normal, as of %s.", name, at))
			} else {
				subjects = append(subjects, name+" has a problem")
				line := fmt.Sprintf("%s: %s. Confirmed at %s.", name, st.settled, at)
				if st.note != "" {
					line += "\n" + st.note
				}
				lines = append(lines, line)
			}
		}
	}
	if len(lines) == 0 || now.Before(m.sendNotUntil) {
		return
	}
	subject := "CooperPear: " + subjects[0]
	if more := len(subjects) - 1; more > 0 {
		subject += fmt.Sprintf(", and %d more", more)
	}
	if err := m.Send(ctx, subject, strings.Join(lines, "\n\n")+"\n"); err != nil {
		m.sendNotUntil = now.Add(sendGap)
		m.Log.Error("heartbeat email was not sent, it will be tried again", "error", err)
		return
	}
	m.pausedTold = paused
	for _, st := range changed {
		st.told = st.settled
	}
}
