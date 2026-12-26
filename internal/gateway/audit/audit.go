// SPDX-License-Identifier: AGPL-3.0-only

// Package audit records who did what, as one JSON object per line.
package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"

	"golang.org/x/time/rate"
)

// Entry is one line in the log.
type Entry struct {
	Time      time.Time `json:"time"`
	Event     string    `json:"event"`
	RequestID string    `json:"request_id,omitempty"`
	Email     string    `json:"email,omitempty"`
	Tool      string    `json:"tool,omitempty"`
	Server    string    `json:"server,omitempty"`
	// Request is what was asked for, with likely secrets hidden.
	Request any    `json:"request,omitempty"`
	Result  string `json:"result,omitempty"`
	Reason  string `json:"reason,omitempty"`
	// Approval is the ID of an approval, and ApprovedBy who gave it.
	Approval   string `json:"approval,omitempty"`
	ApprovedBy string `json:"approved_by,omitempty"`
	ExitCode   *int   `json:"exit_code,omitempty"`
	Job        string `json:"job,omitempty"`
	DurationMS *int64 `json:"duration_ms,omitempty"`
	// Skipped counts refusals left out just before this one, because there
	// were too many.
	Skipped int `json:"skipped,omitempty"`
}

// Events.
const (
	Started  = "started"
	Refused  = "refused"
	Finished = "finished"
	SignIn   = "sign_in_refused"
	Admin    = "admin"
	// Heartbeat marks a server that stopped or started passing its checks.
	Heartbeat = "heartbeat"
	// Session marks a Claude session that the heartbeat started, or tried to.
	Session = "session"

	ApprovalAsked   = "approval_asked"
	ApprovalGiven   = "approval_given"
	ApprovalRefused = "approval_refused"

	// SettingsChanged marks a new access level, written before it is saved.
	SettingsChanged = "settings_changed"

	// Claude asked for more access to a server, and the owner answered.
	AccessAsked   = "access_asked"
	AccessGiven   = "access_given"
	AccessRefused = "access_refused"
)

// Log writes entries to a file and copies them to a second writer. Under
// systemd that second copy reaches the journal, which the service can't edit.
type Log struct {
	path string
	copy io.Writer
	mu   sync.Mutex

	refusals *rate.Limiter
	skipped  atomic.Int64
}

const refusalsPerMinute = 60

// Open checks that the log can be written.
func Open(path string, copy io.Writer) (*Log, error) {
	l := &Log{path: path, copy: copy, refusals: rate.NewLimiter(refusalsPerMinute/60.0, refusalsPerMinute)}
	f, err := l.open()
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	return l, f.Close()
}

func (l *Log) open() (*os.File, error) {
	return os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
}

// Write adds an entry and waits until it is on disk. Callers must refuse the
// request if it fails. The file is opened each time, so rotation is safe.
func (l *Log) Write(e Entry) error {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Time = e.Time.UTC()
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	line := append(ascii(data), '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.copy != nil {
		l.copy.Write(line)
	}
	f, err := l.open()
	if err != nil {
		return err
	}
	if _, err := f.Write(line); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Refusal records a request that was turned away. A flood is counted, not
// written in full, so it can't fill the disk.
func (l *Log) Refusal(e Entry) error {
	if !l.refusals.Allow() {
		l.skipped.Add(1)
		return nil
	}
	e.Skipped = int(l.skipped.Swap(0))
	return l.Write(e)
}

// ascii escapes everything outside printable ASCII. JSON already escapes line
// breaks. This also stops terminal control codes and text direction tricks from
// reaching whoever reads the log.
func ascii(data []byte) []byte {
	var b strings.Builder
	for _, r := range string(data) {
		switch {
		case r >= ' ' && r <= '~':
			b.WriteRune(r)
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, hi, lo)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return []byte(b.String())
}
