// SPDX-License-Identifier: AGPL-3.0-only

// Package settings holds what the owner chose for each server on the settings
// page. A choice can only narrow what the server's own policy allows.
package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"cooperpear/internal/gateway/fsutil"
	"cooperpear/internal/protocol"
)

// Level is how much Claude may do on a server.
type Level string

// The levels. Each includes what the one before it allows. All but Off use the
// guard's names for its modes.
const (
	Off       Level = "off"
	ReadOnly  Level = "read-only"
	Allowlist Level = "allowlist"
	Shell     Level = "shell"
)

// Levels lists every level, lowest first.
var Levels = []Level{Off, ReadOnly, Allowlist, Shell}

// Valid reports whether l is a known level.
func (l Level) Valid() bool { return slices.Contains(Levels, l) }

func (l Level) rank() int { return slices.Index(Levels, l) }

// Covers reports whether l allows everything other does. An unknown level
// covers nothing.
func (l Level) Covers(other Level) bool {
	return l.Valid() && other.Valid() && l.rank() >= other.rank()
}

// Lower returns the lower of two levels.
func Lower(a, b Level) Level {
	if a.Covers(b) {
		return b
	}
	return a
}

// Needs is the lowest level that allows a request. Anything new needs the
// highest until it is added here.
func Needs(r protocol.Request) Level {
	switch r.Op {
	case protocol.OpInfo, protocol.OpStatus, protocol.OpReadLogs, protocol.OpReadFile, protocol.OpJobStatus, protocol.OpJobOutput:
		return ReadOnly
	case protocol.OpRunAction, protocol.OpStartJob:
		if r.Command == "" {
			return Allowlist
		}
	}
	return Shell
}

// Choice is what the owner chose for one server.
type Choice struct {
	Server string `json:"server"`
	// HostKey is the server's pinned key when the choice was made.
	HostKey string `json:"host_key"`
	Level   Level  `json:"level"`
	// Ask means each change waits for a person to approve it.
	Ask bool `json:"ask"`
	// Quiet names the actions that run without asking, while Ask is on for the
	// rest. It never covers a free command.
	Quiet []string `json:"quiet,omitempty"`
	// Chat names the actions that the owner can also allow on a card in the
	// chat. That is weaker than the approval page: a program that holds the
	// agent's token can answer the card itself. It never covers a free command.
	Chat []string `json:"chat,omitempty"`
	// Until ends a level given for a limited time. After is the level that
	// follows. Both are set, or neither.
	Until *time.Time `json:"until,omitempty"`
	After Level      `json:"after,omitempty"`
}

// MaxQuiet is the most actions on one server in each of those lists.
const MaxQuiet = 50

// Default applies until the owner chooses. The server's own policy is then the
// limit, and each change needs approval.
func Default(server, hostKey string) Choice {
	return Choice{Server: server, HostKey: hostKey, Level: Shell, Ask: true}
}

func (c Choice) valid() bool {
	return ValidNames(c.Quiet) && ValidNames(c.Chat) &&
		c.Level.Valid() && (c.Until == nil) == (c.After == "") && (c.After == "" || c.After.Valid())
}

// ValidNames reports whether list can be Quiet or Chat.
func ValidNames(list []string) bool {
	return len(list) <= MaxQuiet && !slices.ContainsFunc(list, func(n string) bool { return !protocol.ValidName(n) })
}

const maxFileBytes = 1 << 20

// File is the owner's choices on disk. The service writes it. It is read for
// every call, so a change applies at once.
type File struct {
	Path string
	mu   sync.Mutex
}

type contents struct {
	Servers []Choice `json:"servers"`
}

func (f *File) load() ([]Choice, error) {
	h, err := os.Open(f.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer h.Close()
	data, err := io.ReadAll(io.LimitReader(h, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileBytes {
		return nil, errors.New("access settings are too large")
	}
	var c contents
	if err := protocol.StrictUnmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("access settings are not valid: %w", err)
	}
	seen := map[string]bool{}
	for _, s := range c.Servers {
		if s.Server == "" || seen[s.Server] || !s.valid() {
			return nil, errors.New("access settings have an entry that is not valid")
		}
		seen[s.Server] = true
	}
	return c.Servers, nil
}

// For returns the choice for a server. An error means the file is damaged, and
// the caller must refuse.
func (f *File) For(server, hostKey string) (Choice, error) {
	all, err := f.load()
	if err != nil {
		return Choice{}, err
	}
	for _, c := range all {
		if c.Server != server {
			continue
		}
		if c.HostKey != hostKey {
			// Another machine may have taken the name. Keep the limit, and ask.
			c.HostKey, c.Ask, c.Quiet, c.Chat = hostKey, true, nil, nil
		}
		if c.Until != nil && !time.Now().Before(*c.Until) {
			c.Level, c.Until, c.After = c.After, nil, ""
		}
		return c, nil
	}
	return Default(server, hostKey), nil
}

// Save stores one choice. It drops choices for servers not in known, so a name
// that is used again starts afresh.
func (f *File) Save(c Choice, known []string) error {
	if !c.valid() || !slices.Contains(known, c.Server) {
		return errors.New("not a known server and level")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	all, err := f.load()
	if err != nil {
		return err
	}
	all = slices.DeleteFunc(all, func(o Choice) bool { return o.Server == c.Server || !slices.Contains(known, o.Server) })
	all = append(all, c)
	slices.SortFunc(all, func(a, b Choice) int { return strings.Compare(a.Server, b.Server) })
	data, err := json.MarshalIndent(contents{all}, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFile(f.Path, append(data, '\n'), 0o600)
}
