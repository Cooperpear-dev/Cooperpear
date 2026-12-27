// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"cooperpear/internal/clean"
	"cooperpear/internal/protocol"
)

// Mode is how much the policy allows.
type Mode string

// The three modes. Each includes what the one before it allows.
const (
	ModeReadOnly  Mode = "read-only"
	ModeAllowlist Mode = "allowlist"
	ModeShell     Mode = "shell"
)

const (
	policyVersion = 1
	maxPolicySize = 256 << 10

	// maxDirectSeconds keeps a direct call inside the 60 seconds Claude Code
	// waits for a reply to start.
	maxDirectSeconds = 45
	maxJobSeconds    = 24 * 60 * 60
	maxSlots         = 16
	maxOutputBytes   = 100_000

	// DefaultActionSeconds is how long an action may run if it doesn't say.
	DefaultActionSeconds = maxDirectSeconds
)

// Policy is what this server allows. Only root can change it.
type Policy struct {
	Version   int         `json:"version"`
	Mode      Mode        `json:"mode"`
	ReadPaths []string    `json:"read_paths"`
	Logs      []LogSource `json:"logs"`
	Services  []string    `json:"services"`
	Actions   []Action    `json:"actions"`
	Limits    Limits      `json:"limits"`
}

// LogSource names one systemd unit whose journal may be read.
type LogSource struct {
	Name string `json:"name"`
	Unit string `json:"unit"`
}

// Action is a fixed command. Its arguments never come from a request.
type Action struct {
	Name           string   `json:"name"`
	Title          string   `json:"title"`
	Argv           []string `json:"argv"`
	Sudo           bool     `json:"sudo"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	// AlwaysAsk refuses to run it unless the gateway says the owner approved
	// this one run. Guards before v0.1.0 refuse a policy that has it.
	AlwaysAsk bool `json:"always_ask,omitempty"`
}

// Limits caps what one request, and all requests together, can use.
type Limits struct {
	OutputBytes       int `json:"output_bytes"`
	CommandSeconds    int `json:"command_seconds"`
	JobSeconds        int `json:"job_seconds"`
	Concurrent        int `json:"concurrent"`
	RequestsPerMinute int `json:"requests_per_minute"`
}

var (
	// Systemd treats * ? [ ] as patterns, so none of them is accepted.
	unitRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:-]{0,200}\.(service|timer|socket|mount)$`)
)

// ParsePolicy decodes and checks a policy. It does not touch the filesystem.
func ParsePolicy(data []byte) (*Policy, error) {
	var p Policy
	if err := protocol.StrictUnmarshal(data, &p); err != nil {
		return nil, err
	}
	if p.Version != policyVersion {
		return nil, fmt.Errorf("version must be %d", policyVersion)
	}
	switch p.Mode {
	case "":
		p.Mode = ModeReadOnly
	case ModeReadOnly, ModeAllowlist, ModeShell:
	default:
		return nil, fmt.Errorf("mode %q is not read-only, allowlist or shell", p.Mode)
	}
	for _, path := range p.ReadPaths {
		if err := cleanAbs(path); err != nil {
			return nil, fmt.Errorf("read_paths: %w", err)
		}
		if path == "/" {
			return nil, errors.New("read_paths: / is too broad, name the folders you need")
		}
		if reason := deniedPath(path); reason != "" {
			return nil, fmt.Errorf("read_paths: %s is always blocked (%s)", path, reason)
		}
	}
	seen := map[string]bool{}
	for _, l := range p.Logs {
		if !protocol.ValidName(l.Name) || seen[l.Name] {
			return nil, fmt.Errorf("logs: name %q is not valid or is used twice", l.Name)
		}
		seen[l.Name] = true
		if !unitRE.MatchString(l.Unit) {
			return nil, fmt.Errorf("logs: %q is not a full unit name such as nginx.service", l.Unit)
		}
	}
	for _, s := range p.Services {
		if !unitRE.MatchString(s) {
			return nil, fmt.Errorf("services: %q is not a full unit name such as nginx.service", s)
		}
	}
	if err := p.Limits.fill(); err != nil {
		return nil, fmt.Errorf("limits: %w", err)
	}
	seen = map[string]bool{}
	for i := range p.Actions {
		a := &p.Actions[i]
		if !protocol.ValidName(a.Name) || seen[a.Name] {
			return nil, fmt.Errorf("actions: name %q is not valid or is used twice", a.Name)
		}
		seen[a.Name] = true
		if err := a.check(); err != nil {
			return nil, fmt.Errorf("actions: %s: %w", a.Name, err)
		}
	}
	return &p, nil
}

func (l *Limits) fill() error {
	for _, f := range []struct {
		name    string
		v       *int
		def, hi int
	}{
		{"output_bytes", &l.OutputBytes, 64 << 10, maxOutputBytes},
		{"command_seconds", &l.CommandSeconds, maxDirectSeconds, maxDirectSeconds},
		{"job_seconds", &l.JobSeconds, 3600, maxJobSeconds},
		{"concurrent", &l.Concurrent, 2, maxSlots},
		{"requests_per_minute", &l.RequestsPerMinute, 60, 600},
	} {
		if *f.v == 0 {
			*f.v = f.def
		}
		if *f.v < 1 || *f.v > f.hi {
			return fmt.Errorf("%s must be 1 to %d", f.name, f.hi)
		}
	}
	return nil
}

func (a *Action) check() error {
	if a.Title == "" || len(a.Title) > 100 || strings.ContainsFunc(a.Title, clean.Unsafe) || strings.ContainsAny(a.Title, "\n\t") {
		return errors.New("title is missing, too long or has control characters")
	}
	if len(a.Argv) == 0 || len(a.Argv) > 64 {
		return errors.New("argv must have 1 to 64 entries")
	}
	if err := cleanAbs(a.Argv[0]); err != nil {
		return fmt.Errorf("argv: %w", err)
	}
	for _, s := range a.Argv {
		if strings.IndexByte(s, 0) >= 0 {
			return errors.New("argv contains a NUL byte")
		}
	}
	if a.TimeoutSeconds == 0 {
		a.TimeoutSeconds = DefaultActionSeconds
	}
	if a.TimeoutSeconds < 1 || a.TimeoutSeconds > maxJobSeconds {
		return fmt.Errorf("timeout_seconds must be 1 to %d", maxJobSeconds)
	}
	return nil
}

func (a *Action) jobOnly() bool { return a.TimeoutSeconds > maxDirectSeconds }

func (a *Action) timeout() time.Duration { return time.Duration(a.TimeoutSeconds) * time.Second }

func (p *Policy) action(name string) *Action {
	for i := range p.Actions {
		if p.Actions[i].Name == name {
			return &p.Actions[i]
		}
	}
	return nil
}

func cleanAbs(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("%q is not a plain absolute path", path)
	}
	if strings.IndexByte(path, 0) >= 0 {
		return errors.New("path contains a NUL byte")
	}
	return nil
}

// LoadPolicy reads the policy, and refuses it if anyone but root could have
// changed it.
func LoadPolicy(p Paths) (*Policy, error) {
	if err := p.checkTrusted(p.Policy, false); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p.Policy, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxPolicySize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPolicySize {
		return nil, errors.New("policy file is too large")
	}
	pol, err := ParsePolicy(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p.Policy, err)
	}
	return pol, nil
}

// checkTrusted walks from path up to the top. Every step must belong to root
// and be writable by nobody else, or another user could swap the file.
func (p Paths) checkTrusted(path string, allowLinks bool) error {
	first := true
	for cur := path; ; cur = filepath.Dir(cur) {
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		st := fi.Sys().(*syscall.Stat_t)
		if int(st.Uid) != p.TrustedUID {
			return fmt.Errorf("%s is not owned by root", cur)
		}
		link := fi.Mode()&os.ModeSymlink != 0
		if link && !allowLinks {
			return fmt.Errorf("%s is a symbolic link", cur)
		}
		if !link && fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s can be changed by users other than root", cur)
		}
		if first && !link && !fi.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", cur)
		}
		first = false
		if cur == p.TrustTop || cur == "/" {
			return nil
		}
	}
}

// checkProgram makes sure only root can change the program an action runs.
func (p Paths) checkProgram(path string) error {
	if err := p.checkTrusted(path, true); err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	return p.checkTrusted(real, false)
}
