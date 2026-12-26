// SPDX-License-Identifier: AGPL-3.0-only

// Package targets holds the list of servers, their pinned host keys and the
// rules that stop the gateway connecting to itself.
package targets

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"cooperpear/internal/gateway/fsutil"
	"cooperpear/internal/protocol"
)

const (
	maxFileBytes = 1 << 20
	// MaxServers bounds the work one list_servers call can cause.
	MaxServers = 100
)

var (
	// ErrUnknown covers servers that were never added and ones that were
	// revoked, so a caller can't tell which.
	ErrUnknown = errors.New("no server with that name is available")

	nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	hostRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.?$`)
	lastRE = regexp.MustCompile(`(^|\.)[a-z][a-z0-9-]*\.?$`)
)

// Server is one target.
type Server struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	// HostKey is the one key this server may present, in authorized_keys form.
	HostKey string `json:"host_key"`
	Revoked bool   `json:"revoked,omitempty"`

	key ssh.PublicKey
}

// Key is the pinned host key.
func (s *Server) Key() ssh.PublicKey { return s.key }

// Fingerprint is the pinned key in the form ssh-keygen prints.
func (s *Server) Fingerprint() string { return ssh.FingerprintSHA256(s.key) }

// Check validates the fields and parses the key.
func (s *Server) Check() error {
	if !nameRE.MatchString(s.Name) {
		return fmt.Errorf("server name %q must be lowercase letters, digits and hyphens, up to 63 long", s.Name)
	}
	if err := checkAddress(s.Address); err != nil {
		return fmt.Errorf("server %s: %w", s.Name, err)
	}
	if s.Port < 1 || s.Port > 65535 {
		return fmt.Errorf("server %s: port must be between 1 and 65535", s.Name)
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(s.HostKey))
	if err != nil || len(options) > 0 || len(strings.TrimSpace(string(rest))) > 0 {
		return fmt.Errorf("server %s: host_key must be one public key", s.Name)
	}
	if !slices.Contains(KeyTypes, key.Type()) {
		return fmt.Errorf("server %s: host key type %s is not supported", s.Name, key.Type())
	}
	s.key = key
	return nil
}

// KeyTypes are the host key types accepted, best first.
var KeyTypes = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSA}

func checkAddress(a string) error {
	if ip, err := netip.ParseAddr(a); err == nil {
		if ip.Zone() != "" {
			return errors.New("address can't have a zone")
		}
		return nil
	}
	// The last label must start with a letter. Otherwise forms such as
	// 127.1 or 2130706433 could be read as addresses by some resolvers.
	if len(a) > 253 || !hostRE.MatchString(a) || !lastRE.MatchString(a) {
		return errors.New("address must be an IP address or a lowercase hostname")
	}
	return nil
}

// File is the server list on disk. The service can read it. Only root can
// change it. It is read for every call, so a change applies at once.
type File string

type contents struct {
	Servers []*Server `json:"servers"`
}

// Load returns every server, including revoked ones.
func (f File) Load() ([]*Server, error) {
	h, err := os.Open(string(f))
	if err != nil {
		return nil, err
	}
	defer h.Close()
	data, err := io.ReadAll(io.LimitReader(h, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileBytes {
		return nil, errors.New("server list is too large")
	}
	var c contents
	if err := protocol.StrictUnmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("server list is not valid: %w", err)
	}
	return c.Servers, check(c.Servers)
}

func check(servers []*Server) error {
	if len(servers) > MaxServers {
		return fmt.Errorf("more than %d servers", MaxServers)
	}
	seen := map[string]bool{}
	for _, s := range servers {
		if s == nil {
			return errors.New("server list has an empty entry")
		}
		if err := s.Check(); err != nil {
			return err
		}
		if seen[s.Name] {
			return fmt.Errorf("server %s is listed twice", s.Name)
		}
		seen[s.Name] = true
	}
	return nil
}

// Save replaces the list.
func (f File) Save(servers []*Server) error {
	if err := check(servers); err != nil {
		return err
	}
	if servers == nil {
		servers = []*Server{}
	}
	data, err := json.MarshalIndent(contents{servers}, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFile(string(f), append(data, '\n'), 0o640)
}

// Active returns the servers that may be used, sorted by name.
func (f File) Active() ([]*Server, error) {
	all, err := f.Load()
	if err != nil {
		return nil, err
	}
	var out []*Server
	for _, s := range all {
		if !s.Revoked {
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b *Server) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// Find returns one server that may be used.
func (f File) Find(name string) (*Server, error) {
	servers, err := f.Active()
	if err != nil {
		return nil, err
	}
	for _, s := range servers {
		if s.Name == name {
			return s, nil
		}
	}
	return nil, ErrUnknown
}

// StillAllowed reports whether s can still be used exactly as it was found.
func (f File) StillAllowed(s *Server) bool {
	now, err := f.Find(s.Name)
	return err == nil && now.Address == s.Address && now.Port == s.Port && now.HostKey == s.HostKey
}
