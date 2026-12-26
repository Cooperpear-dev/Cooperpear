// SPDX-License-Identifier: AGPL-3.0-only

// Package config loads the gateway's settings.
//
// Load fails unless authentication is fully configured. There is no setting
// that turns authentication off.
package config

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"cooperpear/internal/protocol"
)

const maxConfigBytes = 1 << 20

// Config is the gateway's settings file.
type Config struct {
	// Listen is a loopback IP address and port, such as "127.0.0.1:8717".
	Listen string `json:"listen"`
	// PublicHost is the hostname Cloudflare serves, such as "mcp.example.com".
	PublicHost string `json:"public_host"`
	Access     Access `json:"access"`
	// Approvals is optional. With it, every change to a server waits for a
	// person to approve it.
	Approvals *Approvals `json:"approvals,omitempty"`
	SSH       SSH        `json:"ssh"`
	// ServersFile lists the target servers and their pinned host keys.
	ServersFile string `json:"servers_file"`
	// LockFile holds "unlocked" when access is allowed. Anything else means locked.
	LockFile string `json:"lock_file"`
	AuditLog string `json:"audit_log"`
	// OwnAddresses are extra IP addresses that reach this gateway, such as a
	// public address that is translated before it arrives.
	OwnAddresses []netip.Addr `json:"own_addresses,omitempty"`
	// Heartbeat is optional. With it, the gateway checks each server regularly
	// and sends an email when something changes.
	Heartbeat *Heartbeat `json:"heartbeat,omitempty"`
	// CheckForUpdates is on unless it is set to false. The gateway then asks
	// GitHub once a day which version is the newest. It never installs one.
	CheckForUpdates *bool  `json:"check_for_updates,omitempty"`
	Limits          Limits `json:"limits"`
}

// Access describes the Cloudflare Access application in front of the gateway.
type Access struct {
	TeamDomain    string   `json:"team_domain"`
	Audience      string   `json:"audience"`
	AllowedEmails []string `json:"allowed_emails"`
}

// Approvals describes the approval page. It needs its own Access application,
// so the token Claude holds can't open it.
type Approvals struct {
	Listen        string   `json:"listen"`
	PublicHost    string   `json:"public_host"`
	Audience      string   `json:"audience"`
	AllowedEmails []string `json:"allowed_emails"`
	// WithoutApproval lists named actions that may run straight away, as
	// "server/action". Free commands always need approval.
	WithoutApproval []string `json:"without_approval,omitempty"`
	// SettingsFile holds the access level the owner chose for each server. The
	// service writes it.
	SettingsFile string `json:"settings_file,omitempty"`
}

// Heartbeat describes the regular check and where its emails go. They are sent
// through Cloudflare Email Sending.
type Heartbeat struct {
	EveryMinutes int    `json:"every_minutes,omitempty"`
	AccountID    string `json:"cloudflare_account_id"`
	// TokenFile holds a Cloudflare API token that can only send email.
	TokenFile string   `json:"token_file"`
	From      string   `json:"from"`
	To        []string `json:"to"`
	// Session is optional. With it, a problem that Claude could work on starts
	// a Claude Code session.
	Session *Session `json:"session,omitempty"`
	// Websites holds up to one web address to check for each server.
	// It catches an app that has stopped while its server looks fine.
	Websites []Website `json:"websites,omitempty"`
}

// Website is a web address that works only when the app on a server does.
type Website struct {
	Server string `json:"server"`
	URL    string `json:"url"`
}

// Session is the API trigger of a Claude Code scheduled task.
type Session struct {
	URL       string `json:"url"`
	TokenFile string `json:"token_file"`
}

// Every is the time between checks of a server that is fine.
func (h Heartbeat) Every() time.Duration { return time.Duration(h.EveryMinutes) * time.Minute }

// Issuer is the exact "iss" value a token must carry.
func (a Access) Issuer() string { return "https://" + a.TeamDomain }

// SSH says how the gateway signs in to targets.
type SSH struct {
	User    string `json:"user"`
	KeyFile string `json:"key_file"`
}

// Limits bound what one caller can use. Zero means the default.
type Limits struct {
	RequestsPerMinute  int `json:"requests_per_minute,omitempty"`
	ConcurrentCalls    int `json:"concurrent_calls,omitempty"`
	CallTimeoutSeconds int `json:"call_timeout_seconds,omitempty"`
}

// CallTimeout is the longest a direct call may take.
func (l Limits) CallTimeout() time.Duration {
	return time.Duration(l.CallTimeoutSeconds) * time.Second
}

const (
	defaultSettingsFile = "/var/lib/cooperpear-gateway/settings.json"

	defaultRequestsPerMinute = 60
	defaultConcurrentCalls   = 4
	// Claude Code waits 60 seconds for a reply to start. The guard can take 50.
	defaultCallTimeout = 55
	maxCallTimeout     = 55
	// Each check adds two lines to the audit log on the server.
	defaultHeartbeatMinutes = 5
	maxHeartbeatEmails      = 10
)

var (
	teamDomain   = regexp.MustCompile(`^[a-z0-9-]+\.cloudflareaccess\.com$`)
	accountID    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	fireURL      = regexp.MustCompile(`^https://api\.anthropic\.com/v1/claude_code/routines/[A-Za-z0-9_-]{1,100}/fire$`)
	audience     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hostname     = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
	email        = regexp.MustCompile(`^[a-z0-9.!#$%&'*+/=?^_{|}~-]+@[a-z0-9.-]+$`)
	serverAction = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*/[a-z0-9][a-z0-9_-]*$`)
	username     = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// Load reads and checks the settings file.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open settings: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read settings: %w", err)
	}
	if len(data) > maxConfigBytes {
		return nil, errors.New("settings file is too large")
	}
	return Parse(data)
}

// Parse checks settings that have already been read.
func Parse(data []byte) (*Config, error) {
	var c Config
	if err := protocol.StrictUnmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("settings are not valid: %w", err)
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) check() error {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	// Authentication. Every part is required.
	c.Access.TeamDomain = strings.ToLower(strings.TrimSpace(c.Access.TeamDomain))
	if !teamDomain.MatchString(c.Access.TeamDomain) {
		fail("access.team_domain must look like example-team.cloudflareaccess.com")
	}
	if !audience.MatchString(c.Access.Audience) {
		fail("access.audience must be the application's 64 character AUD tag")
	}
	checkEmails := func(name string, list []string) {
		if len(list) == 0 {
			fail("%s must list at least one email address", name)
		}
		for i, e := range list {
			e = strings.ToLower(strings.TrimSpace(e))
			if !email.MatchString(e) || len(e) > 254 {
				fail("%s entry %d is not a plain email address", name, i+1)
			}
			list[i] = e
		}
	}
	checkEmails("access.allowed_emails", c.Access.AllowedEmails)

	checkListen := func(name, listen string) {
		host, port, err := net.SplitHostPort(listen)
		if n, perr := strconv.ParseUint(port, 10, 16); err != nil || perr != nil || n == 0 {
			fail("%s must be an address and port, such as 127.0.0.1:8717", name)
		} else if ip, err := netip.ParseAddr(host); err != nil || !ip.Unmap().IsLoopback() {
			fail("%s must use a loopback IP address, such as 127.0.0.1", name)
		}
	}
	checkHost := func(name string, host *string) {
		*host = strings.ToLower(*host)
		if !hostname.MatchString(*host) || len(*host) > 253 {
			fail("%s must be the hostname Cloudflare serves, with no scheme or port", name)
		}
	}
	checkListen("listen", c.Listen)
	checkHost("public_host", &c.PublicHost)
	if a := c.Approvals; a != nil {
		checkListen("approvals.listen", a.Listen)
		checkHost("approvals.public_host", &a.PublicHost)
		checkEmails("approvals.allowed_emails", a.AllowedEmails)
		if !audience.MatchString(a.Audience) {
			fail("approvals.audience must be the approval application's 64 character AUD tag")
		}
		// Sharing any of these would let Claude's token reach the page.
		if a.Audience == c.Access.Audience {
			fail("approvals.audience must be different from access.audience. Make a second Access application")
		}
		if a.PublicHost == c.PublicHost {
			fail("approvals.public_host must be different from public_host")
		}
		if a.Listen == c.Listen {
			fail("approvals.listen must be different from listen")
		}
		if a.SettingsFile == "" {
			a.SettingsFile = defaultSettingsFile
		}
		if !filepath.IsAbs(a.SettingsFile) {
			fail("approvals.settings_file must be a full path")
		}
		for _, s := range a.WithoutApproval {
			if !serverAction.MatchString(s) {
				fail("approvals.without_approval entry %q must look like server/action", s)
			}
		}
	}
	if h := c.Heartbeat; h != nil {
		setDefault(&h.EveryMinutes, defaultHeartbeatMinutes)
		if h.EveryMinutes < 1 || h.EveryMinutes > 60 {
			fail("heartbeat.every_minutes must be between 1 and 60")
		}
		if !accountID.MatchString(h.AccountID) {
			fail("heartbeat.cloudflare_account_id must be the 32 character account ID")
		}
		if !filepath.IsAbs(h.TokenFile) {
			fail("heartbeat.token_file must be a full path")
		}
		from := []string{h.From}
		checkEmails("heartbeat.from", from)
		h.From = from[0]
		checkEmails("heartbeat.to", h.To)
		seen := map[string]bool{}
		for _, w := range h.Websites {
			if w.Server == "" || seen[w.Server] {
				fail("heartbeat.websites must name a different server in each entry")
			}
			seen[w.Server] = true
			u, err := url.Parse(w.URL)
			if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || len(w.URL) > 500 {
				fail("heartbeat.websites entry for %q must be a plain https:// address", w.Server)
			}
		}
		if s := h.Session; s != nil {
			if !fireURL.MatchString(s.URL) {
				fail("heartbeat.session.url must be the address Claude Code shows for the task's API trigger")
			}
			if !filepath.IsAbs(s.TokenFile) {
				fail("heartbeat.session.token_file must be a full path")
			}
		}
		if len(h.To) > maxHeartbeatEmails {
			fail("heartbeat.to can list up to %d addresses", maxHeartbeatEmails)
		}
	}
	if !username.MatchString(c.SSH.User) || c.SSH.User == "root" {
		fail("ssh.user must be an unprivileged Linux user name")
	}
	for name, p := range map[string]string{
		"ssh.key_file": c.SSH.KeyFile, "servers_file": c.ServersFile,
		"lock_file": c.LockFile, "audit_log": c.AuditLog,
	} {
		if !filepath.IsAbs(p) {
			fail("%s must be a full path", name)
		}
	}

	setDefault(&c.Limits.RequestsPerMinute, defaultRequestsPerMinute)
	setDefault(&c.Limits.ConcurrentCalls, defaultConcurrentCalls)
	setDefault(&c.Limits.CallTimeoutSeconds, defaultCallTimeout)
	inRange := func(name string, v, max int) {
		if v < 1 || v > max {
			fail("%s must be between 1 and %d", name, max)
		}
	}
	inRange("limits.requests_per_minute", c.Limits.RequestsPerMinute, 600)
	inRange("limits.concurrent_calls", c.Limits.ConcurrentCalls, 32)
	inRange("limits.call_timeout_seconds", c.Limits.CallTimeoutSeconds, maxCallTimeout)
	return errors.Join(errs...)
}

func setDefault(v *int, d int) {
	if *v == 0 {
		*v = d
	}
}
