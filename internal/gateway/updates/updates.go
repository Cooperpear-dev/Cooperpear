// SPDX-License-Identifier: AGPL-3.0-only

// Package updates says when a server's guard, or the gateway, should be updated.
//
// It only makes text for people to read. Nothing here can install anything.
package updates

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"cooperpear/internal/siteguard"
	"cooperpear/internal/version"
)

const (
	// NewsURL is a small file in the latest release.
	NewsURL = "https://github.com/Cooperpear-dev/cooperpear/releases/latest/download/versions.json"
	// Guide explains updates.
	Guide = "https://github.com/Cooperpear-dev/cooperpear/blob/main/docs/UPDATES.md"
	// OldestGuard is the oldest guard this gateway still supports.
	// docs/UPDATES.md says when it may move.
	OldestGuard = "v0.1.0-dev"

	checkEvery   = 24 * time.Hour
	checkTimeout = 20 * time.Second
	maxNews      = 16 << 10
)

// News is what the latest release says about versions.
type News struct {
	Latest version.Version
	// SafeGuard and SafeGateway are the oldest versions with no known serious
	// security hole.
	SafeGuard, SafeGateway version.Version
}

// Notice is one thing to tell the owner. Every part of it is the gateway's own
// words, plus version numbers that were checked.
type Notice struct {
	Text    string
	Command string
	// Urgent means a security hole, or a version that is no longer supported.
	Urgent bool
}

func (n Notice) String() string {
	if n.Command == "" {
		return n.Text
	}
	return n.Text + " Command: " + n.Command
}

// Checker knows the newest versions. A nil Checker gives no notices.
type Checker struct {
	// Gateway is this program's own version.
	Gateway string
	// ShowGateway gives notices about the gateway itself. Leave it off where the
	// callers do not run it.
	ShowGateway bool
	Log         *slog.Logger
	// Site is for the hosted version, whose guard comes from our own site. It
	// holds the keys that may sign the list there.
	Site *Site

	url    string // For tests.
	client *http.Client
	mu     sync.Mutex
	news   *News
}

// Site says where our own site keeps its signed list of guards.
type Site struct {
	// List and Guide are addresses. Keys is as in siteguard.Keys.
	List, Guide, Keys string
}

// Run looks for news once a day until ctx ends. Without it, guards are only
// compared with this gateway.
func (c *Checker) Run(ctx context.Context) {
	tick := time.NewTicker(checkEvery)
	defer tick.Stop()
	for {
		if err := c.check(ctx); err != nil && ctx.Err() == nil {
			c.Log.Warn("could not check for a new version, it will be tried again tomorrow", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (c *Checker) check(ctx context.Context) error {
	address, client := c.url, c.client
	if address == "" {
		address = NewsURL
		if c.Site != nil {
			address = c.Site.List
		}
	}
	if client == nil {
		client = newClient()
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	// The same for everyone, so it says nothing about this gateway.
	req.Header.Set("User-Agent", "CooperPear")
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxNews+1))
	if err != nil {
		return err
	}
	parse := parseNews
	if c.Site != nil {
		parse = c.Site.open
	}
	news, err := parse(data)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.news = news
	c.mu.Unlock()
	return nil
}

func (s *Site) open(data []byte) (*News, error) {
	keys, err := siteguard.Keys(s.Keys)
	if err != nil {
		return nil, err
	}
	l, err := siteguard.Open(data, keys)
	if err != nil {
		return nil, err
	}
	return &News{Latest: l.Version, SafeGuard: l.Safe}, nil
}

func newClient() *http.Client {
	return &http.Client{CheckRedirect: func(r *http.Request, via []*http.Request) error {
		// GitHub keeps release files on another of its own hosts.
		host := r.URL.Hostname()
		if len(via) > 5 || r.URL.Scheme != "https" || (host != "github.com" && !strings.HasSuffix(host, ".githubusercontent.com")) {
			return errors.New("the redirect leads somewhere unexpected")
		}
		return nil
	}}
}

// parseNews ignores fields it does not know, because an old gateway has to
// read the file of a much newer release.
func parseNews(data []byte) (*News, error) {
	if len(data) > maxNews {
		return nil, errors.New("the version file is too large")
	}
	var raw struct {
		Latest      string `json:"latest"`
		SafeGuard   string `json:"safe_guard"`
		SafeGateway string `json:"safe_gateway"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, errors.New("the version file is not valid JSON")
	}
	var n News
	for _, f := range []struct {
		text string
		to   *version.Version
	}{{raw.Latest, &n.Latest}, {raw.SafeGuard, &n.SafeGuard}, {raw.SafeGateway, &n.SafeGateway}} {
		v, ok := version.Parse(f.text)
		if !ok {
			return nil, errors.New("the version file has a version that is not valid")
		}
		*f.to = v
	}
	if n.Latest.Before(n.SafeGuard) || n.Latest.Before(n.SafeGateway) {
		return nil, errors.New("the version file does not add up")
	}
	return &n, nil
}

func (c *Checker) latest() *News {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.news
}

const (
	guardCommand   = "sudo cooperpear-guard update"
	gatewayCommand = "sudo cooperpear-gateway update"
)

// Guard says whether a server's guard needs an update. The version comes from
// the server, so it is never shown unless it parses.
func (c *Checker) Guard(server, reported string) *Notice {
	if c == nil {
		return nil
	}
	guide := Guide
	if c.Site != nil {
		guide = c.Site.Guide
	}
	v, ok := version.Parse(reported)
	if !ok {
		return &Notice{Urgent: true,
			Text: fmt.Sprintf("The guard on %s gives no version number, so it is a test build or from before the first release. Install a release on that server: %s", server, guide)}
	}
	// A guard newer than the gateway is fine. See docs/UPDATES.md.
	target, known := version.Parse(c.Gateway)
	news := c.latest()
	if news != nil && (!known || target.Before(news.Latest)) {
		target, known = news.Latest, true
	}
	if !known || !v.Before(target) {
		return nil
	}
	oldest, _ := version.Parse(OldestGuard)
	n := &Notice{Command: guardCommand}
	switch {
	case news != nil && v.Before(news.SafeGuard):
		n.Urgent = true
		n.Text = fmt.Sprintf("SECURITY: the guard on %s is %s, which has a known security hole. Update it to %s now, by running one command on that server.", server, v, target)
	case v.Before(oldest):
		n.Urgent = true
		n.Text = fmt.Sprintf("The guard on %s is %s, which is too old to be supported. Some tools may fail. Update it to %s by running one command on that server.", server, v, target)
	default:
		n.Text = fmt.Sprintf("An update is available for the guard on %s: %s, now on %s. It still works as it is. To update, run one command on that server.", server, target, v)
	}
	return n
}

// Self says whether this gateway needs an update.
func (c *Checker) Self() *Notice {
	if c == nil || !c.ShowGateway {
		return nil
	}
	news := c.latest()
	v, ok := version.Parse(c.Gateway)
	if news == nil || !ok || !v.Before(news.Latest) {
		return nil
	}
	if v.Before(news.SafeGateway) {
		return &Notice{Urgent: true, Command: gatewayCommand,
			Text: fmt.Sprintf("SECURITY: this gateway is %s, which has a known security hole. Update it to %s now, by running one command on the gateway.", v, news.Latest)}
	}
	return &Notice{Command: gatewayCommand,
		Text: fmt.Sprintf("An update is available for the gateway: %s, now on %s. To update, run one command on the gateway.", news.Latest, v)}
}
