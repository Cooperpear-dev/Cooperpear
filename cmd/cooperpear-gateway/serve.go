// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"cooperpear/internal/gateway/access"
	"cooperpear/internal/gateway/approvals"
	"cooperpear/internal/gateway/audit"
	"cooperpear/internal/gateway/config"
	"cooperpear/internal/gateway/email"
	"cooperpear/internal/gateway/heartbeat"
	"cooperpear/internal/gateway/limits"
	"cooperpear/internal/gateway/lock"
	"cooperpear/internal/gateway/mcpserver"
	"cooperpear/internal/gateway/settings"
	"cooperpear/internal/gateway/sshx"
	"cooperpear/internal/gateway/targets"
	"cooperpear/internal/gateway/updates"
)

const hostKeyDir = "/etc/ssh"

// build makes the HTTP handler. It fails if anything needed is missing, and
// sign-in is always needed.
func build(c *config.Config, self *targets.Self, logs io.Writer, news *updates.Checker) (handler, approvalPage http.Handler, monitor *heartbeat.Monitor, err error) {
	checker, err := access.New(c.Access.Issuer(), c.Access.Audience, c.Access.AllowedEmails)
	if err != nil {
		return nil, nil, nil, err
	}
	signer, err := sshx.LoadKey(c.SSH.KeyFile)
	if err != nil {
		return nil, nil, nil, err
	}
	servers := targets.File(c.ServersFile)
	if _, err := servers.Load(); err != nil {
		return nil, nil, nil, fmt.Errorf("server list: %w", err)
	}
	// Standard output reaches the journal, which this service can't edit.
	trail, err := audit.Open(c.AuditLog, logs)
	if err != nil {
		return nil, nil, nil, err
	}
	g := &mcpserver.Gateway{
		Lock:        lock.File(c.LockFile),
		Servers:     servers,
		Audit:       trail,
		Limits:      limits.New(c.Limits.RequestsPerMinute, c.Limits.ConcurrentCalls),
		Dialer:      &sshx.Dialer{User: c.SSH.User, Signer: signer, Connect: self.Connect, OwnKey: self.OwnKey},
		CallTimeout: c.Limits.CallTimeout(),
		Log:         slog.New(slog.NewTextHandler(os.Stderr, nil)),
		Version:     version,
		Updates:     news,
		ShowSelf:    true,
	}
	if a := c.Approvals; a != nil {
		// Its own checker, for its own audience.
		approvers, err := access.New(c.Access.Issuer(), a.Audience, a.AllowedEmails)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("approvals: %w", err)
		}
		store := approvals.NewStore()
		choices := &settings.File{Path: a.SettingsFile}
		g.Approvals = &mcpserver.Approvals{Store: store, PublicHost: a.PublicHost, Without: a.WithoutApproval, Settings: choices, Access: approvals.NewAccessStore()}
		if h := c.Heartbeat; h != nil {
			if g.Approvals.Email, err = tellApprovers(h, a.AllowedEmails); err != nil {
				return nil, nil, nil, fmt.Errorf("approvals: %w", err)
			}
		}
		approvalPage = (&approvals.Page{Store: store, Audit: trail, Lock: g.Lock, Log: g.Log,
			Servers: servers, Settings: choices, Access: g.Approvals.Access, Modes: g.Modes, Info: g.Info,
			GuardNotice: g.GuardNotice, GatewayNotice: news.Self}).Handler(approvers, a.PublicHost)
	}
	if h := c.Heartbeat; h != nil {
		mail, err := email.New(h.AccountID, h.TokenFile, h.From, h.To)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("heartbeat: %w", err)
		}
		g.Websites = map[string]string{}
		for _, w := range h.Websites {
			g.Websites[w.Server] = w.URL
		}
		monitor = &heartbeat.Monitor{Servers: servers, Lock: g.Lock, Audit: trail, Log: g.Log,
			Every: h.Every(), Check: g.Probe, Send: mail.Send}
		if s := h.Session; s != nil {
			session, err := heartbeat.NewSession(s.URL, s.TokenFile)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("heartbeat: %w", err)
			}
			monitor.StartSession, monitor.Fixable = session.Start, mcpserver.ProbeFixable
		}
	}
	return g.Handler(checker, c.PublicHost, c.Limits.RequestsPerMinute), approvalPage, monitor, nil
}

// tellApprovers returns a function that emails each person who can approve. It
// uses the heartbeat's sender. Each gets their own message, so one address that
// Cloudflare refuses can't go unnoticed.
func tellApprovers(h *config.Heartbeat, to []string) (func(ctx context.Context, a approvals.Access, link string) error, error) {
	var senders []*email.Sender
	for _, address := range to {
		s, err := email.New(h.AccountID, h.TokenFile, h.From, []string{address})
		if err != nil {
			return nil, err
		}
		senders = append(senders, s)
	}
	return func(ctx context.Context, a approvals.Access, link string) error {
		subject, text, html := a.Message(link)
		errs := make([]error, len(senders))
		var wg sync.WaitGroup
		for i, s := range senders {
			wg.Go(func() { errs[i] = s.SendHTML(ctx, subject, text, html) })
		}
		wg.Wait()
		return errors.Join(errs...)
	}, nil
}

func serve(ctx context.Context, path string) error {
	if os.Geteuid() == 0 {
		return errors.New("refusing to run as root, use the systemd service")
	}
	c, err := config.Load(path)
	if err != nil {
		return err
	}
	self, err := targets.NewSelf(c.OwnAddresses, hostKeyDir)
	if err != nil {
		return err
	}
	news := &updates.Checker{Gateway: version, ShowGateway: true, Log: slog.New(slog.NewTextHandler(os.Stderr, nil))}
	handler, approvalPage, monitor, err := build(c, self, os.Stdout, news)
	if err != nil {
		return err
	}
	done := make(chan error, 2)
	var servers []*http.Server
	defer func() {
		for _, s := range servers {
			s.Close()
		}
	}()
	start := func(address string, h http.Handler) error {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			return err
		}
		s := &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      c.Limits.CallTimeout() + 30*time.Second,
			IdleTimeout:       2 * time.Minute,
			MaxHeaderBytes:    64 << 10,
		}
		servers = append(servers, s)
		go func() { done <- s.Serve(listener) }()
		fmt.Fprintln(os.Stderr, "Listening on", listener.Addr())
		return nil
	}
	if err := start(c.Listen, handler); err != nil {
		return err
	}
	if approvalPage != nil {
		if err := start(c.Approvals.Listen, approvalPage); err != nil {
			return err
		}
	}
	if c.CheckForUpdates == nil || *c.CheckForUpdates {
		checking, stop := context.WithCancel(ctx)
		defer stop()
		go news.Run(checking)
	}
	if monitor != nil {
		watching, stop := context.WithCancel(ctx)
		defer stop()
		go monitor.Run(watching)
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		wait, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, s := range servers {
			_ = s.Shutdown(wait) // Anything left is closed above.
		}
		return nil
	}
}
