// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/syslog"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"cooperpear/internal/gateway/config"
	"cooperpear/internal/gateway/email"
	"cooperpear/internal/gateway/heartbeat"
	"cooperpear/internal/gateway/lock"
	"cooperpear/internal/gateway/sshx"
	"cooperpear/internal/gateway/targets"
)

// record notes an administrator's change in the system log. It does not write
// to the audit file: the service owns that folder, and root should not open
// files another user controls.
var record = func(message string) error {
	w, err := syslog.New(syslog.LOG_NOTICE|syslog.LOG_AUTHPRIV, "cooperpear-gateway")
	if err != nil {
		return err
	}
	defer w.Close()
	return w.Notice(message)
}

func note(out io.Writer, format string, args ...any) {
	message := fmt.Sprintf(format, args...)
	fmt.Fprintln(out, message)
	if err := record(message); err != nil {
		fmt.Fprintln(out, "Warning: this change was not written to the system log:", err)
	}
}

func checkCommand(path string, out io.Writer) error {
	c, err := config.Load(path)
	if err != nil {
		return err
	}
	if _, err := targets.NewSelf(c.OwnAddresses, hostKeyDir); err != nil {
		return err
	}
	servers, err := targets.File(c.ServersFile).Load()
	if err != nil {
		return err
	}
	if _, err := sshx.LoadKey(c.SSH.KeyFile); err != nil {
		return err
	}
	if h := c.Heartbeat; h != nil {
		if _, err := email.New(h.AccountID, h.TokenFile, h.From, h.To); err != nil {
			return err
		}
		for _, w := range h.Websites {
			if !slices.ContainsFunc(servers, func(s *targets.Server) bool { return s.Name == w.Server }) {
				fmt.Fprintf(out, "Warning: the heartbeat has a web address for %q, but there is no server with that name.\n", w.Server)
			}
		}
		if s := h.Session; s != nil {
			if _, err := heartbeat.NewSession(s.URL, s.TokenFile); err != nil {
				return err
			}
		}
	}
	fmt.Fprintf(out, "The settings are valid. %d servers, %d allowed emails.\n", len(servers), len(c.Access.AllowedEmails))
	return nil
}

// heartbeatTest sends one email, so a person can see that alerts will arrive.
func heartbeatTest(ctx context.Context, path string, out io.Writer) error {
	c, err := config.Load(path)
	if err != nil {
		return err
	}
	h := c.Heartbeat
	if h == nil {
		return errors.New("the heartbeat is off. See the heartbeat part of docs/GATEWAY.md")
	}
	mail, err := email.New(h.AccountID, h.TokenFile, h.From, h.To)
	if err != nil {
		return err
	}
	if err := mail.Send(ctx, "CooperPear: test", "This is a test. Heartbeat emails from your gateway will reach you here.\n"); err != nil {
		return err
	}
	fmt.Fprintf(out, "Cloudflare accepted a test email to %s. Check that it arrives, and look in spam too.\n", strings.Join(h.To, ", "))
	return nil
}

// heartbeatTestSession starts one session, so a person can see that it works.
func heartbeatTestSession(ctx context.Context, path string, out io.Writer) error {
	c, err := config.Load(path)
	if err != nil {
		return err
	}
	if c.Heartbeat == nil || c.Heartbeat.Session == nil {
		return errors.New("the heartbeat does not start sessions. See the heartbeat part of docs/GATEWAY.md")
	}
	session, err := heartbeat.NewSession(c.Heartbeat.Session.URL, c.Heartbeat.Session.TokenFile)
	if err != nil {
		return err
	}
	address, err := session.Start(ctx, "CooperPear heartbeat. This is a test and nothing is wrong. List the servers, say whether you can reach them, and change nothing.")
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "Started a test session:", address)
	return nil
}

func lockCommand(path, command string, out io.Writer) error {
	c, err := config.Load(path)
	if err != nil {
		return err
	}
	f := lock.File(c.LockFile)
	switch command {
	case "lock":
		if err := f.Lock(); err != nil {
			return fmt.Errorf("NOT locked: %w. To cut access another way, stop the service", err)
		}
		note(out, "Locked. Running calls are cut off within a second.")
		fmt.Fprintln(out, "Work already started on a server can carry on there. Run cooperpear-guard lock on that server to stop it.")
	case "unlock":
		if err := f.Unlock(); err != nil {
			return err
		}
		note(out, "Unlocked.")
	default:
		if f.Locked() {
			fmt.Fprintln(out, "Locked.")
		} else {
			fmt.Fprintln(out, "Unlocked.")
		}
	}
	return nil
}

func serverCommand(ctx context.Context, path string, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	c, err := config.Load(path)
	if err != nil {
		return err
	}
	file := targets.File(c.ServersFile)
	servers, err := file.Load()
	if err != nil {
		return err
	}
	command, rest := args[0], args[1:]
	find := func(name string) (int, error) {
		i := slices.IndexFunc(servers, func(s *targets.Server) bool { return s.Name == name })
		if i < 0 {
			return 0, fmt.Errorf("there is no server called %q", name)
		}
		return i, nil
	}

	switch command {
	case "list":
		if len(rest) != 0 {
			return errUsage
		}
		for _, s := range servers {
			state := "active"
			if s.Revoked {
				state = "revoked"
			}
			fmt.Fprintf(out, "%s\t%s\t%s port %d\t%s\n", s.Name, state, s.Address, s.Port, s.Fingerprint())
		}
		return nil
	case "add", "repin":
		self, err := targets.NewSelf(c.OwnAddresses, hostKeyDir)
		if err != nil {
			return err
		}
		scan := (&sshx.Dialer{Connect: self.Connect, OwnKey: self.OwnKey}).ScanHostKey
		return pin(ctx, file, servers, command, rest, scan, out)
	case "revoke", "restore", "remove":
		if len(rest) != 1 {
			return errUsage
		}
		i, err := find(rest[0])
		if err != nil {
			return err
		}
		done := map[string]string{
			"revoke":  "Revoked %s. Running calls to it are cut off within a second.",
			"restore": "Restored %s.",
			"remove":  "Removed %s. Its guard, user and key entry are still on that server.",
		}[command]
		if command == "remove" {
			servers = slices.Delete(servers, i, i+1)
		} else {
			servers[i].Revoked = command == "revoke"
		}
		if err := file.Save(servers); err != nil {
			return err
		}
		note(out, done, rest[0])
		return nil
	}
	return errUsage
}

type scanner func(ctx context.Context, address string, port int) (ssh.PublicKey, error)

// pin adds a server or replaces its host key. Without a fingerprint it only
// shows what it found, so no key is ever trusted on first sight.
func pin(ctx context.Context, file targets.File, servers []*targets.Server, command string, args []string, scan scanner, out io.Writer) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	port := 22
	if command == "add" {
		flags.IntVar(&port, "port", 22, "")
	}
	want := flags.String("fingerprint", "", "")
	if flags.Parse(args) != nil {
		return errUsage
	}
	args = flags.Args()

	var entry *targets.Server
	i := -1
	if len(args) > 0 {
		i = slices.IndexFunc(servers, func(s *targets.Server) bool { return s.Name == args[0] })
	}
	switch {
	case command == "add" && len(args) == 2:
		if i >= 0 {
			return fmt.Errorf("there is already a server called %q", args[0])
		}
		entry = &targets.Server{Name: args[0], Address: args[1], Port: port}
	case command == "repin" && len(args) == 1:
		if i < 0 {
			return fmt.Errorf("there is no server called %q", args[0])
		}
		copied := *servers[i]
		entry = &copied
	default:
		return errUsage
	}

	key, err := scan(ctx, entry.Address, entry.Port)
	if err != nil {
		return err
	}
	found := ssh.FingerprintSHA256(key)
	fmt.Fprintf(out, "Server:   %s\nAddress:  %s port %d\n", entry.Name, entry.Address, entry.Port)
	if command == "repin" {
		fmt.Fprintf(out, "Old key:  %s\n", entry.Fingerprint())
	}
	fmt.Fprintf(out, "Host key: %s (%s)\n", found, key.Type())
	entry.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	if err := entry.Check(); err != nil {
		return err
	}
	if *want == "" {
		fmt.Fprintf(out, `
Nothing has been changed.
Check the fingerprint first. Sign in to that server the way you normally do and run:

  for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done

If one line matches exactly, run this command again with -fingerprint and that value.
If none matches, stop. Something may be sitting between the gateway and the server.
`)
		return nil
	}
	if *want != found {
		return fmt.Errorf("the server showed a different host key from the one you gave, so nothing was changed")
	}
	if i >= 0 {
		servers[i] = entry
	} else {
		servers = append(servers, entry)
	}
	if err := file.Save(servers); err != nil {
		return err
	}
	if command == "add" {
		note(out, "Added %s with host key %s.", entry.Name, found)
	} else {
		note(out, "Pinned a new host key for %s: %s.", entry.Name, found)
	}
	return nil
}
