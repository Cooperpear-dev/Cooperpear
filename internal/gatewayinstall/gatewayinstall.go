// SPDX-License-Identifier: AGPL-3.0-only

// Package gatewayinstall installs, upgrades and removes the gateway.
package gatewayinstall

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	deploy "cooperpear/deploy/gateway"
	"cooperpear/internal/gateway/config"
	"cooperpear/internal/gateway/email"
	"cooperpear/internal/gateway/heartbeat"
	"cooperpear/internal/gateway/sshx"
	"cooperpear/internal/gateway/targets"
	"cooperpear/internal/install"
	"cooperpear/internal/selfupdate"
)

const (
	account     = "cooperpear-gateway"
	program     = "/usr/local/bin/cooperpear-gateway"
	etc         = "/etc/cooperpear-gateway"
	marker      = etc + "/installed"
	configFile  = etc + "/config.json"
	keyFile     = etc + "/ssh_key"
	serversFile = etc + "/servers.json"
	lockFile    = etc + "/lock"
	tokenFile   = etc + "/email_token"
	sessionFile = etc + "/session_token"
	logDir      = "/var/log/cooperpear-gateway"
	stateDir    = "/var/lib/cooperpear-gateway"
	unitName    = "cooperpear-gateway.service"
	unitFile    = "/etc/systemd/system/" + unitName
	rotateFile  = "/etc/logrotate.d/cooperpear-gateway"
	markerText  = "Written by the CooperPear installer. It tells upgrade and uninstall that these files are ours.\n"
)

// Options are the choices made on the command line.
type Options struct {
	Host, Team, Audience, Emails string
	// The approval page is set up only if ApproveHost is given.
	ApproveHost, ApproveAudience string
	// The heartbeat is set up only if AlertAccount or AlertFrom is given.
	AlertAccount, AlertFrom, AlertTo string
	// SessionURL lets the heartbeat start Claude Code sessions.
	SessionURL string
	// CheckURL is a server and a web address to check, as NAME=ADDRESS. An empty
	// address stops that check.
	CheckURL      string
	Yes, KeepLogs bool
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func checkSystem() error {
	if os.Geteuid() != 0 {
		return errors.New("run this as root, with sudo")
	}
	if !exists("/run/systemd/system") {
		return errors.New("this server does not run systemd")
	}
	return nil
}

// settings starts from the current file, if there is one, and changes only
// what was given. It asks for whatever is missing.
func (o Options) settings(old []byte, in *bufio.Reader, out io.Writer) ([]byte, error) {
	c := &config.Config{
		Listen: "127.0.0.1:8717", ServersFile: serversFile, LockFile: lockFile,
		AuditLog: logDir + "/audit.jsonl", SSH: config.SSH{User: "cooperpear", KeyFile: keyFile},
	}
	if old != nil {
		if o.Host+o.Team+o.Audience+o.Emails+o.ApproveHost+o.ApproveAudience+o.AlertAccount+o.AlertFrom+o.AlertTo+o.SessionURL+o.CheckURL == "" {
			_, err := config.Parse(old)
			return old, err
		}
		var err error
		if c, err = config.Parse(old); err != nil {
			return nil, err
		}
	}
	emails := strings.Join(c.Access.AllowedEmails, ",")
	for _, f := range []struct {
		value           *string
		given, question string
	}{
		{&c.PublicHost, o.Host, "The hostname Claude will use, such as mcp.example.com"},
		{&c.Access.TeamDomain, o.Team, "Your Cloudflare team domain, such as example-team.cloudflareaccess.com"},
		{&c.Access.Audience, o.Audience, "The Access application's AUD tag. It is 64 characters, on the application's page in Cloudflare"},
		{&emails, o.Emails, "The email address allowed to sign in. Put commas between several"},
	} {
		if f.given != "" {
			*f.value = f.given
		}
		if *f.value != "" {
			continue
		}
		if o.Yes {
			return nil, errors.New("-host, -team, -audience and -emails are all needed with -yes")
		}
		fmt.Fprintf(out, "%s:\n> ", f.question)
		line, err := in.ReadString('\n')
		if err != nil {
			return nil, errors.New("no answer, so nothing was changed")
		}
		*f.value = strings.TrimSpace(line)
	}
	c.Access.AllowedEmails = strings.Split(emails, ",")
	if err := o.approvals(c, old == nil, in, out); err != nil {
		return nil, err
	}
	if err := o.heartbeat(c); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	// The gateway's own checks have the last word.
	if _, err := config.Parse(data); err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// approvals fills in the approval page's settings, or leaves it turned off.
func (o Options) approvals(c *config.Config, first bool, in *bufio.Reader, out io.Writer) error {
	host, audience := o.ApproveHost, o.ApproveAudience
	ask := func(question string) (string, error) {
		fmt.Fprintf(out, "%s:\n> ", question)
		line, err := in.ReadString('\n')
		if err != nil {
			return "", errors.New("no answer, so nothing was changed")
		}
		return strings.TrimSpace(line), nil
	}
	var err error
	if first && host == "" && audience == "" && !o.Yes {
		host, err = ask("To set what AI agents can do on a web page, and approve changes there, give a second hostname, such as approve.example.com. Leave it empty to go without")
		if err != nil {
			return err
		}
	}
	if host == "" && audience == "" {
		return nil
	}
	if c.Approvals == nil {
		c.Approvals = &config.Approvals{Listen: "127.0.0.1:8718", AllowedEmails: append([]string{}, c.Access.AllowedEmails...)}
	}
	if host != "" {
		c.Approvals.PublicHost = host
	}
	if audience == "" && c.Approvals.Audience == "" && !o.Yes {
		if audience, err = ask("The AUD tag of its own Access application. It must not be the one above"); err != nil {
			return err
		}
	}
	if audience != "" {
		c.Approvals.Audience = audience
	}
	return nil
}

// heartbeat fills in the heartbeat's settings, or leaves it as it is.
func (o Options) heartbeat(c *config.Config) error {
	if o.AlertAccount+o.AlertFrom+o.AlertTo+o.SessionURL+o.CheckURL == "" {
		return nil
	}
	h := c.Heartbeat
	if h == nil {
		if o.AlertAccount == "" || o.AlertFrom == "" {
			return errors.New("-alert-account and -alert-from are both needed to turn on the heartbeat")
		}
		h = &config.Heartbeat{TokenFile: tokenFile, To: append([]string{}, c.Access.AllowedEmails...)}
		c.Heartbeat = h
	}
	if o.AlertAccount != "" {
		h.AccountID = o.AlertAccount
	}
	if o.AlertFrom != "" {
		h.From = o.AlertFrom
	}
	if o.AlertTo != "" {
		h.To = strings.Split(o.AlertTo, ",")
	}
	if o.CheckURL != "" {
		name, address, ok := strings.Cut(o.CheckURL, "=")
		if !ok || name == "" {
			return errors.New("-check-url must look like web-1=https://app.example.com/")
		}
		h.Websites = slices.DeleteFunc(h.Websites, func(w config.Website) bool { return w.Server == name })
		if address != "" {
			h.Websites = append(h.Websites, config.Website{Server: name, URL: address})
		}
	}
	if o.SessionURL != "" {
		h.Session = &config.Session{URL: o.SessionURL, TokenFile: sessionFile}
	}
	return nil
}

// tokens returns the token files the settings need. It asks for any that are
// not there yet.
func (o Options) tokens(c *config.Config, in *bufio.Reader, out io.Writer) (files []install.File, err error) {
	add := func(path, what string, parse func(string) (string, error)) error {
		data, err := os.ReadFile(path)
		switch {
		case err == nil:
			// The gateway won't start with a bad token, so stop before changing anything.
			if _, err := parse(string(data)); err != nil {
				return fmt.Errorf("%s: %w, so nothing was changed. Correct or delete that file", path, err)
			}
		case !errors.Is(err, fs.ErrNotExist):
			return err
		case o.Yes:
			return fmt.Errorf("the heartbeat needs %s. Run this without -yes to be asked for it, or put it in %s first", what, path)
		default:
			if data, err = askToken(what, parse, in, out); err != nil {
				return err
			}
		}
		files = append(files, install.File{Path: path, Data: data, Mode: 0o440, Group: account, Hide: true})
		return nil
	}
	h := c.Heartbeat
	if h != nil && h.TokenFile == tokenFile {
		if err := add(tokenFile, "the Cloudflare API token that can send email", email.ParseToken); err != nil {
			return nil, err
		}
	}
	if h != nil && h.Session != nil && h.Session.TokenFile == sessionFile {
		if err := add(sessionFile, "the token of the Claude Code scheduled task", heartbeat.ParseSessionToken); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// askToken reads a token without showing it.
func askToken(what string, parse func(string) (string, error), in *bufio.Reader, out io.Writer) ([]byte, error) {
	fmt.Fprintf(out, "Paste %s. It will not be shown:\n> ", what)
	hide, show := exec.Command("stty", "-echo"), exec.Command("stty", "echo")
	hide.Stdin, show.Stdin = os.Stdin, os.Stdin
	var notTerminal *exec.ExitError
	switch err := hide.Run(); {
	case err == nil:
		defer func() {
			_ = show.Run()
			fmt.Fprintln(out)
		}()
	case !errors.As(err, &notTerminal): // From a pipe, nothing shows it.
		return nil, errors.New("the terminal can't hide what you type, so the token was not asked for")
	}
	line, err := in.ReadString('\n')
	if err != nil {
		return nil, errors.New("no answer, so nothing was changed")
	}
	token, err := parse(line)
	if err != nil {
		return nil, fmt.Errorf("%w, so nothing was changed", err)
	}
	return []byte(token + "\n"), nil
}

// newKey makes the key pair. The private half goes to the file and nowhere
// else.
func newKey() error {
	gid, err := install.GroupID(account)
	if err != nil {
		return err
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	defer clear(private)
	block, err := ssh.MarshalPrivateKey(private, "cooperpear-gateway")
	if err != nil {
		return err
	}
	data := pem.EncodeToMemory(block)
	defer clear(data)
	f, err := os.OpenFile(keyFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if err := errors.Join(werr, f.Chown(0, gid), f.Chmod(0o440), f.Sync(), f.Close()); err != nil {
		return errors.Join(err, os.Remove(keyFile))
	}
	return nil
}

// Install sets the gateway up, or upgrades it. An upgrade keeps the settings,
// servers, key and lock.
func Install(o Options, stdin io.Reader, out io.Writer) error {
	if err := checkSystem(); err != nil {
		return err
	}
	if err := install.RootOnly(filepath.Dir(program)); err != nil {
		return err
	}
	in := bufio.NewReader(stdin)
	if !exists(marker) {
		if _, err := user.Lookup(account); err == nil {
			return fmt.Errorf("there is already a user called %s that CooperPear did not create, so nothing was changed", account)
		}
		for _, path := range []string{etc, unitFile, rotateFile} {
			if exists(path) {
				return fmt.Errorf("%s already exists and CooperPear did not create it, so nothing was changed", path)
			}
		}
	}
	old, err := os.ReadFile(configFile)
	if err != nil {
		old = nil
	}
	settings, err := o.settings(old, in, out)
	if err != nil {
		return err
	}
	c, err := config.Parse(settings)
	if err != nil {
		return err
	}
	tokens, err := o.tokens(c, in, out)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	binary, err := os.ReadFile(exe)
	if err != nil {
		return err
	}

	var plan install.Plan
	// The marker comes first, so a failed install can be run again or undone.
	if !exists(marker) {
		plan.Dir(etc, "root", "root", 0o755)
		plan.Put(install.File{Path: marker, Data: []byte(markerText), Mode: 0o644})
	}
	plan.User(account, "/nonexistent", "/usr/sbin/nologin")
	plan.Dir(etc, "root", account, 0o750)
	plan.Put(install.File{Path: program, Data: binary, Mode: 0o755, Hide: true})
	plan.Put(install.File{Path: configFile, Data: settings, Mode: 0o640, Group: account})
	if !exists(serversFile) {
		plan.Put(install.File{Path: serversFile, Data: []byte("{\n  \"servers\": []\n}\n"), Mode: 0o640, Group: account})
	}
	if !exists(lockFile) {
		plan.Put(install.File{Path: lockFile, Data: []byte("locked\n"), Mode: 0o644})
	}
	if !exists(keyFile) {
		plan.Add("Create a new SSH key in "+keyFile+". Only root and the gateway can read it, and it is never shown", newKey)
	}
	for _, f := range tokens {
		plan.Put(f)
	}
	plan.Put(install.File{Path: unitFile, Data: []byte(deploy.Service), Mode: 0o644})
	if exists("/etc/logrotate.d") {
		plan.Put(install.File{Path: rotateFile, Data: []byte(deploy.Logrotate), Mode: 0o644})
	}
	if len(plan.Changes) > 0 || install.Command("systemctl", "is-active", "--quiet", unitName) != nil {
		plan.Add("Start the gateway, now and after each restart", func() error {
			if _, err := sshx.LoadKey(keyFile); err != nil {
				return err
			}
			if err := errors.Join(install.Command("systemctl", "daemon-reload"),
				install.Command("systemctl", "enable", "--quiet", unitName),
				install.Command("systemctl", "restart", unitName)); err != nil {
				return err
			}
			time.Sleep(time.Second) // Long enough for a bad setting to stop it.
			if err := install.Command("systemctl", "is-active", "--quiet", unitName); err != nil {
				return errors.New("the gateway did not stay up. See: journalctl -u cooperpear-gateway")
			}
			return nil
		})
	}
	if err := plan.Run(in, out, o.Yes); err != nil {
		return err
	}
	fmt.Fprintf(out, "\nThe gateway is installed and listens on %s only.\n\n", c.Listen)
	if install.Command("systemctl", "is-active", "--quiet", "cloudflared.service") != nil {
		fmt.Fprintf(out, "Cloudflare Tunnel is not running here yet. Set one up in the Cloudflare dashboard,\nand point %s at http://%s\n\n", c.PublicHost, c.Listen)
	}
	if c.Approvals != nil {
		fmt.Fprintf(out, "The approval and settings pages are on. Point %s at http://%s in the same tunnel,\nand give it its own Access application with Managed OAuth turned off.\nThen choose what Claude can do on each server at https://%s/servers\n\n", c.Approvals.PublicHost, c.Approvals.Listen, c.Approvals.PublicHost)
	}
	if c.Heartbeat != nil {
		fmt.Fprint(out, "The heartbeat is on. Check that its emails arrive: sudo cooperpear-gateway heartbeat test\n\n")
	}
	return Invite(out)
}

// Invite prints the command that adds a server.
func Invite(out io.Writer) error {
	signer, err := sshx.LoadKey(keyFile)
	if err != nil {
		return err
	}
	public := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	fmt.Fprintf(out, `To add a server, copy the cooperpear-guard program to it and run this there:

  sudo ./cooperpear-guard install -from %s -key '%s'

Check that %s is the address the server will see this gateway come from.
It asks for the most AI agents may ever do there. It then prints the command to run back here.

New gateways start locked. When you are ready: sudo cooperpear-gateway unlock
`, ownAddress(), public, ownAddress())
	return nil
}

// ownAddress guesses the address other servers see. A public one wins.
func ownAddress() string {
	addrs, _ := net.InterfaceAddrs()
	private := "GATEWAY-IP"
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil || !p.Addr().Is4() || !p.Addr().IsGlobalUnicast() {
			continue
		}
		if !p.Addr().IsPrivate() {
			return p.Addr().String()
		}
		if private == "GATEWAY-IP" {
			private = p.Addr().String()
		}
	}
	return private
}

// Uninstall removes everything the installer added, including the SSH key.
func Uninstall(o Options, in io.Reader, out io.Writer) error {
	if err := checkSystem(); err != nil {
		return err
	}
	if !exists(marker) {
		return errors.New("the CooperPear gateway is not installed here")
	}
	if servers, err := targets.File(serversFile).Load(); err == nil && len(servers) > 0 {
		var names []string
		for _, s := range servers {
			names = append(names, s.Name)
		}
		fmt.Fprintf(out, "These servers still have the guard. Run cooperpear-guard uninstall on each: %s\n\n", strings.Join(names, ", "))
	}
	var plan install.Plan
	plan.Add("Stop the gateway and delete "+unitFile, func() error {
		_ = install.Command("systemctl", "disable", "--now", unitName) // It may be gone already.
		return errors.Join(os.RemoveAll(unitFile), install.Command("systemctl", "daemon-reload"))
	})
	plan.Remove(rotateFile)
	if o.KeepLogs {
		fmt.Fprintf(out, "The audit log in %s will be kept.\n", logDir)
	} else {
		plan.Remove(logDir)
	}
	plan.Remove(stateDir)
	plan.Remove(selfupdate.StateDir)
	if _, err := user.Lookup(account); err == nil {
		plan.Add("Delete the user "+account, func() error { return install.DeleteUser(account) })
	}
	if o.KeepLogs && exists(logDir) {
		// After the user is gone, so nothing of theirs can interfere. A later
		// user could be given the same number, and would own the log.
		plan.Add("Give "+logDir+" and everything in it to root", func() error { return install.GiveToRoot(logDir) })
	}
	plan.Remove(program)
	plan.Remove(etc) // Last, so a failed uninstall can be run again.
	for i := range plan.Changes {
		if strings.HasPrefix(plan.Changes[i].Text, "Delete the folder "+etc+" ") {
			plan.Changes[i].Text += ", including the SSH key, any tokens and the server list"
		}
	}
	if err := plan.Run(in, out, o.Yes); err != nil {
		return err
	}
	fmt.Fprintln(out, "\nThe gateway is removed. Delete its tunnel, Access application and any tokens made for it in the Cloudflare dashboard.")
	return nil
}
