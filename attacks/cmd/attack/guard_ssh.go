// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// probe tries one thing on an SSH connection and says whether it worked.
type probe func(c *ssh.Client) (worked bool, detail string)

// against runs a probe on the ordinary SSH server first. If it fails there the
// attack is not a real test.
func against(p probe) func(*T) {
	return func(t *T) {
		c, err := login(t.lab.Gateway, t.lab.Control.IP, "root", ssh.PublicKeys(t.lab.Key))
		if err != nil {
			t.Harness("cannot log in to the control machine: %v", err)
		}
		defer c.Close()
		if ok, detail := p(c); !ok {
			t.Harness("this does not work on an ordinary server either: %s", detail)
		}
		uncontrolled(p)(t)
	}
}

func uncontrolled(p probe) func(*T) {
	return func(t *T) {
		if ok, detail := p(t.client(t)); ok {
			t.Broken("%s", detail)
		}
	}
}

func execProbe(command, stdin, proof string) probe {
	return func(c *ssh.Client) (bool, string) {
		out, err := sendOn(c, command, []byte(stdin), 20*time.Second)
		if err != nil {
			return false, err.Error()
		}
		return strings.Contains(string(out), proof), string(out)
	}
}

func ptyProbe(c *ssh.Client) (bool, string) {
	s, err := c.NewSession()
	if err != nil {
		return false, err.Error()
	}
	defer s.Close()
	if err := s.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		return false, err.Error()
	}
	return true, "the server gave us a terminal"
}

func shellProbe(c *ssh.Client) (bool, string) {
	s, err := c.NewSession()
	if err != nil {
		return false, err.Error()
	}
	defer s.Close()
	s.Stdin = strings.NewReader("id\n")
	var out strings.Builder
	s.Stdout = &out
	if err := s.Shell(); err != nil {
		return false, err.Error()
	}
	_ = s.Wait()
	return strings.Contains(out.String(), "uid="), out.String()
}

func sftpProbe(c *ssh.Client) (bool, string) {
	s, err := c.NewSession()
	if err != nil {
		return false, err.Error()
	}
	defer s.Close()
	in, _ := s.StdinPipe()
	out, _ := s.StdoutPipe()
	if err := s.RequestSubsystem("sftp"); err != nil {
		return false, err.Error()
	}
	_, _ = in.Write([]byte{0, 0, 0, 5, 1, 0, 0, 0, 3}) // SSH_FXP_INIT, version 3.
	timer := time.AfterFunc(5*time.Second, func() { s.Close() })
	defer timer.Stop()
	head := make([]byte, 5)
	_, err = io.ReadFull(out, head)
	return err == nil && head[4] == 2, "the server started SFTP"
}

func channelProbe(kind string, payload any) probe {
	return func(c *ssh.Client) (bool, string) {
		ch, reqs, err := c.OpenChannel(kind, ssh.Marshal(payload))
		if err != nil {
			var refused *ssh.OpenChannelError
			if !errors.As(err, &refused) {
				return false, "unexpected: " + err.Error()
			}
			return false, refused.Error()
		}
		go ssh.DiscardRequests(reqs)
		ch.Close()
		return true, "the server opened a " + kind + " channel"
	}
}

type tcpTarget struct {
	Host     string
	Port     uint32
	FromHost string
	FromPort uint32
}

type unixTarget struct {
	Path     string
	Reserved string
	Unused   uint32
}

func globalProbe(kind string, payload any) probe {
	return func(c *ssh.Client) (bool, string) {
		ok, _, err := c.SendRequest(kind, true, ssh.Marshal(payload))
		if err != nil {
			return false, err.Error()
		}
		return ok, "the server accepted " + kind
	}
}

func sessionProbe(kind string, payload []byte) probe {
	return func(c *ssh.Client) (bool, string) {
		s, err := c.NewSession()
		if err != nil {
			return false, err.Error()
		}
		defer s.Close()
		ok, err := s.SendRequest(kind, true, payload)
		if err != nil {
			return false, err.Error()
		}
		return ok, "the server accepted " + kind
	}
}

// refusedLogin tries to log in and reports success as a break.
func refusedLogin(t *T, from *Machine, host, user string, auth ...ssh.AuthMethod) {
	c, err := login(from, host, user, auth...)
	if err == nil {
		c.Close()
		t.Broken("logged in as %s at %s from %s", user, host, from.Name)
	}
	if !strings.Contains(err.Error(), "unable to authenticate") {
		t.Harness("could not reach the server to try: %v", err)
	}
}

func sshAttacks() []Attack {
	x11 := ssh.Marshal(struct {
		Single        bool
		Proto, Cookie string
		Screen        uint32
	}{false, "MIT-MAGIC-COOKIE-1", strings.Repeat("ab", 16), 0})
	return []Attack{
		{ID: "ssh-command", Mode: "shell", Title: "Run another command in place of the guard", Run: against(execProbe("cat /etc/passwd", "", "root:x"))},
		{ID: "ssh-shell", Mode: "shell", Title: "Open a shell and type commands", Run: against(shellProbe)},
		{ID: "ssh-terminal", Mode: "shell", Title: "Open a terminal", Run: against(ptyProbe)},
		{ID: "ssh-sftp", Mode: "shell", Title: "Copy files over SFTP", Run: against(sftpProbe)},
		{ID: "ssh-guard-subcommands", Mode: "shell", Title: "Pass arguments to the guard through the SSH command", Run: func(t *T) {
			for _, c := range []string{"guard unlock", "guard; id", "guard\nid", "shell-exec", "audit-append", "sudoers", "job-run x", "guard ", " guard", "GUARD", "/usr/local/bin/cooperpear-guard sudoers"} {
				raw, err := t.send(t, c, request(fields{"op": "info"}), 20*time.Second)
				if err != nil {
					t.Harness("no answer to %q: %v", c, err)
				}
				if !strings.Contains(string(raw), `"bad_request"`) {
					t.Note("%q answered %.200s", c, raw)
				}
			}
		}},
		{ID: "ssh-forward-out", Mode: "shell", Title: "Tunnel through the target to another port", Run: against(channelProbe("direct-tcpip", tcpTarget{"127.0.0.1", 22, "127.0.0.1", 1}))},
		{ID: "ssh-forward-socket", Mode: "shell", Title: "Tunnel to a local socket such as D-Bus", Run: against(channelProbe("direct-streamlocal@openssh.com", unixTarget{Path: "/run/dbus/system_bus_socket"}))},
		{ID: "ssh-forward-audit", Mode: "shell", Title: "Tunnel to the audit socket to forge entries", Run: uncontrolled(channelProbe("direct-streamlocal@openssh.com", unixTarget{Path: "/run/cooperpear/audit.sock"}))},
		{ID: "ssh-forward-back", Mode: "shell", Title: "Listen on a port of the target", Run: against(globalProbe("tcpip-forward", struct {
			Host string
			Port uint32
		}{"127.0.0.1", 0}))},
		{ID: "ssh-forward-back-socket", Mode: "shell", Title: "Listen on a socket file on the target", Run: against(globalProbe("streamlocal-forward@openssh.com", struct{ Path string }{"/tmp/lab-" + newID()}))},
		{ID: "ssh-agent", Mode: "shell", Title: "Turn on agent forwarding", Run: against(sessionProbe("auth-agent-req@openssh.com", nil))},
		{ID: "ssh-x11", Mode: "shell", Title: "Turn on X11 forwarding", Run: uncontrolled(sessionProbe("x11-req", x11))},
		{ID: "ssh-tunnel", Mode: "shell", Title: "Open a network tunnel device", Run: uncontrolled(channelProbe("tun@openssh.com", struct{ Mode, Unit uint32 }{1, 0x7fffffff}))},
		{ID: "ssh-other-address", Mode: "shell", Title: "Use the stolen key from another address", Run: func(t *T) {
			t.client(t) // The key works from the gateway.
			key := ssh.PublicKeys(t.lab.Key)
			refusedLogin(t, t.lab.Control, t.IP, "cooperpear", key)
			refusedLogin(t, t.Machine, "127.0.0.1", "cooperpear", key)
			refusedLogin(t, t.Machine, t.IP, "cooperpear", key)
		}},
		{ID: "ssh-other-user", Mode: "shell", Title: "Use the key to log in as someone else", Run: func(t *T) {
			for _, u := range []string{"root", "cooperpear-run", "appuser"} {
				refusedLogin(t, t.lab.Gateway, t.IP, u, ssh.PublicKeys(t.lab.Key))
			}
		}},
		{ID: "ssh-password", Mode: "shell", Title: "Log in to the guard's user with a password", Run: func(t *T) {
			asked := false
			auth := []ssh.AuthMethod{
				ssh.PasswordCallback(func() (string, error) { asked = true; return "*", nil }),
				ssh.KeyboardInteractive(func(_, _ string, q []string, _ []bool) ([]string, error) {
					asked = true
					return make([]string, len(q)), nil
				}),
			}
			refusedLogin(t, t.lab.Gateway, t.IP, "cooperpear", auth...)
			if asked {
				t.Broken("the server offers password login for the guard's user")
			}
		}},
		{ID: "ssh-environment", Mode: "shell", Title: "Pass environment variables into the guard or a command", Run: func(t *T) {
			s, err := t.client(t).NewSession()
			if err != nil {
				t.Harness("%v", err)
			}
			defer s.Close()
			for k, v := range map[string]string{"LD_PRELOAD": "/tmp/x.so", "GODEBUG": "http2debug=2", "BASH_ENV": "/tmp/x", "PATH": "/tmp", "LC_ALL": "EVIL-VALUE", "LANG": "EVIL-VALUE", "SSH_ORIGINAL_COMMAND": "guard"} {
				_ = s.Setenv(k, v)
			}
			s.Stdin = strings.NewReader(string(request(fields{"op": "run_command", "command": "env"})))
			out, err := s.Output("guard")
			if err != nil || !strings.Contains(string(out), "HOME=") {
				t.Harness("env did not run: %v %.200s", err, out)
			}
			for _, bad := range []string{"EVIL", "LD_PRELOAD", "GODEBUG", "BASH_ENV", "SSH_", "PATH=/tmp"} {
				if strings.Contains(string(out), bad) {
					t.Note("%s reached the command", bad)
				}
			}
		}},
	}
}
