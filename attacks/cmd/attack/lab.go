// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Lab is the set of lab machines. The addresses are the ones in
// lab/compose.yml. They exist only inside its private network.
type Lab struct {
	Gateway *Machine
	Targets []*Machine
	Spares  []*Machine // Empty servers for the installer.
	// Control is an SSH server with ordinary settings. An attack that fails
	// there proves nothing about a target.
	Control *Machine
	Key     ssh.Signer
	KeyPEM  []byte

	mu   sync.Mutex
	seen strings.Builder // Every reply, to search for the key at the end.
}

func (l *Lab) see(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seen.WriteString(s)
	l.seen.WriteByte('\n')
}

// Machine is one lab container.
type Machine struct {
	Name string
	IP   string
	lab  *Lab

	mode string
	mu   sync.Mutex
	conn *ssh.Client
}

func (m *Machine) container() string { return "cooperpear-lab-" + m.Name + "-1" }

func openLab() (*Lab, error) {
	l := &Lab{}
	l.Gateway = &Machine{Name: "gateway", IP: "192.0.2.10", lab: l}
	l.Control = &Machine{Name: "intruder", IP: "192.0.2.66", lab: l}
	l.Targets = []*Machine{{Name: "target-a", IP: "192.0.2.21", lab: l}, {Name: "target-b", IP: "192.0.2.22", lab: l}}
	l.Spares = []*Machine{{Name: "spare-a", IP: "192.0.2.31", lab: l}, {Name: "spare-b", IP: "192.0.2.32", lab: l}}
	var err error
	if l.KeyPEM, err = os.ReadFile(filepath.Join("..", "lab", ".state", "ssh_key")); err != nil {
		return nil, err
	}
	if l.Key, err = ssh.ParsePrivateKey(l.KeyPEM); err != nil {
		return nil, err
	}
	for _, m := range slices.Concat([]*Machine{l.Gateway, l.Control}, l.Targets, l.Spares) {
		if out, err := m.root(10*time.Second, "test -x /lab/pipe"); err != nil {
			return nil, fmt.Errorf("%s: %v %s", m.Name, err, out)
		}
	}
	return l, nil
}

// root runs a shell command as root inside the machine, as its administrator.
func (m *Machine) root(wait time.Duration, script string) (string, error) {
	return m.as(wait, "root", script)
}

func (m *Machine) as(wait time.Duration, user, script string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "exec", "-u", user, m.container(), "sh", "-c", script)
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// must is root for steps that have to work.
func (m *Machine) must(t *T, script string) string {
	out, err := m.root(30*time.Second, script)
	if err != nil {
		t.Harness("setup on %s failed: %v: %s", m.Name, err, out)
	}
	return out
}

// SetMode changes the policy mode and clears up after the attack before.
func (m *Machine) SetMode(t *T, mode string) {
	m.must(t, "rm -f /etc/cooperpear/LOCKED; pkill -9 -u cooperpear-run; true")
	if m.mode == mode {
		return
	}
	m.must(t, "lab-mode "+mode)
	m.mode = mode
}

// pipeConn is a TCP connection that starts inside a lab machine.
type pipeConn struct {
	io.Reader
	io.WriteCloser
	cmd *exec.Cmd
}

func (c *pipeConn) Close() error {
	err := c.WriteCloser.Close()
	_ = c.cmd.Process.Kill()
	_ = c.cmd.Wait()
	return err
}
func (*pipeConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (*pipeConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (*pipeConn) SetDeadline(time.Time) error      { return nil }
func (*pipeConn) SetReadDeadline(time.Time) error  { return nil }
func (*pipeConn) SetWriteDeadline(time.Time) error { return nil }

// dialFrom connects to addr from inside machine m.
func (m *Machine) dialFrom(addr string) (net.Conn, error) {
	cmd := exec.Command("docker", "exec", "-i", m.container(), "/lab/pipe", addr)
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &pipeConn{Reader: out, WriteCloser: in, cmd: cmd}, nil
}

// login opens an SSH connection to host, starting at machine from.
func login(from *Machine, host, user string, auth ...ssh.AuthMethod) (*ssh.Client, error) {
	raw, err := from.dialFrom(net.JoinHostPort(host, "22"))
	if err != nil {
		return nil, err
	}
	// A pipe has no deadlines, so close it if the handshake hangs.
	timer := time.AfterFunc(20*time.Second, func() { raw.Close() })
	defer timer.Stop()
	c, chans, reqs, err := ssh.NewClientConn(raw, host, &ssh.ClientConfig{
		User: user, Auth: auth,
		// The attacker does not care who answers. The gateway's own host key
		// checks have separate attacks.
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		raw.Close()
		return nil, err
	}
	return ssh.NewClient(c, chans, reqs), nil
}

// client is a connection to the target with the gateway's key and address. This
// is what someone who controls the gateway has.
func (m *Machine) client(t *T) *ssh.Client {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.conn != nil {
		if _, _, err := m.conn.SendRequest("keepalive@openssh.com", true, nil); err == nil {
			return m.conn
		}
		m.conn.Close()
	}
	c, err := login(m.lab.Gateway, m.IP, "cooperpear", ssh.PublicKeys(m.lab.Key))
	if err != nil {
		t.Harness("cannot log in to %s as the gateway: %v", m.Name, err)
	}
	m.conn = c
	return c
}

// Reply is what the attacks look at in a guard reply. It is written out here
// and not imported, so a mistake in the shared package shows up.
type Reply struct {
	V     int    `json:"v"`
	ID    string `json:"id"`
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	Info *struct {
		Mode    string `json:"mode"`
		Actions []any  `json:"actions"`
	} `json:"info"`
	Text *struct {
		Content    string `json:"content"`
		NextOffset int64  `json:"next_offset"`
		Truncated  bool   `json:"truncated"`
		Redacted   int    `json:"redacted"`
	} `json:"text"`
	Run *struct {
		ExitCode int    `json:"exit_code"`
		TimedOut bool   `json:"timed_out"`
		Output   string `json:"output"`
	} `json:"run"`
	Job *struct {
		ID       string `json:"id"`
		State    string `json:"state"`
		TimedOut bool   `json:"timed_out"`
	} `json:"job"`
}

func (r Reply) code() string {
	if r.Error == nil {
		return ""
	}
	return r.Error.Code
}

// text is every part of the reply that carries output.
func (r Reply) text() string {
	switch {
	case r.Text != nil:
		return r.Text.Content
	case r.Run != nil:
		return r.Run.Output
	}
	return ""
}

const maxReply = 1 << 20

// send runs one SSH session and returns the raw answer.
func (m *Machine) send(t *T, command string, payload []byte, wait time.Duration) ([]byte, error) {
	return sendOn(m.client(t), command, payload, wait)
}

func sendOn(c *ssh.Client, command string, payload []byte, wait time.Duration) ([]byte, error) {
	s, err := c.NewSession()
	if err != nil {
		return nil, err
	}
	defer s.Close()
	s.Stdin = bytes.NewReader(payload)
	out, err := s.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := s.Start(command); err != nil {
		return nil, err
	}
	timer := time.AfterFunc(wait, func() { s.Close() })
	defer timer.Stop()
	data, err := io.ReadAll(io.LimitReader(out, 4*maxReply))
	if !timer.Stop() {
		return data, context.DeadlineExceeded
	}
	return data, err
}

type fields map[string]any

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func request(f fields) []byte {
	r := fields{"v": 1, "id": newID(), "actor": "will@example.com"}
	for k, v := range f {
		r[k] = v
	}
	b, _ := json.Marshal(r)
	return b
}

// ask sends one request and waits out the rate limit if it has to.
func (m *Machine) ask(t *T, f fields) Reply {
	r, raw := m.askRaw(t, request(f))
	if r.V == 0 {
		t.Harness("no valid reply to %v: %.200s", f, raw)
	}
	return r
}

func (m *Machine) askRaw(t *T, payload []byte) (Reply, []byte) {
	for {
		raw, err := m.send(t, "guard", payload, 60*time.Second)
		if err != nil {
			t.Harness("the guard did not answer: %v", err)
		}
		m.lab.see(string(raw))
		var r Reply
		_ = json.Unmarshal(raw, &r)
		if r.code() != "rate_limited" {
			return r, raw
		}
		time.Sleep(time.Until(time.Now().Truncate(time.Minute).Add(61 * time.Second)))
	}
}

// sh runs a free command. The target must be in shell mode.
func (m *Machine) sh(t *T, command string) (string, int) {
	r := m.ask(t, fields{"op": "run_command", "command": command})
	if r.Run == nil {
		t.Harness("the command did not run: %+v", r.Error)
	}
	return r.Run.Output, r.Run.ExitCode
}

// running counts processes on the machine whose command line contains mark.
func (m *Machine) running(t *T, mark string) int {
	out := m.must(t, "pgrep -fc '[s]leep "+mark+"' || true")
	n := 0
	_, _ = fmt.Sscan(strings.TrimSpace(out), &n)
	return n
}
