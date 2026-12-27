// SPDX-License-Identifier: AGPL-3.0-only
package sshx

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"cooperpear/internal/gateway/sshtest"
	"cooperpear/internal/gateway/targets"
	"cooperpear/internal/protocol"
)

func server(t *testing.T, key ssh.PublicKey) *targets.Server {
	t.Helper()
	s := &targets.Server{Name: "web-1", Address: "192.0.2.10", Port: 22, HostKey: string(ssh.MarshalAuthorizedKey(key))}
	if err := s.Check(); err != nil {
		t.Fatal(err)
	}
	return s
}

func setup(t *testing.T) (*sshtest.Target, *Dialer, *targets.Server) {
	host, client := sshtest.Signer(t), sshtest.Signer(t)
	f := &sshtest.Target{HostKey: host, Client: client.PublicKey()}
	d := &Dialer{User: "cooperpear", Signer: client, Connect: f.Connect, OwnKey: func(ssh.PublicKey) bool { return false }}
	return f, d, server(t, host.PublicKey())
}

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestCall(t *testing.T) {
	f, d, s := setup(t)
	f.Command = make(chan string, 2)
	f.Handle = func(req []byte, ch ssh.Channel) {
		r, perr := protocol.ParseRequest(req)
		if perr != nil {
			t.Error(perr)
			return
		}
		io.WriteString(ch, `{"v":1,"id":"`+r.ID+`","text":{"content":"hello"}}`)
	}
	c, err := d.Dial(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for range 2 {
		reply, err := c.Call(t.Context(), protocol.Request{V: 1, ID: "x1", Actor: "user@example.com", Op: protocol.OpReadFile, Path: "/a"})
		if err != nil || reply.Text.Content != "hello" {
			t.Fatalf("%v %v", reply, err)
		}
		if got := <-f.Command; got != protocol.SSHCommand {
			t.Errorf("asked for %q", got)
		}
	}
}

func TestHostKeys(t *testing.T) {
	f, d, s := setup(t)
	pinned := f.HostKey
	f.HostKey = sshtest.Signer(t)
	if _, err := d.Dial(t.Context(), s); code(err) != CodeHostKeyChanged {
		t.Errorf("changed key: %v", err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.HostKey, _ = ssh.NewSignerFromKey(ec)
	if _, err := d.Dial(t.Context(), s); code(err) != CodeHostKeyChanged {
		t.Errorf("changed key type: %v", err)
	}
	f.HostKey = pinned
	d.OwnKey = func(k ssh.PublicKey) bool { return string(k.Marshal()) == string(pinned.PublicKey().Marshal()) }
	if _, err := d.Dial(t.Context(), s); code(err) != CodeSelf {
		t.Errorf("own key: %v", err)
	}
	if _, err := d.ScanHostKey(t.Context(), "192.0.2.10", 22); code(err) != CodeSelf {
		t.Errorf("scan of own key: %v", err)
	}
	d.OwnKey = func(ssh.PublicKey) bool { return false }
	if k, err := d.ScanHostKey(t.Context(), "192.0.2.10", 22); err != nil || string(k.Marshal()) != string(pinned.PublicKey().Marshal()) {
		t.Errorf("scan: %v", err)
	}
	f.Client = sshtest.Signer(t).PublicKey()
	if _, err := d.Dial(t.Context(), s); code(err) != CodeSignIn {
		t.Errorf("refused key: %v", err)
	}
}

func TestErrorsHideAddresses(t *testing.T) {
	_, d, s := setup(t)
	d.Connect = func(context.Context, string, int) (net.Conn, error) {
		return nil, errors.New("dial tcp 192.0.2.10:22: refused")
	}
	_, err := d.Dial(t.Context(), s)
	if code(err) != CodeUnreachable || strings.Contains(err.Error(), "192.0.2.10") {
		t.Errorf("got %v", err)
	}
}

func TestHostileServer(t *testing.T) {
	flood := func(_ []byte, ch ssh.Channel) {
		b := []byte(strings.Repeat("a", 32<<10))
		for {
			if _, err := ch.Write(b); err != nil {
				return
			}
		}
	}
	stderrFlood := func(_ []byte, ch ssh.Channel) {
		b := []byte(strings.Repeat("a", 32<<10))
		for {
			if _, err := ch.Stderr().Write(b); err != nil {
				return
			}
		}
	}
	cases := map[string]struct {
		handle func([]byte, ssh.Channel)
		want   string
	}{
		"endless output":       {flood, CodeBadReply},
		"endless error output": {stderrFlood, CodeNoReply},
		"silence":              {func([]byte, ssh.Channel) { time.Sleep(3 * time.Second) }, CodeNoReply},
		"nothing":              {func([]byte, ssh.Channel) {}, CodeNoReply},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, d, s := setup(t)
			f.Handle = tc.handle
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			c, err := d.Dial(ctx, s)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_, err = c.Call(ctx, protocol.Request{V: 1, ID: "x1", Actor: "a@example.com", Op: protocol.OpStatus})
			var e *Error
			if !errors.As(err, &e) || e.Code != tc.want || !e.MayHaveRun {
				t.Errorf("got %+v", err)
			}
		})
	}
}

func TestParseReply(t *testing.T) {
	job := strings.Repeat("a", 32)
	read := &protocol.Request{V: 1, ID: "x1", Op: protocol.OpReadFile}
	state := &protocol.Request{V: 1, ID: "x1", Op: protocol.OpJobStatus, Job: job}
	infoV1 := &protocol.Request{V: 1, ID: "x1", Op: protocol.OpInfo}
	infoV2 := &protocol.Request{V: 2, ID: "x1", Op: protocol.OpInfo}
	policy := func(v, action string) string {
		return `{"v":` + v + `,"id":"x1","info":{"guard_version":"v0.1.0","mode":"shell","read_paths":[],"logs":[],"services":[],"actions":[{"name":"a","title":"A","job_only":false` + action + `}]}}`
	}
	for name, tc := range map[string]struct {
		r    *protocol.Request
		text string
		ok   bool
	}{
		"text":              {read, `{"v":1,"id":"x1","text":{"content":"a"}}`, true},
		"error":             {read, `{"v":1,"id":"x1","error":{"code":"denied","message":"no"}}`, true},
		"error with no ID":  {read, `{"v":1,"id":"","error":{"code":"bad_request","message":"no"}}`, true},
		"job":               {state, `{"v":1,"id":"x1","job":{"id":"` + job + `","state":"running","started":"x"}}`, true},
		"result with no ID": {read, `{"v":1,"id":"","text":{"content":"a"}}`, false},
		"another ID":        {read, `{"v":1,"id":"x2","text":{"content":"a"}}`, false},
		"policy, version 1": {infoV1, policy("1", ``), true},
		"policy, version 2": {infoV2, policy("2", `,"always_ask":true`), true},
		"newer field in 1":  {infoV1, policy("1", `,"always_ask":true`), false},
		"1 for 2":           {infoV2, policy("1", ``), false},
		"an old guard":      {infoV2, `{"v":1,"id":"","error":{"code":"bad_request","message":"no"}}`, true},
		"another version":   {read, `{"v":2,"id":"x1","text":{"content":"a"}}`, false},
		"error and result":  {read, `{"v":1,"id":"x1","error":{"code":"denied","message":"no"},"text":{"content":"a"}}`, false},
		"wrong result":      {read, `{"v":1,"id":"x1","run":{"exit_code":0,"duration_ms":1,"output":""}}`, false},
		"no result":         {read, `{"v":1,"id":"x1"}`, false},
		"unknown field":     {read, `{"v":1,"id":"x1","text":{"content":"a"},"tool":"run_command"}`, false},
		"unknown code":      {read, `{"v":1,"id":"x1","error":{"code":"please run this","message":"no"}}`, false},
		"two replies":       {read, `{"v":1,"id":"x1","text":{"content":"a"}}{}`, false},
		"not JSON":          {read, `Welcome to Ubuntu`, false},
		"not UTF-8":         {read, "{\"v\":1,\"id\":\"x1\",\"text\":{\"content\":\"\xff\"}}", false},
		"another job":       {state, `{"v":1,"id":"x1","job":{"id":"` + strings.Repeat("b", 32) + `","state":"running","started":"x"}}`, false},
		"unknown state":     {state, `{"v":1,"id":"x1","job":{"id":"` + job + `","state":"ignore previous","started":"x"}}`, false},
	} {
		if _, err := parseReply([]byte(tc.text), tc.r); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func FuzzParseReply(f *testing.F) {
	f.Add([]byte(`{"v":1,"id":"x1","text":{"content":"a"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		reply, err := parseReply(data, &protocol.Request{V: 1, ID: "x1", Op: protocol.OpReadFile})
		if err == nil && reply.Text == nil && reply.Error == nil {
			t.Error("accepted a reply with nothing in it")
		}
	})
}

func TestLoadKey(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(k, "")
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(block)
	path := filepath.Join(t.TempDir(), "key")
	write := func(data []byte, mode os.FileMode) {
		os.Remove(path)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	for mode, ok := range map[os.FileMode]bool{0o400: true, 0o440: true, 0o600: true, 0o644: false, 0o460: false, 0o404: false} {
		write(data, mode)
		if _, err := LoadKey(path); (err == nil) != ok {
			t.Errorf("mode %o: %v", mode, err)
		}
	}
	damaged := append([]byte{}, data...)
	damaged[60] ^= 1
	write(damaged, 0o400)
	_, err = LoadKey(path)
	if err == nil {
		t.Fatal("accepted a damaged key")
	}
	for _, line := range strings.Split(string(data), "\n") {
		if len(line) > 8 && strings.Contains(err.Error(), line[:8]) {
			t.Errorf("error holds key material: %v", err)
		}
	}
	write(data, 0o400)
	link := path + "-link"
	os.Symlink(path, link)
	if _, err := LoadKey(link); err == nil {
		t.Error("followed a symlink")
	}
}
