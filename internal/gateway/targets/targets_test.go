// SPDX-License-Identifier: AGPL-3.0-only
package targets

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func newKey(t *testing.T) (ssh.PublicKey, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func TestFile(t *testing.T) {
	_, line := newKey(t)
	_, line2 := newKey(t)
	f := File(filepath.Join(t.TempDir(), "servers.json"))
	if _, err := f.Load(); err == nil {
		t.Error("a missing list must be an error")
	}
	a := &Server{Name: "web-1", Address: "192.0.2.10", Port: 22, HostKey: line}
	b := &Server{Name: "db-1", Address: "db.example.com", Port: 2222, HostKey: line2, Revoked: true}
	if err := f.Save([]*Server{a, b}); err != nil {
		t.Fatal(err)
	}
	if got, err := f.Find("web-1"); err != nil || got.Fingerprint() != a.Fingerprint() {
		t.Fatalf("%v %v", got, err)
	}
	for _, name := range []string{"db-1", "nope", ""} {
		if _, err := f.Find(name); !errors.Is(err, ErrUnknown) {
			t.Errorf("%q: %v", name, err)
		}
	}
	if !f.StillAllowed(a) {
		t.Error("should be allowed")
	}
	a.Revoked = true
	if err := f.Save([]*Server{a, b}); err != nil {
		t.Fatal(err)
	}
	if f.StillAllowed(a) {
		t.Error("revoked server is still allowed")
	}
	repinned := *a
	repinned.Revoked, repinned.HostKey = false, line2
	if err := f.Save([]*Server{&repinned}); err != nil {
		t.Fatal(err)
	}
	if f.StillAllowed(a) {
		t.Error("a new host key must end calls made under the old one")
	}
}

func TestRefusesBadLists(t *testing.T) {
	_, line := newKey(t)
	entry := func(name, addr, port, key string) string {
		return `{"name":"` + name + `","address":"` + addr + `","port":` + port + `,"host_key":"` + key + `"}`
	}
	ok := entry("a", "192.0.2.1", "22", line)
	path := filepath.Join(t.TempDir(), "s.json")
	for name, text := range map[string]string{
		"empty":          "",
		"unknown field":  `{"servers":[],"trust_all":true}`,
		"null entry":     `{"servers":[null]}`,
		"twice":          `{"servers":[` + ok + `,` + ok + `]}`,
		"no key":         `{"servers":[` + entry("a", "192.0.2.1", "22", "") + `]}`,
		"two keys":       `{"servers":[` + entry("a", "192.0.2.1", "22", line+`\n`+line) + `]}`,
		"key options":    `{"servers":[` + entry("a", "192.0.2.1", "22", "cert-authority "+line) + `]}`,
		"bad port":       `{"servers":[` + entry("a", "192.0.2.1", "0", line) + `]}`,
		"bad name":       `{"servers":[` + entry("../a", "192.0.2.1", "22", line) + `]}`,
		"zone":           `{"servers":[` + entry("a", "fe80::1%eth0", "22", line) + `]}`,
		"short IPv4":     `{"servers":[` + entry("a", "127.1", "22", line) + `]}`,
		"number address": `{"servers":[` + entry("a", "2130706433", "22", line) + `]}`,
		"hex address":    `{"servers":[` + entry("a", "0x7f000001", "22", line) + `]}`,
		"with port":      `{"servers":[` + entry("a", "example.com:22", "22", line) + `]}`,
	} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := File(path).Load(); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
}

type fakeConn struct {
	net.Conn
	local, remote string
}

func (c fakeConn) LocalAddr() net.Addr  { return &net.TCPAddr{IP: net.ParseIP(c.local)} }
func (c fakeConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.ParseIP(c.remote)} }
func (c fakeConn) Close() error         { return nil }

func fakeSelf(dialled *[]netip.AddrPort, names map[string][]string) *Self {
	return &Self{
		Extra: []netip.Addr{netip.MustParseAddr("203.0.113.9")},
		interfaces: func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}, nil
		},
		lookup: func(_ context.Context, h string) (out []netip.Addr, err error) {
			for _, s := range names[h] {
				out = append(out, netip.MustParseAddr(s))
			}
			return out, nil
		},
		dial: func(_ context.Context, ap netip.AddrPort) (net.Conn, error) {
			*dialled = append(*dialled, ap)
			return fakeConn{local: "192.0.2.1", remote: ap.Addr().String()}, nil
		},
	}
}

func TestRefusesItself(t *testing.T) {
	var dialled []netip.AddrPort
	s := fakeSelf(&dialled, map[string][]string{
		"localhost":          {"127.0.0.1"},
		"me.example.com":     {"192.0.2.1"},
		"mixed.example.com":  {"198.51.100.7", "127.0.0.1"},
		"public.example.com": {"203.0.113.9"},
	})
	for _, a := range []string{
		"127.0.0.1", "127.9.9.9", "::1", "0.0.0.0", "0.1.2.3", "::", "::ffff:127.0.0.1", "::ffff:192.0.2.1", "::127.0.0.1",
		"192.0.2.1", "2001:db8::1", "203.0.113.9", "64:ff9b::7f00:1", "64:ff9b::c000:201", "2002:c000:201::1",
		"localhost", "me.example.com", "mixed.example.com", "public.example.com",
	} {
		if _, err := s.Connect(t.Context(), a, 22); !errors.Is(err, ErrSelf) {
			t.Errorf("%s: got %v", a, err)
		}
	}
	for _, a := range []string{"169.254.169.254", "fe80::1", "224.0.0.1", "255.255.255.255"} {
		if _, err := s.Connect(t.Context(), a, 22); !errors.Is(err, ErrAddress) {
			t.Errorf("%s: got %v", a, err)
		}
	}
	if _, err := s.Connect(t.Context(), "gone.example.com", 22); !errors.Is(err, ErrResolve) {
		t.Errorf("got %v", err)
	}
	if len(dialled) != 0 {
		t.Fatalf("dialled %v", dialled)
	}
}

func TestLooksUpOnceAndDialsWhatItChecked(t *testing.T) {
	var dialled []netip.AddrPort
	s := fakeSelf(&dialled, nil)
	calls := 0
	s.lookup = func(context.Context, string) ([]netip.Addr, error) {
		calls++
		if calls > 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
	}
	if _, err := s.Connect(t.Context(), "rebind.example.com", 22); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || len(dialled) != 1 || dialled[0].String() != "198.51.100.7:22" {
		t.Fatalf("%d lookups, dialled %v", calls, dialled)
	}
	if _, err := s.Connect(t.Context(), "rebind.example.com", 22); !errors.Is(err, ErrSelf) {
		t.Fatalf("second time: %v", err)
	}
}

func TestSameHostAndMissingInterfaces(t *testing.T) {
	var dialled []netip.AddrPort
	s := fakeSelf(&dialled, nil)
	s.dial = func(_ context.Context, ap netip.AddrPort) (net.Conn, error) {
		return fakeConn{local: ap.Addr().String(), remote: ap.Addr().String()}, nil
	}
	if _, err := s.Connect(t.Context(), "198.51.100.7", 22); !errors.Is(err, ErrSelf) {
		t.Errorf("got %v", err)
	}
	s.interfaces = func() ([]netip.Addr, error) { return nil, errors.New("no") }
	if _, err := s.Connect(t.Context(), "198.51.100.7", 22); !errors.Is(err, ErrSelf) {
		t.Errorf("got %v", err)
	}
}

func TestOwnHostKey(t *testing.T) {
	mine, line := newKey(t)
	other, _ := newKey(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ssh_host_ed25519_key.pub"), []byte(line+" root@gateway\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := NewSelf(nil, dir)
	if err != nil {
		t.Fatal(err)
	}
	if !s.OwnKey(mine) || s.OwnKey(other) {
		t.Error("wrong answer")
	}
	os.WriteFile(filepath.Join(dir, "ssh_host_rsa_key.pub"), []byte("junk"), 0o600)
	if _, err := NewSelf(nil, dir); err == nil {
		t.Error("accepted a broken key file")
	}
}
