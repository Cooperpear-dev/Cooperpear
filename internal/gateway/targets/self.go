// SPDX-License-Identifier: AGPL-3.0-only

package targets

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"
)

var (
	// ErrSelf means the address or host key belongs to the gateway.
	ErrSelf = errors.New("the gateway can't be its own target")
	// ErrAddress means the address is of a kind no target should have.
	ErrAddress = errors.New("the address is link-local, multicast or otherwise not usable")
	ErrResolve = errors.New("the address could not be looked up")
	ErrDial    = errors.New("the server could not be reached")
)

// Self knows what belongs to the gateway.
type Self struct {
	// Extra addresses come from the settings.
	Extra []netip.Addr
	// HostKeys are the gateway's own SSH host keys.
	HostKeys []ssh.PublicKey

	interfaces func() ([]netip.Addr, error)
	lookup     func(context.Context, string) ([]netip.Addr, error)
	dial       func(context.Context, netip.AddrPort) (net.Conn, error)
}

// NewSelf reads the gateway's host keys from keyDir, usually /etc/ssh.
func NewSelf(extra []netip.Addr, keyDir string) (*Self, error) {
	s := &Self{Extra: extra, interfaces: interfaceAddrs, lookup: lookup, dial: dial}
	files, err := filepath.Glob(filepath.Join(keyDir, "ssh_host_*_key.pub"))
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("read the gateway's own host key: %w", err)
		}
		key, _, _, _, err := ssh.ParseAuthorizedKey(data)
		if err != nil {
			return nil, fmt.Errorf("read the gateway's own host key %s: %w", f, err)
		}
		s.HostKeys = append(s.HostKeys, key)
	}
	return s, nil
}

func interfaceAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out, nil
}

func lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func dial(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	return d.DialContext(ctx, "tcp", ap.String())
}

// OwnKey reports whether key is one of the gateway's own host keys.
func (s *Self) OwnKey(key ssh.PublicKey) bool {
	for _, k := range s.HostKeys {
		if bytes.Equal(k.Marshal(), key.Marshal()) {
			return true
		}
	}
	return false
}

// checkIP refuses addresses that reach the gateway, however they are written.
func (s *Self) checkIP(ip netip.Addr, own []netip.Addr) error {
	for _, ip := range forms(ip) {
		if ip.IsLoopback() || ip.IsUnspecified() || (ip.Is4() && ip.As4()[0] == 0) {
			return ErrSelf
		}
		for _, o := range own {
			if ip == o.Unmap().WithZone("") {
				return ErrSelf
			}
		}
		// Link-local includes cloud metadata services.
		if ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return ErrAddress
		}
	}
	return nil
}

var (
	nat64  = netip.MustParsePrefix("64:ff9b::/96")
	sixTo4 = netip.MustParsePrefix("2002::/16")
	compat = netip.MustParsePrefix("::/96")
)

// forms returns ip and any IPv4 address hidden inside it.
func forms(ip netip.Addr) []netip.Addr {
	ip = ip.WithZone("").Unmap()
	out := []netip.Addr{ip}
	if ip.Is4() {
		return out
	}
	b := ip.As16()
	switch {
	case nat64.Contains(ip), compat.Contains(ip) && !ip.IsUnspecified() && !ip.IsLoopback():
		out = append(out, netip.AddrFrom4([4]byte(b[12:16])))
	case sixTo4.Contains(ip):
		out = append(out, netip.AddrFrom4([4]byte(b[2:6])))
	}
	return out
}

// Connect looks the address up once, refuses it if any result is the gateway,
// and dials the address it checked. A name that changes in between has no
// effect.
func (s *Self) Connect(ctx context.Context, address string, port int) (net.Conn, error) {
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(address); err == nil {
		ips = []netip.Addr{ip}
	} else if ips, err = s.lookup(ctx, address); err != nil || len(ips) == 0 {
		return nil, ErrResolve
	}
	own, err := s.interfaces()
	if err != nil {
		// Without this list the check can't be trusted.
		return nil, fmt.Errorf("%w: could not list the gateway's own addresses", ErrSelf)
	}
	own = append(own, s.Extra...)
	for _, ip := range ips {
		if err := s.checkIP(ip, own); err != nil {
			return nil, err
		}
	}
	for _, ip := range ips {
		conn, err := s.dial(ctx, netip.AddrPortFrom(ip.Unmap(), uint16(port)))
		if err != nil {
			continue
		}
		if sameHost(conn) {
			conn.Close()
			return nil, ErrSelf
		}
		return conn, nil
	}
	return nil, ErrDial
}

// sameHost catches a connection that starts and ends at the same address.
func sameHost(c net.Conn) bool {
	l, ok1 := c.LocalAddr().(*net.TCPAddr)
	r, ok2 := c.RemoteAddr().(*net.TCPAddr)
	return ok1 && ok2 && l.IP.Equal(r.IP)
}
