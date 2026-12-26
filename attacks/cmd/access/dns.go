// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net"
	"net/netip"
	"os"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// serveDNS answers for one hostile name, rebind.example.com. The file holds one
// answer on each line, with several addresses separated by spaces. Each lookup
// gets the next line, with no caching allowed.
func serveDNS(file string) error {
	conn, err := net.ListenPacket("udp", ":53")
	if err != nil {
		return err
	}
	next := 0
	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return err
		}
		var q dnsmessage.Message
		if q.Unpack(buf[:n]) != nil || len(q.Questions) != 1 {
			continue
		}
		ask := q.Questions[0]
		a := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, Authoritative: true, RecursionAvailable: true}, Questions: q.Questions}
		switch {
		case !strings.EqualFold(ask.Name.String(), "rebind.example.com."):
			a.RCode = dnsmessage.RCodeNameError
		case ask.Type == dnsmessage.TypeA:
			data, _ := os.ReadFile(file)
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			for _, w := range strings.Fields(lines[next%len(lines)]) {
				if ip, err := netip.ParseAddr(w); err == nil && ip.Is4() {
					a.Answers = append(a.Answers, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{Name: ask.Name, Type: ask.Type, Class: ask.Class},
						Body:   &dnsmessage.AResource{A: ip.As4()},
					})
				}
			}
			next++
		}
		if out, err := a.Pack(); err == nil {
			_, _ = conn.WriteTo(out, from)
		}
	}
}
