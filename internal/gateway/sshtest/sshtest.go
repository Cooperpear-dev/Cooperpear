// SPDX-License-Identifier: AGPL-3.0-only

// Package sshtest is a stand-in for a target server. Only tests use it.
package sshtest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Signer returns a new Ed25519 key.
func Signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Target is an SSH server that answers each request with handle.
type Target struct {
	HostKey ssh.Signer
	// Client is the key it lets in. With a Principal, it is an authority whose
	// certificates for that name are let in, and nothing else.
	Client    ssh.PublicKey
	Principal string
	Handle    func(req []byte, ch ssh.Channel)
	Command   chan string
}

// Connect listens for one connection and returns the other end of it.
func (f *Target) Connect(context.Context, string, int) (net.Conn, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go func() {
		// Close only after accepting, or the waiting connection is dropped.
		c, err := l.Accept()
		l.Close()
		if err != nil {
			return
		}
		defer c.Close()
		config := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if f.Principal != "" {
				cert, ok := k.(*ssh.Certificate)
				if !ok || cert.CertType != ssh.UserCert || len(cert.ValidPrincipals) == 0 || string(cert.SignatureKey.Marshal()) != string(f.Client.Marshal()) {
					return nil, errors.New("no")
				}
				return nil, (&ssh.CertChecker{}).CheckCert(f.Principal, cert)
			}
			if string(k.Marshal()) != string(f.Client.Marshal()) {
				return nil, errors.New("no")
			}
			return nil, nil
		}}
		config.AddHostKey(f.HostKey)
		_, chans, reqs, err := ssh.NewServerConn(c, config)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for nc := range chans {
			ch, reqs, err := nc.Accept()
			if err != nil {
				return
			}
			go func() {
				for r := range reqs {
					r.Reply(r.Type == "exec", nil)
					if r.Type == "exec" {
						if f.Command != nil {
							f.Command <- string(r.Payload[4:])
						}
						data, _ := io.ReadAll(ch)
						f.Handle(data, ch)
						ch.Close()
					}
				}
			}()
		}
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		l.Close()
	}
	return c, err
}
