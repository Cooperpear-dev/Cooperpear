// SPDX-License-Identifier: AGPL-3.0-only

// Package sshx talks to the guard on a target server over SSH.
package sshx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"cooperpear/internal/gateway/targets"
	"cooperpear/internal/protocol"
)

// Error is a failure that is safe to show to Claude. Detail is for the
// operator's log only, because it can hold addresses.
type Error struct {
	Code   string
	Public string
	Detail string
	// MayHaveRun means the request reached the server and its result is unknown.
	MayHaveRun bool
}

func (e *Error) Error() string { return e.Code + ": " + e.Public }

// Codes for Error.
const (
	CodeSelf           = "self_target"
	CodeUnreachable    = "unreachable"
	CodeHostKeyChanged = "host_key_changed"
	CodeSignIn         = "ssh_sign_in_failed"
	CodeNoCertificate  = "no_certificate"
	CodeNoReply        = "no_reply"
	CodeBadReply       = "bad_reply"
)

// Dialer opens connections to targets.
type Dialer struct {
	User string
	// Signer is the gateway's own key. The hosted version sets Certify instead.
	Signer ssh.Signer
	// Certify returns a key with a short certificate, for the customer that ctx
	// is about. It is asked only after the server's host key was checked.
	Certify func(ctx context.Context) (ssh.Signer, error)
	Connect func(ctx context.Context, address string, port int) (net.Conn, error)
	// OwnKey reports whether a host key is the gateway's own.
	OwnKey func(ssh.PublicKey) bool
}

// Conn is one SSH connection. It carries several requests.
type Conn struct {
	client *ssh.Client
	stop   func() bool
}

// Close ends the connection.
func (c *Conn) Close() {
	c.stop()
	c.client.Close()
}

// hostKeyAlgorithms limits the handshake to the pinned key's type.
func hostKeyAlgorithms(keyType string) []string {
	if keyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{keyType}
}

// Dial connects and signs in. The connection closes when ctx ends.
func (d *Dialer) Dial(ctx context.Context, s *targets.Server) (*Conn, error) {
	pinned := s.Key()
	if pinned == nil {
		return nil, &Error{Code: CodeHostKeyChanged, Public: "this server has no pinned host key"}
	}
	if d.OwnKey(pinned) {
		return nil, errOwnKey
	}
	raw, err := d.connect(ctx, s.Address, s.Port)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	var changed, refused *Error
	trusted := false
	auth := ssh.PublicKeys(d.Signer)
	if d.Certify != nil {
		auth = ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			signer, err := d.Certify(ctx)
			if err != nil {
				refused = &Error{Code: CodeNoCertificate, Public: "CooperPear could not get its short pass for this server, so nothing was run. Try again in a minute", Detail: err.Error()}
				return nil, err
			}
			return []ssh.Signer{signer}, nil
		})
	}
	config := &ssh.ClientConfig{
		User: d.User,
		Auth: []ssh.AuthMethod{auth},
		// Checked again if the server asks for new session keys.
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if !bytes.Equal(key.Marshal(), pinned.Marshal()) {
				changed = keyChanged(fmt.Sprintf("pinned %s, server showed %s", s.Fingerprint(), ssh.FingerprintSHA256(key)))
				return errors.New("host key does not match")
			}
			trusted = true
			return nil
		},
		HostKeyAlgorithms: hostKeyAlgorithms(pinned.Type()),
		ClientVersion:     "SSH-2.0-CooperPear",
	}
	conn, chans, reqs, err := ssh.NewClientConn(raw, s.Name, config)
	if err != nil {
		stop()
		raw.Close()
		var negotiation *ssh.AlgorithmNegotiationError
		switch {
		case changed != nil:
			return nil, changed
		case refused != nil:
			return nil, refused
		case errors.As(err, &negotiation):
			// The pinned key type is gone, so the key can't be the pinned one.
			return nil, keyChanged(fmt.Sprintf("pinned %s, but the server and gateway could not agree: %v", s.Fingerprint(), err))
		case ctx.Err() != nil || !trusted:
			return nil, &Error{Code: CodeUnreachable, Public: "the server did not complete an SSH connection", Detail: err.Error()}
		default:
			return nil, &Error{Code: CodeSignIn, Public: "the server did not accept the gateway's SSH key", Detail: err.Error()}
		}
	}
	return &Conn{client: ssh.NewClient(conn, chans, reqs), stop: stop}, nil
}

var errOwnKey = &Error{Code: CodeSelf,
	Public: "that host key is the gateway's own. If the server is a copy of the gateway, give it new SSH host keys first"}

func keyChanged(detail string) *Error {
	return &Error{Code: CodeHostKeyChanged, Detail: detail,
		Public: "the server's host key has changed, so the connection is blocked. An administrator must check it on the gateway"}
}

func (d *Dialer) connect(ctx context.Context, address string, port int) (net.Conn, error) {
	raw, err := d.Connect(ctx, address, port)
	switch {
	case errors.Is(err, targets.ErrSelf), errors.Is(err, targets.ErrAddress):
		return nil, &Error{Code: CodeSelf, Public: "this server's address is not allowed as a target", Detail: err.Error()}
	case err != nil:
		return nil, &Error{Code: CodeUnreachable, Public: "the server could not be reached", Detail: err.Error()}
	}
	return raw, nil
}

// Call sends one request and reads one reply. It never retries.
func (c *Conn) Call(ctx context.Context, r protocol.Request) (*protocol.Reply, error) {
	data, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	session, err := c.client.NewSession()
	if err != nil {
		return nil, &Error{Code: CodeNoReply, Public: "the server closed the connection before the request was sent", Detail: err.Error()}
	}
	defer session.Close()
	lost := func(err error) *Error {
		return &Error{Code: CodeNoReply, Detail: err.Error(), MayHaveRun: true, Public: "no reply came back, so the result is not known"}
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := session.Start(protocol.SSHCommand); err != nil {
		return nil, &Error{Code: CodeNoReply, Public: "the server refused to start the guard", Detail: err.Error()}
	}
	// A hostile server may never read. Closing the session ends this.
	go func() {
		_, _ = stdin.Write(data)
		_ = stdin.Close()
	}()
	type result struct {
		data []byte
		err  error
	}
	got := make(chan result, 1)
	go func() {
		data, err := io.ReadAll(io.LimitReader(stdout, protocol.MaxReplyBytes+1))
		got <- result{data, err}
	}()
	select {
	case <-ctx.Done():
		return nil, lost(ctx.Err())
	case res := <-got:
		if res.err != nil {
			return nil, lost(res.err)
		}
		if len(res.data) == 0 {
			return nil, lost(errors.New("empty reply"))
		}
		return parseReply(res.data, &r)
	}
}

func parseReply(data []byte, r *protocol.Request) (*protocol.Reply, error) {
	bad := func(why string) (*protocol.Reply, error) {
		return nil, &Error{Code: CodeBadReply, Detail: why, MayHaveRun: true, Public: "the server's reply was not valid, so the result is not known"}
	}
	if len(data) > protocol.MaxReplyBytes {
		return bad("reply is too large")
	}
	var reply protocol.Reply
	if err := protocol.StrictUnmarshal(data, &reply); err != nil {
		return bad("reply is not valid JSON for this protocol")
	}
	// An older guard refuses a newer request in version 1.
	if reply.V != r.V && !(reply.V == protocol.Version && reply.Error != nil) {
		return bad("wrong protocol version")
	}
	if reply.V == protocol.Version && reply.Info != nil && slices.ContainsFunc(reply.Info.Actions, func(a protocol.Action) bool { return a.AlwaysAsk }) {
		return bad("a field from a newer version")
	}
	if reply.ID != r.ID && !(reply.ID == "" && reply.Error != nil) {
		return bad("reply is for another request")
	}
	want := shape{}
	if reply.Error != nil {
		want.err = true
		if !knownCodes[reply.Error.Code] {
			return bad("unknown error code")
		}
	} else {
		switch r.Op {
		case protocol.OpInfo:
			want.info = true
		case protocol.OpStatus:
			want.status = true
		case protocol.OpReadLogs, protocol.OpReadFile:
			want.text = true
		case protocol.OpRunAction, protocol.OpRunCommand:
			want.run = true
		case protocol.OpStartJob, protocol.OpJobStatus:
			want.job = true
		case protocol.OpJobOutput:
			want.job, want.text = true, true
		}
	}
	if got := (shape{reply.Error != nil, reply.Info != nil, reply.Status != nil, reply.Text != nil, reply.Run != nil, reply.Job != nil}); got != want {
		return bad("reply does not match the request")
	}
	if reply.Info != nil && !knownModes[reply.Info.Mode] {
		return bad("unknown mode")
	}
	if reply.Job != nil {
		if !protocol.ValidJob(reply.Job.ID) || (r.Job != "" && r.Job != reply.Job.ID) || !knownStates[reply.Job.State] {
			return bad("job does not match the request")
		}
	}
	return &reply, nil
}

type shape struct{ err, info, status, text, run, job bool }

var (
	knownCodes = map[protocol.Code]bool{
		protocol.CodeBadRequest: true, protocol.CodeDenied: true, protocol.CodeLocked: true, protocol.CodeRateLimited: true,
		protocol.CodeNotFound: true, protocol.CodeBusy: true, protocol.CodeInternal: true,
	}
	knownModes  = map[string]bool{"read-only": true, "allowlist": true, "shell": true}
	knownStates = map[string]bool{"running": true, "finished": true, "lost": true}
)

// ScanHostKey connects without signing in and returns the host key the server
// shows. It trusts nothing: a person must compare the fingerprint.
func (d *Dialer) ScanHostKey(ctx context.Context, address string, port int) (ssh.PublicKey, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	raw, err := d.connect(ctx, address, port)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	defer context.AfterFunc(ctx, func() { raw.Close() })()
	var algorithms []string
	for _, t := range targets.KeyTypes {
		algorithms = append(algorithms, hostKeyAlgorithms(t)...)
	}
	var seen ssh.PublicKey
	_, _, _, err = ssh.NewClientConn(raw, address, &ssh.ClientConfig{
		User:              "cooperpear-scan",
		HostKeyAlgorithms: algorithms,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			seen = key
			return errors.New("only looking")
		},
	})
	if seen == nil {
		return nil, &Error{Code: CodeUnreachable, Public: "the server did not show an SSH host key", Detail: err.Error()}
	}
	if d.OwnKey(seen) {
		return nil, errOwnKey
	}
	return seen, nil
}
