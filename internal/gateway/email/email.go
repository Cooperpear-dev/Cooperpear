// SPDX-License-Identifier: AGPL-3.0-only

// Package email sends plain messages through Cloudflare Email Sending.
package email

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"cooperpear/internal/gateway/fsutil"
)

const (
	cloudflareAPI = "https://api.cloudflare.com/client/v4"
	sendTimeout   = 20 * time.Second
	maxReplyBytes = 64 << 10
)

// Sender sends through Cloudflare Email Sending. It uses HTTPS because many
// hosts, DigitalOcean among them, block the usual email ports.
type Sender struct {
	Account, From string
	To            []string

	token  string
	api    string
	client *http.Client
}

// New reads the API token from its file.
func New(account, tokenFile, from string, to []string) (*Sender, error) {
	data, err := fsutil.ReadSecret(tokenFile, "email token")
	if err != nil {
		return nil, err
	}
	token, err := ParseToken(string(data))
	if err != nil {
		return nil, err
	}
	return &Sender{Account: account, From: from, To: to, token: token, api: cloudflareAPI, client: NewClient()}, nil
}

// NewClient returns an HTTP client for requests that carry a secret.
func NewClient() *http.Client {
	return &http.Client{
		Timeout: sendTimeout,
		// A redirect could carry the token somewhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirects are not followed") },
	}
}

var tokenRE = regexp.MustCompile(`^[A-Za-z0-9_-]{20,200}$`)

// ParseToken checks that text looks like a Cloudflare API token. The error
// never includes it.
func ParseToken(text string) (string, error) {
	text = strings.TrimSpace(text)
	if !tokenRE.MatchString(text) {
		return "", errors.New("that does not look like a Cloudflare API token")
	}
	return text, nil
}

// Send sends one plain text email. It succeeds if at least one address gets it,
// so one bad address can't cause repeats to the others.
func (e *Sender) Send(ctx context.Context, subject, body string) error {
	return e.SendHTML(ctx, subject, body, "")
}

// SendHTML is Send with a second copy of the body as HTML. The caller must
// escape anything in it that is not fixed text.
func (e *Sender) SendHTML(ctx context.Context, subject, body, html string) error {
	message := map[string]any{"from": e.From, "to": e.To, "subject": subject, "text": body}
	if html != "" {
		message["html"] = html
	}
	data, err := json.Marshal(message)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.api+"/accounts/"+e.Account+"/email/sending/send", bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+e.token)
	req.Header.Set("Content-Type", "application/json")
	res, err := e.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var reply struct {
		Success bool `json:"success"`
		Errors  []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
		Result struct {
			Delivered []string `json:"delivered"`
			Queued    []string `json:"queued"`
		} `json:"result"`
	}
	err = json.NewDecoder(io.LimitReader(res.Body, maxReplyBytes)).Decode(&reply)
	switch {
	case len(reply.Errors) > 0:
		return fmt.Errorf("Cloudflare refused the email: status %d, code %d, %q", res.StatusCode, reply.Errors[0].Code, reply.Errors[0].Message)
	case err != nil || res.StatusCode != http.StatusOK || !reply.Success:
		return fmt.Errorf("Cloudflare refused the email: status %d", res.StatusCode)
	case len(reply.Result.Delivered)+len(reply.Result.Queued) == 0:
		return errors.New("Cloudflare accepted the email but could not deliver it to any address")
	}
	return nil
}
