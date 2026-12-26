// SPDX-License-Identifier: AGPL-3.0-only

package heartbeat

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

	"cooperpear/internal/gateway/email"
	"cooperpear/internal/gateway/fsutil"
)

const maxReplyBytes = 64 << 10

// anthropicVersion is the version of the API that Session was written for.
const anthropicVersion = "2026-10-21"

// Session starts a Claude Code session through the API trigger of a scheduled
// task. The task holds the instructions. The gateway sends only what is wrong.
type Session struct {
	url, token string
	client     *http.Client
}

// NewSession reads the task's token from its file.
func NewSession(url, tokenFile string) (*Session, error) {
	data, err := fsutil.ReadSecret(tokenFile, "session token")
	if err != nil {
		return nil, err
	}
	token, err := ParseSessionToken(string(data))
	if err != nil {
		return nil, err
	}
	return &Session{url: url, token: token, client: email.NewClient()}, nil
}

var (
	sessionTokenRE = regexp.MustCompile(`^sk-ant-oat01-[A-Za-z0-9_-]{20,300}$`)
	sessionURL     = regexp.MustCompile(`^https://claude\.ai/code/session_[A-Za-z0-9]{1,64}$`)
)

// ParseSessionToken checks that text looks like a scheduled task's token. The
// error never includes it.
func ParseSessionToken(text string) (string, error) {
	text = strings.TrimSpace(text)
	if !sessionTokenRE.MatchString(text) {
		return "", errors.New("that does not look like a scheduled task's token, which starts with sk-ant-oat01-")
	}
	return text, nil
}

// Start starts one session and returns its address. It never retries, because
// each request that gets through starts another session.
func (s *Session) Start(ctx context.Context, text string) (string, error) {
	data, err := json.Marshal(map[string]string{"text": text})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("anthropic-version", anthropicVersion)
	res, err := s.client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	var reply struct {
		URL   string `json:"claude_code_session_url"`
		Error struct {
			Type string `json:"type"`
		} `json:"error"`
	}
	err = json.NewDecoder(io.LimitReader(res.Body, maxReplyBytes)).Decode(&reply)
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("Anthropic refused to start a session: status %d, %q", res.StatusCode, reply.Error.Type)
	}
	if err != nil || !sessionURL.MatchString(reply.URL) {
		return "", errors.New("Anthropic's reply had no session address, so a session may or may not have started")
	}
	return reply.URL, nil
}
