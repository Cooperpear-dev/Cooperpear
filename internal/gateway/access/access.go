// SPDX-License-Identifier: AGPL-3.0-only

// Package access checks the signed assertion Cloudflare Access adds to every
// request. It never logs or returns a token.
package access

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Header is the only place a token is read from. Cookies and bearer tokens are
// ignored.
const Header = "Cf-Access-Jwt-Assertion"

const (
	maxTokenBytes = 16 << 10
	// clockSkew applies to "issued at" and "not before" only. Expiry is exact.
	clockSkew = 30 * time.Second
)

// Reason is a fixed code for a refusal. It is safe to log.
type Reason string

func (r Reason) Error() string { return string(r) }

const (
	ErrMissing         Reason = "missing_assertion"
	ErrDuplicate       Reason = "more_than_one_assertion"
	ErrTooLarge        Reason = "assertion_too_large"
	ErrMalformed       Reason = "malformed_assertion"
	ErrSignature       Reason = "bad_signature"
	ErrKeysUnavailable Reason = "signing_keys_unavailable"
	ErrUnknownKey      Reason = "unknown_signing_key"
	ErrIssuer          Reason = "wrong_issuer"
	ErrAudience        Reason = "wrong_audience"
	ErrExpired         Reason = "expired"
	ErrNotYetValid     Reason = "not_yet_valid"
	ErrClaims          Reason = "bad_claims"
	ErrType            Reason = "wrong_token_type"
	ErrNoEmail         Reason = "no_email"
	ErrEmailNotAllowed Reason = "email_not_allowed"
)

// Identity is a caller who passed every check.
type Identity struct{ Email string }

// Identifier says who sent a request, or refuses it with a Reason. The
// self-hosted gateway only ever uses a Checker.
type Identifier interface {
	Check(r *http.Request) (Identity, error)
}

// Require panics if there is no Identifier. A nil pointer inside the interface
// counts as none, so a mistake shows at the start and not on the first request.
func Require(i Identifier) {
	if v := reflect.ValueOf(i); !v.IsValid() || (v.Kind() == reflect.Pointer && v.IsNil()) {
		panic("access: authentication is required")
	}
}

// Checker checks tokens for one Access application.
type Checker struct {
	issuer   string
	audience string
	emails   map[string]bool
	keys     *keySet
	now      func() time.Time
}

// New returns a Checker. It refuses incomplete settings, so there is no way to
// build one that lets everybody in.
func New(issuer, audience string, emails []string) (*Checker, error) {
	if !strings.HasPrefix(issuer, "https://") || audience == "" || len(emails) == 0 {
		return nil, errors.New("authentication is not configured")
	}
	allowed := make(map[string]bool, len(emails))
	for _, e := range emails {
		e, ok := normalise(e)
		if !ok {
			return nil, errors.New("authentication is not configured: bad email address")
		}
		allowed[e] = true
	}
	c := &Checker{issuer: issuer, audience: audience, emails: allowed, now: time.Now}
	c.keys = newKeySet(issuer + "/cdn-cgi/access/certs")
	return c, nil
}

type claims struct {
	jwt.RegisteredClaims
	Type  string `json:"type"`
	Email any    `json:"email"`
}

// Check returns the caller, or a Reason for refusing.
func (c *Checker) Check(r *http.Request) (Identity, error) {
	switch values := r.Header.Values(Header); len(values) {
	case 0:
		return Identity{}, ErrMissing
	case 1:
		return c.checkToken(r.Context(), values[0])
	default:
		return Identity{}, ErrDuplicate
	}
}

func (c *Checker) checkToken(ctx context.Context, token string) (Identity, error) {
	if token == "" {
		return Identity{}, ErrMissing
	}
	if len(token) > maxTokenBytes {
		return Identity{}, ErrTooLarge
	}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(c.issuer),
		jwt.WithAudience(c.audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(clockSkew),
		jwt.WithTimeFunc(c.now),
		jwt.WithStrictDecoding(),
	)
	var got claims
	_, err := parser.ParseWithClaims(token, &got, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		return c.keys.find(ctx, kid)
	})
	if err != nil {
		return Identity{}, reasonFor(err)
	}
	// The library's leeway also covers expiry. Expiry has no leeway here.
	if !c.now().Before(got.ExpiresAt.Time) {
		return Identity{}, ErrExpired
	}
	if got.IssuedAt == nil {
		return Identity{}, ErrClaims
	}
	if got.Type != "app" {
		return Identity{}, ErrType
	}
	// Service tokens are valid Access tokens with no email. Refuse them.
	raw, ok := got.Email.(string)
	if !ok || raw == "" {
		return Identity{}, ErrNoEmail
	}
	email, ok := normalise(raw)
	if !ok || !c.emails[email] {
		return Identity{}, ErrEmailNotAllowed
	}
	return Identity{Email: email}, nil
}

// normalise lowercases an address. Only printable ASCII is accepted, because
// some other letters turn into ASCII ones when lowercased.
func normalise(email string) (string, bool) {
	for i := 0; i < len(email); i++ {
		if email[i] <= ' ' || email[i] > '~' {
			return "", false
		}
	}
	return strings.ToLower(email), strings.Contains(email, "@")
}

func reasonFor(err error) Reason {
	var r Reason
	if errors.As(err, &r) {
		return r
	}
	for _, m := range []struct {
		is error
		r  Reason
	}{
		{jwt.ErrTokenMalformed, ErrMalformed},
		{jwt.ErrTokenSignatureInvalid, ErrSignature},
		{jwt.ErrTokenUnverifiable, ErrSignature},
		{jwt.ErrTokenInvalidIssuer, ErrIssuer},
		{jwt.ErrTokenInvalidAudience, ErrAudience},
		{jwt.ErrTokenExpired, ErrExpired},
		{jwt.ErrTokenUsedBeforeIssued, ErrNotYetValid},
		{jwt.ErrTokenNotValidYet, ErrNotYetValid},
	} {
		if errors.Is(err, m.is) {
			return m.r
		}
	}
	return ErrClaims
}
