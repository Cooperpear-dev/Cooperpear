// SPDX-License-Identifier: AGPL-3.0-only
package access

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const email = "user@example.com"

var (
	aud      = strings.Repeat("a", 64)
	realKey  = mustKey()
	otherKey = mustKey()
)

func mustKey() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
}

func jwk(kid string, k *rsa.PrivateKey) map[string]string {
	b64 := base64.RawURLEncoding.EncodeToString
	return map[string]string{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid,
		"n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())}
}

type keyServer struct {
	*httptest.Server
	hits atomic.Int32
	keys atomic.Value // []map[string]string
	down atomic.Bool
}

func setup(t *testing.T) (*Checker, *keyServer) {
	t.Helper()
	ks := &keyServer{}
	ks.keys.Store([]map[string]string{jwk("k1", realKey)})
	ks.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ks.hits.Add(1)
		if ks.down.Load() || r.URL.Path != "/cdn-cgi/access/certs" {
			http.Error(w, "no", http.StatusInternalServerError)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"keys": ks.keys.Load()})
	}))
	t.Cleanup(ks.Close)
	c, err := New(ks.URL, aud, []string{email})
	if err != nil {
		t.Fatal(err)
	}
	c.keys.client.Transport = ks.Client().Transport
	return c, ks
}

func good(issuer string) jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{"iss": issuer, "aud": []string{aud}, "type": "app", "email": email,
		"iat": now.Add(-time.Minute).Unix(), "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(5 * time.Minute).Unix()}
}

func sign(t *testing.T, c jwt.MapClaims, kid string, key *rsa.PrivateKey) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	tok.Header["kid"] = kid
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func check(c *Checker, tokens ...string) (Identity, error) {
	r := httptest.NewRequest("POST", "/mcp", nil)
	for _, t := range tokens {
		r.Header.Add(Header, t)
	}
	return c.Check(r)
}

func TestAccepts(t *testing.T) {
	c, ks := setup(t)
	for _, e := range []string{email, "User@Example.COM"} {
		cl := good(ks.URL)
		cl["email"] = e
		id, err := check(c, sign(t, cl, "k1", realKey))
		if err != nil || id.Email != email {
			t.Errorf("%q: %v %v", e, id, err)
		}
	}
	if ks.hits.Load() != 1 {
		t.Errorf("fetched keys %d times, want 1", ks.hits.Load())
	}
}

func TestRefuses(t *testing.T) {
	c, ks := setup(t)
	now := time.Now()
	with := func(k string, v any) string {
		cl := good(ks.URL)
		if v == nil {
			delete(cl, k)
		} else {
			cl[k] = v
		}
		return sign(t, cl, "k1", realKey)
	}
	other := func(m jwt.SigningMethod, key any) string {
		tok := jwt.NewWithClaims(m, good(ks.URL))
		tok.Header["kid"] = "k1"
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	pub, _ := json.Marshal(jwk("k1", realKey))
	valid := with("x", "y")
	parts := strings.Split(valid, ".")
	cases := []struct {
		name  string
		token string
		want  Reason
	}{
		{"empty", "", ErrMissing},
		{"rubbish", "not.a.token", ErrMalformed},
		{"no signature", parts[0] + "." + parts[1] + ".", ErrSignature},
		{"swapped payload", parts[0] + "." + strings.Split(with("email", "admin@example.com"), ".")[1] + "." + parts[2], ErrSignature},
		{"huge", strings.Repeat("a", maxTokenBytes+1), ErrTooLarge},
		{"forged signature", sign(t, good(ks.URL), "k1", otherKey), ErrSignature},
		{"unknown key", sign(t, good(ks.URL), "k2", realKey), ErrUnknownKey},
		{"no key ID", sign(t, good(ks.URL), "", realKey), ErrUnknownKey},
		{"unsigned", other(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType), ErrSignature},
		{"HMAC with public key", other(jwt.SigningMethodHS256, pub), ErrSignature},
		{"RS512", other(jwt.SigningMethodRS512, realKey), ErrSignature},
		{"wrong issuer", with("iss", "https://other-team.cloudflareaccess.com"), ErrIssuer},
		{"no issuer", with("iss", nil), ErrClaims},
		{"wrong audience", with("aud", []string{strings.Repeat("b", 64)}), ErrAudience},
		{"no audience", with("aud", nil), ErrClaims},
		{"expired", with("exp", now.Add(-time.Minute).Unix()), ErrExpired},
		{"expired a moment ago", with("exp", now.Add(-2*time.Second).Unix()), ErrExpired},
		{"no expiry", with("exp", nil), ErrClaims},
		{"no issue time", with("iat", nil), ErrClaims},
		{"issued in the future", with("iat", now.Add(5*time.Minute).Unix()), ErrNotYetValid},
		{"not valid yet", with("nbf", now.Add(5*time.Minute).Unix()), ErrNotYetValid},
		{"session token", with("type", "org"), ErrType},
		{"no type", with("type", nil), ErrType},
		{"service token", with("email", nil), ErrNoEmail},
		{"empty email", with("email", ""), ErrNoEmail},
		{"email list", with("email", []string{email}), ErrNoEmail},
		{"wrong email", with("email", "stranger@example.com"), ErrEmailNotAllowed},
		{"padded email", with("email", " "+email), ErrEmailNotAllowed},
		// U+017F lowercases to itself but folds to "s". U+212A lowercases to "k".
		{"look-alike letter", with("email", "u\u017fer@example.com"), ErrEmailNotAllowed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id, err := check(c, tc.token)
			if !errors.Is(err, tc.want) || id != (Identity{}) {
				t.Errorf("got %+v, %v, want %v", id, err, tc.want)
			}
		})
	}
	if _, err := check(c); !errors.Is(err, ErrMissing) {
		t.Errorf("no header: %v", err)
	}
	if _, err := check(c, valid, valid); !errors.Is(err, ErrDuplicate) {
		t.Errorf("two headers: %v", err)
	}
}

func TestIgnoresOtherPlaces(t *testing.T) {
	c, ks := setup(t)
	tok := sign(t, good(ks.URL), "k1", realKey)
	r := httptest.NewRequest("POST", "/mcp?token="+tok, nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	r.Header.Set("Cookie", "CF_Authorization="+tok)
	r.Header.Set("Cf-Access-Authenticated-User-Email", email)
	if _, err := c.Check(r); !errors.Is(err, ErrMissing) {
		t.Fatalf("got %v", err)
	}
}

func TestKeyRotationAndOutage(t *testing.T) {
	c, ks := setup(t)
	now := time.Now()
	c.keys.now = func() time.Time { return now }
	oldTok := sign(t, good(ks.URL), "k1", realKey)
	newTok := sign(t, good(ks.URL), "k2", otherKey)
	if _, err := check(c, oldTok); err != nil {
		t.Fatal(err)
	}
	ks.keys.Store([]map[string]string{jwk("k2", otherKey)})

	// Unknown keys do not cause a fetch for every request.
	for range 5 {
		if _, err := check(c, newTok); !errors.Is(err, ErrUnknownKey) {
			t.Fatal(err)
		}
	}
	if n := ks.hits.Load(); n != 1 {
		t.Fatalf("%d fetches", n)
	}
	now = now.Add(refreshGap + time.Second)
	if _, err := check(c, newTok); err != nil {
		t.Fatal(err)
	}
	if _, err := check(c, oldTok); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("withdrawn key: %v", err)
	}

	ks.down.Store(true)
	now = now.Add(2 * keysFreshFor)
	if _, err := check(c, newTok); err != nil {
		t.Fatalf("short outage: %v", err)
	}
	now = now.Add(keysUsableFor)
	if _, err := check(c, newTok); !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("long outage: %v", err)
	}
}

func TestNeverUsesKeysFromRedirect(t *testing.T) {
	c, ks := setup(t)
	evil := httptest.NewTLSServer(http.RedirectHandler(ks.URL+"/cdn-cgi/access/certs", http.StatusFound))
	defer evil.Close()
	c.keys.url = evil.URL
	if _, err := check(c, sign(t, good(ks.URL), "k1", realKey)); !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("got %v", err)
	}
}

func TestRefusesWeakKeys(t *testing.T) {
	if _, err := parseKeys([]byte(`{"keys":[{"kty":"RSA","kid":"a","n":"AQAB","e":"AQAB"},{"kty":"EC","kid":"b"}]}`)); err == nil {
		t.Fatal("accepted")
	}
}

func TestNewNeedsEverything(t *testing.T) {
	for _, tc := range []struct {
		iss, aud string
		emails   []string
	}{{"", aud, []string{email}}, {"http://x", aud, []string{email}}, {"https://x", "", []string{email}}, {"https://x", aud, nil}, {"https://x", aud, []string{""}}} {
		if _, err := New(tc.iss, tc.aud, tc.emails); err == nil {
			t.Errorf("accepted %+v", tc)
		}
	}
}
