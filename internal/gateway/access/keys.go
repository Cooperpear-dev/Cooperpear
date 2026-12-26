// SPDX-License-Identifier: AGPL-3.0-only

package access

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"
)

const (
	keysFreshFor = time.Hour
	// keysUsableFor is how long old keys still work if Cloudflare can't be
	// reached. After that every request is refused.
	keysUsableFor = 24 * time.Hour
	// refreshGap limits how often unknown key IDs can cause a fetch.
	refreshGap   = 30 * time.Second
	fetchTimeout = 10 * time.Second
	maxKeyBytes  = 256 << 10
	minKeyBits   = 2048
)

// keySet caches the team's public signing keys. The address is fixed by the
// settings and never taken from a token.
type keySet struct {
	url    string
	client *http.Client
	now    func() time.Time

	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	fetched time.Time
	tried   time.Time
}

func newKeySet(url string) *keySet {
	return &keySet{
		url: url,
		now: time.Now,
		client: &http.Client{
			Timeout: fetchTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("redirects are not followed")
			},
		},
	}
}

func (s *keySet) find(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	if kid == "" {
		return nil, ErrUnknownKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	stale := now.Sub(s.fetched) > keysFreshFor
	if (stale || s.keys[kid] == nil) && now.Sub(s.tried) > refreshGap {
		s.tried = now
		// One caller hanging up must not spoil the fetch for the others.
		if keys, err := s.fetch(context.WithoutCancel(ctx)); err == nil {
			s.keys, s.fetched = keys, now
		}
	}
	if s.keys == nil || now.Sub(s.fetched) > keysUsableFor {
		return nil, ErrKeysUnavailable
	}
	key := s.keys[kid]
	if key == nil {
		return nil, ErrUnknownKey
	}
	return key, nil
}

func (s *keySet) fetch(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return nil, err
	}
	res, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, errors.New("unexpected status from the key address")
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxKeyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxKeyBytes {
		return nil, errors.New("key list is too large")
	}
	return parseKeys(data)
}

func parseKeys(data []byte) (map[string]*rsa.PublicKey, error) {
	var set struct {
		Keys []struct {
			Kty, Kid, Use, Alg, N, E string
		} `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || k.Kid == "" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "RS256") {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		key := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if key.N.BitLen() < minKeyBits || key.E < 3 || key.E%2 == 0 {
			continue
		}
		keys[k.Kid] = key
	}
	if len(keys) == 0 {
		return nil, errors.New("no usable keys")
	}
	return keys, nil
}
