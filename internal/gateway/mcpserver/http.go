// SPDX-License-Identifier: AGPL-3.0-only

package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"cooperpear/internal/gateway/access"
	"cooperpear/internal/gateway/audit"
	"cooperpear/internal/gateway/limits"
)

// Path is the only address the gateway serves.
const Path = "/mcp"

const maxBodyBytes = 256 << 10

type identityKey struct{}

// Handler serves MCP to callers who pass every sign-in check. Nothing is
// answered before that check, not even a wrong address.
func (g *Gateway) Handler(checker access.Identifier, publicHost string, perMinute int) http.Handler {
	access.Require(checker)
	inner := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		who, ok := r.Context().Value(identityKey{}).(access.Identity)
		if !ok || who.Email == "" {
			return nil
		}
		return g.server(who)
	}, &mcp.StreamableHTTPOptions{
		Stateless:           true,
		JSONResponse:        true,
		MaxRequestBodyBytes: maxBodyBytes,
		// The library expects a localhost Host header here. Requests come
		// through the tunnel with the public one, which is checked below.
		DisableLocalhostProtection:   true,
		PropagateRequestCancellation: true,
	})
	// Tool calls have their own limit. This one covers everything else.
	all := limits.New(4*perMinute, 1)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, err := checker.Check(r)
		if err != nil {
			reason := access.ErrClaims
			errors.As(err, &reason)
			g.turnAway(w, http.StatusForbidden, "forbidden", audit.Entry{Event: audit.SignIn, Reason: string(reason)})
			return
		}
		no := func(status int, message, reason string) {
			g.turnAway(w, status, message, audit.Entry{Event: audit.Refused, Email: who.Email, Reason: reason})
		}
		if r.Host != publicHost {
			no(http.StatusForbidden, "forbidden", "wrong_host")
			return
		}
		if origins := r.Header.Values("Origin"); len(origins) > 1 || (len(origins) == 1 && origins[0] != "https://"+publicHost) {
			no(http.StatusForbidden, "forbidden", "wrong_origin")
			return
		}
		if r.URL.Path != Path {
			no(http.StatusNotFound, "not found", "wrong_path")
			return
		}
		if all.Allow(who.Email) != nil {
			no(http.StatusTooManyRequests, "too many requests", "rate_limited")
			return
		}
		if r.Method == http.MethodPost {
			data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
			if tooLarge := (*http.MaxBytesError)(nil); errors.As(err, &tooLarge) {
				no(http.StatusRequestEntityTooLarge, "request is too large", "too_large")
				return
			}
			if err != nil {
				no(http.StatusBadRequest, "could not read the request", "unreadable")
				return
			}
			if err := checkBody(data); err != nil {
				reason := "bad_json"
				if errors.Is(err, errRepeated) {
					reason = "repeated_key"
				}
				no(http.StatusBadRequest, err.Error(), reason)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(data))
		}
		w.Header().Set("Cache-Control", "no-store")
		inner.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, who)))
	})
}

// turnAway records a refused request, then answers it.
func (g *Gateway) turnAway(w http.ResponseWriter, status int, message string, e audit.Entry) {
	if err := g.Audit.Refusal(e); err != nil {
		g.Log.Error("audit log failed", "error", err)
	}
	refuse(w, status, message)
}

func refuse(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}
