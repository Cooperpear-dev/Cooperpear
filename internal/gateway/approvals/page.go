// SPDX-License-Identifier: AGPL-3.0-only

package approvals

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
	"unicode"

	"cooperpear/internal/clean"
	"cooperpear/internal/gateway/access"
	"cooperpear/internal/gateway/audit"
	"cooperpear/internal/gateway/limits"
	"cooperpear/internal/gateway/lock"
	"cooperpear/internal/gateway/settings"
	"cooperpear/internal/gateway/targets"
	"cooperpear/internal/gateway/updates"
)

//go:embed page.html
var pageHTML string

//go:embed page.css
var pageCSS string

// CSS is the page's styles, for the hosted version's own pages.
func CSS() string { return pageCSS }

var page = template.Must(template.New("page").Funcs(template.FuncMap{
	"css":   func() template.CSS { return template.CSS(pageCSS) },
	"lines": showLines,
	"plain": func(s string) []piece { return pieces(s) },
}).Parse(pageHTML))

// The styles are inline, so the policy names them by hash. There are no
// scripts, and nothing loads from anywhere.
var policy = func() string {
	sum := sha256.Sum256([]byte(pageCSS))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) +
		"'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
}()

// Page serves the approval page and the settings page.
type Page struct {
	Store *Store
	Audit *audit.Log
	Lock  lock.File
	Log   *slog.Logger

	Servers  targets.File
	Settings *settings.File
	// Access holds what Claude has asked the owner for.
	Access *AccessStore
	// Modes asks each server for the limit in its own policy. A server that
	// doesn't answer is left out.
	Modes func(ctx context.Context, email string, servers []*targets.Server) map[string]settings.Level
	// GuardNotice and GatewayNotice say what needs an update, or return nil.
	// Either can be left out. GuardNotice is asked after Modes.
	GuardNotice   func(*targets.Server) *updates.Notice
	GatewayNotice func() *updates.Notice

	// The rest is for the hosted version and is empty on a self-hosted gateway.

	// Ceiling hides and refuses every level above it. Empty means no ceiling.
	Ceiling settings.Level
	// Links go after the page's own navigation.
	Links []Link
	// AddServer is where to add a server. Empty shows the gateway command.
	AddServer string
}

// Link is an extra entry in the navigation.
type Link struct{ Href, Text string }

// Handler answers people who pass sign-in for the approval application. The
// checker must be for that application's own audience.
func (p *Page) Handler(checker access.Identifier, publicHost string) http.Handler {
	access.Require(checker)
	perCaller := limits.New(120, 1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", policy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		// Not no-referrer: that would make browsers send "Origin: null".
		h.Set("Referrer-Policy", "same-origin")

		no := func(status int, email, reason string) {
			event := audit.Refused
			if email == "" {
				event = audit.SignIn
			}
			if err := p.Audit.Refusal(audit.Entry{Event: event, Email: email, Tool: "approval_page", Reason: reason}); err != nil {
				p.Log.Error("audit log failed", "error", err)
			}
			http.Error(w, http.StatusText(status), status)
		}
		who, err := checker.Check(r)
		if err != nil {
			reason := access.ErrClaims
			errors.As(err, &reason)
			no(http.StatusForbidden, "", string(reason))
			return
		}
		if r.Host != publicHost {
			no(http.StatusForbidden, who.Email, "wrong_host")
			return
		}
		if perCaller.Allow(who.Email) != nil {
			no(http.StatusTooManyRequests, who.Email, "rate_limited")
			return
		}
		// A browser always says where a form came from. This stops another site
		// pressing a button.
		if r.Method == http.MethodPost {
			o, site := r.Header.Values("Origin"), r.Header.Get("Sec-Fetch-Site")
			if len(o) != 1 || o[0] != "https://"+publicHost || (site != "" && site != "same-origin") {
				no(http.StatusForbidden, who.Email, "wrong_origin")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 1024)
		}
		id, isItem := strings.CutPrefix(r.URL.Path, "/r/")
		accessID, isAccess := strings.CutPrefix(r.URL.Path, "/access/")
		name, isServer := strings.CutPrefix(r.URL.Path, "/servers/")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/servers":
			p.servers(r.Context(), w, http.StatusOK, who.Email, "")
		case r.Method == http.MethodPost && isServer:
			status, message := p.choose(who.Email, name, r.PostFormValue("level"), r.PostFormValue("ask"))
			p.servers(r.Context(), w, status, who.Email, message)
		case r.Method == http.MethodGet && r.URL.Path == "/":
			p.show(w, http.StatusOK, view{Email: who.Email, Items: p.Store.List(), Wants: p.Access.List()})
		case r.Method == http.MethodGet && isAccess:
			p.access(w, http.StatusOK, who.Email, "", accessID)
		case r.Method == http.MethodPost && isAccess:
			p.answerAccess(w, accessID, who.Email, r.PostFormValue("answer"))
		case r.Method == http.MethodGet && isItem:
			it, ok := p.Store.Get(id)
			if !ok {
				p.show(w, http.StatusNotFound, view{Email: who.Email, Message: "There is no such request. It may have expired."})
				return
			}
			p.show(w, http.StatusOK, view{Email: who.Email, Item: &it})
		case r.Method == http.MethodPost && isItem:
			p.decide(w, id, who.Email, r.PostFormValue("answer"))
		default:
			no(http.StatusNotFound, who.Email, "wrong_path")
		}
	})
}

func (p *Page) decide(w http.ResponseWriter, id, email, answer string) {
	say := func(status int, message string, it *Item) {
		p.show(w, status, view{Email: email, Item: it, Message: message})
	}
	if answer != "approve" && answer != "refuse" {
		say(http.StatusBadRequest, "Nothing was changed. Press Approve or Refuse.", nil)
		return
	}
	if p.Lock.Locked() && answer == "approve" {
		say(http.StatusForbidden, "The gateway is locked, so nothing can be approved.", nil)
		return
	}
	event := audit.ApprovalGiven
	if answer == "refuse" {
		event = audit.ApprovalRefused
	}
	it, err := p.Store.Decide(id, email, answer == "approve", func(it Item) error {
		return p.Audit.Write(audit.Entry{Event: event, Email: email, Tool: it.Request.Tool, Server: it.Request.Server, Approval: id})
	})
	switch {
	case errors.Is(err, ErrUnknown):
		say(http.StatusNotFound, "There is no such request. It may have expired.", nil)
	case errors.Is(err, ErrNotRecorded):
		p.Log.Error("audit log failed, answer not accepted", "error", err)
		say(http.StatusInternalServerError, "The audit log is not working, so your answer was not accepted.", nil)
	case err != nil:
		say(http.StatusConflict, "Nothing was changed: "+err.Error()+".", nil)
	case it.State == Approved:
		say(http.StatusOK, "Approved. Go back to Claude and tell it to carry on. The approval works once and lasts 5 minutes.", &it)
	default:
		say(http.StatusOK, "Refused. Nothing will run.", &it)
	}
}

type view struct {
	Email   string
	Message string
	Item    *Item
	Items   []Item
	Access  *accessView
	Wants   []Access
	// Settings is set on the settings page.
	Settings bool
	Servers  []serverView
	// Update is a notice about the gateway itself.
	Update *updates.Notice

	Links     []Link
	AddServer string
}

func (p *Page) show(w http.ResponseWriter, status int, v view) {
	v.Links, v.AddServer = p.Links, p.AddServer
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := page.Execute(w, v); err != nil {
		p.Log.Error("could not write the approval page", "error", err)
	}
}

// piece is part of a line. Odd marks characters that could mislead a reader.
type piece struct {
	Text string
	Odd  bool
}

type numbered struct {
	N      int
	Pieces []piece
}

// showLines numbers each line, so blank lines can't push part of a command out
// of sight unnoticed.
func showLines(s string) []numbered {
	var out []numbered
	for i, line := range strings.Split(s, "\n") {
		out = append(out, numbered{i + 1, pieces(line)})
	}
	return out
}

// pieces spells out everything outside printable ASCII. Invisible characters,
// reversed text and look-alike letters all show up as codes.
func pieces(s string) []piece {
	var out []piece
	start := 0
	for i, r := range s {
		if r >= ' ' && r <= '~' {
			continue
		}
		if i > start {
			out = append(out, piece{Text: s[start:i]})
		}
		label := fmt.Sprintf("[U+%04X]", r)
		if r > 0xA0 && r != 0xFFFD {
			label = fmt.Sprintf("[%s U+%04X]", visible(r), r)
		}
		if r == '\t' {
			label = "[tab]"
		}
		out = append(out, piece{Text: label, Odd: true})
		start = i + len(string(r))
	}
	if start < len(s) {
		out = append(out, piece{Text: s[start:]})
	}
	return out
}

// visible returns r if it can be shown safely, or a question mark.
func visible(r rune) string {
	if clean.Unsafe(r) || !unicode.IsPrint(r) || unicode.Is(unicode.M, r) {
		return "?"
	}
	return string(r)
}
