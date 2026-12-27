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
	"slices"
	"strings"
	"sync"
	"unicode"

	"cooperpear/internal/clean"
	"cooperpear/internal/gateway/access"
	"cooperpear/internal/gateway/audit"
	"cooperpear/internal/gateway/limits"
	"cooperpear/internal/gateway/lock"
	"cooperpear/internal/gateway/settings"
	"cooperpear/internal/gateway/targets"
	"cooperpear/internal/gateway/updates"
	"cooperpear/internal/protocol"
)

//go:embed page.html
var pageHTML string

var page = func() *template.Template {
	t := template.New("page").Funcs(Funcs).Funcs(template.FuncMap{
		"lines": showLines,
		"plain": func(s string) []piece { return pieces(s) },
	})
	AddShell(t)
	return template.Must(t.Parse(pageHTML))
}()

// The styles and the one script are inline, so the policy names them by hash.
// Nothing else can run. Only our own typefaces and pictures load, from this address.
var policy = func() string {
	sum := sha256.Sum256([]byte(pageCSS))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) +
		"'; " + Scripts() + "; font-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
}()

// Page serves the approval page and the settings page.
type Page struct {
	// saving is held while a saved choice is read, changed and saved again.
	saving sync.Mutex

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
	// Info asks one server what its policy allows, or returns nil.
	Info func(ctx context.Context, email string, server *targets.Server) *protocol.Info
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
	// AddAction is where to make the command that adds an action. Empty shows
	// no link.
	AddAction string
	// RemoveServer is where a form with a server's name removes it. Empty
	// shows no button.
	RemoveServer string
	// SignOut is where the sign-out button posts to. Empty shows no button.
	SignOut string
}

// Handler answers people who pass sign-in for the approval application. The
// checker must be for that application's own audience.
func (p *Page) Handler(checker access.Identifier, publicHost string) http.Handler {
	access.Require(checker)
	perCaller := limits.New(120, 1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// no-transform stops Cloudflare hiding the email addresses on the page.
		h.Set("Cache-Control", "no-store, no-transform")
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
			r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
		}
		id, isItem := strings.CutPrefix(r.URL.Path, "/r/")
		accessID, isAccess := strings.CutPrefix(r.URL.Path, "/access/")
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/assets/") {
			Asset(w, r)
			return
		}
		name, isServer := strings.CutPrefix(r.URL.Path, "/servers/")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/servers":
			p.servers(r.Context(), w, http.StatusOK, who.Email, "", "")
		case r.Method == http.MethodGet && isServer:
			p.servers(r.Context(), w, http.StatusOK, who.Email, "", name)
		case r.Method == http.MethodPost && isServer:
			status, message := p.choose(who.Email, name, r.PostFormValue("level"), r.PostFormValue("ask"), r.PostForm["quiet"], r.PostForm["chat"])
			p.servers(r.Context(), w, status, who.Email, message, name)
		case r.Method == http.MethodGet && r.URL.Path == "/":
			p.show(w, http.StatusOK, view{Email: who.Email, Items: p.Store.List(), Wants: p.Access.List()})
		case r.Method == http.MethodGet && isAccess:
			p.access(r.Context(), w, http.StatusOK, who.Email, "", accessID)
		case r.Method == http.MethodPost && isAccess:
			p.answerAccess(r.Context(), w, accessID, who.Email, r.PostFormValue("answer"))
		case r.Method == http.MethodGet && isItem:
			it, ok := p.Store.Get(id)
			if !ok {
				p.show(w, http.StatusNotFound, view{Email: who.Email, Message: "There is no such request. It may have expired."})
				return
			}
			p.show(w, http.StatusOK, view{Email: who.Email, Item: &it})
		case r.Method == http.MethodPost && isItem:
			p.decide(w, id, who.Email, r.PostFormValue("answer"), r.PostFormValue("word"))
		default:
			no(http.StatusNotFound, who.Email, "wrong_path")
		}
	})
}

// goodWord is what the owner types to let an action run without asking from now
// on. One press by mistake must not be enough.
const goodWord = "approve"

// ForGood reports whether the owner may let this run without asking from now
// on. That goes by an action's name, so a free command never can. Nor can an
// action that its server marks to always ask.
func (it Item) ForGood() bool {
	return it.State == Waiting && it.Request.Command == "" && it.Request.Action != "" && !it.AlwaysAsk
}

// alwaysRun saves that an action runs without asking. It is the same setting as
// the tick on the server's page. It calls record before it changes anything.
func (p *Page) alwaysRun(it Item, email string, record func() error) error {
	if !it.ForGood() {
		return errAnswer
	}
	p.saving.Lock()
	defer p.saving.Unlock()
	r := it.Request
	c, known, err := p.current(r.Server, r.HostKey)
	if err != nil {
		return err
	}
	already := slices.Contains(c.Quiet, r.Action)
	if !already && len(c.Quiet) >= settings.MaxQuiet {
		return errFull
	}
	if err := record(); err != nil || already {
		return err
	}
	c.Quiet = append(slices.Clone(c.Quiet), r.Action)
	if err := p.Audit.Write(audit.Entry{Event: audit.SettingsChanged, Email: email, Tool: "approval_page", Server: r.Server, Approval: it.ID,
		Request: map[string]any{"level": c.Level, "ask": c.Ask, "quiet": c.Quiet, "chat": c.Chat}}); err != nil {
		return err
	}
	if err := p.Settings.Save(c, known); err != nil {
		return fmt.Errorf("%w: %w", errSave, err)
	}
	return nil
}

func (p *Page) decide(w http.ResponseWriter, id, email, answer, word string) {
	say := func(status int, message string, it *Item) {
		p.show(w, status, view{Email: email, Item: it, Message: message})
	}
	give, always := answer == "approve" || answer == "always", answer == "always"
	if always && !strings.EqualFold(strings.TrimSpace(word), goodWord) {
		it, ok := p.Store.Get(id)
		if !ok {
			say(http.StatusNotFound, "There is no such request. It may have expired.", nil)
			return
		}
		say(http.StatusBadRequest, "Nothing was changed. Type the word "+goodWord+" in the box to let this run without asking.", &it)
		return
	}
	if !give && answer != "refuse" {
		say(http.StatusBadRequest, "Nothing was changed. Press Approve or Refuse.", nil)
		return
	}
	if p.Lock.Locked() && give {
		say(http.StatusForbidden, "CooperPear is locked, so nothing can be approved.", nil)
		return
	}
	event := audit.ApprovalGiven
	if answer == "refuse" {
		event = audit.ApprovalRefused
	}
	it, err := p.Store.Decide(id, email, give, func(it Item) error {
		record := func() error {
			return p.Audit.Write(audit.Entry{Event: event, Email: email, Tool: it.Request.Tool, Server: it.Request.Server, Approval: id})
		}
		if always {
			return p.alwaysRun(it, email, record)
		}
		return record()
	})
	switch {
	case errors.Is(err, ErrUnknown):
		say(http.StatusNotFound, "There is no such request. It may have expired.", nil)
	case errors.Is(err, errSave):
		p.Log.Error("could not save the access settings", "error", err)
		say(http.StatusInternalServerError, "CooperPear could not save this, so your answer was not accepted.", nil)
	case errors.Is(err, errAnswer):
		say(http.StatusConflict, "Nothing was changed: "+errAnswer.Error()+".", nil)
	case errors.Is(err, errGone):
		say(http.StatusConflict, "Nothing was changed: "+errGone.Error()+".", nil)
	case errors.Is(err, errFull):
		say(http.StatusConflict, "Nothing was changed: "+errFull.Error()+".", nil)
	case errors.Is(err, ErrNotRecorded):
		p.Log.Error("audit log failed, answer not accepted", "error", err)
		say(http.StatusInternalServerError, "The log is not working, so your answer was not accepted.", nil)
	case err != nil:
		say(http.StatusConflict, "Nothing was changed: "+err.Error()+".", nil)
	case it.State == Approved && always:
		say(http.StatusOK, "Approved. "+it.Request.Action+" now runs on "+it.Request.Server+" without asking you. Go back to your AI agent. If it shows a card, press continue there. To be asked again, untick it on the server's page.", &it)
	case it.State == Approved:
		say(http.StatusOK, "Approved. Go back to your AI agent. If it shows a card, press continue there. The approval works once and lasts 5 minutes.", &it)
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
	// Settings is set on the page with every server.
	Settings bool
	Servers  []serverView
	// Server is set on the page with one server's settings.
	Server *serverView
	// Update is a notice about the gateway itself.
	Update *updates.Notice

	Shell                   Shell
	AddAction, RemoveServer string
}

// shell fills in the bar beside the page. If the server list can't be read, the
// page still shows, without it.
func (p *Page) shell(v view) Shell {
	s := Shell{Current: "/", Links: p.Links, AddServer: p.AddServer, Email: v.Email, SignOut: p.SignOut, Waiting: Pending(p.Store, p.Access)}
	if v.Settings {
		s.Current = "/servers"
	}
	if v.Server != nil {
		s.Current = "/servers/" + v.Server.Name
	}
	servers, err := p.Servers.Active()
	if err != nil {
		p.Log.Error("server list failed", "error", err)
	}
	for _, server := range servers {
		s.Servers = append(s.Servers, server.Name)
	}
	return s
}

// Pending counts what waits for the owner's answer.
func Pending(store *Store, wants *AccessStore) int {
	n := 0
	for _, it := range store.List() {
		if it.State == Waiting {
			n++
		}
	}
	for _, a := range wants.List() {
		if a.State == Waiting {
			n++
		}
	}
	return n
}

func (p *Page) show(w http.ResponseWriter, status int, v view) {
	v.Shell, v.AddAction, v.RemoveServer = p.shell(v), p.AddAction, p.RemoveServer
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
