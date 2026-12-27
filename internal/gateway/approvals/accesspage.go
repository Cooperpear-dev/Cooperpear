// SPDX-License-Identifier: AGPL-3.0-only

package approvals

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strings"
	"time"

	"cooperpear/internal/gateway/audit"
	"cooperpear/internal/gateway/settings"
	"cooperpear/internal/protocol"
)

// accessView is one request for access, in the page's own words.
type accessView struct {
	Access
	NowName, WantName, WantAbout string
	// Asks says whether each change will still wait for the owner.
	Asks bool
	// Quiet names the actions that don't.
	Quiet []string
	// Buttons is set while there is a level to approve, and Brief if it can be
	// for an hour.
	Buttons, Brief bool
	// The rest is about what the server's own policy allows now. Asked is set
	// if the server answered. Raised means its limit covers the level.
	Asked, Raised bool
	// Kept means the owner has not lowered the level since.
	Kept      bool
	LimitName string
	Actions   []string
	// Left are the commands that may still have to be run on the server.
	Left []string
}

func (a accessView) Waiting() bool { return a.State == Waiting }

// Given means the owner said yes to a level. Folders and logs can't be given
// here.
func (a accessView) Given() bool { return a.State == Approved && a.Level != "" }

// Empty means the level would give Claude nothing to run.
func (a accessView) Empty() bool {
	return a.Asked && a.Level == settings.Allowlist && len(a.Actions) == 0
}

// Ready means all of it works now. A server doesn't say which units its logs
// come from, so a request with logs is never sure enough to call ready.
func (a accessView) Ready() bool {
	return a.Given() && a.Raised && a.Kept && !a.Empty() && len(a.Left) == 0
}

// NewFolders returns the folders that the server's policy doesn't cover yet.
func NewFolders(folders, allowed []string) []string {
	return slices.DeleteFunc(slices.Clone(folders), func(f string) bool {
		return slices.ContainsFunc(allowed, func(p string) bool { return f == p || strings.HasPrefix(f, p+"/") })
	})
}

// maxActionNames is the most action names shown in one place.
const maxActionNames = 20

// ActionNames lists the actions in a server's policy. The server is not
// trusted, so anything that isn't a plain name is left out.
func ActionNames(info *protocol.Info) []string {
	var out []string
	for _, a := range info.Actions {
		if protocol.ValidName(a.Name) && len(out) < maxActionNames {
			out = append(out, a.Name)
		}
	}
	return out
}

func levelName(l settings.Level) (name, about string) {
	for _, t := range levelText {
		if t.Value == l {
			return t.Name, t.About
		}
	}
	return "Off", ""
}

// describe puts a request in the page's own words, and asks the server what it
// allows now.
func (p *Page) describe(ctx context.Context, email string, a Access) accessView {
	v := accessView{Access: a, Asks: true, Buttons: a.State == Waiting && a.Level != "", Brief: !a.pastLimit()}
	v.NowName, _ = levelName(a.Now)
	v.WantName, v.WantAbout = levelName(a.Level)
	if c, err := p.Settings.For(a.Server, a.HostKey); err == nil {
		v.Asks, v.Quiet, v.Kept = c.Ask, c.Quiet, c.Level.Covers(a.Level)
	}
	v.Left = a.Commands()
	if a.Level == "" || (a.State != Waiting && a.State != Approved) || p.Info == nil {
		return v
	}
	server, err := p.Servers.Find(a.Server)
	if err != nil || server.HostKey != a.HostKey {
		return v
	}
	if info := p.Info(ctx, email, server); info != nil {
		a.Limit, a.Folders = settings.Level(info.Mode), NewFolders(a.Folders, info.ReadPaths)
		v.Asked, v.Raised, v.Actions, v.Left = true, !a.pastLimit(), ActionNames(info), a.Commands()
		v.LimitName, _ = levelName(a.Limit)
	}
	return v
}

func (p *Page) access(ctx context.Context, w http.ResponseWriter, status int, email, message, id string) {
	a, ok := p.Access.Get(id)
	if !ok {
		p.show(w, http.StatusNotFound, view{Email: email, Message: "There is no such request. It may have expired."})
		return
	}
	v := p.describe(ctx, email, a)
	p.show(w, status, view{Email: email, Message: message, Access: &v})
}

var (
	errGone    = errors.New("that server has been removed or has changed")
	errAlready = errors.New("this server already allows that")
	errAnswer  = errors.New("that answer does not fit this request")
	errFull    = errors.New("too many actions on this server already run without asking")
	errSave    = errors.New("CooperPear could not save this")
)

// answerAccess gives or refuses access. Giving it can't pass the server's own
// limit, because the guard checks that itself.
func (p *Page) answerAccess(ctx context.Context, w http.ResponseWriter, id, email, answer string) {
	say := func(status int, message string) { p.access(ctx, w, status, email, message, id) }
	// "done" means the owner ran the command for a request with no level.
	give := answer == "always" || answer == "brief" || answer == "done"
	if !give && answer != "refuse" {
		say(http.StatusBadRequest, "Nothing was changed. Press one of the buttons.")
		return
	}
	if give && p.Lock.Locked() {
		say(http.StatusForbidden, "CooperPear is locked, so nothing can be approved.")
		return
	}
	var until *time.Time
	a, err := p.Access.Decide(id, email, give, func(a Access) error {
		e := audit.Entry{Event: audit.AccessRefused, Email: email, Tool: "access_page", Server: a.Server, Approval: id}
		if !give {
			if err := p.Audit.Write(e); err != nil {
				return fmt.Errorf("%w: %w", ErrNotRecorded, err)
			}
			return nil
		}
		if (answer == "done") != (a.Level == "") || (answer == "brief" && a.pastLimit()) {
			return errAnswer
		}
		if a.Level != "" && p.Ceiling != "" && !p.Ceiling.Covers(a.Level) {
			return errAnswer
		}
		if answer == "done" {
			e.Event, e.Request = audit.AccessGiven, map[string]any{"folders": a.Folders, "logs": a.Logs}
			if err := p.Audit.Write(e); err != nil {
				return fmt.Errorf("%w: %w", ErrNotRecorded, err)
			}
			return nil
		}
		p.saving.Lock()
		defer p.saving.Unlock()
		choice, known, err := p.current(a.Server, a.HostKey)
		if err != nil {
			return err
		}
		// The owner may have changed the page since. Nothing saved yet means
		// the server's own limit.
		now := settings.Lower(choice.Level, a.Limit)
		if choice.Until != nil {
			now = settings.Lower(choice.After, a.Limit)
		}
		if now.Covers(a.Level) {
			return errAlready
		}
		choice.Level, choice.Until, choice.After = a.Level, nil, ""
		if answer == "brief" {
			t := time.Now().Add(brief).UTC().Truncate(time.Second)
			until = &t
			choice.Until, choice.After = until, now
		}
		e.Event = audit.AccessGiven
		e.Request = map[string]any{"level": choice.Level, "until": choice.Until}
		if err := p.Audit.Write(e); err != nil {
			return fmt.Errorf("%w: %w", ErrNotRecorded, err)
		}
		if err := p.Settings.Save(choice, known); err != nil {
			return fmt.Errorf("%w: %w", errSave, err)
		}
		return nil
	})
	switch {
	case errors.Is(err, ErrUnknown):
		say(http.StatusNotFound, "")
	case errors.Is(err, ErrNotRecorded):
		p.Log.Error("audit log failed, answer not accepted", "error", err)
		say(http.StatusInternalServerError, "The log is not working, so your answer was not accepted.")
	case errors.Is(err, errSave):
		p.Log.Error("could not save the access settings", "error", err)
		say(http.StatusInternalServerError, "CooperPear could not save this, so nothing was changed.")
	case err != nil:
		say(http.StatusConflict, "Nothing was changed: "+err.Error()+".")
	case !give:
		say(http.StatusOK, "Refused. Nothing was changed.")
	case answer == "done":
		say(http.StatusOK, "Closed. Go back to your AI agent and tell it to carry on.")
	default:
		name, _ := levelName(a.Level)
		message := "Approved: " + name + " on " + a.Server
		if until != nil {
			message += ", until " + until.Format("15:04") + " UTC"
		}
		v := p.describe(ctx, email, a)
		switch {
		case a.pastLimit() && !v.Raised:
			message += ", but it does not work yet. There is a step left on the server, below."
		case v.Empty():
			message += ", but your AI agent still has nothing to run. See below."
		case len(v.Left) > 0:
			message += ". There is one more step below."
		default:
			message += ". Go back to your AI agent and tell it to carry on."
		}
		p.show(w, http.StatusOK, view{Email: email, Message: message, Access: &v})
	}
}

// current returns the owner's present choice for the server that a request is
// about, and the names of every known server.
func (p *Page) current(server, hostKey string) (settings.Choice, []string, error) {
	servers, err := p.Servers.Load()
	if err != nil {
		return settings.Choice{}, nil, fmt.Errorf("%w: %w", errSave, err)
	}
	var known []string
	found := false
	for _, s := range servers {
		known = append(known, s.Name)
		found = found || (s.Name == server && s.HostKey == hostKey && !s.Revoked)
	}
	if !found {
		return settings.Choice{}, nil, errGone
	}
	c, err := p.Settings.For(server, hostKey)
	if err != nil {
		return c, nil, fmt.Errorf("%w: %w", errSave, err)
	}
	return c, known, nil
}

// Message writes the email to the owner. It holds only fixed text, numbers,
// the server's checked name and the link. Claude chose the reason, folders and
// logs, so those are only on the page.
func (a Access) Message(link string) (subject, text, html string) {
	subject = "CooperPear: an AI agent is asking for access to " + a.Server
	now, _ := levelName(a.Now)
	lines := []string{"Your AI agent is asking for more access to " + a.Server + ".", "It has now: " + now + "."}
	if a.Level != "" {
		name, about := levelName(a.Level)
		lines = append(lines, "It wants: "+name+". "+about)
	}
	if n := len(a.Folders); n > 0 {
		lines = append(lines, fmt.Sprintf("It wants to read more folders: %d.", n))
	}
	if n := len(a.Logs); n > 0 {
		lines = append(lines, fmt.Sprintf("It wants to read more logs: %d.", n))
	}
	if len(a.Commands()) > 0 {
		lines = append(lines, "Your yes is not enough by itself. The page shows a command to run on the server too.")
	}
	last := "Opening the page changes nothing. You decide there. The request ends at " + a.Expires.UTC().Format("15:04 on 2 January") + " UTC."
	text = strings.Join(lines, "\n") + "\n\nSee why, and say yes or no:\n" + link + "\n\n" + last + "\n"
	var b strings.Builder
	for _, l := range lines {
		b.WriteString("<p>" + template.HTMLEscapeString(l) + "</p>")
	}
	b.WriteString(`<p><a href="` + template.HTMLEscapeString(link) + `" style="display:inline-block;padding:12px 24px;border-radius:8px;background:#2f6b3a;color:#ffffff;font-weight:bold;text-decoration:none">See the request</a></p>`)
	b.WriteString("<p>" + template.HTMLEscapeString(last) + "</p>")
	return subject, text, `<div style="font:16px/1.5 sans-serif">` + b.String() + "</div>"
}
