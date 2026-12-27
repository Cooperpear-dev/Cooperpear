// SPDX-License-Identifier: AGPL-3.0-only

package approvals

import (
	"context"
	"net/http"
	"slices"

	"cooperpear/internal/gateway/audit"
	"cooperpear/internal/gateway/settings"
	"cooperpear/internal/gateway/targets"
	"cooperpear/internal/gateway/updates"
	"cooperpear/internal/protocol"
)

type serverView struct {
	Name   string
	Levels []levelView
	// Now is the level that applies.
	Now levelView
	Ask bool
	// Actions are on the page with one server only.
	Actions []actionView
	// Until is set when the level ends by itself, and After names the next one.
	Until, After string
	// Limit is the mode in the server's own policy, or empty if it didn't
	// answer. Raise is the next level above it, or empty if there is none.
	Limit, Raise settings.Level
	Update       *updates.Notice
}

// Quiet reports whether Claude can make changes here without asking.
func (s serverView) Quiet() bool {
	return !s.Ask && (s.Now.Value == settings.Allowlist || s.Now.Value == settings.Shell)
}

// CanChat reports whether any action can be allowed in the chat.
func (s serverView) CanChat() bool {
	return slices.ContainsFunc(s.Actions, func(a actionView) bool { return !a.Always })
}

// actionView is one action and whether it runs without asking. The title is the
// server's own text and is untrusted.
type actionView struct {
	Name, Title string
	Quiet       bool
	// Chat means the owner can also allow it on a card in the chat.
	Chat bool
	// Always means the server never runs it without an approval.
	Always bool
}

// actionViews lists what the server offers now, then what the owner let run
// before and the server doesn't offer, so that saving the page keeps it in
// sight. info is nil if the server didn't answer.
func actionViews(info *protocol.Info, quiet, chat []string) []actionView {
	var out []actionView
	seen := map[string]bool{}
	if info != nil {
		for _, a := range info.Actions {
			if protocol.ValidName(a.Name) && !seen[a.Name] && len(out) < settings.MaxQuiet {
				seen[a.Name] = true
				out = append(out, actionView{Name: a.Name, Title: a.Title, Always: a.AlwaysAsk,
					Quiet: slices.Contains(quiet, a.Name) && !a.AlwaysAsk, Chat: slices.Contains(chat, a.Name) && !a.AlwaysAsk})
			}
		}
	}
	for _, name := range slices.Concat(quiet, chat) {
		if !seen[name] {
			seen[name] = true
			out = append(out, actionView{Name: name, Quiet: slices.Contains(quiet, name), Chat: slices.Contains(chat, name)})
		}
	}
	return out
}

type levelView struct {
	Value           settings.Level
	Name, About     string
	Chosen, Blocked bool
}

var levelText = []levelView{
	{Value: settings.Off, Name: "Off", About: "Your AI agent can't use this server."},
	{Value: settings.ReadOnly, Name: "Look only", About: "Check its health, and read the logs and files its policy lists."},
	{Value: settings.Allowlist, Name: "Set actions", About: "Also run the actions its policy names, such as restarting a service."},
	{Value: settings.Shell, Name: "Any command", About: "Also run any command, as a user without admin rights."},
}

// servers shows every server, or the settings of the one called only.
func (p *Page) servers(ctx context.Context, w http.ResponseWriter, status int, email, message, only string) {
	v := view{Email: email, Message: message, Settings: true}
	servers, err := p.Servers.Active()
	if err != nil {
		p.Log.Error("server list failed", "error", err)
		v.Message = "CooperPear could not read its server list."
		p.show(w, http.StatusInternalServerError, v)
		return
	}
	one := slices.IndexFunc(servers, func(s *targets.Server) bool { return s.Name == only })
	if one >= 0 {
		servers = servers[one : one+1]
	} else if only != "" && message == "" {
		status, v.Message = http.StatusNotFound, "There is no such server."
	}
	if p.GatewayNotice != nil {
		v.Update = p.GatewayNotice()
	}
	var limits map[string]settings.Level
	var info *protocol.Info
	if one >= 0 && p.Info != nil {
		if info = p.Info(ctx, email, servers[0]); info != nil {
			limits = map[string]settings.Level{servers[0].Name: settings.Level(info.Mode)}
		}
	} else {
		limits = p.Modes(ctx, email, servers)
	}
	for _, s := range servers {
		choice, err := p.Settings.For(s.Name, s.HostKey)
		if err != nil {
			p.Log.Error("access settings failed", "error", err)
			v.Message, v.Servers = "The access settings are damaged, so every request is refused. See the documentation.", nil
			p.show(w, http.StatusInternalServerError, v)
			return
		}
		view := viewOf(choice, limits[s.Name], p.Ceiling)
		if one >= 0 {
			view.Actions = actionViews(info, choice.Quiet, choice.Chat)
		}
		if p.GuardNotice != nil {
			view.Update = p.GuardNotice(s)
		}
		v.Servers = append(v.Servers, view)
	}
	if one >= 0 {
		v.Settings, v.Server = false, &v.Servers[0]
	}
	p.show(w, status, v)
}

func viewOf(c settings.Choice, limit, ceiling settings.Level) serverView {
	v := serverView{Name: c.Server, Ask: c.Ask, Limit: limit}
	if c.Until != nil {
		v.Until = c.Until.UTC().Format("15:04")
		v.After, _ = levelName(c.After)
	}
	now := c.Level
	if limit != "" {
		now = settings.Lower(now, limit)
	}
	if ceiling != "" {
		now = settings.Lower(now, ceiling)
	}
	for _, l := range levelText {
		if ceiling != "" && !ceiling.Covers(l.Value) {
			continue
		}
		l.Chosen = l.Value == now
		if l.Chosen {
			v.Now = l
		}
		l.Blocked = limit != "" && !limit.Covers(l.Value)
		if l.Blocked && v.Raise == "" {
			v.Raise = l.Value
		}
		v.Levels = append(v.Levels, l)
	}
	return v
}

// choose saves the owner's choice for one server.
func (p *Page) choose(email, name, level, ask string, quiet, chat []string) (int, string) {
	servers, err := p.Servers.Load()
	if err != nil {
		p.Log.Error("server list failed", "error", err)
		return http.StatusInternalServerError, "CooperPear could not read its server list, so nothing was changed."
	}
	var server *targets.Server
	var known []string
	for _, s := range servers {
		known = append(known, s.Name)
		if s.Name == name && !s.Revoked {
			server = s
		}
	}
	if server == nil {
		return http.StatusNotFound, "There is no such server, so nothing was changed."
	}
	c := settings.Choice{Server: name, HostKey: server.HostKey, Level: settings.Level(level), Ask: ask == "yes", Quiet: quiet, Chat: chat}
	if !settings.ValidNames(quiet) || !settings.ValidNames(chat) {
		return http.StatusBadRequest, "Nothing was changed. That is not a list of actions."
	}
	if !c.Level.Valid() || (p.Ceiling != "" && !p.Ceiling.Covers(c.Level)) || (ask != "yes" && ask != "") {
		return http.StatusBadRequest, "Nothing was changed. Choose an access level."
	}
	p.saving.Lock()
	defer p.saving.Unlock()
	if err := p.Audit.Write(audit.Entry{Event: audit.SettingsChanged, Email: email, Tool: "settings_page", Server: name,
		Request: map[string]any{"level": c.Level, "ask": c.Ask, "quiet": c.Quiet, "chat": c.Chat}}); err != nil {
		p.Log.Error("audit log failed, setting not changed", "error", err)
		return http.StatusInternalServerError, "The log is not working, so nothing was changed."
	}
	if err := p.Settings.Save(c, known); err != nil {
		p.Log.Error("could not save the access settings", "error", err)
		return http.StatusInternalServerError, "CooperPear could not save this, so nothing was changed."
	}
	return http.StatusOK, "Saved for " + name + ". It applies now."
}
