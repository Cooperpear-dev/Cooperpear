// SPDX-License-Identifier: AGPL-3.0-only

package approvals

import (
	"context"
	"net/http"

	"cooperpear/internal/gateway/audit"
	"cooperpear/internal/gateway/settings"
	"cooperpear/internal/gateway/targets"
	"cooperpear/internal/gateway/updates"
)

type serverView struct {
	Name   string
	Levels []levelView
	Ask    bool
	// Until is set when the level ends by itself, and After names the next one.
	Until, After string
	// Limit is the mode in the server's own policy, or empty if it didn't
	// answer. Raise is the next level above it, or empty if there is none.
	Limit, Raise settings.Level
	Update       *updates.Notice
}

type levelView struct {
	Value           settings.Level
	Name, About     string
	Chosen, Blocked bool
}

var levelText = []levelView{
	{Value: settings.Off, Name: "Off", About: "Claude can't use this server."},
	{Value: settings.ReadOnly, Name: "Look only", About: "Check its health, and read the logs and files its policy lists."},
	{Value: settings.Allowlist, Name: "Set actions", About: "Also run the actions its policy names, such as restarting a service."},
	{Value: settings.Shell, Name: "Any command", About: "Also run any command, as a user without admin rights."},
}

// servers shows the settings page.
func (p *Page) servers(ctx context.Context, w http.ResponseWriter, status int, email, message string) {
	v := view{Email: email, Message: message, Settings: true}
	servers, err := p.Servers.Active()
	if err != nil {
		p.Log.Error("server list failed", "error", err)
		v.Message = "The gateway could not read its server list."
		p.show(w, http.StatusInternalServerError, v)
		return
	}
	if p.GatewayNotice != nil {
		v.Update = p.GatewayNotice()
	}
	limits := p.Modes(ctx, email, servers)
	for _, s := range servers {
		choice, err := p.Settings.For(s.Name, s.HostKey)
		if err != nil {
			p.Log.Error("access settings failed", "error", err)
			v.Message, v.Servers = "The access settings are damaged, so every request is refused. See the gateway's documentation.", nil
			p.show(w, http.StatusInternalServerError, v)
			return
		}
		view := viewOf(choice, limits[s.Name], p.Ceiling)
		if p.GuardNotice != nil {
			view.Update = p.GuardNotice(s)
		}
		v.Servers = append(v.Servers, view)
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
		l.Blocked = limit != "" && !limit.Covers(l.Value)
		if l.Blocked && v.Raise == "" {
			v.Raise = l.Value
		}
		v.Levels = append(v.Levels, l)
	}
	return v
}

// choose saves the owner's choice for one server.
func (p *Page) choose(email, name, level, ask string) (int, string) {
	servers, err := p.Servers.Load()
	if err != nil {
		p.Log.Error("server list failed", "error", err)
		return http.StatusInternalServerError, "The gateway could not read its server list, so nothing was changed."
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
	c := settings.Choice{Server: name, HostKey: server.HostKey, Level: settings.Level(level), Ask: ask == "yes"}
	if !c.Level.Valid() || (p.Ceiling != "" && !p.Ceiling.Covers(c.Level)) || (ask != "yes" && ask != "") {
		return http.StatusBadRequest, "Nothing was changed. Choose an access level."
	}
	if err := p.Audit.Write(audit.Entry{Event: audit.SettingsChanged, Email: email, Tool: "settings_page", Server: name,
		Request: map[string]any{"level": c.Level, "ask": c.Ask}}); err != nil {
		p.Log.Error("audit log failed, setting not changed", "error", err)
		return http.StatusInternalServerError, "The audit log is not working, so nothing was changed."
	}
	if err := p.Settings.Save(c, known); err != nil {
		p.Log.Error("could not save the access settings", "error", err)
		return http.StatusInternalServerError, "The gateway could not save this, so nothing was changed."
	}
	return http.StatusOK, "Saved for " + name + ". It applies now."
}
