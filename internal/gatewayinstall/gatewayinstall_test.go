// SPDX-License-Identifier: AGPL-3.0-only

package gatewayinstall

import (
	"bufio"
	"strings"
	"testing"

	"cooperpear/internal/gateway/config"
	"cooperpear/internal/gateway/email"
)

var aud = strings.Repeat("ab", 32)

func ask(o Options, old, answers string) ([]byte, error) {
	var b []byte
	if old != "" {
		b = []byte(old)
	}
	return o.settings(b, bufio.NewReader(strings.NewReader(answers)), &strings.Builder{})
}

func TestSettings(t *testing.T) {
	team := "example-team.cloudflareaccess.com"
	data, err := ask(Options{}, "", "mcp.example.com\n"+team+"\n"+aud+"\na@example.com, b@example.com\n\n")
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.Parse(data)
	if err != nil || c.PublicHost != "mcp.example.com" || c.Access.TeamDomain != team || c.Access.Audience != aud || len(c.Access.AllowedEmails) != 2 {
		t.Fatalf("%+v %v", c, err)
	}
	// An upgrade leaves the file exactly as it was.
	if again, err := ask(Options{}, string(data), ""); err != nil || string(again) != string(data) {
		t.Fatalf("%s %v", again, err)
	}
	changed, err := ask(Options{Emails: "c@example.com"}, string(data), "")
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := config.Parse(changed); c.Access.AllowedEmails[0] != "c@example.com" || c.Access.Audience != aud {
		t.Fatalf("%+v", c)
	}
}

func TestSettingsRefuses(t *testing.T) {
	for name, answers := range map[string]string{
		"nothing":      "",
		"blank":        "\n\n\n\n",
		"no email":     "mcp.example.com\nexample-team.cloudflareaccess.com\n" + aud + "\n\n",
		"bad audience": "mcp.example.com\nexample-team.cloudflareaccess.com\nabc\na@example.com\n",
		"wildcard":     "mcp.example.com\nexample-team.cloudflareaccess.com\n" + aud + "\n*\n",
	} {
		if data, err := ask(Options{}, "", answers); err == nil {
			t.Errorf("%s: accepted %s", name, data)
		}
	}
	if _, err := ask(Options{Yes: true, Host: "mcp.example.com"}, "", ""); err == nil {
		t.Error("-yes went ahead without sign-in settings")
	}
}

func TestSettingsWithApprovals(t *testing.T) {
	first := "mcp.example.com\nexample-team.cloudflareaccess.com\n" + aud + "\na@example.com\napprove.example.com\n"
	data, err := ask(Options{}, "", first+strings.Repeat("cd", 32)+"\n")
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.Parse(data)
	if err != nil || c.Approvals == nil || c.Approvals.PublicHost != "approve.example.com" || c.Approvals.AllowedEmails[0] != "a@example.com" {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := ask(Options{}, "", first+aud+"\n"); err == nil {
		t.Fatal("accepted the same audience for both")
	}
	// Turning it on later keeps the rest.
	plain, err := ask(Options{}, "", "mcp.example.com\nexample-team.cloudflareaccess.com\n"+aud+"\na@example.com\n\n")
	if err != nil {
		t.Fatal(err)
	}
	data, err = ask(Options{ApproveHost: "approve.example.com", ApproveAudience: strings.Repeat("cd", 32)}, string(plain), "")
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := config.Parse(data); c.Approvals == nil || c.PublicHost != "mcp.example.com" {
		t.Fatalf("%s", data)
	}
}

func TestSettingsWithHeartbeat(t *testing.T) {
	plain, err := ask(Options{}, "", "mcp.example.com\nexample-team.cloudflareaccess.com\n"+aud+"\na@example.com\n\n")
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := config.Parse(plain); c.Heartbeat != nil {
		t.Fatal("the heartbeat is on without being asked for")
	}
	account := strings.Repeat("ab", 16)
	on, err := ask(Options{AlertAccount: account, AlertFrom: "cooperpear@example.com"}, string(plain), "")
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := config.Parse(on); c.Heartbeat.AccountID != account || c.Heartbeat.To[0] != "a@example.com" || c.Heartbeat.TokenFile != tokenFile {
		t.Fatalf("%s", on)
	}
	changed, err := ask(Options{AlertTo: "b@example.com, c@example.com"}, string(on), "")
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := config.Parse(changed); len(c.Heartbeat.To) != 2 || c.Heartbeat.From != "cooperpear@example.com" {
		t.Fatalf("%s", changed)
	}
	url := "https://api.anthropic.com/v1/claude_code/routines/trig_01Example/fire"
	session, err := ask(Options{SessionURL: url}, string(on), "")
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := config.Parse(session); c.Heartbeat.Session.URL != url || c.Heartbeat.Session.TokenFile != sessionFile || c.Heartbeat.AccountID != account {
		t.Fatalf("%s", session)
	}
	web, err := ask(Options{CheckURL: "web-1=https://app.example.com/?a=b"}, string(session), "")
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := config.Parse(web); len(c.Heartbeat.Websites) != 1 || c.Heartbeat.Websites[0].URL != "https://app.example.com/?a=b" || c.Heartbeat.Session == nil {
		t.Fatalf("%s", web)
	}
	if web, err = ask(Options{CheckURL: "web-1="}, string(web), ""); err != nil {
		t.Fatal(err)
	}
	if c, _ := config.Parse(web); len(c.Heartbeat.Websites) != 0 {
		t.Fatalf("%s", web)
	}
	if _, err := ask(Options{CheckURL: "https://app.example.com/"}, string(session), ""); err == nil {
		t.Fatal("took a web address without a server")
	}
	if _, err := ask(Options{SessionURL: url}, string(plain), ""); err == nil {
		t.Fatal("turned on sessions without alerts")
	}
	if _, err := ask(Options{AlertTo: "b@example.com"}, string(plain), ""); err == nil {
		t.Fatal("turned on without an account")
	}
}

func TestAskToken(t *testing.T) {
	secret := strings.Repeat("s", 40)
	var out strings.Builder
	data, err := askToken("it", email.ParseToken, bufio.NewReader(strings.NewReader(secret+"\n")), &out)
	if err != nil || string(data) != secret+"\n" || strings.Contains(out.String(), secret) {
		t.Fatalf("%q %v", out.String(), err)
	}
	if _, err := askToken("it", email.ParseToken, bufio.NewReader(strings.NewReader("not a token\n")), &out); err == nil || strings.Contains(err.Error(), "not a token") {
		t.Fatal(err)
	}
}
