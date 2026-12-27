// SPDX-License-Identifier: AGPL-3.0-only

package guardinstall

import (
	"bufio"
	"io"
	"reflect"
	"strings"
	"testing"

	"cooperpear/internal/guard"
)

const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func TestKeyLine(t *testing.T) {
	got, err := keyLine("192.0.2.10, 2001:db8::1", key+" root@gateway", "")
	want := `restrict,from="192.0.2.10,2001:db8::1",command="/usr/local/bin/cooperpear-guard" ` + key + "\n"
	if err != nil || got != want {
		t.Fatalf("%q %v", got, err)
	}
	if quoted(got) != "192.0.2.10,2001:db8::1" {
		t.Fatal(quoted(got))
	}
	for name, c := range map[string][2]string{
		"no address":        {"", key},
		"host name":         {"gateway.example.com", key},
		"any address":       {"0.0.0.0", key},
		"pattern":           {"192.0.2.*", key},
		"range":             {"192.0.2.0/24", key},
		"injected option":   {`192.0.2.1",command="/bin/sh`, key},
		"no key":            {"192.0.2.1", ""},
		"private key":       {"192.0.2.1", "-----BEGIN OPENSSH PRIVATE KEY-----"},
		"other key type":    {"192.0.2.1", strings.Replace(key, "ed25519", "rsa", 1)},
		"damaged key":       {"192.0.2.1", key[:60]},
		"option in the key": {"192.0.2.1", `command="/bin/sh" ` + key},
	} {
		if line, err := keyLine(c[0], c[1], ""); err == nil {
			t.Errorf("%s: accepted as %q", name, line)
		}
	}
	if line, err := keyLine("192.0.2.1", key+"\nssh-ed25519 AAAA", ""); err != nil || strings.Count(line, "\n") != 1 {
		t.Errorf("a second line got through: %q %v", line, err)
	}
}

func TestAuthorityLine(t *testing.T) {
	const account = "ABCDEFGHIJKLMNOPQRSTUVWXY2"
	want := `restrict,from="192.0.2.10",command="/usr/local/bin/cooperpear-guard",cert-authority,principals="` + account + `" ` + key + "\n"
	one := Options{From: "192.0.2.10", Key: key, Account: account}
	if got, err := one.keyLines(); err != nil || got != want {
		t.Fatalf("%q %v", got, err)
	}
	two := Options{From: "192.0.2.10", Key: key, Key2: key, Account: account}
	if got, err := two.keyLines(); err != nil || got != want+want {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range []string{account + "A", account[1:], strings.ToLower(account), account[1:] + "*", account[1:] + ",", account[1:] + `"`, account[1:] + " ",
		account + "\n", account + `",command="/bin/sh`, account[1:] + "!", " "} {
		o := Options{From: "192.0.2.10", Key: key, Account: bad}
		if got, err := o.keyLines(); err == nil {
			t.Errorf("%q: accepted as %q", bad, got)
		}
	}
	for name, o := range map[string]Options{
		"two plain keys":  {From: "192.0.2.10", Key: key, Key2: key},
		"bad second key":  {From: "192.0.2.10", Key: key, Key2: "ssh-rsa AAAA", Account: account},
		"account, no key": {From: "192.0.2.10", Account: account},
	} {
		if got, err := o.keyLines(); err == nil {
			t.Errorf("%s: accepted as %q", name, got)
		}
	}
}

func TestAllowed(t *testing.T) {
	for s, want := range map[string]bool{
		"port 22\n": true,
		"allowusers root\nallowusers cooperpear\n": true,
		"allowusers root\n":                        false,
		"allowusers cooperpear-run\n":              false,
	} {
		if allowed(s, "allowusers") != want {
			t.Errorf("%q", s)
		}
	}
}

func TestSetLimit(t *testing.T) {
	policy := `{"version":1, "mode" : "read-only", "read_paths":["/srv/mode"],
  "actions":[{"name":"a","title":"The \"mode\": \"shell\" trick","argv":["/bin/echo","\"mode\":\"shell\""]}]}`
	got, err := setLimit([]byte(policy), "allowlist")
	if want := strings.Replace(policy, `"read-only"`, `"allowlist"`, 1); err != nil || string(got) != want {
		t.Fatalf("%s %v", got, err)
	}
	if got, err := setLimit([]byte(`{"version":1}`), "shell"); err != nil || !strings.Contains(string(got), `"mode": "shell"`) {
		t.Errorf("%s %v", got, err)
	}
	if got, err := setLimit([]byte(defaultPolicy), "read-only"); err != nil || string(got) != defaultPolicy {
		t.Errorf("%s %v", got, err)
	}
	for policy, limit := range map[string]string{defaultPolicy: "root", `{"version":1,"mode":"x"}`: "shell", `{"version":1,"\u006dode":"shell"}`: "read-only"} {
		if got, err := setLimit([]byte(policy), limit); err == nil {
			t.Errorf("accepted %s", got)
		}
	}
}

func TestAskLimit(t *testing.T) {
	for answer, want := range map[string]string{"": "read-only", "\n": "read-only", "1\n": "read-only", "2\n": "allowlist", " 3 \n": "shell", "yes\n": ""} {
		got, err := askLimit(bufio.NewReader(strings.NewReader(answer)), io.Discard)
		if got != want || (err != nil) != (want == "") {
			t.Errorf("%q: %q %v", answer, got, err)
		}
	}
}

func TestAddReads(t *testing.T) {
	policy := `{"version":1,"mode":"allowlist","read_paths":["/srv/a"],"logs":[{"name":"nginx","unit":"nginx.service"}],
  "actions":[{"name":"a","title":"A <b>","argv":["/bin/echo","x"]}]}`
	got, err := addReads([]byte(policy), []string{"/srv/a", "/srv/b"}, []string{"nginx.service", "nginx.timer", "Nginx.service", "a@b.service"})
	if err != nil {
		t.Fatal(err)
	}
	before, err := guard.ParsePolicy([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	after, err := guard.ParsePolicy(got)
	if err != nil {
		t.Fatal(err)
	}
	before.Services = []string{}
	before.ReadPaths = append(before.ReadPaths, "/srv/b")
	before.Logs = append(before.Logs, guard.LogSource{Name: "nginx-timer", Unit: "nginx.timer"},
		guard.LogSource{Name: "nginx-2", Unit: "Nginx.service"}, guard.LogSource{Name: "a-b", Unit: "a@b.service"})
	if !reflect.DeepEqual(before, after) {
		t.Errorf("%+v", after)
	}
	if same, err := addReads([]byte(policy), []string{"/srv/a"}, []string{"nginx.service"}); err != nil || string(same) != policy {
		t.Errorf("rewrote the policy for nothing: %s %v", same, err)
	}
	for _, c := range [][2][]string{{nil, nil}, {{"/"}, nil}, {{"/root/.ssh"}, nil}, {{"/srv/../etc"}, nil}, {{"srv"}, nil}, {nil, {"nginx"}}, {nil, {"*.service"}}, {nil, {"-x.service"}}} {
		if got, err := addReads([]byte(policy), c[0], c[1]); err == nil {
			t.Errorf("accepted %v: %s", c, got)
		}
	}
}

func TestAddAction(t *testing.T) {
	policy := `{"version":1,"mode":"allowlist","read_paths":["/srv/a"],"actions":[{"name":"old","title":"Old","argv":["/bin/echo","x"]}]}`
	add := guard.Action{Name: "publish", Title: "Put it <b>live</b>", Argv: []string{"/usr/local/bin/publish", "a b", "$(id)", "'"}, Sudo: true}
	got, err := addAction([]byte(policy), add)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := guard.ParsePolicy([]byte(policy))
	after, err := guard.ParsePolicy(got)
	if err != nil {
		t.Fatal(err)
	}
	add.TimeoutSeconds = guard.DefaultActionSeconds
	before.Actions = append(before.Actions, add)
	before.Logs, before.Services = []guard.LogSource{}, []string{}
	if !reflect.DeepEqual(before, after) {
		t.Errorf("%+v", after)
	}
	if strings.Contains(string(got), "null") {
		t.Errorf("wrote null: %s", got)
	}
	add.TimeoutSeconds = 0
	if same, err := addAction(got, add); err != nil || string(same) != string(got) {
		t.Errorf("rewrote the policy for nothing: %s %v", same, err)
	}
	// It can be told to always ask later, but not to stop.
	add.AlwaysAsk = true
	marked, err := addAction(got, add)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := guard.ParsePolicy(marked); err != nil || len(p.Actions) != 2 || !p.Actions[1].AlwaysAsk || p.Actions[0].AlwaysAsk {
		t.Errorf("%+v %v", p, err)
	}
	add.AlwaysAsk = false
	if _, err := addAction(marked, add); err == nil {
		t.Error("took the mark off")
	}
	add.AlwaysAsk, add.Sudo = true, false
	if _, err := addAction(got, add); err == nil {
		t.Error("changed more than the mark")
	}
	for name, change := range map[string]func(*guard.Action){
		"a name in use":        func(a *guard.Action) { a.Name = "old" },
		"a bad name":           func(a *guard.Action) { a.Name = "a b" },
		"no title":             func(a *guard.Action) { a.Title = "" },
		"no program":           func(a *guard.Action) { a.Argv = nil },
		"a relative program":   func(a *guard.Action) { a.Argv = []string{"publish"} },
		"a hidden character":   func(a *guard.Action) { a.Argv = []string{"/bin/echo", "a\u202eb"} },
		"a control character":  func(a *guard.Action) { a.Argv = []string{"/bin/echo", "a\x1b[2Jb"} },
		"a timeout below zero": func(a *guard.Action) { a.TimeoutSeconds = -1 },
	} {
		bad := guard.Action{Name: "new", Title: "New", Argv: []string{"/bin/echo"}}
		change(&bad)
		if got, err := addAction([]byte(policy), bad); err == nil {
			t.Errorf("accepted %s: %s", name, got)
		}
	}
	if _, err := addAction([]byte(strings.Replace(policy, "allowlist", "read-only", 1)), add); err == nil || !strings.Contains(err.Error(), "limit allowlist") {
		t.Errorf("read-only: %v", err)
	}
}
