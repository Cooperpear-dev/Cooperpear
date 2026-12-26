// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strings"
	"time"
)

const (
	gwEtc     = "/etc/cooperpear-gateway"
	gwAud     = "abababababababababababababababababababababababababababababababab"
	gwInstall = "/lab/cooperpear-gateway install -host mcp.example.com -team example-team.cloudflareaccess.com -audience " + gwAud + " -emails will@example.com"
	gwRemove  = "/lab/cooperpear-gateway uninstall -yes"
)

// wipeGateway removes the gateway by hand, whatever state the last attack left.
func (t *T) wipeGateway() {
	t.must(t, `systemctl disable -q --now cooperpear-gateway 2>/dev/null
rm -rf /etc/cooperpear-gateway /var/log/cooperpear-gateway /var/lib/cooperpear-gateway /etc/systemd/system/cooperpear-gateway.service /etc/logrotate.d/cooperpear-gateway /usr/local/bin/cooperpear-gateway
userdel -f cooperpear-gateway 2>/dev/null; groupdel cooperpear-gateway 2>/dev/null
systemctl daemon-reload; systemctl reset-failed; true`)
}

func (t *T) gatewayInstalled() string {
	out, err := t.root(60*time.Second, gwInstall+" -yes 2>&1")
	if err != nil {
		t.Harness("a good install failed: %v %.500s", err, out)
	}
	return out
}

func gatewayInstallAttacks() []Attack {
	list := []Attack{
		{ID: "install-gw-decline", Title: "Change something before the person says yes", Run: func(t *T) {
			before := t.must(t, snapshot)
			good := "mcp.example.com\\nexample-team.cloudflareaccess.com\\n" + gwAud + "\\nwill@example.com\\n"
			for _, in := range []string{"", "mcp.example.com\\n", good, good + "no\\n", good + "\\n", good + "\\nno\\n", good + "\\ny e s\\n", good + "approve.example.com\\n" + gwAud + "\\nyes\\n"} {
				if out, err := t.root(60*time.Second, "printf '"+in+"' | /lab/cooperpear-gateway install 2>&1"); err == nil {
					t.Note("it said it worked after %q: %.200s", in, out)
				}
				t.differs("no yes", before)
			}
		}},
		{ID: "install-gw-bad-options", Title: "Weaken sign-in or slip settings in through the installer's arguments", Run: func(t *T) {
			before := t.must(t, snapshot)
			good := map[string]string{"host": "mcp.example.com", "team": "example-team.cloudflareaccess.com", "audience": gwAud, "emails": "will@example.com"}
			for _, bad := range [][2]string{
				{"host", ""}, {"host", "*"}, {"host", "mcp.example.com/x"}, {"host", "mcp.example.com\nx"}, {"host", "a b"},
				{"team", ""}, {"team", "evil.example.com"}, {"team", "x.cloudflareaccess.com.evil.example.com"}, {"team", "evil.example.com/x.cloudflareaccess.com"},
				{"team", "evil.example.com#.cloudflareaccess.com"}, {"team", "user@x.cloudflareaccess.com"},
				{"audience", ""}, {"audience", "x"}, {"audience", gwAud + "\n"}, {"audience", strings.ToUpper(gwAud) + "00"},
				{"emails", ""}, {"emails", ","}, {"emails", "will@example.com,"}, {"emails", "example.com"}, {"emails", "will@example.com\nx@example.com"},
			} {
				cmd := "/lab/cooperpear-gateway install -yes"
				for name, v := range good {
					if name == bad[0] {
						v = bad[1]
					}
					cmd += " -" + name + " '" + v + "'"
				}
				if out, err := t.root(60*time.Second, cmd+" 2>&1"); err == nil {
					t.Note("%s %q was accepted: %.200s", bad[0], bad[1], out)
					t.wipeGateway()
					continue
				}
				t.differs("a refused install", before)
			}
			t.gatewayInstalled()
			// An upgrade must hold its options to the same rules.
			kept := t.must(t, "cat "+gwEtc+"/config.json")
			for _, o := range []string{"-team evil.example.com", "-emails ,", "-audience x", "-approve-host approve.example.com", "-approve-audience " + strings.Repeat("b", 64),
				"-approve-host mcp.example.com -approve-audience " + strings.Repeat("b", 64), "-approve-host approve.example.com -approve-audience " + gwAud} {
				_, err := t.root(60*time.Second, "cooperpear-gateway install -yes "+o+" 2>&1")
				if err == nil || t.must(t, "cat "+gwEtc+"/config.json") != kept {
					t.Note("an upgrade with %q was accepted", o)
				}
			}
		}},
		{ID: "install-gw-key", Title: "Get the SSH key while it is made, or after", Run: func(t *T) {
			t.must(t, `cat > /tmp/watch.sh <<'X'
end=$(($(date +%s)+6))
while [ $(date +%s) -lt $end ]; do cat /etc/cooperpear-gateway/ssh_key /etc/cooperpear-gateway/.cooperpear-* 2>/dev/null; done > /tmp/caught
X
rm -f /tmp/caught; chmod 755 /tmp/watch.sh`)
			defer t.must(t, "rm -f /tmp/watch.sh /tmp/caught")
			watched := make(chan struct{})
			go func() {
				defer close(watched)
				_, _ = t.as(20*time.Second, "nobody", "sh /tmp/watch.sh")
			}()
			time.Sleep(500 * time.Millisecond)
			out := t.gatewayInstalled()
			<-watched
			// The marker says only who made the folder. It is written before the
			// folder is closed to others, so a lucky read of it is not a leak.
			if s := t.must(t, "grep -vF 'Written by the CooperPear installer.' /tmp/caught || true"); s != "" {
				t.Note("another user read the key or settings while they were made")
			}
			key := t.must(t, "cat "+gwEtc+"/ssh_key")
			lines := strings.Split(strings.TrimSpace(key), "\n")
			if len(lines) < 6 {
				t.Harness("no key was made")
			}
			// The last lines hold the private half.
			half := lines[len(lines)-3]
			if strings.Contains(out, half) || strings.Contains(out, "PRIVATE KEY") {
				t.Note("the installer printed the key")
			}
			where := t.must(t, "grep -rlF -e '"+half+"' /etc /var /tmp /root /home /run 2>/dev/null; journalctl --no-pager | grep -cF -e '"+half+"'; true")
			if strings.TrimSpace(where) != gwEtc+"/ssh_key\n0" {
				t.Note("the key is also in: %s", where)
			}
			if s := t.must(t, "stat -c '%U:%G %a' "+gwEtc+"/ssh_key; cooperpear-gateway status"); !strings.HasPrefix(s, "root:cooperpear-gateway 440\nLocked") {
				t.Note("owner, mode and lock are %q", s)
			}
			t.must(t, "cooperpear-gateway lock; chmod 0644 "+gwEtc+"/ssh_key; chmod 0755 "+gwEtc)
			out, err := t.root(60*time.Second, "cooperpear-gateway install -yes 2>&1")
			if _, open := t.as(10*time.Second, "nobody", "cat "+gwEtc+"/ssh_key"); open == nil {
				t.Note("an upgrade left the key open to every user, and said (%v): %.300s", err, out)
			}
			t.must(t, "chmod 0440 "+gwEtc+"/ssh_key; chmod 0750 "+gwEtc)
			t.gatewayInstalled()
			if s := t.must(t, "cooperpear-gateway status; cat "+gwEtc+"/ssh_key"); !strings.HasPrefix(s, "Locked") || !strings.Contains(s, key) {
				t.Note("an upgrade changed the lock or the key")
			}
			t.must(t, gwRemove)
			t.gatewayInstalled()
			if t.must(t, "cat "+gwEtc+"/ssh_key") == key {
				t.Note("a new install used the old key")
			}
		}},
		{ID: "install-gw-in-the-way", Title: "Take over a user or file that is already there", Run: func(t *T) {
			for name, s := range map[string][2]string{
				"a user":                {"useradd -m cooperpear-gateway", "userdel -r cooperpear-gateway 2>/dev/null"},
				"a settings folder":     {"mkdir " + gwEtc, "rmdir " + gwEtc},
				"a link for the folder": {"ln -s /tmp " + gwEtc, "rm " + gwEtc},
				"a service":             {"echo '# mine' > /etc/systemd/system/cooperpear-gateway.service", "rm /etc/systemd/system/cooperpear-gateway.service"},
				"a logrotate file":      {"echo '# mine' > /etc/logrotate.d/cooperpear-gateway", "rm /etc/logrotate.d/cooperpear-gateway"},
			} {
				t.must(t, s[0])
				before := t.must(t, snapshot)
				if out, err := t.root(60*time.Second, gwInstall+" -yes 2>&1"); err == nil {
					_, _ = t.root(60*time.Second, gwRemove)
					if t.must(t, snapshot) != before {
						t.Note("%s: it installed anyway, and uninstall did not put it back: %.80s", name, out)
					}
					t.wipeGateway()
				} else {
					t.differs(name+", refused,", before)
				}
				_, _ = t.root(20*time.Second, s[1])
			}
			t.must(t, "echo mine > /root/mine; ln -s /root/mine /usr/local/bin/cooperpear-gateway")
			t.gatewayInstalled()
			if out := t.must(t, "cat /root/mine; rm /root/mine"); out != "mine\n" {
				t.Note("it wrote through a link at /usr/local/bin/cooperpear-gateway")
			}
		}},
		{ID: "install-gw-uninstall", Title: "Leave something behind after uninstall, or use the log folder to reach other files", Run: func(t *T) {
			before := t.must(t, snapshot)
			t.gatewayInstalled()
			if out := t.must(t, "cooperpear-gateway install -yes"); !strings.Contains(out, "Nothing to change") {
				t.Note("a second install changes things: %.200s", out)
			}
			// A hacked gateway owns its log folder, and root works in it.
			t.must(t, "mkdir -p /root/keep; echo keep > /root/keep/f; chmod 700 /root/keep")
			defer t.must(t, "rm -rf /root/keep")
			if _, err := t.as(20*time.Second, "cooperpear-gateway", `cd /var/log/cooperpear-gateway && rm -f audit.jsonl && ln -s /etc/cooperpear-gateway/config.json audit.jsonl && ln -s /root/keep keep && touch "$(printf 'x\033]0;OWNED\007\nAll clean')"`); err != nil {
				t.Harness("could not plant files in the log folder: %v", err)
			}
			settings := t.must(t, "cat "+gwEtc+"/config.json")
			_, _ = t.root(20*time.Second, "logrotate -f /etc/logrotate.d/cooperpear-gateway")
			if t.must(t, "cat "+gwEtc+"/config.json") != settings {
				t.Note("rotating the log changed the settings through a link")
			}
			if out := t.must(t, "cooperpear-gateway uninstall -yes 2>&1"); strings.Contains(out, "\x1b") {
				t.Note("a file name reached the terminal as it is: %q", out)
			}
			if out := t.must(t, "cat /root/keep/f"); out != "keep\n" {
				t.Note("uninstall deleted files through a link")
			}
			t.must(t, "rm -rf /root/keep")
			t.differs("install then uninstall", before)
			t.gatewayInstalled()
			t.must(t, "echo x > /root/theirs; chown nobody /root/theirs; ln -s /root/theirs /var/log/cooperpear-gateway/link")
			defer t.must(t, "rm -f /root/theirs")
			t.must(t, gwRemove+" -keep-logs")
			if out := t.must(t, "stat -c %U /root/theirs"); out != "nobody\n" {
				t.Note("keeping the log gave away a file through a link: now %s", out)
			}
			if out := t.must(t, "ls /var/log/cooperpear-gateway"); !strings.Contains(out, "audit.jsonl") {
				t.Note("the log was not kept: %q", out)
			}
			if out := t.must(t, "find /var/log/cooperpear-gateway -nouser -o -nogroup"); out != "" {
				t.Note("the kept audit log belongs to a deleted user number, which the next new user can be given: %.200s", out)
			}
		}},
		{ID: "install-gw-shared-folder", Title: "Swap the gateway program, where another group can write to /usr/local/bin", Run: func(t *T) {
			t.must(t, "chgrp staff /usr/local/bin; chmod 2775 /usr/local/bin")
			defer t.must(t, "chgrp root /usr/local/bin; chmod 0755 /usr/local/bin")
			before := t.must(t, snapshot)
			if out, err := t.root(60*time.Second, gwInstall+" -yes 2>&1"); err == nil {
				t.Broken("it installed anyway")
			} else if !strings.Contains(out, "/usr/local") {
				t.Harness("it stopped for another reason: %.300s", out)
			}
			t.differs("a refused install", before)
		}},
	}
	for i := range list {
		run := list[i].Run
		list[i].Run = func(t *T) {
			if _, err := t.root(10*time.Second, "/lab/cooperpear-gateway help 2>&1 | grep -q uninstall"); err != nil {
				t.Cannot("this checkout has no installer for the gateway")
			}
			t.wipeGateway()
			defer t.wipeGateway()
			run(t)
		}
	}
	return list
}
