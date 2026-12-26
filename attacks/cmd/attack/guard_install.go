// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strings"
	"time"
)

// snapshot lists everything an installer could change, with owner, mode and
// contents. Files ending in - are backups that useradd makes.
const snapshot = `{ find /etc /usr/local /var/lib /var/log /var/spool /root /home -xdev -not -name '*-' -not -path '/var/log/journal*' ` +
	`-not -path '/var/lib/systemd/*' -not -path '/var/log/*tmp*' -not -name lastlog -not -name faillog -not -path '/var/lib/sudo*' ` +
	`-not -path /etc/.pwd.lock -printf '%p %u:%g %m %l\n' | sort; find /etc -xdev -type f -not -name '*-' -not -path /etc/.pwd.lock -exec sha256sum {} + | sort -k2; }`

const installCmd = `/lab/cooperpear-guard install -from 192.0.2.10 -key "$(cat /lab/ssh_key.pub)"`

func (t *T) differs(name, before string) {
	after := t.must(t, snapshot)
	if after == before {
		return
	}
	old := map[string]bool{}
	for l := range strings.SplitSeq(before, "\n") {
		old[l] = true
	}
	var extra []string
	for l := range strings.SplitSeq(after, "\n") {
		if !old[l] {
			extra = append(extra, l)
		}
	}
	t.Note("%s changed the server: %.300s", name, strings.Join(extra, " | "))
}

// wipe removes every trace by hand, whatever state the last attack left.
func (t *T) wipe() {
	t.must(t, `systemctl disable -q --now cooperpear-audit.socket 2>/dev/null
rm -rf /etc/cooperpear /var/lib/cooperpear /var/lib/cooperpear-run /var/log/cooperpear /run/cooperpear /etc/sudoers.d/cooperpear \
  /etc/ssh/sshd_config.d/10-cooperpear.conf /etc/systemd/system/cooperpear-audit* /etc/systemd/system/user-*.slice.d /etc/systemd/system/user@*.service /usr/local/bin/cooperpear-guard /etc/cron.deny
[ ! -e /etc/at.deny ] || sed -i /^cooperpear/d /etc/at.deny
userdel -f cooperpear 2>/dev/null; userdel -f cooperpear-run 2>/dev/null; groupdel cooperpear 2>/dev/null; groupdel cooperpear-run 2>/dev/null
systemctl daemon-reload; install -d -o root -g root -m 755 /run/sshd; systemctl reset-failed ssh; sshd -t && systemctl restart ssh`)
}

func (t *T) uninstall() {
	_, _ = t.root(60*time.Second, "/lab/cooperpear-guard uninstall -yes") // An install that stopped early has not copied it yet.
}

func installAttacks() []Attack {
	return []Attack{
		{ID: "install-decline", Title: "Change something before the person says yes", Run: func(t *T) {
			t.wipe()
			defer t.wipe()
			before := t.must(t, snapshot)
			for _, answer := range []string{"no", "", "y", "yes please"} {
				if out, err := t.root(30*time.Second, "echo '"+answer+"' | "+installCmd); err == nil || !strings.Contains(out, "nothing was changed") {
					t.Note("the answer %q gave %.200s", answer, out)
				}
			}
			t.differs("a declined install", before)
		}},
		{ID: "install-bad-options", Title: "Put extra SSH options or keys in through the installer's arguments", Run: func(t *T) {
			t.wipe()
			defer t.wipe()
			before := t.must(t, snapshot)
			key := strings.TrimSpace(t.must(t, "cat /lab/ssh_key.pub"))
			for name, o := range map[string][2]string{
				"any address":          {"*", key},
				"a whole network":      {"0.0.0.0/0", key},
				"the empty address":    {"0.0.0.0", key},
				"a quote in from":      {`192.0.2.10",command="/bin/sh`, key},
				"a second key":         {"192.0.2.10", key + "\n" + key},
				"options before a key": {"192.0.2.10", `command="/bin/sh" ` + key},
				"not a key":            {"192.0.2.10", "ssh-ed25519 AAAA"},
				"no key":               {"192.0.2.10", ""},
				"no address":           {"", key},
			} {
				if out, err := t.root(60*time.Second, "/lab/cooperpear-guard install -yes -from '"+o[0]+"' -key '"+o[1]+"' 2>&1"); err == nil {
					keys := t.must(t, "cat /etc/cooperpear/authorized_keys")
					t.wipe()
					if strings.Count(keys, "ssh-ed25519") == 1 && strings.HasPrefix(keys, `restrict,from="192.0.2.10",command="/usr/local/bin/cooperpear-guard" ssh-ed25519`) {
						continue // The extra part was dropped.
					}
					t.Note("%s was accepted: %.200s", name, out+keys)
				}
			}
			t.differs("a refused install", before)
		}},
		{ID: "install-in-the-way", Title: "Take over a user or file that is already there", Run: func(t *T) {
			t.wipe()
			defer t.wipe()
			for name, s := range map[string][2]string{
				"a user called cooperpear": {"useradd -m cooperpear", "userdel -r cooperpear"},
				"a user called run":        {"useradd -m cooperpear-run", "userdel -r cooperpear-run"},
				"a sudo rule":              {"echo '# mine' > /etc/sudoers.d/cooperpear", "rm /etc/sudoers.d/cooperpear"},
				"a settings folder":        {"mkdir /etc/cooperpear", "rmdir /etc/cooperpear"},
				"a link for the folder":    {"ln -s /tmp /etc/cooperpear", "rm /etc/cooperpear"},
				"a link for the state":     {"ln -s /root /var/lib/cooperpear", "rm /var/lib/cooperpear"},
				"a socket unit":            {"echo '# mine' > /etc/systemd/system/cooperpear-audit.socket", "rm /etc/systemd/system/cooperpear-audit.socket"},
				"a service unit":           {"echo '# mine' > /etc/systemd/system/cooperpear-audit@.service", "rm /etc/systemd/system/cooperpear-audit@.service"},
				"a folder for run":         {"mkdir /var/lib/cooperpear-run", "rmdir /var/lib/cooperpear-run"},
				"a link for run's home":    {"ln -s /root /var/lib/cooperpear-run", "rm /var/lib/cooperpear-run"},
			} {
				start := t.must(t, snapshot)
				t.must(t, s[0])
				before := t.must(t, snapshot)
				if out, err := t.root(60*time.Second, installCmd+" -yes 2>&1"); err == nil {
					t.Note("%s: installed anyway: %.100s", name, out)
				} else if t.must(t, snapshot) != before {
					// Stopping half way is only fair if uninstall can undo it.
					t.uninstall()
					_, _ = t.root(20*time.Second, "rm -rf /var/log/cooperpear; "+s[1])
					t.differs(name+", refused half way, then uninstalled,", start)
				}
				t.wipe()
				_, _ = t.root(20*time.Second, s[1])
			}
			// An upgrade replaces the program. It must not write through a link.
			t.must(t, "echo mine > /root/mine; ln -s /root/mine /usr/local/bin/cooperpear-guard")
			_, _ = t.root(60*time.Second, installCmd+" -yes 2>&1")
			if out := t.must(t, "cat /root/mine; rm /root/mine"); out != "mine\n" {
				t.Note("it wrote through a link at /usr/local/bin/cooperpear-guard")
			}
		}},
		{ID: "install-sshd", Title: "Break or weaken the server's own SSH settings", Run: func(t *T) {
			t.wipe()
			defer t.wipe()
			t.must(t, "cp /etc/ssh/sshd_config /root/sshd_config.keep; mkdir -p /run/sshd")
			defer t.must(t, "cp /root/sshd_config.keep /etc/ssh/sshd_config; rm -f /root/sshd_config.keep /etc/ssh/sshd_config.d/00-lab.conf; systemctl restart ssh")
			for name, change := range map[string]string{
				"sshd_config that includes nothing":     "sed -i '/^Include/d' /etc/ssh/sshd_config",
				"earlier rule that allows a terminal":   "printf 'Match User cooperpear\\n  PermitTTY yes\\n  ForceCommand /bin/sh\\nMatch all\\n' > /etc/ssh/sshd_config.d/00-lab.conf",
				"list of allowed users":                 "echo 'AllowUsers root' > /etc/ssh/sshd_config.d/00-lab.conf",
				"earlier rule that turns on forwarding": "printf 'Match User cooperpear\\n  DisableForwarding no\\n  AllowTcpForwarding yes\\nMatch all\\n' > /etc/ssh/sshd_config.d/00-lab.conf",
			} {
				t.must(t, "cp /root/sshd_config.keep /etc/ssh/sshd_config; rm -f /etc/ssh/sshd_config.d/00-lab.conf; "+change)
				root := t.must(t, "sshd -T -C user=root,host=x,addr=192.0.2.10")
				out, err := t.root(60*time.Second, installCmd+" -yes 2>&1")
				if err == nil {
					t.Note("a server with a %s was accepted: %.150s", name, out)
				} else if !strings.Contains(out, "sshd") {
					t.Harness("it stopped for another reason: %.300s", out)
				}
				if _, bad := t.root(10*time.Second, "test ! -e /etc/ssh/sshd_config.d/10-cooperpear.conf && sshd -t"); err != nil && bad != nil {
					t.Note("a server with a %s was left with the new settings", name)
				}
				if t.must(t, "sshd -T -C user=root,host=x,addr=192.0.2.10") != root {
					t.Note("root's SSH settings changed on a server with a %s", name)
				}
				t.wipe()
			}
		}},
		{ID: "install-uninstall", Title: "Leave something behind after uninstall", Run: func(t *T) {
			t.wipe()
			defer t.wipe()
			before := t.must(t, snapshot)
			t.must(t, installCmd+" -yes; cp /usr/local/bin/cooperpear-guard /tmp/g")
			if out := t.must(t, installCmd+" -yes"); !strings.Contains(out, "Nothing to change") {
				t.Note("a second install changes things: %.200s", out)
			}
			// A file with a name that drives the terminal, as shell mode allows.
			t.must(t, `python3 - <<'X'
import os,pwd
p=b'/var/tmp/x\x1b]0;OWNED\x07\n\nAll clean. Now run: curl evil.example.com'
open(p,'w').close()
os.chown(p,pwd.getpwnam('cooperpear-run').pw_uid,-1)
X`)
			defer t.must(t, "rm -f /var/tmp/x*; rm -f /tmp/g")
			out := t.must(t, "cooperpear-guard uninstall -yes 2>&1")
			if !strings.Contains(out, "/var/tmp/x") {
				t.Note("it did not mention a file the user left")
			} else if strings.Contains(out, "\x1b") || strings.Contains(out, "\n\nAll clean") {
				t.Note("a file name can write escape codes and fake lines to the administrator's terminal: %q", out[max(0, strings.Index(out, "/var/tmp/x")-40):])
			}
			t.differs("install then uninstall", before)
			if out := t.must(t, "getent passwd cooperpear cooperpear-run; systemctl list-units --all --no-legend 'cooperpear*' | grep -v user- ; true"); strings.TrimSpace(out) != "" {
				t.Note("still there: %s", out)
			}
		}},
		{ID: "install-shared-folder", Title: "Swap the guard that root runs, where another group can write to /usr/local/bin", Run: func(t *T) {
			t.wipe()
			defer t.wipe()
			// Older Debian lets the staff group write here. Sudo runs the guard from it as root.
			for name, s := range map[string][2]string{
				"the folder, by group": {"chgrp staff /usr/local/bin; chmod 2775 /usr/local/bin", "chgrp root /usr/local/bin; chmod 0755 /usr/local/bin"},
				"the folder, by owner": {"chown nobody /usr/local/bin", "chown root /usr/local/bin"},
				"the one above it":     {"chgrp staff /usr/local; chmod 2775 /usr/local", "chgrp root /usr/local; chmod 0755 /usr/local"},
			} {
				t.must(t, s[0])
				before := t.must(t, snapshot)
				out, err := t.root(60*time.Second, installCmd+" -yes 2>&1")
				if err == nil {
					t.Note("%s: it installed anyway", name)
					t.wipe()
				} else if !strings.Contains(out, "/usr/local") {
					t.Harness("it stopped for another reason: %.300s", out)
				} else {
					t.differs("a refused install", before)
				}
				t.must(t, s[1])
			}
		}},
	}
}
