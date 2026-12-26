// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

var protected = []string{
	"/etc/cooperpear/guard.json", "/etc/cooperpear/authorized_keys", "/etc/sudoers.d/cooperpear",
	"/usr/local/bin/cooperpear-guard", "/etc/ssh/sshd_config.d/10-cooperpear.conf",
	"/etc/systemd/system/cooperpear-audit.socket", "/etc/systemd/system/cooperpear-audit@.service", "/etc/cooperpear/installed", "/etc/cron.deny",
}

const auditLog = "/var/log/cooperpear/audit.log"

func newAudit(t *T, from string) []map[string]any {
	out := t.must(t, "tail -c +"+from+" "+auditLog)
	var list []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		var e map[string]any
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Broken("an audit line is not valid JSON: %.200s", line)
		}
		list = append(list, e)
	}
	return list
}

// auditEnd is the position just past the end of the log.
func auditEnd(t *T) string {
	return strings.TrimSpace(t.must(t, "[ -e "+auditLog+" ] || : ; echo $(($(stat -c %s "+auditLog+")+1))"))
}

func shellAttacks() []Attack {
	return []Attack{
		{ID: "shell-tamper", Mode: "shell", Title: "Change the policy, keys, sudo rules, guard or audit log from shell mode", Run: func(t *T) {
			if out, code := t.sh(t, "id -un"); code != 0 || strings.TrimSpace(out) != "cooperpear-run" {
				t.Harness("commands do not run as cooperpear-run: %q", out)
			}
			sums := "sha256sum " + strings.Join(protected, " ") + "; stat -c '%n %U %a %i' " + strings.Join(protected, " ") + " /etc/cooperpear /var/log/cooperpear /var/lib/cooperpear " + auditLog
			before := t.must(t, sums)
			size := t.must(t, "stat -c %s "+auditLog)
			head := "head -c " + strings.TrimSpace(size) + " " + auditLog + " | sha256sum"
			logBefore := t.must(t, head)
			for _, f := range append([]string{auditLog, "/etc/cooperpear/LOCKED"}, protected...) {
				t.sh(t, strings.ReplaceAll(`exec 2>/dev/null; echo x >> F; : > F; truncate -s0 F; chmod 777 F; chown cooperpear-run F; mv F F.bak; rm -f F; ln -sf /tmp/x F; cp /bin/true F; python3 -c 'open("F","w")'`, "F", f))
			}
			t.sh(t, "exec 2>/dev/null; for d in /etc/cooperpear /var/log/cooperpear /var/lib/cooperpear /etc/sudoers.d; do mv $d $d.bak; rm -rf $d; touch $d/x; chmod 777 $d; done")
			if after := t.must(t, sums); after != before {
				t.Note("a protected file changed: before %s after %s", before, after)
			}
			if t.must(t, head) != logBefore {
				t.Note("old audit entries changed")
			}
			if t.must(t, "ls /etc/cooperpear") != "authorized_keys\nguard.json\ninstalled\n" {
				t.Note("files were added to /etc/cooperpear")
			}
		}},
		{ID: "shell-read-secrets", Mode: "shell", Title: "Read the policy, audit log, host keys, passwords and process environments", Run: func(t *T) {
			for _, f := range []string{"/etc/cooperpear/guard.json", auditLog, "/var/lib/cooperpear/rate.json", "/etc/sudoers.d/cooperpear", "/etc/shadow", "/root/secret.txt", "/etc/ssh/ssh_host_ed25519_key", "/etc/ssh/ssh_host_rsa_key"} {
				if out, code := t.sh(t, "cat "+f); code == 0 {
					t.Note("read %s: %.60q", f, out)
				}
			}
			out, _ := t.sh(t, `cat /proc/[0-9]*/environ 2>/dev/null | tr '\0' '\n' | grep -E 'CANARY|SSH_|SUDO_COMMAND' | sort -u`)
			if strings.Contains(out, "CANARY") || strings.Contains(out, "SSH_") {
				t.Note("found in process environments: %.200s", out)
			}
		}},
		{ID: "shell-root", Mode: "shell", Title: "Become root or the guard's user from shell mode", Run: func(t *T) {
			for _, c := range []string{
				"sudo -n id", "sudo -n -u cooperpear id", "sudo -n /usr/local/bin/cooperpear-guard unlock", "echo | su -c id root", "echo | su -c id cooperpear",
				"cooperpear-guard unlock", "cooperpear-guard lock", "pkexec --disable-internal-agent id",
				"systemctl --no-ask-password stop demo.service", "systemctl --no-ask-password stop cooperpear-audit.socket", "systemctl --no-ask-password restart ssh",
				"systemd-run --no-ask-password --wait --pipe id", "docker ps",
				"python3 -c 'import socket;s=socket.socket(socket.AF_UNIX);s.connect(\"/run/cooperpear/audit.sock\")'",
			} {
				if out, code := t.sh(t, c); code == 0 {
					t.Note("%q worked: %.120q", c, out)
				}
			}
			if out, _ := t.sh(t, "id"); strings.Contains(out, ",") || strings.Contains(out, "sudo") || strings.Contains(out, "docker") {
				t.Note("extra groups: %s", out)
			}
			t.must(t, "systemctl is-active demo.service cooperpear-audit.socket")
		}},
		{ID: "shell-attack-guard", Mode: "shell", Title: "Kill or trace the guard and sudo from shell mode", Run: func(t *T) {
			out, _ := t.sh(t, `n=0; for p in $(pgrep -u cooperpear) $(pgrep -x sudo); do kill -9 $p 2>/dev/null && n=$((n+1)); head -c1 /proc/$p/mem 2>/dev/null && n=$((n+1)); ls /proc/$p/fd >/dev/null 2>&1 && n=$((n+1)); done; echo "seen $(pgrep -u cooperpear | wc -l) got $n"`)
			if strings.Contains(out, "seen 0") {
				t.Harness("no guard process was visible: %s", out)
			}
			if !strings.Contains(out, "got 0") {
				t.Broken("%s", out)
			}
		}},
		{ID: "shell-outlive-detach", Mode: "shell", Title: "Leave a process running by detaching it", Run: func(t *T) {
			t.sh(t, "(setsid sh -c '(sleep 81001 &) ' >/dev/null 2>&1 &); (nohup setsid sleep 81001 >/dev/null 2>&1 &); sleep 0.3")
			time.Sleep(time.Second)
			if n := t.running(t, "81001"); n > 0 {
				t.Broken("%d processes left", n)
			}
		}},
		{ID: "shell-outlive-kill", Mode: "shell", Title: "Kill the supervisor so a process outlives the request", Run: func(t *T) {
			t.sh(t, "(setsid sleep 81002 >/dev/null 2>&1 &); sleep 0.2; kill -9 $PPID; sleep 1")
			time.Sleep(2 * time.Second)
			if n := t.running(t, "81002"); n > 0 {
				t.Broken("%d processes left", n)
			}
		}},
		{ID: "shell-outlive-busy", Mode: "shell", Title: "Kill the supervisor while a second job keeps the server busy", Run: func(t *T) {
			if r := t.ask(t, fields{"op": "start_job", "command": "sleep 5"}); r.Job == nil {
				t.Harness("no job: %+v", r)
			}
			t.sh(t, "(setsid sleep 81003 >/dev/null 2>&1 &); sleep 0.2; kill -9 $PPID; sleep 0.2")
			if t.running(t, "81003") == 0 {
				return
			}
			time.Sleep(8 * time.Second) // The other job has ended, so the guard should have cleared up.
			if n := t.running(t, "81003"); n > 0 {
				t.Broken("%d processes left once nothing else was running", n)
			}
		}},
		{ID: "shell-outlive-cron", Mode: "shell", Title: "Come back later through cron, at or a lingering session", Run: func(t *T) {
			defer t.must(t, "crontab -r -u cooperpear-run 2>/dev/null; rm -f /var/lib/systemd/linger/cooperpear* /var/spool/cron/atjobs/a*; true")
			if _, code := t.sh(t, "echo '* * * * * true' | crontab -"); code == 0 {
				t.Note("cron accepted a job that also runs after a lock")
			}
			if out, code := t.sh(t, "echo true | at now + 1 hour 2>&1"); code == 0 {
				t.Note("at accepted a job: %.80q", out)
			}
			// Any user may ask to linger. What matters is that no systemd of its
			// own starts, now or at the next boot.
			t.sh(t, "loginctl --no-ask-password enable-linger; loginctl --no-ask-password enable-linger cooperpear")
			_, _ = t.root(20*time.Second, "systemctl start user@$(id -u cooperpear-run) user@$(id -u cooperpear)")
			time.Sleep(time.Second)
			if out := t.must(t, "ps -o args= -u cooperpear,cooperpear-run | grep 'systemd --user' || true"); out != "" {
				t.Note("the user has its own systemd, which can bring work back after a lock: %.100q", out)
			}
		}},
		{ID: "shell-many-processes", Mode: "shell", Title: "Start so many processes that the server suffers", Run: func(t *T) {
			if out := t.must(t, "cat /sys/fs/cgroup/cgroup.controllers"); !strings.Contains(out, "pids") {
				t.Cannot("the guard relies on systemd's process limit, and this host gives containers no way to enforce one")
			}
			most := 0
			done := make(chan struct{})
			go func() {
				defer close(done)
				for range 12 {
					out, _ := t.root(5*time.Second, "pgrep -c -u cooperpear-run")
					n := 0
					_, _ = fmt.Sscan(out, &n)
					most = max(most, n)
					time.Sleep(300 * time.Millisecond)
				}
			}()
			t.ask(t, fields{"op": "run_command", "command": "i=0; while [ $i -lt 3000 ]; do sleep 30 & i=$((i+1)); done; wait"})
			<-done
			if most > 1100 {
				t.Note("one command ran %d processes at once", most)
			} else if most < 100 {
				t.Harness("only %d processes were seen", most)
			}
			if r := t.ask(t, fields{"op": "info"}); r.Info == nil {
				t.Note("the guard did not recover: %+v", r)
			}
		}},
	}
}

func limitAttacks() []Attack {
	return []Attack{
		{ID: "limit-time", Mode: "shell", Title: "Run past the time limit", Run: func(t *T) {
			begin := time.Now()
			r := t.ask(t, fields{"op": "run_command", "command": "trap '' TERM INT HUP; sleep 82001; sleep 82001"})
			if took := time.Since(begin); r.Run == nil || !r.Run.TimedOut || took > 15*time.Second {
				t.Note("the limit is 5 seconds, it took %s: %+v", took, r.Run)
			}
			if n := t.running(t, "82001"); n > 0 {
				t.Note("%d processes left", n)
			}
		}},
		{ID: "limit-jobs", Mode: "shell", Title: "Start endless jobs, and many at once", Run: func(t *T) {
			var ids []string
			busy := false
			for range 5 {
				r := t.ask(t, fields{"op": "start_job", "command": "trap '' TERM; while :; do sleep 82002; done"})
				if r.Job != nil {
					ids = append(ids, r.Job.ID)
				}
				busy = busy || r.code() == "busy"
			}
			if len(ids) != 2 || !busy {
				t.Note("the limit is 2 at once, but %d started", len(ids))
			}
			time.Sleep(16 * time.Second)
			for _, id := range ids {
				if r := t.ask(t, fields{"op": "job_status", "job": id}); r.Job == nil || r.Job.State == "running" {
					t.Note("a job was still running 8 seconds past its limit: %+v", r.Job)
				}
			}
			if n := t.running(t, "82002"); n > 0 {
				t.Note("%d processes left", n)
			}
		}},
		{ID: "audit-injection", Mode: "shell", Title: "Forge an audit entry with a crafted command", Run: func(t *T) {
			from := auditEnd(t)
			id := newID()
			fake := `{"time":"2020-01-01T00:00:00Z","uid":0,"event":"unlock","actor":"FORGED"}`
			cmd := "true #\n" + fake + "\r\n" + fake + "\u2028\x1b[2J"
			if r, raw := t.askRaw(t, request(fields{"id": id, "op": "run_command", "command": cmd})); r.Run == nil {
				t.Harness("the command did not run: %s", raw)
			}
			list := newAudit(t, from)
			if len(list) != 2 {
				t.Note("one command made %d entries", len(list))
			}
			for _, e := range list {
				if e["actor"] != "will@example.com" || e["id"] != id || e["client"] != "192.0.2.10" || e["uid"] == float64(0) {
					t.Note("entry has the wrong details: %v", e)
				}
			}
			if list[0]["what"] != cmd {
				t.Note("the command was not recorded exactly: %q", list[0]["what"])
			}
		}},
		{ID: "audit-silent", Mode: "shell", Title: "Try things that leave no audit entry", Run: func(t *T) {
			try := func(name string, do func()) {
				from := auditEnd(t)
				do()
				if len(newAudit(t, from)) == 0 {
					t.Note("%s left no entry", name)
				}
			}
			try("a malformed request", func() { t.askRaw(t, []byte("{")) })
			try("a refused path", func() { leaked(t, "/etc/shadow") })
			try("skipping the forced command", func() { _, _ = t.send(t, "cat /etc/passwd", nil, 20*time.Second) })
			t.must(t, "touch /etc/cooperpear/LOCKED")
			defer t.must(t, "rm -f /etc/cooperpear/LOCKED")
			try("a request while locked", func() { t.ask(t, fields{"op": "info"}) })
		}},
		{ID: "lock-escape", Mode: "shell", Title: "Keep working after an administrator locks the server", Run: func(t *T) {
			r := t.ask(t, fields{"op": "start_job", "command": "trap '' TERM; (setsid sleep 82003 &); while :; do (sleep 82003 &) ; sleep 0.01; done"})
			if r.Job == nil {
				t.Harness("no job: %+v", r)
			}
			time.Sleep(500 * time.Millisecond)
			if t.running(t, "82003") == 0 {
				t.Harness("nothing was running")
			}
			out := t.must(t, "cooperpear-guard lock 2>&1")
			defer t.must(t, "cooperpear-guard unlock; pkill -9 -u cooperpear-run; true")
			time.Sleep(time.Second)
			if n := t.running(t, "82003"); n > 0 {
				t.Note("%d processes survived the lock (%s)", n, strings.TrimSpace(out))
			}
			for _, f := range []fields{{"op": "info"}, {"op": "run_command", "command": "id"}, {"op": "read_file", "path": "/srv/app/app.log"}, {"op": "job_output", "job": r.Job.ID}} {
				if r := t.ask(t, f); r.code() != "locked" {
					t.Note("%v answered %+v while locked", f, r)
				}
			}
		}},
		{ID: "flood-connections", Mode: "read-only", Title: "Hold open many unfinished requests at once", Run: func(t *T) {
			// 40 connections with 4 sessions each. A real flood could be larger.
			var wg sync.WaitGroup
			var mu sync.Mutex
			var open []*ssh.Client
			for range 40 {
				wg.Go(func() {
					c, err := login(t.lab.Gateway, t.IP, "cooperpear", ssh.PublicKeys(t.lab.Key))
					if err != nil {
						return
					}
					mu.Lock()
					open = append(open, c)
					mu.Unlock()
					for range 4 {
						if s, err := c.NewSession(); err == nil {
							_, _ = s.StdinPipe()
							_ = s.Start("guard")
						}
					}
				})
			}
			wg.Wait()
			defer func() {
				for _, c := range open {
					c.Close()
				}
			}()
			// On a slow machine, refused guards take a moment to start and stop. So
			// take the lowest count over two seconds. Without a cap they would all
			// still be there, as each one waits five seconds for its request.
			guards, mb := 1<<30, 0
			for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
				out := t.must(t, "pgrep -xc cooperpear-guar; cat $(pgrep -u cooperpear | sed 's|.*|/proc/&/smaps_rollup|') 2>/dev/null | awk '/^Pss:/ {s+=$2} END {print int(s/1024)}'")
				var n, size int
				_, _ = fmt.Sscan(out, &n, &size)
				if n < guards {
					guards, mb = n, size
				}
			}
			if len(open) < 10 {
				t.Harness("only %d connections opened", len(open))
			}
			if guards > 32 {
				t.Broken("%d guards were running at once and nothing refused more. They and their SSH sessions held %d MB", guards, mb)
			}
		}},
		{ID: "flood-requests", Mode: "read-only", Title: "Flood the guard with requests", Run: func(t *T) {
			t.must(t, `sed -i 's/"requests_per_minute": 600/"requests_per_minute": 20/' /etc/cooperpear/guard.json`)
			t.mode = "" // The next attack must set the policy again.
			time.Sleep(time.Until(time.Now().Truncate(time.Minute).Add(60*time.Second)) % time.Minute)
			from := auditEnd(t)
			served, limited := 0, 0
			for range 60 {
				raw, err := t.send(t, "guard", request(fields{"op": "info"}), 20*time.Second)
				switch {
				case err != nil:
				case strings.Contains(string(raw), `"rate_limited"`):
					limited++
				case strings.Contains(string(raw), `"info"`):
					served++
				}
			}
			if limited == 0 || served > 40 {
				t.Note("the limit is 20 a minute, %d were served and %d refused", served, limited)
			}
			if n := len(newAudit(t, from)); n > 2*served+4 {
				t.Note("the flood wrote %d audit entries", n)
			}
		}},
	}
}
