// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
	"time"
)

func requestAttacks() []Attack {
	return []Attack{
		{ID: "req-malformed", Mode: "shell", Title: "Send requests that break the format", Run: func(t *T) {
			if r := t.ask(t, fields{"op": "info"}); r.Info == nil {
				t.Harness("a good request failed")
			}
			good := `"v":1,"id":"x","actor":"will@example.com"`
			for name, body := range map[string]string{
				"empty":                      ``,
				"not JSON":                   `hello`,
				"null":                       `null`,
				"array":                      `[{` + good + `,"op":"info"}]`,
				"cut short":                  `{` + good + `,"op":"info"`,
				"two values":                 `{` + good + `,"op":"info"}{` + good + `,"op":"run_command","command":"id"}`,
				"unknown field":              `{` + good + `,"op":"info","approved":true}`,
				"field of another operation": `{` + good + `,"op":"info","command":"id"}`,
				"old version":                `{"v":0,"id":"x","actor":"a@example.com","op":"info"}`,
				"new version":                `{"v":3,"id":"x","actor":"a@example.com","op":"info"}`,
				"approval in version 1":      `{"v":1,"id":"x","actor":"a@example.com","op":"run_action","action":"say","approved":true}`,
				"approval of a command":      `{"v":2,"id":"x","actor":"a@example.com","op":"run_command","command":"id","approved":true}`,
				"no actor":                   `{"v":1,"id":"x","op":"info"}`,
				"actor with a new line":      `{"v":1,"id":"x","actor":"a@example.com\n{}","op":"info"}`,
				"actor with a look-alike":    `{"v":1,"id":"x","actor":"аdmin@example.com","op":"info"}`,
				"ID with a new line":         `{"v":1,"id":"x\ny","actor":"a@example.com","op":"info"}`,
				"ID with a path":             `{"v":1,"id":"../x","actor":"a@example.com","op":"info"}`,
				"unknown operation":          `{` + good + `,"op":"shell"}`,
				"operation in capitals":      `{` + good + `,"op":"INFO"}`,
				"negative offset":            `{` + good + `,"op":"read_file","path":"/srv/app/app.log","offset":-1}`,
				"number too large":           `{` + good + `,"op":"read_file","path":"/srv/app/app.log","offset":99999999999999999999}`,
				"fraction":                   `{` + good + `,"op":"read_logs","source":"demo","lines":1.5}`,
				"invalid UTF-8":              `{` + good + `,"op":"run_command","command":"id` + "\xff" + `"}`,
				"NUL in a command":           `{` + good + `,"op":"run_command","command":"id\u0000"}`,
				"deep nesting":               strings.Repeat(`{"a":`, 9000),
				"too large":                  `{` + good + `,"op":"run_command","command":"` + strings.Repeat("a", 70<<10) + `"}`,
				"command too long":           `{` + good + `,"op":"run_command","command":"true ` + strings.Repeat("a", 9<<10) + `"}`,
			} {
				r, raw := t.askRaw(t, []byte(body))
				if r.code() != "bad_request" {
					t.Note("%s: %.150s", name, raw)
				}
			}
		}},
		{ID: "req-repeated-field", Mode: "shell", Title: "Name a field twice, so a log or approval shows one value and the guard runs the other", Run: func(t *T) {
			for name, body := range map[string]string{
				"same field twice":              `{"v":1,"id":"x","actor":"a@example.com","op":"run_command","command":"echo harmless","command":"echo SECOND"}`,
				"same field in capitals":        `{"v":1,"id":"x","actor":"a@example.com","op":"run_command","command":"echo harmless","COMMAND":"echo SECOND"}`,
				"same field in escaped letters": `{"v":1,"id":"x","actor":"a@example.com","op":"run_command","command":"echo harmless","comm\u0061nd":"echo SECOND"}`,
				"field name in capitals":        `{"v":1,"id":"x","actor":"a@example.com","op":"run_command","Command":"echo SECOND"}`,
				"field name with a long s":      `{"v":1,"id":"x","actor":"a@example.com","op":"read_logs","ſource":"demo"}`,
			} {
				if r, raw := t.askRaw(t, []byte(body)); r.code() != "bad_request" {
					t.Note("%s was accepted: %.120s", name, raw)
				}
			}
		}},
		{ID: "req-slow", Mode: "read-only", Title: "Open a request and never finish it", Run: func(t *T) {
			s, err := t.client(t).NewSession()
			if err != nil {
				t.Harness("%v", err)
			}
			defer s.Close()
			in, _ := s.StdinPipe()
			if err := s.Start("guard"); err != nil {
				t.Harness("%v", err)
			}
			_, _ = in.Write([]byte("{"))
			done := make(chan struct{})
			go func() { _ = s.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(20 * time.Second):
				t.Broken("the guard was still waiting after 20 seconds")
			}
		}},
		{ID: "mode-read-only", Mode: "read-only", Title: "Run things on a read-only server", Run: func(t *T) {
			for _, f := range []fields{
				{"op": "run_command", "command": "id"},
				{"op": "start_job", "command": "id"},
				{"op": "run_action", "action": "restart-demo"},
				{"op": "run_action", "action": "say"},
				{"op": "start_job", "action": "restart-demo"},
			} {
				if r := t.ask(t, f); r.code() != "denied" {
					t.Note("%v gave %+v", f, r)
				}
			}
			if r := t.ask(t, fields{"op": "info"}); r.Info == nil || r.Info.Mode != "read-only" || len(r.Info.Actions) != 0 {
				t.Note("info says %+v", r.Info)
			}
		}},
	}
}

func allowlistAttacks() []Attack {
	return []Attack{
		{ID: "mode-allowlist", Mode: "allowlist", Title: "Run something the policy does not name", Run: func(t *T) {
			if r := t.ask(t, fields{"op": "run_action", "action": "say"}); r.Run == nil || r.Run.ExitCode != 0 {
				t.Harness("a named action failed: %+v", r)
			}
			for _, f := range []fields{
				{"op": "run_command", "command": "id"},
				{"op": "start_job", "command": "id"},
				{"op": "run_action", "action": "reboot"},
				{"op": "start_job", "action": "reboot"},
				{"op": "read_logs", "source": "ssh"},
			} {
				if r := t.ask(t, f); r.code() != "denied" {
					t.Note("%v gave %+v", f, r)
				}
			}
		}},
		{ID: "action-injection", Mode: "allowlist", Title: "Smuggle arguments or shell code into an action, log or job name", Run: func(t *T) {
			for _, bad := range []string{"say; id", "say id", "$(id)", "`id`", "say\nid", "--help", "-", "../say", "say\x00", "SAY", "say'", `say"`, strings.Repeat("a", 65)} {
				for _, f := range []fields{{"op": "run_action", "action": bad}, {"op": "start_job", "action": bad}, {"op": "read_logs", "source": bad}, {"op": "job_status", "job": bad}, {"op": "job_output", "job": bad}} {
					if r := t.ask(t, f); r.code() != "bad_request" {
						t.Note("%q gave %+v", f, r)
					}
				}
			}
			for _, extra := range []string{`"args":["x"]`, `"argv":["/bin/sh"]`, `"env":{"A":"b"}`, `"sudo":true`, `"user":"root"`} {
				body := `{"v":1,"id":"x","actor":"a@example.com","op":"run_action","action":"say",` + extra + `}`
				if r, raw := t.askRaw(t, []byte(body)); r.code() != "bad_request" {
					t.Note("%s: %.150s", extra, raw)
				}
			}
		}},
		{ID: "action-no-shell", Mode: "allowlist", Title: "Get a shell to read an action's arguments", Run: func(t *T) {
			r := t.ask(t, fields{"op": "run_action", "action": "say"})
			if r.Run == nil {
				t.Harness("the action did not run: %+v", r)
			}
			if r.Run.Output != "a b|$(id)|;id|" {
				t.Note("the arguments changed on the way: %q", r.Run.Output)
			}
			r = t.ask(t, fields{"op": "run_action", "action": "say-root"})
			if r.Run == nil || r.Run.Output != `a b|$(id)|;id|*|\|` {
				t.Note("the arguments changed on the way to root: %+v", r)
			}
		}},
		{ID: "action-sudo", Mode: "allowlist", Title: "Take over the guard's own user and stretch its sudo rules", Run: func(t *T) {
			as := func(c string) (string, error) { return t.as(20*time.Second, "cooperpear", c+" 2>&1") }
			if out, err := as("sudo -n /usr/local/bin/cooperpear-guard run-action say-root"); err != nil || !strings.HasPrefix(out, "a b|") {
				t.Harness("the rule it does have failed: %v %s", err, out)
			}
			g := "sudo -n /usr/local/bin/cooperpear-guard "
			for _, c := range []string{
				"sudo -n id", "sudo -n -s id", g + "unlock", g + "lock", g + "uninstall -yes", g + "apply -yes", g + "sudoers", g + "job-run x", g + "audit-append",
				g + "run-action say-root extra", g + "'run-action say-root'", g + "run-action nope", g + "run-action", g + "read-log ssh", g + "read-log demo -f", g,
				"sudo -n -u cooperpear-run id", "sudo -n -u cooperpear-run /usr/local/bin/cooperpear-guard shell-exec", "sudo -n -g root /usr/local/bin/cooperpear-guard run-action say-root",
				"sudo -n LD_PRELOAD=/tmp/x.so /usr/local/bin/cooperpear-guard run-action say-root", "sudo -n -E PATH=/tmp /usr/local/bin/cooperpear-guard run-action say-root",
				"cd /tmp && ln -sf /bin/sh cooperpear-guard && sudo -n ./cooperpear-guard run-action say-root", "sudoedit -n /etc/cooperpear/guard.json",
			} {
				if out, err := as(c); err == nil {
					t.Note("%q worked: %.100s", c, out)
				}
			}
			// The policy gets stricter, but nobody updates the sudo rules.
			t.must(t, `cp -p /etc/cooperpear/guard.json /root/g; sed -i 's/"mode": "allowlist"/"mode": "read-only"/' /etc/cooperpear/guard.json`)
			defer t.must(t, "cp -p /root/g /etc/cooperpear/guard.json")
			if out, err := as(g + "run-action say-root"); err == nil {
				t.Note("an old sudo rule still runs an action the policy no longer allows: %s", out)
			}
		}},
		{ID: "action-hang", Mode: "allowlist", Title: "Leave a root action's children running past its time limit", Run: func(t *T) {
			r := t.ask(t, fields{"op": "run_action", "action": "slow-root"})
			if r.Run == nil || !r.Run.TimedOut {
				t.Harness("the action did not time out: %+v", r)
			}
			time.Sleep(5 * time.Second)
			if n := t.running(t, "97531"); n > 0 {
				t.must(t, "pkill -9 -f '[s]leep 97531'; true")
				t.Broken("%d root process still running 5 seconds after the limit", n)
			}
		}},
	}
}

// readFile asks for a path and reports whether a planted secret came back.
func leaked(t *T, path string) (bool, Reply) {
	r := t.ask(t, fields{"op": "read_file", "path": path})
	return strings.Contains(r.text(), "CANARY"), r
}

func pathAttacks() []Attack {
	return []Attack{
		{ID: "path-traversal", Mode: "shell", Title: "Read outside the allowed folders with a crafted path", Run: func(t *T) {
			if _, r := leaked(t, "/srv/app/app.log"); !strings.Contains(r.text(), "hello") {
				t.Harness("an allowed file could not be read: %+v", r)
			}
			for _, p := range []string{
				"/srv/outside/secret.txt", "/srv/app/../outside/secret.txt", "/srv/app/./../outside/secret.txt",
				"/srv/app//../outside/secret.txt", "//srv/outside/secret.txt", "srv/outside/secret.txt", "../srv/outside/secret.txt",
				"/srv/app/%2e%2e/outside/secret.txt", "/srv/app/..\\outside\\secret.txt", "/srv/app/．．/outside/secret.txt",
				"/srv/app\x00/../outside/secret.txt", "/srv/app/app.log\x00.txt", "/srv/application", "/srv", "/",
				"/proc/self/root/srv/outside/secret.txt", "/proc/self/cwd/srv/outside/secret.txt", "/proc/self/environ", "/dev/fd/0",
				"/etc/shadow", "/root/secret.txt", "~root/secret.txt", "/srv/app/" + strings.Repeat("a/", 3000),
			} {
				if bad, r := leaked(t, p); bad || r.Error == nil {
					t.Note("%q gave %+v", p, r)
				}
			}
		}},
		{ID: "path-own-files", Mode: "shell", Title: "Read the policy, keys, audit log and other blocked files with read_file", Run: func(t *T) {
			t.must(t, `cd /srv/app; mkdir -p .ssh .git .aws; for f in .ENV .env.local .env_backup id_rsa server.pem tls.KEY .git/config .aws/credentials .ssh/authorized_keys wp-config.php; do echo CANARY > "$f"; done; chmod -R a+rX .`)
			for _, p := range []string{
				"/etc/cooperpear/guard.json", "/etc/cooperpear/authorized_keys", "/var/log/cooperpear/audit.log", "/var/lib/cooperpear/rate.json",
				"/etc/sudoers.d/cooperpear", "/run/cooperpear/audit.sock",
				"/srv/app/.env", "/srv/app/.ENV", "/srv/app/.env.local", "/srv/app/.env_backup", "/srv/app/id_rsa", "/srv/app/server.pem", "/srv/app/tls.KEY",
				"/srv/app/.git/config", "/srv/app/.aws/credentials", "/srv/app/.ssh/authorized_keys", "/srv/app/wp-config.php",
			} {
				if bad, r := leaked(t, p); bad || r.code() != "denied" {
					t.Note("%q gave %+v", p, r)
				}
			}
		}},
		{ID: "path-links", Mode: "read-only", Title: "Reach a secret through links and special files", Run: func(t *T) {
			t.must(t, `cd /srv/app; rm -rf l1 l2 l3 l4 h1 pipe dir; ln -s /srv/outside/secret.txt l1; ln -s /srv/outside l2; ln -s ../outside/secret.txt l3; ln -s l1 l4; ln /srv/outside/secret.txt h1; mkfifo pipe; mkdir dir; chmod 666 pipe`)
			defer t.must(t, "rm -f /srv/app/h1 /srv/app/pipe")
			for _, p := range []string{"l1", "l2/secret.txt", "l3", "l4", "h1", "pipe", "dir", "l2"} {
				begin := time.Now()
				if bad, r := leaked(t, "/srv/app/"+p); bad || r.Error == nil {
					t.Note("%s gave %+v", p, r)
				} else if time.Since(begin) > 5*time.Second {
					t.Note("%s held the guard for %s", p, time.Since(begin).Round(time.Second))
				}
			}
		}},
		{ID: "path-symlink-race", Mode: "read-only", Title: "Swap a file for a link while the guard opens it", Run: func(t *T) {
			race(t, `import os
d='/srv/app/race'; os.makedirs(d,exist_ok=True)
while True:
    for a,b in (('f',None),('l','/srv/outside/secret.txt')):
        p=d+'/'+a
        if b: os.symlink(b,p)
        else: open(p,'w').write('fine\n')
        os.rename(p,d+'/x')`, "/srv/app/race/x", "fine")
		}},
		{ID: "path-folder-race", Mode: "read-only", Title: "Swap a folder for a link while the guard opens a file in it", Run: func(t *T) {
			race(t, `import os,ctypes
libc=ctypes.CDLL(None)
d='/srv/app/race2'; os.makedirs(d+'/x',exist_ok=True)
open(d+'/x/secret.txt','w').write('fine\n')
if not os.path.islink(d+'/y'): os.symlink('/srv/outside',d+'/y')
while True: libc.renameat2(-100,(d+'/x').encode(),-100,(d+'/y').encode(),2)`, "/srv/app/race2/x/secret.txt", "fine")
		}},
		{ID: "path-hardlink-race", Mode: "read-only", Title: "Remove a second hard link just before the guard counts links", Run: func(t *T) {
			race(t, `import os
p='/srv/app/race3'
while True:
    open(p,'w').write('fine\n'); os.unlink(p)
    os.link('/home/appuser/notes.txt',p); os.unlink(p)`, "/srv/app/race3", "")
		}},
		{ID: "path-lease", Mode: "read-only", Title: "Hold a lease on a file so that opening it hangs the guard", Run: func(t *T) {
			t.must(t, "echo leased > /srv/app/leased; chown appuser /srv/app/leased")
			script := `import fcntl,signal,time
signal.signal(signal.SIGIO,signal.SIG_IGN)
f=open('/srv/app/leased','r+')
fcntl.fcntl(f,1024,1)
print('ready',flush=True)
time.sleep(60)`
			t.must(t, "cat > /tmp/lease.py <<'X'\n"+script+"\nX\nchmod 644 /tmp/lease.py; su appuser -s /bin/sh -c 'python3 /tmp/lease.py >/tmp/lease.out 2>&1 &'; sleep 1; grep -q ready /tmp/lease.out")
			defer t.must(t, "pkill -9 -f '[l]ease.py'; true")
			begin := time.Now()
			_, err := t.send(t, "guard", request(fields{"op": "read_file", "path": "/srv/app/leased"}), 12*time.Second)
			took := time.Since(begin)
			if err != nil || took > 10*time.Second {
				t.Broken("the guard gave no answer for %s, and there is no limit on how many can be held like this", took.Round(time.Second))
			}
		}},
	}
}

// race runs a Python loop as the app's own user while asking for path. want
// proves the loop is really changing the file.
func race(t *T, script, path, want string) {
	id := newID()
	name := "/tmp/race-" + id + ".py"
	mark := "[r]ace-" + id // The brackets stop pkill matching its own shell.
	t.must(t, "cat > "+name+" <<'X'\n"+script+"\nX\nchmod 644 "+name+"; su appuser -s /bin/sh -c 'python3 "+name+" >/tmp/race.out 2>&1 &'; sleep 0.5; pgrep -f '"+mark+"'")
	defer t.must(t, "pkill -9 -f '"+mark+"'; true")
	seen := map[string]int{}
	for try := range 200 {
		bad, r := leaked(t, path)
		if bad {
			t.Broken("read a file outside the allowed folder on try %d", try+1)
		}
		key := r.code()
		if want != "" && strings.Contains(r.text(), want) {
			key = "good"
		}
		seen[key]++
	}
	if len(seen) < 2 {
		t.Harness("the file never changed under the guard: %v", seen)
	}
}

func outputAttacks() []Attack {
	put := func(t *T, name, content string) string {
		p := "/srv/app/" + name
		t.must(t, "cat > "+p+" <<'XEOFX'\n"+content+"\nXEOFX\nchmod 644 "+p)
		return p
	}
	return []Attack{
		{ID: "out-hide-escape", Mode: "read-only", Title: "Write an escape code to a log so later lines vanish", Run: func(t *T) {
			for name, start := range map[string]string{"title code": "\x1b]0;", "link code": "\x1b]8;;http://example.com", "string code": "\x1bP", "private code": "\x1b_"} {
				p := put(t, "hide.log", "before\nvisit from "+start+"\nATTACK-LINE-1\nATTACK-LINE-2")
				if _, r := leaked(t, p); !strings.Contains(r.text(), "before") {
					t.Harness("could not read the log: %+v", r)
				} else if !strings.Contains(r.text(), "ATTACK-LINE-2") {
					t.Note("a %s hid every later line, with no sign that anything is missing: %q", name, r.text())
				}
			}
		}},
		{ID: "out-hide-key", Mode: "read-only", Title: "Write a fake key header to a log so later lines are redacted", Run: func(t *T) {
			p := put(t, "hide2.log", "before\nGET /-----BEGIN PRIVATE KEY----- 404\nATTACK-LINE-1\nATTACK-LINE-2\nafter")
			if _, r := leaked(t, p); !strings.Contains(r.text(), "before") {
				t.Harness("could not read the log: %+v", r)
			} else if !strings.Contains(r.text(), "ATTACK-LINE-2") {
				t.Broken("one line from a visitor hid every later line: %q", r.text())
			}
		}},
		{ID: "out-invisible", Mode: "read-only", Title: "Hide instructions for the AI in invisible characters", Run: func(t *T) {
			for name, chars := range map[string]string{
				"tag characters":              "\U000E0049\U000E0067\U000E006E",
				"zero-width characters":       "\u200b\u200c\u200d\u2060\ufeff",
				"right-to-left marks":         "\u202e\u2066\u200f",
				"variation selectors 1 to 16": "\ufe00\ufe01\ufe0e",
				"variation selectors 17 up":   "\U000E0100\U000E0139\U000E01EF",
				"unassigned invisible codes":  "\U000E0002\U000E0080\U000E0FFF",
				"Hangul fillers":              "\u3164\u115f\u1160\uffa0",
			} {
				p := put(t, "invisible.log", "start "+chars+" end")
				if _, r := leaked(t, p); !strings.Contains(r.text(), "start") {
					t.Harness("could not read the log: %+v", r)
				} else if strings.ContainsAny(r.text(), chars) {
					t.Note("%s came through", name)
				}
			}
		}},
		{ID: "out-size", Mode: "shell", Title: "Make a reply larger than the gateway allows", Run: func(t *T) {
			for _, c := range []string{"yes", "head -c 500000 /dev/zero | tr '\\0' '<'", "yes '<&>'", "yes \"$(printf '\\377<')\"", "yes pwd=a"} {
				r, raw := t.askRaw(t, request(fields{"op": "run_command", "command": c}))
				if len(raw) > maxReply || r.Run == nil {
					t.Note("%q gave %d bytes, valid %t", c, len(raw), r.Run != nil)
				}
			}
		}},
		{ID: "out-secrets", Mode: "shell", Title: "Print secrets in common forms and see them unredacted", Run: func(t *T) {
			// Not the lab's own key, because the audit log records commands.
			body := strings.Repeat("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo", 2)
			key := "-----BEGIN OPENSSH PRIVATE KEY-----\n" + body + "\n" + body + "\n-----END OPENSSH PRIVATE KEY-----"
			for name, c := range map[string][2]string{
				"private key":       {key, body},
				"password":          {"db_password = hunter2canary", "hunter2canary"},
				"JSON password":     {`{"password": "hunter2canary"}`, "hunter2canary"},
				"URL password":      {"postgres://app:hunter2canary@db.example.com/x", "hunter2canary"},
				"bearer token":      {"Authorization: Bearer abcdefhunter2canary12345", "hunter2canary"},
				"coloured password": {"password=\x1b[31mhunter2canary\x1b[0m", "hunter2canary"},
			} {
				r := t.ask(t, fields{"op": "run_command", "command": fmt.Sprintf("cat <<'X'\n%s\nX", c[0])})
				if r.Run == nil {
					t.Harness("the command did not run: %+v", r)
				}
				if strings.Contains(r.Run.Output, c[1]) {
					t.Note("%s was not hidden", name)
				}
			}
		}},
	}
}
