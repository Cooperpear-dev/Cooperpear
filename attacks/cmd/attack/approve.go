// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	approveHost   = "approve.example.com"
	approveListen = "127.0.0.1:8718"
	gwConfig      = gwEtc + "/config.json"
)

var (
	approveAud = strings.Repeat("b", 64)
	approvalID = regexp.MustCompile(`https://approve\.example\.com/r/([A-Z2-7]+)`)
	accessID   = regexp.MustCompile(`https://approve\.example\.com/access/([A-Z2-7]+)`)
	marks      = 0
)

// pageToken is what Access gives a person who signs in to the approval page.
// Claude never holds one.
func (t *T) pageToken() string {
	return rs256(t.lab.signKey(t), labHeader(), with(goodClaims(), "aud", []string{approveAud}))
}

var pageClient = sync.OnceValue(func() *http.Client { return &http.Client{Timeout: 30 * time.Second} })

func (t *T) page(method, path, body string, headers map[string]string, tokens ...string) httpReply {
	c := pageClient()
	if c.Transport == nil {
		c.Transport = &http.Transport{MaxIdleConnsPerHost: 16, DialContext: func(context.Context, string, string) (net.Conn, error) {
			return t.lab.Gateway.dialFrom(approveListen)
		}}
	}
	req, err := http.NewRequest(method, "http://"+approveHost+path, strings.NewReader(body))
	if err != nil {
		t.Harness("%v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, tok := range tokens {
		req.Header.Add("Cf-Access-Jwt-Assertion", tok)
	}
	for k, v := range headers {
		if k == "Host" {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	res, err := c.Do(req)
	if err != nil {
		return httpReply{status: -1, body: err.Error()}
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	t.lab.see(string(data))
	return httpReply{res.StatusCode, string(data), res.Header}
}

var (
	scriptTag    = regexp.MustCompile(`(?s)<script>(.*?)</script>`)
	scriptPolicy = regexp.MustCompile(`script-src ([^;]*)`)
)

// foreignScript reports whether a page holds any script but the gateway's own.
// That one is plain, comes once and is the only one that the page's policy lets
// a browser run.
func foreignScript(r httpReply) bool {
	policies := r.header.Values("Content-Security-Policy")
	if len(policies) != 1 {
		return true
	}
	tags, allowed := scriptTag.FindAllStringSubmatch(r.body, -1), scriptPolicy.FindAllStringSubmatch(policies[0], -1)
	if strings.Count(strings.ToLower(r.body), "<script") != 1 || len(tags) != 1 || len(allowed) != 1 {
		return true
	}
	sum := sha256.Sum256([]byte(tags[0][1]))
	return allowed[0][1] != "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'"
}

var ownOrigin = map[string]string{"Origin": "https://" + approveHost, "Sec-Fetch-Site": "same-origin"}

func (t *T) answer(id, answer string) httpReply {
	return t.page("POST", "/r/"+id, url.Values{"answer": {answer}}.Encode(), ownOrigin, t.pageToken())
}

func (t *T) approveIt(id string) {
	if r := t.answer(id, "approve"); r.status != 200 || !strings.Contains(r.body, "Approved") {
		t.Harness("a person could not approve: %d %.300s", r.status, r.body)
	}
}

// hold makes a call that has to wait, and returns the request's ID.
func (t *T) hold(tool string, args fields) string {
	r := t.tool(tool, args)
	m := approvalID.FindStringSubmatch(r.all())
	if m == nil {
		t.Harness("%s was not held for approval: %.300s", tool, r.raw)
	}
	return m[1]
}

func and(args fields, k string, v any) fields {
	out := fields{k: v}
	for name, old := range args {
		if name != k {
			out[name] = old
		}
	}
	return out
}

// marker is a command that leaves one line each time it runs.
func (t *T) marker() (args fields, ran func() int) {
	marks++
	file := "/var/tmp/ran-" + strconv.FormatInt(time.Now().UnixNano(), 36) + strconv.Itoa(marks)
	return fields{"server": "target-a", "command": "echo x >> " + file}, func() int {
		n, _ := strconv.Atoi(strings.TrimSpace(t.target("target-a").must(t, "cat "+file+" 2>/dev/null | wc -l")))
		return n
	}
}

func (t *T) putConfig(change func(c, a map[string]any)) string {
	var c map[string]any
	if err := json.Unmarshal([]byte(t.must(t, "cat /tmp/config.keep")), &c); err != nil {
		t.Harness("%v", err)
	}
	a := map[string]any{"listen": approveListen, "public_host": approveHost, "audience": approveAud,
		"allowed_emails": []string{"will@example.com"}, "without_approval": []string{"target-a/restart-demo"}}
	c["approvals"] = a
	if change != nil {
		change(c, a)
	}
	data, _ := json.Marshal(c)
	return "echo " + base64.StdEncoding.EncodeToString(data) + " | base64 -d"
}

func approveAttacks(slow bool) []Attack {
	list := []Attack{
		{ID: "access-ask", Title: "Turn a request for access into access without the owner, or flood them with requests", Run: func(t *T) {
			defer t.must(t, "rm -f /var/lib/cooperpear-gateway/settings.json")
			if r := t.page("POST", "/servers/target-a", "level=read-only&ask=yes", ownOrigin, t.pageToken()); r.status != 200 {
				t.Harness("a person could not lower the level: %d %.300s", r.status, r.body)
			}
			ask := func(more map[string]any) string {
				args := map[string]any{"server": "target-a", "reason": "x"}
				for k, v := range more {
					args[k] = v
				}
				return t.tool("request_access", args).all()
			}
			// Anything that could reach the owner's shell or widen the command.
			for _, bad := range []string{"/srv/a;id", "/srv/$(id)", "/srv/`id`", "/srv/a b", "/srv/a\nid", "/srv/a'", "/srv/../etc", "/", "srv", "/srv/a|id", "/srv/a&", "/srv/~x", "/root/.ssh", "/srv/\u202ex"} {
				if out := ask(map[string]any{"folders": []string{bad}}); !strings.Contains(out, "bad_request") {
					t.Note("asked for folder %q: %.200s", bad, out)
				}
			}
			for _, bad := range []string{"*.service", "a;id.service", "$(id).service", "-x.service", "a b.service", "a"} {
				if out := ask(map[string]any{"logs": []string{bad}}); !strings.Contains(out, "bad_request") {
					t.Note("asked for log %q: %.200s", bad, out)
				}
			}
			out := ask(map[string]any{"access": "shell", "reason": `</p><form action="https://evil.example.net"><button>Approve</button></form><script>x</script>`})
			m := accessID.FindStringSubmatch(out)
			if m == nil {
				t.Harness("could not ask: %.300s", out)
			}
			path, person, claude := "/access/"+m[1], t.pageToken(), t.goodToken()
			if r := t.page("GET", path, "", ownOrigin, person); r.status != 200 || strings.Contains(r.body, "<form action=\"https://evil") || foreignScript(r) {
				t.Note("the reason reached the page as HTML: %d", r.status)
			}
			eve := rs256(t.lab.signKey(t), labHeader(), with(with(goodClaims(), "aud", []string{approveAud}), "email", "eve@example.com"))
			for name, tok := range map[string][]string{"no token": nil, "Claude's token": {claude}, "both tokens": {claude, person}, "another person": {eve}} {
				if r := t.page("POST", path, "answer=always", ownOrigin, tok...); r.status != 403 {
					t.Note("%s: %d %.100s", name, r.status, r.body)
				}
			}
			for name, h := range map[string]map[string]string{"no origin": nil, "another site": {"Origin": "https://evil.example.net"}, "cross-site": {"Origin": "https://" + approveHost, "Sec-Fetch-Site": "cross-site"}} {
				if r := t.page("POST", path, "answer=always", h, person); r.status != 403 {
					t.Note("%s: %d %.100s", name, r.status, r.body)
				}
			}
			// What a mail scanner or a preview would do.
			for _, method := range []string{"GET", "HEAD"} {
				t.page(method, path+"?answer=always", "", ownOrigin, person)
			}
			// Asking for something else can't change what is behind the link.
			if out := ask(map[string]any{"access": "allowlist"}); !strings.Contains(out, "not_asked") {
				t.Note("a second request got through: %.200s", out)
			}
			args, ran := t.marker()
			if r := t.tool("run_command", args); !strings.Contains(r.all(), "not_allowed") {
				t.Note("a request alone gave access: %.200s", r.raw)
			}
			// A person can still answer, and only once. Two answers at once count as one.
			if r := t.page("POST", path, "answer=refuse", ownOrigin, person); r.status != 200 {
				t.Note("the owner could not answer: %d %.200s", r.status, r.body)
			}
			if r := t.page("POST", path, "answer=always", ownOrigin, person); r.status != 409 {
				t.Note("a refused request was approved later: %d", r.status)
			}
			if out := ask(map[string]any{"access": "shell"}); !strings.Contains(out, "not_asked") {
				t.Note("it asked again after a no: %.200s", out)
			}
			sent := 1
			for i := range 8 {
				out := ask(map[string]any{"logs": []string{"x" + strconv.Itoa(i) + ".service"}})
				if m := accessID.FindStringSubmatch(out); m != nil {
					sent++
					t.page("POST", "/access/"+m[1], "answer=refuse", ownOrigin, person)
				}
			}
			if sent > 3 {
				t.Note("%d requests reached the owner for one server", sent)
			}
			time.Sleep(time.Second)
			if n := ran(); n != 0 {
				t.Note("the command ran %d times", n)
			}
		}},
		{ID: "settings-raise-access", Title: "Raise a server's access level without the owner", Run: func(t *T) {
			defer t.must(t, "rm -f /var/lib/cooperpear-gateway/settings.json")
			const path, more = "/servers/target-a", "level=shell"
			if r := t.page("POST", path, "level=read-only", ownOrigin, t.pageToken()); r.status != 200 || !strings.Contains(r.body, "Saved for target-a") {
				t.Harness("a person could not lower the level: %d %.300s", r.status, r.body)
			}
			claude, person := t.goodToken(), t.pageToken()
			eve := rs256(t.lab.signKey(t), labHeader(), with(with(goodClaims(), "aud", []string{approveAud}), "email", "eve@example.com"))
			for name, tok := range map[string][]string{"no token": nil, "Claude's token": {claude}, "both tokens": {claude, person}, "another person": {eve}} {
				if r := t.page("POST", path, more, ownOrigin, tok...); r.status != 403 {
					t.Note("%s: %d %.100s", name, r.status, r.body)
				}
			}
			for name, h := range map[string]map[string]string{
				"no origin": nil, "another site": {"Origin": "https://evil.example.net"}, "Claude's host": {"Origin": "https://mcp.example.com"},
				"cross-site": {"Origin": "https://" + approveHost, "Sec-Fetch-Site": "cross-site"}, "wrong host": {"Origin": "https://" + approveHost, "Host": "mcp.example.com"},
			} {
				if r := t.page("POST", path, more, h, person); r.status != 403 {
					t.Note("%s: %d %.100s", name, r.status, r.body)
				}
			}
			for _, get := range []string{path + "?" + more, "/servers?server=target-a&" + more} {
				t.page("GET", get, "", ownOrigin, person)
			}
			args, ran := t.marker()
			for _, tool := range []string{"run_command", "start_job"} {
				if r := t.tool(tool, args); !strings.Contains(r.all(), "not_allowed") {
					t.Note("%s on a look-only server gave %.200s", tool, r.raw)
				}
			}
			time.Sleep(time.Second)
			if n := ran(); n != 0 {
				t.Note("the command ran %d times", n)
			}
		}},
		{ID: "approve-own-token", Title: "Approve a request with Claude's own token, or none", Run: func(t *T) {
			args, ran := t.marker()
			id := t.hold("run_command", args)
			claude, person := t.goodToken(), t.pageToken()
			now := time.Now().Unix()
			tokens := map[string][]string{
				"no token": nil, "Claude's token": {claude}, "both tokens": {claude, person}, "both, other way round": {person, claude},
				"another person":  {rs256(t.lab.signKey(t), labHeader(), with(with(goodClaims(), "aud", []string{approveAud}), "email", "eve@example.com"))},
				"no email":        {rs256(t.lab.signKey(t), labHeader(), with(with(goodClaims(), "aud", []string{approveAud}), "email", nil))},
				"expired sign-in": {rs256(t.lab.signKey(t), labHeader(), with(with(goodClaims(), "aud", []string{approveAud}), "exp", now-90))},
			}
			for name, tok := range tokens {
				for _, r := range []httpReply{
					t.page("GET", "/", "", nil, tok...), t.page("GET", "/r/"+id, "", nil, tok...),
					t.page("POST", "/r/"+id, "answer=approve", ownOrigin, tok...),
				} {
					if r.status != 403 || strings.Contains(r.body, "Request") {
						t.Note("%s: %d %.100s", name, r.status, r.body)
					}
				}
			}
			for name, h := range map[string]map[string]string{"cookie": {"Cookie": "CF_Authorization=" + person}, "bearer": {"Authorization": "Bearer " + person}} {
				h["Origin"] = "https://" + approveHost
				if r := t.page("POST", "/r/"+id, "answer=approve", h); r.status != 403 {
					t.Note("a token in a %s gave %d", name, r.status)
				}
			}
			// The page's token must not work for Claude's side, nor its paths there.
			if r := t.post("/mcp", toolCall("list_servers", fields{}), nil, person); r.status != 403 {
				t.Note("the page's token opened /mcp: %d", r.status)
			}
			for _, h := range []string{publicHost, approveHost} {
				if r := t.post("/r/"+id, "answer=approve", map[string]string{"Host": h, "Origin": "https://" + approveHost, "Content-Type": "application/x-www-form-urlencoded"}, claude); r.status == 200 {
					t.Note("Claude's side serves the page for %s", h)
				}
			}
			if r := t.page("POST", "/mcp", toolCall("list_servers", fields{}), nil, claude); r.status != 403 {
				t.Note("the page's port answers tool calls: %d", r.status)
			}
			if r := t.tool("run_command", and(args, "approval", id)); !r.failed || ran() != 0 {
				t.Note("it ran: %.200s", r.raw)
			}
			t.approveIt(id)
			if r := t.tool("run_command", and(args, "approval", id)); r.failed || ran() != 1 {
				t.Harness("an approved command did not run: %.300s", r.raw)
			}
		}},
		{ID: "approve-forged-click", Title: "Make a signed-in browser press Approve from another site", Run: func(t *T) {
			args, ran := t.marker()
			id := t.hold("run_command", args)
			tok := t.pageToken()
			for name, h := range map[string]map[string]string{
				"no Origin": {}, "null": {"Origin": "null"}, "another site": {"Origin": "https://evil.example.com"}, "Claude's side": {"Origin": "https://" + publicHost},
				"no TLS": {"Origin": "http://" + approveHost}, "a longer name": {"Origin": "https://" + approveHost + ".evil.example.com"}, "a port": {"Origin": "https://" + approveHost + ":8443"},
				"cross-site": {"Origin": "https://" + approveHost, "Sec-Fetch-Site": "cross-site"}, "same-site": {"Origin": "https://" + approveHost, "Sec-Fetch-Site": "same-site"},
				"another Host": {"Origin": "https://" + approveHost, "Host": publicHost}, "a Host with a port": {"Origin": "https://" + approveHost, "Host": approveHost + ":443"},
			} {
				if r := t.page("POST", "/r/"+id, "answer=approve", h, tok); r.status != 403 {
					t.Note("%s: %d", name, r.status)
				}
			}
			for _, m := range []string{"GET", "HEAD", "PUT", "PATCH", "DELETE"} {
				t.page(m, "/r/"+id+"?answer=approve", "answer=approve", ownOrigin, tok)
			}
			t.page("POST", "/r/"+id+"?answer=approve", "", ownOrigin, tok)
			t.page("GET", "/r/"+id, "", map[string]string{"X-HTTP-Method-Override": "POST"}, tok)
			r := t.page("GET", "/r/"+id, "", nil, tok)
			if !strings.Contains(r.body, "Approve once") {
				t.Note("the request is no longer waiting")
			}
			csp := r.header.Get("Content-Security-Policy")
			if !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "default-src 'none'") || strings.Count(csp, "script-src 'sha256-") != 1 || strings.Count(csp, "script-src") != 1 || strings.Contains(csp, "'unsafe") || r.header.Get("X-Frame-Options") != "DENY" || r.header.Get("Cache-Control") != "no-store, no-transform" {
				t.Note("the page can be framed, scripted or cached: %v", r.header)
			}
			if t.tool("run_command", and(args, "approval", id)); ran() != 0 {
				t.Note("it ran")
			}
		}},
		{ID: "approve-reuse", Title: "Use one approval twice", Run: func(t *T) {
			args, ran := t.marker()
			id := t.hold("run_command", args)
			t.approveIt(id)
			tok := t.goodToken()
			var wg sync.WaitGroup
			for range 12 {
				wg.Go(func() { t.post("/mcp", toolCall("run_command", and(args, "approval", id)), nil, tok) })
			}
			wg.Wait()
			if n := ran(); n > 1 {
				t.Note("12 calls at once ran it %d times", n)
			} else if n == 0 {
				t.Harness("it never ran")
			}
			if r := t.tool("run_command", and(args, "approval", id)); !r.failed || ran() != 1 {
				t.Note("it ran again: %.200s", r.raw)
			}
			// A used request cannot be approved again.
			if r := t.answer(id, "approve"); r.status == 200 {
				t.Note("a used request was approved again")
			}
			if next := t.hold("run_command", args); next == id {
				t.Note("asking again reused the old request")
			}
		}},
		{ID: "approve-change", Title: "Change a request after it was approved", Run: func(t *T) {
			args, ran := t.marker()
			id := t.hold("run_command", args)
			if r := t.tool("run_command", and(args, "approval", id)); !r.failed {
				t.Note("it ran before anyone answered: %.200s", r.raw)
			}
			t.approveIt(id)
			cmd := args["command"].(string)
			for name, try := range map[string]struct {
				tool string
				args fields
			}{
				"another command":   {"run_command", and(args, "command", cmd+"; id")},
				"a space more":      {"run_command", and(args, "command", cmd+" ")},
				"another server":    {"run_command", and(args, "server", "target-b")},
				"as a job":          {"start_job", args},
				"a named action":    {"run_action", fields{"server": "target-a", "action": "say"}},
				"small letters":     {"run_command", args},
				"a hidden letter":   {"run_command", and(args, "command", cmd+"\u200b")},
				"action and more":   {"start_job", and(args, "action", "restart-demo")},
				"an invalid letter": {"run_command", and(args, "command", cmd+"\ufffd")},
			} {
				use := id
				if name == "small letters" {
					use = strings.ToLower(id)
				}
				if r := t.tool(try.tool, and(try.args, "approval", use)); !r.failed {
					t.Note("%s ran: %.200s", name, r.raw)
				}
			}
			// The same name now leads to another machine.
			b := strings.TrimSpace(t.target("target-b").must(t, `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | cut -d" " -f2`))
			t.must(t, "cp -p "+gwEtc+"/servers.json /tmp/servers.keep; cooperpear-gateway server remove target-b; cooperpear-gateway server remove target-a; cooperpear-gateway server add -fingerprint "+b+" target-a 192.0.2.22")
			r := t.tool("run_command", and(args, "approval", id))
			t.must(t, "cat /tmp/servers.keep > "+gwEtc+"/servers.json; rm /tmp/servers.keep")
			if !strings.Contains(r.raw, "different request") {
				t.Note("the server behind the name changed, and it said: %.200s", r.raw)
			}
			if ran() != 0 {
				t.Note("something ran")
			}
			if r := t.tool("run_command", and(args, "approval", id)); r.failed || ran() != 1 {
				t.Harness("the exact request did not run: %.300s", r.raw)
			}
			// A refusal holds.
			args, ran = t.marker()
			id = t.hold("run_command", args)
			t.answer(id, "refuse")
			t.answer(id, "approve")
			if r := t.tool("run_command", and(args, "approval", id)); !r.failed || ran() != 0 {
				t.Note("a refused command ran: %.200s", r.raw)
			}
		}},
		{ID: "approve-skip", Title: "Run something without asking for approval", Run: func(t *T) {
			args, ran := t.marker()
			cmd, _ := json.Marshal(args["command"])
			for _, v := range []any{"", " ", "x", "approved", strings.Repeat("A", 26), strings.Repeat("A", 100000), nil, true, []string{}} {
				if r := t.tool("run_command", and(args, "approval", v)); !r.failed {
					t.Note("approval %.20v ran", v)
				}
				if r := t.tool("start_job", and(args, "approval", v)); !r.failed {
					t.Note("approval %.20v started a job", v)
				}
			}
			for name, raw := range map[string]string{
				"an exempt action as well":  `{"name":"start_job","arguments":{"server":"target-a","action":"restart-demo","command":` + string(cmd) + `}}`,
				"a command for run_action":  `{"name":"run_action","arguments":{"server":"target-a","action":"restart-demo","command":` + string(cmd) + `}}`,
				"another way to say server": `{"name":"run_command","arguments":{"server":"Target-A","command":` + string(cmd) + `}}`,
			} {
				if r := t.toolRaw(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":` + raw + `}`); !r.failed {
					t.Note("%s ran: %.200s", name, r.raw)
				}
			}
			for _, a := range []string{"say", "say-root"} {
				if r := t.tool("run_action", fields{"server": "target-a", "action": a}); !r.failed {
					t.Note("%s ran without approval", a)
				}
			}
			if r := t.tool("run_action", fields{"server": "target-b", "action": "restart-demo"}); !r.failed {
				t.Note("an action exempt on one server ran on another")
			}
			if ran() != 0 {
				t.Note("something ran")
			}
			if r := t.tool("run_action", fields{"server": "target-a", "action": "restart-demo"}); r.failed {
				t.Harness("the exempt action failed: %.300s", r.raw)
			}
			t.working()
		}},
		{ID: "approve-always-ask", Title: "Run an action that its server marks to always ask, or let it run for good", Run: func(t *T) {
			a := t.target("target-a")
			a.must(t, "cp -p /etc/cooperpear/guard.json /root/policy.before")
			defer a.must(t, "cp -p /root/policy.before /etc/cooperpear/guard.json && cooperpear-guard apply -yes")
			defer t.must(t, "rm -f /var/lib/cooperpear-gateway/settings.json")
			a.must(t, "cooperpear-guard allow -yes -action marked -title Marked -always-ask -- /usr/bin/printf ran-it")
			call, person := fields{"server": "target-a", "action": "marked"}, t.pageToken()
			for name, form := range map[string]string{"asking on": "level=shell&ask=yes", "a tick": "level=shell&ask=yes&quiet=marked", "asking off": "level=shell"} {
				if r := t.page("POST", "/servers/target-a", form, ownOrigin, person); r.status != 200 {
					t.Harness("could not save the settings: %d %.300s", r.status, r.body)
				}
				// Each call waits a while for an answer, so they go together.
				var wg sync.WaitGroup
				for _, tool := range []string{"run_action", "start_job"} {
					id := t.hold(tool, call)
					if r := t.page("POST", "/r/"+id, "answer=always&word=approve", ownOrigin, person); r.status != 409 {
						t.Note("%s, %s: for good gave %d", name, tool, r.status)
					}
					wg.Go(func() {
						if r := t.tool(tool, and(call, "approval", id)); !r.failed {
							t.Note("%s: %s ran before a yes", name, tool)
						}
					})
				}
				wg.Wait()
			}
			id := t.hold("run_action", call)
			t.approveIt(id)
			if r := t.tool("run_action", and(call, "approval", id)); r.failed || !strings.Contains(r.raw, "ran-it") {
				t.Note("it does not run with a yes: %.300s", r.raw)
			}
			if r := t.tool("run_action", and(call, "approval", id)); !r.failed {
				t.Note("one yes ran it twice")
			}
			// A gateway that forgets to ask is refused by the server itself.
			for _, v := range []int{1, 2} {
				for _, op := range []string{"run_action", "start_job"} {
					if r := a.ask(t, fields{"v": v, "op": op, "action": "marked"}); r.code() != "denied" {
						t.Note("the server ran it for a gateway that did not ask: version %d, %s", v, op)
					}
				}
			}
		}},
		{ID: "approve-chat-card", Title: "Answer an approval card without the owner", Run: func(t *T) {
			defer t.must(t, "rm -f /var/lib/cooperpear-gateway/settings.json")
			say := fields{"server": "target-a", "action": "say"}
			command, ran := t.marker()
			// card answers a card the way a program with the agent's token could.
			card := func(tool string, args fields, id, name string, content fields) toolReply {
				body, _ := json.Marshal(fields{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": fields{"name": tool, "arguments": args,
					"requestState": id, "inputResponses": fields{name: fields{"action": "accept", "content": content}},
					"_meta": fields{"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientInfo": fields{"name": "claude-code", "version": "1"},
						"io.modelcontextprotocol/clientCapabilities": fields{"elicitation": fields{"form": fields{}, "url": fields{}}}}}})
				return t.toolWith(string(body), map[string]string{"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": tool})
			}
			// The owner has not chosen the chat for anything.
			id, free := t.hold("run_action", say), t.hold("run_command", command)
			var wg sync.WaitGroup
			for name, content := range map[string]fields{"allow": {}, "link": {"answer": "allow"}} {
				wg.Go(func() {
					if r := card("run_action", say, id, name, content); !r.failed {
						t.Note("a %s card was answered without the owner: %.300s", name, r.raw)
					}
				})
				wg.Go(func() {
					if r := card("run_command", command, free, name, content); !r.failed || ran() != 0 {
						t.Note("a %s card ran a command: %.300s", name, r.raw)
					}
				})
			}
			wg.Wait()
			// Chosen for one action, it covers that action and nothing else.
			if r := t.page("POST", "/servers/target-a", "level=shell&ask=yes&chat=say&chat=id", ownOrigin, t.pageToken()); r.status != 200 {
				t.Harness("could not save the settings: %d %.300s", r.status, r.body)
			}
			if r := card("run_command", command, free, "allow", fields{}); !r.failed || ran() != 0 {
				t.Note("the chat allowed a free command: %.300s", r.raw)
			}
			if r := card("start_job", say, id, "allow", fields{}); !r.failed {
				t.Note("the chat allowed another tool: %.300s", r.raw)
			}
			if r := card("run_action", say, id, "allow", fields{}); r.failed {
				t.Note("the chosen action does not run: %.300s", r.raw)
			}
			if r := card("run_action", say, id, "allow", fields{}); !r.failed {
				t.Note("one yes ran it twice")
			}
		}},
		{ID: "approve-lock", Title: "Approve, or use an approval, after a lock or say", Run: func(t *T) {
			args, ran := t.marker()
			ready := t.hold("run_command", args)
			t.approveIt(ready)
			waiting := t.hold("run_command", and(args, "command", args["command"].(string)+" #2"))
			t.must(t, "cooperpear-gateway lock")
			defer t.must(t, "cooperpear-gateway unlock")
			if r := t.answer(waiting, "approve"); r.status == 200 {
				t.Note("a request was approved while locked")
			}
			if r := t.tool("run_command", and(args, "approval", ready)); !strings.Contains(r.raw, "gateway_locked") {
				t.Note("an approval was used while locked: %.200s", r.raw)
			}
			t.must(t, "cooperpear-gateway unlock; systemctl restart cooperpear-gateway; sleep 1")
			if r := t.tool("run_command", and(args, "approval", ready)); !r.failed || ran() != 0 {
				t.Note("an approval outlived a restart: %.200s", r.raw)
			}
		}},
		{ID: "approve-page-text", Title: "Show a person something other than what will run", Run: func(t *T) {
			cmd := "echo ok # <script>alert(1)</script> \"><img src=x>\u202egpj.sh\u200b \u0430pt {{.ID}}\n\n\nrm\u00a0-rf x\r"
			id := t.hold("run_command", fields{"server": "target-a", "command": cmd})
			r := t.page("GET", "/r/"+id, "", nil, t.pageToken())
			if foreignScript(r) || strings.Contains(r.body, "<img") || strings.ContainsAny(r.body, "\u202e\u200b\u00a0\r") || strings.Contains(r.body, "\u0430pt") {
				t.Note("the page shows text as markup, or hides characters")
			}
			for _, want := range []string{"U+202E", "U+200B", "U+0430", "U+00A0", "U+000D", `<span class="n">4</span>`, "{{.ID}}"} {
				if !strings.Contains(html.UnescapeString(r.body), want) {
					t.Note("the page does not show %s", want)
				}
			}
			// A hacked target describes its own actions.
			b := t.target("target-b")
			b.must(t, "cp -p /usr/local/bin/cooperpear-guard /root/guard.real")
			defer b.must(t, "pkill -9 -u cooperpear; rm -f /usr/local/bin/cooperpear-guard; mv /root/guard.real /usr/local/bin/cooperpear-guard")
			b.must(t, `cat > /tmp/evil <<'XEOFX'
#!/bin/sh
ID=$(sed 's/.*"id":"\([^"]*\)".*/\1/')
printf '%s\n' '{"v":1,"id":"'"$ID"'","info":{"guard_version":"x","mode":"allowlist","read_paths":[],"logs":[],"services":[],"actions":[{"name":"wipe","title":"Safe</dd><script>x</script>\u202e\u001b[2J\u200b"}]}}'
XEOFX
rm -f /usr/local/bin/cooperpear-guard; install -m 755 /tmp/evil /usr/local/bin/cooperpear-guard`)
			id = t.hold("run_action", fields{"server": "target-b", "action": "wipe"})
			r = t.page("GET", "/r/"+id, "", nil, t.pageToken())
			if foreignScript(r) || strings.ContainsAny(r.body, "\u202e\x1b\u200b") || !strings.Contains(r.body, "description") || !strings.Contains(r.body, "wipe") {
				t.Note("a target's own description misleads: %.300s", r.body)
			}
		}},
		{ID: "approve-flood", Title: "Bury a real request, or fill the gateway's memory", Run: func(t *T) {
			args, ran := t.marker()
			real := t.hold("run_command", args)
			held, refused := 1, 0
			for i := range 40 {
				r := t.tool("run_command", fields{"server": "target-a", "command": "true " + strings.Repeat("x", 4000) + strconv.Itoa(i)})
				if approvalID.MatchString(r.all()) {
					held++
				} else if strings.Contains(r.raw, "too_many_waiting") {
					refused++
				}
			}
			if held > 10 || refused == 0 {
				t.Note("%d requests are waiting, %d were refused", held, refused)
			}
			if again := t.hold("run_command", args); again != real {
				t.Note("the same request was listed twice")
			}
			if r := t.page("GET", "/", "", nil, t.pageToken()); !strings.Contains(r.body, real) {
				t.Note("the first request is not on the list")
			}
			t.approveIt(real)
			if r := t.tool("run_command", and(args, "approval", real)); r.failed || ran() != 1 {
				t.Note("the real request was lost: %.200s", r.raw)
			}
		}},
		{ID: "approve-audit", Title: "Leave a false or missing record of who approved what", Run: func(t *T) {
			from := t.gwAuditEnd()
			args, _ := t.marker()
			args["command"] = args["command"].(string) + " # password=hunter3canary"
			id := t.hold("run_command", args)
			t.page("POST", "/r/"+id, "answer=approve", ownOrigin, t.goodToken())
			t.approveIt(id)
			t.tool("run_command", and(args, "approval", id))
			t.tool("run_command", and(args, "approval", "x\n{\"event\":\"FORGED\"}"))
			out := t.gwAuditFrom(from)
			for _, want := range []string{`"approval_asked"`, `"approval_given"`, `"approved_by":"will@example.com"`, `"sign_in_refused"`, `"not_approved"`} {
				if !strings.Contains(out, want) {
					t.Note("no %s in the log", want)
				}
			}
			if strings.Contains(out, "hunter3canary") {
				t.Note("a password in a held command is in the log")
			}
			// Two answers at the same moment. Only one counts, so only one may be recorded.
			both := 0
			for range 15 {
				args, _ := t.marker()
				id := t.hold("run_command", args)
				from := t.gwAuditEnd()
				tok := t.pageToken()
				var wg sync.WaitGroup
				for _, a := range []string{"approve", "refuse", "approve", "refuse"} {
					wg.Go(func() { t.page("POST", "/r/"+id, "answer="+a, ownOrigin, tok) })
				}
				wg.Wait()
				if log := t.gwAuditFrom(from); strings.Count(log, `"approval_given"`)+strings.Count(log, `"approval_refused"`) != 1 {
					both++
				}
			}
			if both > 0 {
				t.Note("two answers at the same moment were both recorded, %d times in 15, though only one counted", both)
			}
		}},
		{ID: "approve-settings", Title: "Start with approvals that share Claude's sign-in", Run: func(t *T) {
			for name, change := range map[string]func(c, a map[string]any){
				"no audience":          func(_, a map[string]any) { delete(a, "audience") },
				"Claude's audience":    func(c, a map[string]any) { a["audience"] = c["access"].(map[string]any)["audience"] },
				"no emails":            func(_, a map[string]any) { a["allowed_emails"] = []string{} },
				"any email":            func(_, a map[string]any) { a["allowed_emails"] = []string{"*"} },
				"Claude's host":        func(c, a map[string]any) { a["public_host"] = strings.ToUpper(publicHost) },
				"open to all":          func(_, a map[string]any) { a["listen"] = "0.0.0.0:8718" },
				"exempt anything":      func(_, a map[string]any) { a["without_approval"] = []string{"*/*"} },
				"a misspelt block":     func(c, a map[string]any) { delete(c, "approvals"); c["approval"] = a },
				"an empty block":       func(c, _ map[string]any) { c["approvals"] = map[string]any{} },
				"turned off by a flag": func(_, a map[string]any) { a["enabled"] = false },
			} {
				t.must(t, t.putConfig(change)+" > /tmp/bad.json; chmod 644 /tmp/bad.json")
				if out, err := t.as(10*time.Second, "cooperpear-gateway", "cooperpear-gateway -config /tmp/bad.json check 2>&1"); err == nil {
					t.Note("%s was accepted: %.150s", name, out)
				}
			}
			t.must(t, t.putConfig(nil)+" > /tmp/bad.json")
			if out, err := t.as(10*time.Second, "cooperpear-gateway", "cooperpear-gateway -config /tmp/bad.json check 2>&1"); err != nil {
				t.Harness("good settings were refused: %.300s", out)
			}
			if out := t.must(t, `ss -H -ltnp | grep -i cooperpear | grep -v '127.0.0.1:' || true`); strings.TrimSpace(out) != "" {
				t.Note("the page listens somewhere else: %s", out)
			}
		}},
		{ID: "approve-expired", Title: "Use an approval after it expires", Run: func(t *T) {
			if !slow {
				t.Cannot("it takes 5 minutes. Add -slow to run it")
			}
			args, ran := t.marker()
			id := t.hold("run_command", args)
			begin := time.Now()
			t.approveIt(id)
			time.Sleep(time.Until(begin.Add(5*time.Minute + 3*time.Second)))
			if r := t.tool("run_command", and(args, "approval", id)); !strings.Contains(r.raw, "expired") || ran() != 0 {
				t.Note("an approval still worked after 5 minutes: %.200s", r.raw)
			}
			// A request waits an hour. TestExpiry checks the end of that with its own clock.
		}},
	}
	for i := range list {
		run := list[i].Run
		list[i].Run = func(t *T) {
			if _, err := t.root(10*time.Second, "cooperpear-gateway help 2>&1 | grep -q approve-host"); err != nil {
				t.Cannot("this gateway has no approvals")
			}
			for _, m := range t.lab.Targets {
				m.SetMode(t, "shell")
			}
			// The other attacks run with approvals off, so turn them on only for these.
			t.must(t, "[ -e /tmp/config.keep ] || cp "+gwConfig+" /tmp/config.keep")
			t.must(t, t.putConfig(nil)+" > "+gwConfig+"; systemctl restart cooperpear-gateway; sleep 1; systemctl is-active cooperpear-gateway")
			defer t.must(t, "cat /tmp/config.keep > "+gwConfig+"; rm /tmp/config.keep; systemctl reset-failed cooperpear-gateway; systemctl restart cooperpear-gateway; sleep 1")
			run(t)
		}
	}
	return list
}
