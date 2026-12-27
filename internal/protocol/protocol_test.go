// SPDX-License-Identifier: AGPL-3.0-only

package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

const head = `{"v":1,"id":"a1","actor":"will@example.com",`

var good = []string{
	head + `"op":"info"}`,
	head + `"op":"status"}`,
	head + `"op":"read_logs","source":"web","lines":50}`,
	head + `"op":"read_file","path":"/var/log/x","offset":10,"limit":20}`,
	head + `"op":"read_file","path":"/var/log/x","lines":20}`,
	head + `"op":"run_action","action":"restart-web"}`,
	head + `"op":"run_command","command":"uptime; id"}`,
	head + `"op":"start_job","command":"sleep 5"}`,
	head + `"op":"start_job","action":"deploy"}`,
	head + `"op":"job_status","job":"0123456789abcdef0123456789abcdef"}`,
	head + `"op":"job_output","job":"0123456789abcdef0123456789abcdef","offset":5}`,
}

func TestParseRequestAccepts(t *testing.T) {
	for _, s := range good {
		if _, err := ParseRequest([]byte(s)); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
}

func TestParseRequestRefuses(t *testing.T) {
	bad := map[string]string{
		"empty":            ``,
		"not json":         `ls -la`,
		"two values":       good[0] + good[0],
		"trailing text":    good[0] + ` x`,
		"unknown field":    head + `"op":"info","sudo":true}`,
		"wrong version":    `{"v":3,"id":"a","actor":"a@example.com","op":"info"}`,
		"approved in 1":    head + `"op":"run_action","action":"a","approved":true}`,
		"approved command": `{"v":2,"id":"a","actor":"a@example.com","op":"run_command","command":"id","approved":true}`,
		"approved job":     `{"v":2,"id":"a","actor":"a@example.com","op":"start_job","command":"id","approved":true}`,
		"approved info":    `{"v":2,"id":"a","actor":"a@example.com","op":"info","approved":true}`,
		"no id":            `{"v":1,"actor":"a@example.com","op":"info"}`,
		"id with newline":  `{"v":1,"id":"a\nb","actor":"a@example.com","op":"info"}`,
		"no actor":         `{"v":1,"id":"a","op":"info"}`,
		"actor newline":    `{"v":1,"id":"a","actor":"a\n{}","op":"info"}`,
		"unknown op":       head + `"op":"sudo"}`,
		"no op":            `{"v":1,"id":"a","actor":"a@example.com"}`,
		"stray field":      head + `"op":"info","path":"/etc/passwd"}`,
		"action argv":      head + `"op":"run_action","action":"restart-web","command":"id"}`,
		"action injection": head + `"op":"run_action","action":"restart-web; id"}`,
		"both job kinds":   head + `"op":"start_job","action":"a","command":"id"}`,
		"neither job kind": head + `"op":"start_job"}`,
		"job traversal":    head + `"op":"job_output","job":"../../../etc"}`,
		"negative offset":  head + `"op":"read_file","path":"/x","offset":-1}`,
		"lines and offset": head + `"op":"read_file","path":"/x","offset":1,"lines":1}`,
		"NUL in command":   head + `"op":"run_command","command":"id\u0000"}`,
		"long command":     head + `"op":"run_command","command":"` + strings.Repeat("a", MaxCommandBytes+1) + `"}`,
		"too large":        good[0] + strings.Repeat(" ", MaxRequestBytes),
		"repeated field":   head + `"op":"run_command","command":"id","command":"reboot"}`,
		"repeated escaped": head + `"op":"run_command","command":"id","\u0063ommand":"reboot"}`,
		"wrong case":       head + `"op":"run_command","Command":"id"}`,
		"folded letter":    head + `"op":"read_logs","\u017fource":"web"}`,
		"bad utf-8":        head + "\"op\":\"run_command\",\"command\":\"\xff\"}",
	}
	for name, s := range bad {
		if r, err := ParseRequest([]byte(s)); err == nil {
			t.Errorf("%s: accepted as %+v", name, r)
		} else if err.Code != CodeBadRequest {
			t.Errorf("%s: code %s", name, err.Code)
		}
	}
}

func FuzzParseRequest(f *testing.F) {
	for _, s := range good {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := ParseRequest(data)
		if err != nil {
			return
		}
		// Anything accepted must mean the same after a round trip.
		again, _ := json.Marshal(r)
		r2, err := ParseRequest(again)
		if err != nil || *r2 != *r {
			t.Fatalf("%q changed: %v", data, err)
		}
		if strings.ContainsAny(r.ID+r.Actor+r.Action+r.Source+r.Job, "\n\r\x00 /;$`") && !strings.ContainsAny(r.Actor, "/;$`") {
			t.Fatalf("unsafe name accepted: %+v", r)
		}
	})
}
