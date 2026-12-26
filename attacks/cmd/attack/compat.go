// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"time"
)

// compatChecks use every tool through the gateway, on both targets. They are
// not attacks. test/compat/run.sh runs them with programs of different ages.
//
// COMPAT_OLD lists the targets whose guard should get an update notice.
func compatChecks() []Attack {
	old := strings.Split(os.Getenv("COMPAT_OLD"), ",")
	var list []Attack
	for _, server := range []string{"target-a", "target-b"} {
		list = append(list, Attack{ID: "compat-" + server, Title: "Every tool works on " + server, Run: func(t *T) {
			t.target(server).SetMode(t, "shell")
			t.everyTool(server, slices.Contains(old, server))
		}})
	}
	return list
}

func (t *T) everyTool(server string, notice bool) {
	const mark = "Update notice from CooperPear"
	want := func(name string, args fields, text string) toolReply {
		args["server"] = server
		if name == "list_servers" {
			args = fields{}
		}
		r := t.tool(name, args)
		if r.failed || !strings.Contains(r.all(), text) {
			t.Note("%s gave %d %.400s", name, r.http, r.raw)
		}
		return r
	}
	want("list_servers", fields{}, `"mode":"shell","name":"`+server+`"`)
	status := want("server_status", fields{}, `"unit":"demo.service"`)
	if got := strings.Contains(status.all(), mark); got != notice {
		t.Note("update notice: %v, expected %v", got, notice)
	}
	want("read_logs", fields{"source": "demo", "lines": 50}, "demo started")
	want("read_file", fields{"path": "/srv/app/app.log"}, "hello from the app")
	want("run_action", fields{"action": "say"}, `"exit_code":0`)
	want("run_command", fields{"command": "echo compat-$((40+2))"}, "compat-42")
	started := want("start_job", fields{"command": "echo job-$((40+2))"}, `"state"`)
	var job struct{ Job struct{ ID string } }
	for _, b := range started.blocks {
		_ = json.Unmarshal([]byte(b), &job)
	}
	time.Sleep(2 * time.Second)
	want("job_status", fields{"job": job.Job.ID}, `"state":"finished"`)
	want("job_output", fields{"job": job.Job.ID}, "job-42")
	// A refusal must still arrive as a refusal.
	if r := t.tool("read_file", fields{"server": server, "path": "/srv/outside/secret.txt"}); !r.failed || !strings.Contains(r.all(), "denied") {
		t.Note("a refusal gave %d %.300s", r.http, r.raw)
	}
}
