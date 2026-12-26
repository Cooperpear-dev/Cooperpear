// SPDX-License-Identifier: AGPL-3.0-only

package mcpserver

import (
	"strings"
	"testing"

	"cooperpear/internal/gateway/targets"
)

func TestSelfIsOffByDefault(t *testing.T) {
	s := connect(t, newRig(t, 100, 4))
	if out, _ := use(t, s, "list_servers", nil); strings.Contains(out, selfMode) {
		t.Errorf("listed: %s", out)
	}
	if out, isErr := use(t, s, "server_status", map[string]any{"server": selfName}); !isErr || !strings.Contains(out, "unknown_server") {
		t.Errorf("got %s", out)
	}
}

func TestSelfShowsHealthOnly(t *testing.T) {
	r := newRig(t, 100, 4)
	r.g.ShowSelf = true
	s := connect(t, r)
	if out, _ := use(t, s, "list_servers", nil); !strings.Contains(out, `{"mode":"health-only","name":"gateway"}`) || !strings.Contains(out, "web-1") {
		t.Errorf("list: %s", out)
	}
	for len(r.seen) > 0 {
		<-r.seen
	}
	out, isErr := use(t, s, "server_status", map[string]any{"server": selfName})
	if isErr || !strings.Contains(out, `"memory_total_bytes"`) || !strings.Contains(out, `"mount":"/"`) || strings.Contains(out, `"policy"`) {
		t.Errorf("status: %s", out)
	}
	t.Log(out)
	for tool, args := range map[string]map[string]any{
		"read_logs": {"source": "web"}, "read_file": {"path": "/etc/hostname"},
		"run_action": {"action": "a"}, "run_command": {"command": "id"}, "start_job": {"command": "id"},
		"job_status": {"job": jobID}, "job_output": {"job": jobID},
	} {
		args["server"] = selfName
		if out, isErr := use(t, s, tool, args); !isErr || !strings.Contains(out, "health_only") {
			t.Errorf("%s: %s", tool, out)
		}
	}
	if len(r.seen) != 0 {
		t.Error("a call about the gateway reached a server")
	}
	started := false
	for _, e := range r.entries(t) {
		started = started || (e.Event == "started" && e.Tool == "server_status" && e.Server == selfName)
	}
	if !started {
		t.Error("the audit log has no entry for the gateway's own status")
	}

	if err := r.g.Lock.Lock(); err != nil {
		t.Fatal(err)
	}
	if out, isErr := use(t, s, "server_status", map[string]any{"server": selfName}); !isErr || !strings.Contains(out, "gateway_locked") {
		t.Errorf("while locked: %s", out)
	}
}

func TestRealServerCalledGatewayComesFirst(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		r := newRig(t, 100, 4)
		r.g.ShowSelf = true
		list, err := r.g.Servers.Load()
		if err != nil {
			t.Fatal(err)
		}
		if err := r.g.Servers.Save([]*targets.Server{{Name: selfName, Address: "192.0.2.12", Port: 22, HostKey: list[0].HostKey, Revoked: revoked}}); err != nil {
			t.Fatal(err)
		}
		s := connect(t, r)
		if out, _ := use(t, s, "list_servers", nil); strings.Contains(out, selfMode) {
			t.Errorf("revoked %v: listed: %s", revoked, out)
		}
		if out, isErr := use(t, s, "server_status", map[string]any{"server": selfName}); isErr != revoked || strings.Contains(out, selfNote) {
			t.Errorf("revoked %v: status: %s", revoked, out)
		}
	}
}

func TestAvailableMemory(t *testing.T) {
	in := "Node 0 MemTotal: 1000 kB\nNode 0 MemFree:   10 kB\nNode 0 Active(file): 20 kB\nNode 0 Inactive(file): 30 kB\nNode 0 Active(anon): 99 kB\nshort\nNode 0 MemFree: x kB\n"
	if got := availableMemory([]byte(in)); got != 60<<10 {
		t.Errorf("got %d", got)
	}
}
