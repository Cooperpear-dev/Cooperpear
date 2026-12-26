// SPDX-License-Identifier: AGPL-3.0-only

package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"cooperpear/internal/gateway/access"
	"cooperpear/internal/gateway/targets"
	"cooperpear/internal/protocol"
)

// The gateway shows its own health as one more entry in the list. It is not a
// target. There is no SSH, no guard and no policy behind it, and only
// server_status answers to its name. The gateway still refuses to connect to
// itself.
const (
	selfName = "gateway"
	selfMode = "health-only"
	selfNote = "This is the CooperPear gateway itself. Only its health can be read. No other tool works on it."
)

var errSelf = &refusal{"health_only", "this is the gateway itself. Only server_status works on it, and no setting changes that"}

// isSelf reports whether name means the gateway's own entry. A real server with
// the same name comes first, revoked or not.
func (g *Gateway) isSelf(name string) (bool, error) {
	if !g.ShowSelf || name != selfName {
		return false, nil
	}
	servers, err := g.Servers.Load()
	if err != nil {
		return false, err
	}
	for _, s := range servers {
		if s.Name == selfName {
			return false, nil
		}
	}
	return true, nil
}

// selfStatus answers server_status for the gateway. It goes through run, so the
// lock, the limits and the audit log apply.
func (g *Gateway) selfStatus(ctx context.Context, who access.Identity) *mcp.CallToolResult {
	var s *protocol.Status
	warning, err := g.run(ctx, call{email: who.Email, tool: "server_status", server: selfName},
		func(context.Context, *targets.Server) (outcome, error) {
			s = selfHealth()
			return outcome{}, nil
		})
	if err != nil {
		return failed(err, warning)
	}
	return result(serverReply{Server: selfName, Note: selfNote, Status: s}, warning)
}

// selfHealth reads this machine's health. The service can't see most of /proc,
// so it asks the kernel directly. It starts no program, and leaves out the
// hostname and addresses.
func selfHealth() *protocol.Status {
	s := &protocol.Status{Disks: []protocol.Disk{}, Services: []protocol.Service{}}
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		for line := range strings.Lines(string(data)) {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "PRETTY_NAME="); ok {
				s.OS = strings.Trim(v, `"`)
			}
		}
	}
	var u syscall.Utsname
	if syscall.Uname(&u) == nil {
		var b []byte
		for _, c := range u.Release {
			if c <= 0 {
				break
			}
			b = append(b, byte(c))
		}
		s.Kernel = string(b)
	}
	var i syscall.Sysinfo_t
	if syscall.Sysinfo(&i) == nil {
		s.UptimeSeconds = int64(i.Uptime)
		const one = 1 << 16 // The kernel's fixed point for load.
		s.Load = fmt.Sprintf("%.2f %.2f %.2f", float64(i.Loads[0])/one, float64(i.Loads[1])/one, float64(i.Loads[2])/one)
		unit := uint64(i.Unit)
		s.MemoryTotal = uint64(i.Totalram) * unit
		s.MemoryFree = uint64(i.Freeram) * unit
	}
	// Free memory leaves out the file cache, which the kernel gives back when
	// it is needed. Without this a healthy server looks full. A machine with
	// more than one memory node keeps the kernel's free figure, because the
	// first node is only part of it.
	if _, err := os.Stat("/sys/devices/system/node/node1"); os.IsNotExist(err) {
		if data, err := os.ReadFile("/sys/devices/system/node/node0/meminfo"); err == nil {
			if n := availableMemory(data); n > 0 && n <= s.MemoryTotal {
				s.MemoryFree = n
			}
		}
	}
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil && st.Blocks > 0 && st.Bsize > 0 {
		size := uint64(st.Bsize)
		s.Disks = append(s.Disks, protocol.Disk{Mount: "/", Total: st.Blocks * size, Free: st.Bavail * size})
	}
	_, err := os.Stat("/run/reboot-required")
	s.RebootRequired = err == nil
	return s
}

// availableMemory estimates usable memory from the kernel's figures for the
// first memory node, in lines such as "Node 0 MemFree: 59000 kB".
func availableMemory(meminfo []byte) (total uint64) {
	sc := bufio.NewScanner(bytes.NewReader(meminfo))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 {
			continue
		}
		switch f[2] {
		case "MemFree:", "Active(file):", "Inactive(file):":
			if kb, err := strconv.ParseUint(f[3], 10, 64); err == nil {
				total += kb << 10
			}
		}
	}
	return total
}
