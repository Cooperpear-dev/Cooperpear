// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"cooperpear/internal/clean"
	"cooperpear/internal/protocol"
)

// isDisk reports whether a mount is a disk that can fill up. Ubuntu mounts each
// snap as a squashfs image, which always has 0 bytes free.
func isDisk(device, mount, kind string) bool {
	switch {
	case mount == "/":
		return true
	case kind == "squashfs" || kind == "erofs" || kind == "iso9660":
		return false
	}
	return strings.HasPrefix(device, "/dev/")
}

// status reads the health of the server. It leaves out the hostname and
// addresses.
func (g *Guard) status() *protocol.Status {
	s := &protocol.Status{Disks: []protocol.Disk{}, Services: []protocol.Service{}}
	for line := range lines("/etc/os-release") {
		if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			s.OS = strings.Trim(v, `"`)
		}
	}
	s.Kernel = firstLine("/proc/sys/kernel/osrelease")
	if f := strings.Fields(firstLine("/proc/uptime")); len(f) > 0 {
		up, _ := strconv.ParseFloat(f[0], 64)
		s.UptimeSeconds = int64(up)
	}
	if f := strings.Fields(firstLine("/proc/loadavg")); len(f) >= 3 {
		s.Load = strings.Join(f[:3], " ")
	}
	for line := range lines("/proc/meminfo") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		kb, _ := strconv.ParseUint(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			s.MemoryTotal = kb << 10
		case "MemAvailable:":
			s.MemoryFree = kb << 10
		}
	}
	seen := map[string]bool{}
	for line := range lines("/proc/self/mounts") {
		f := strings.Fields(line)
		if len(f) < 3 || seen[f[0]] || !isDisk(f[0], f[1], f[2]) || len(s.Disks) == 20 {
			continue
		}
		var st syscall.Statfs_t
		if syscall.Statfs(f[1], &st) != nil || st.Blocks == 0 {
			continue
		}
		seen[f[0]] = true
		bs := uint64(st.Bsize)
		s.Disks = append(s.Disks, protocol.Disk{Mount: clean.Sanitise(f[1]), Total: st.Blocks * bs, Free: st.Bavail * bs})
	}
	for _, unit := range g.Policy.Services {
		w := &headTail{limit: 1024}
		state := "unknown"
		// is-active needs no extra rights. Its exit code only repeats the word.
		if _, err := run(context.Background(), task{argv: []string{g.Paths.Systemctl, "is-active", "--", unit}, timeout: 5 * time.Second, outer: 5 * time.Second}, g.env(), "/", w); err == nil {
			raw, _ := w.result()
			word, _, _ := bytes.Cut(raw, []byte("\n"))
			switch string(word) {
			case "active", "inactive", "failed", "activating", "deactivating", "reloading", "maintenance":
				state = string(word)
			}
		}
		s.Services = append(s.Services, protocol.Service{Unit: unit, State: state})
	}
	_, err := os.Stat("/run/reboot-required")
	s.RebootRequired = err == nil
	return s
}

func lines(path string) func(func(string) bool) {
	return func(yield func(string) bool) {
		f, err := os.Open(path)
		if err != nil {
			return
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if !yield(sc.Text()) {
				return
			}
		}
	}
}

func firstLine(path string) string {
	for l := range lines(path) {
		return l
	}
	return ""
}

const (
	defaultLogLines = 200
	maxLogLines     = 2000
	logTimeout      = 20 * time.Second
)

func (p *Policy) logUnit(name string) string {
	for _, l := range p.Logs {
		if l.Name == name {
			return l.Unit
		}
	}
	return ""
}

func (g *Guard) readLogs(r *protocol.Request) (*protocol.Text, *protocol.Error) {
	if g.Policy.logUnit(r.Source) == "" {
		return nil, protocol.Errorf(protocol.CodeDenied, "the policy on this server has no log called %s", r.Source)
	}
	n := r.Lines
	if n == 0 {
		n = defaultLogLines
	}
	w := &tail{limit: g.Policy.Limits.OutputBytes}
	o, err := run(context.Background(), task{argv: g.sudo("root", g.Paths.Self, "read-log", r.Source), timeout: logTimeout, outer: logTimeout + stopGrace}, g.env(), "/", w)
	if err != nil || o.exit != 0 || o.timedOut {
		return nil, protocol.Errorf(protocol.CodeInternal, "could not read the log, check the sudo rules on this server")
	}
	out, cut := lastLines(w.buf, min(n, maxLogLines), w.dropped)
	t := cleanText(out)
	t.Truncated = cut
	return t, nil
}

// tail keeps the end of a stream.
type tail struct {
	limit   int
	buf     []byte
	dropped bool
}

func (w *tail) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	if over := len(w.buf) - w.limit; over > 0 {
		w.dropped = true
		w.buf = append(w.buf[:0], w.buf[over:]...)
	}
	return len(p), nil
}
