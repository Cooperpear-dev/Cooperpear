// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"cooperpear/internal/clean"
	"cooperpear/internal/protocol"
)

// These are blocked whatever the policy says. The list catches common
// mistakes. It cannot know every file that holds a secret.
var (
	deniedTrees = []string{
		"/proc", "/sys", "/dev", "/run", "/var/run", "/root/.ssh",
		"/etc/cooperpear", "/var/lib/cooperpear", "/var/log/cooperpear",
		"/etc/sudoers", "/etc/ssl/private",
	}
	deniedNames = map[string]bool{
		".ssh": true, ".gnupg": true, ".aws": true,
		".azure": true, ".kube": true, ".docker": true, ".gcloud": true, ".git": true,
		".netrc": true, ".pgpass": true, ".my.cnf": true, ".git-credentials": true,
		".npmrc": true, ".pypirc": true, ".vault-token": true, ".htpasswd": true,
		".bash_history": true, ".zsh_history": true, ".mysql_history": true,
		".psql_history": true, ".python_history": true, ".rediscli_history": true,
		"sudoers": true, "sudoers.d": true, "authorized_keys": true,
		"credentials": true, "credentials.json": true, "secrets": true,
		"wp-config.php": true, "tunnel.json": true,
	}
	deniedPrefixes = []string{".env", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "ssh_host_", "shadow", "gshadow", "secrets."}
	deniedSuffixes = []string{".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".ppk", ".env", ".tfstate", ".tfstate.backup"}
	backupEndings  = map[string]bool{"bak": true, "backup": true, "old": true, "orig": true, "save": true, "swp": true, "swo": true, "tmp": true, "copy": true}
)

// deniedPath says why a clean absolute path is always blocked, or returns "".
func deniedPath(path string) string {
	for _, t := range deniedTrees {
		if within(path, t) {
			return "system or CooperPear files"
		}
	}
	for part := range strings.SplitSeq(strings.ToLower(path), "/") {
		if deniedName(part) {
			return "often holds secrets"
		}
		// A copy holds the same secrets. Names can stack, such as x.key.old.1.
		for name, more := original(part); more; name, more = original(name) {
			// Vim hides its copies behind a dot.
			if deniedName(name) || deniedName(strings.TrimPrefix(name, ".")) {
				return "is a copy of a file that often holds secrets"
			}
		}
	}
	return ""
}

func deniedName(name string) bool {
	return deniedNames[name] ||
		slices.ContainsFunc(deniedPrefixes, func(s string) bool { return strings.HasPrefix(name, s) }) ||
		slices.ContainsFunc(deniedSuffixes, func(s string) bool { return strings.HasSuffix(name, s) })
}

// original takes one backup ending off a name, such as .bak, ~ or .1.
func original(name string) (string, bool) {
	if s := strings.TrimRight(name, "~"); s != name {
		return s, true
	}
	i := strings.LastIndexByte(name, '.')
	if i < 0 {
		return name, false
	}
	end := name[i+1:]
	if backupEndings[end] || (end != "" && strings.Trim(end, "0123456789") == "") {
		return name[:i], true
	}
	return name, false
}

// within reports whether path is dir or something inside it.
func within(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, strings.TrimSuffix(dir, "/")+"/")
}

// allowRead checks a path as text. openBeneath then makes sure the kernel
// opens that exact path, with no links along the way.
func (p *Policy) allowRead(path string) *protocol.Error {
	if err := cleanAbs(path); err != nil {
		return protocol.Errorf(protocol.CodeBadRequest, "path must be absolute, with no . or .. parts")
	}
	if reason := deniedPath(path); reason != "" {
		return protocol.Errorf(protocol.CodeDenied, "this path is always blocked: %s", reason)
	}
	for _, dir := range p.ReadPaths {
		if within(path, dir) {
			return nil
		}
	}
	return protocol.Errorf(protocol.CodeDenied, "the policy on this server does not allow this path")
}

const (
	sysOpenat2          = 437 // The same number on every architecture Go supports.
	resolveNoMagicLinks = 0x02
	resolveNoSymlinks   = 0x04
)

type openHow struct{ flags, mode, resolve uint64 }

// openNoLinks opens path for reading. The kernel refuses it if any part of the
// path is a symbolic link, so a link swapped in mid-request has no effect.
func openNoLinks(path string) (*os.File, error) {
	name, err := syscall.BytePtrFromString(path)
	if err != nil {
		return nil, err
	}
	how := openHow{
		flags:   syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NONBLOCK | syscall.O_NOCTTY,
		resolve: resolveNoSymlinks | resolveNoMagicLinks,
	}
	atCWD := -100
	for try := 0; ; try++ {
		fd, _, errno := syscall.Syscall6(sysOpenat2, uintptr(atCWD),
			uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&how)), unsafe.Sizeof(how), 0, 0)
		switch errno {
		case 0:
			return os.NewFile(fd, path), nil
		case syscall.EINTR:
			continue
		case syscall.EAGAIN:
			// Another program holds a lease on the file. Do not wait for ever.
			if try >= 20 {
				return nil, errno
			}
			time.Sleep(10 * time.Millisecond)
		default:
			return nil, errno
		}
	}
}

// readFile returns part of a file the policy allows.
func (g *Guard) readFile(r *protocol.Request) (*protocol.Text, *protocol.Error) {
	if err := g.Policy.allowRead(r.Path); err != nil {
		return nil, err
	}
	f, err := openNoLinks(r.Path)
	switch {
	case err == nil:
	case errors.Is(err, syscall.ENOENT), errors.Is(err, syscall.ENOTDIR):
		return nil, protocol.Errorf(protocol.CodeNotFound, "no such file")
	case errors.Is(err, syscall.ELOOP):
		return nil, protocol.Errorf(protocol.CodeDenied, "part of this path is a symbolic link, give the real path")
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return nil, protocol.Errorf(protocol.CodeDenied, "the %s user has no permission to read this file", g.Paths.LoginUser)
	case errors.Is(err, syscall.EAGAIN):
		return nil, protocol.Errorf(protocol.CodeBusy, "another program is holding this file, try again")
	default:
		return nil, protocol.Errorf(protocol.CodeInternal, "could not open the file")
	}
	defer f.Close()

	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		return nil, protocol.Errorf(protocol.CodeInternal, "could not check the file")
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, protocol.Errorf(protocol.CodeDenied, "only regular files can be read")
	}
	if st.Nlink > 1 {
		// A second name could point at a file outside the allowed folders.
		return nil, protocol.Errorf(protocol.CodeDenied, "this file has more than one hard link")
	}
	// A link made for the open and removed before the count would slip through.
	// So the name we opened must still be in place. A removal under way lowers
	// the count just before the name goes. Looking up a new name in the same
	// folder makes the kernel finish that removal first.
	_, _ = os.Lstat(filepath.Join(filepath.Dir(r.Path), ".cooperpear-"+rand.Text()))
	if now, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd()))); err != nil || now != r.Path {
		return nil, protocol.Errorf(protocol.CodeBusy, "this file was moved or replaced while it was being opened, try again")
	}
	if r.Lines > 0 {
		return g.tailFile(f, st.Size, r.Lines)
	}
	return g.window(f, r.Offset, r.Limit, true)
}

// window reads from offset and stops at the end of a line, so a secret is not
// split across two replies. final means nothing more will be added.
func (g *Guard) window(f io.ReaderAt, offset int64, limit int, final bool) (*protocol.Text, *protocol.Error) {
	limit = g.outputLimit(limit)
	buf := make([]byte, limit+1)
	n, err := f.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, protocol.Errorf(protocol.CodeInternal, "could not read")
	}
	buf = buf[:n]
	more := n > limit
	if more {
		buf = buf[:limit]
	}
	if more || !final {
		if i := bytes.LastIndexByte(buf, '\n'); i >= 0 {
			buf = buf[:i+1]
		} else if !more {
			buf = nil // An unfinished line. Wait for the rest.
		}
	}
	if bytes.IndexByte(buf, 0) >= 0 {
		return nil, protocol.Errorf(protocol.CodeDenied, "this looks like a binary file")
	}
	t := cleanText(buf)
	if more || !final {
		t.NextOffset = offset + int64(len(buf))
	}
	return t, nil
}

func (g *Guard) tailFile(f io.ReaderAt, size int64, lines int) (*protocol.Text, *protocol.Error) {
	start := max(0, size-int64(g.Policy.Limits.OutputBytes))
	buf := make([]byte, size-start)
	n, err := f.ReadAt(buf, start)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, protocol.Errorf(protocol.CodeInternal, "could not read")
	}
	buf = buf[:n]
	if bytes.IndexByte(buf, 0) >= 0 {
		return nil, protocol.Errorf(protocol.CodeDenied, "this looks like a binary file")
	}
	out, cut := lastLines(buf, lines, start > 0)
	t := cleanText(out)
	t.Truncated = cut
	return t, nil
}

// lastLines keeps the last n lines. partial means buf may start mid-line.
func lastLines(buf []byte, n int, partial bool) (out []byte, cut bool) {
	end := len(buf)
	if end > 0 && buf[end-1] == '\n' {
		end--
	}
	for i := end - 1; i >= 0; i-- {
		if buf[i] == '\n' {
			if n--; n == 0 {
				return buf[i+1:], true
			}
		}
	}
	if partial {
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			buf = buf[i+1:]
		}
	}
	return buf, partial
}

func (g *Guard) outputLimit(asked int) int {
	if asked <= 0 || asked > g.Policy.Limits.OutputBytes {
		return g.Policy.Limits.OutputBytes
	}
	return asked
}

func cleanText(b []byte) *protocol.Text {
	s, n := clean.Redact(clean.Sanitise(string(b)))
	return &protocol.Text{Content: s, Redacted: n}
}

// readable is used by the check command to warn about paths that do not exist.
func readable(path string) error {
	_, err := os.Stat(filepath.Clean(path))
	return err
}
