// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"cooperpear/internal/protocol"
)

// entry is one line of the audit log on the target.
type entry struct {
	// Time and UID are set by the writer, which runs as root. The guard's own
	// values for them are ignored.
	Time string `json:"time"`
	UID  uint32 `json:"uid"`

	Event  string `json:"event"` // start, end, refused, lock or unlock
	ID     string `json:"id,omitempty"`
	Actor  string `json:"actor,omitempty"`
	Client string `json:"client,omitempty"`
	Op     string `json:"op,omitempty"`
	What   string `json:"what,omitempty"`
	Argv   string `json:"argv,omitempty"`
	Job    string `json:"job,omitempty"`

	Result     string `json:"result,omitempty"`
	ExitCode   *int   `json:"exit_code,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
}

const (
	maxAuditEntry = 128 << 10
	// maxAuditLog stops requests rather than deleting old entries.
	maxAuditLog = 1 << 30
)

// audit sends one entry to the writer and waits until it is on disk.
func (p Paths) audit(e entry) error {
	conn, err := net.DialTimeout("unix", p.AuditSocket, 3*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := conn.Write(data); err != nil {
		return err
	}
	if err := conn.(*net.UnixConn).CloseWrite(); err != nil {
		return err
	}
	answer, err := io.ReadAll(io.LimitReader(conn, 64))
	if err != nil {
		return err
	}
	if string(answer) != "ok\n" {
		return errors.New("the audit writer refused the entry")
	}
	return nil
}

// AuditAppend is the writer. Systemd starts one as root for each connection,
// with the connection as stdin. It can add entries and do nothing else.
func AuditAppend(p Paths, conn *os.File, allowed []uint32) error {
	cred, err := syscall.GetsockoptUcred(int(conn.Fd()), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	if err != nil {
		return fmt.Errorf("stdin is not the audit socket: %w", err)
	}
	if !slices.Contains(allowed, cred.Uid) {
		return fmt.Errorf("uid %d may not write audit entries", cred.Uid)
	}
	// A sender that never finishes must not hold the writer open.
	timer := time.AfterFunc(5*time.Second, func() { os.Exit(1) })
	defer timer.Stop()

	data, err := io.ReadAll(io.LimitReader(conn, maxAuditEntry+1))
	if err != nil {
		return err
	}
	if len(data) > maxAuditEntry {
		return errors.New("audit entry is too large")
	}
	var e entry
	if err := protocol.StrictUnmarshal(data, &e); err != nil {
		return err
	}
	e.Time, e.UID = stamp(time.Now()), cred.Uid
	line, err := json.Marshal(e) // JSON escapes newlines, so one entry is one line.
	if err != nil {
		return err
	}

	f, err := os.OpenFile(p.AuditLog, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.Size()+int64(len(line)) > maxAuditLog {
		return errors.New("the audit log is full, move it aside to carry on")
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	_, err = io.WriteString(conn, "ok\n")
	return err
}

// clientIP is the address sshd reports for this connection.
func clientIP() string {
	ip, _, _ := strings.Cut(os.Getenv("SSH_CONNECTION"), " ")
	if net.ParseIP(ip) == nil {
		return ""
	}
	return ip
}
