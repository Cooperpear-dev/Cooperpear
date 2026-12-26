// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
)

// Lock blocks every request, then stops whatever the two users have running.
// It must run as root.
func Lock(p Paths) (warnings []string, err error) {
	// The file comes first, so nothing new can start after the kill.
	f, err := os.OpenFile(p.Lock, os.O_WRONLY|os.O_CREATE|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return nil, err
	}
	for _, name := range []string{p.LoginUser, p.RunUser, p.LoginUser} {
		if err := killUser(p, name); err != nil {
			warnings = append(warnings, fmt.Sprintf("could not stop what %s is running: %v", name, err))
		}
	}
	if err := p.audit(entry{Event: "lock"}); err != nil {
		warnings = append(warnings, fmt.Sprintf("could not record this in the audit log: %v", err))
	}
	return warnings, nil
}

// Unlock allows requests again.
func Unlock(p Paths) (warnings []string, err error) {
	if err := os.Remove(p.Lock); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err := p.audit(entry{Event: "unlock"}); err != nil {
		warnings = append(warnings, fmt.Sprintf("could not record this in the audit log: %v", err))
	}
	return warnings, nil
}

func uidOf(name string) (uid, gid uint32, err error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, err
	}
	a, err1 := strconv.ParseUint(u.Uid, 10, 32)
	b, err2 := strconv.ParseUint(u.Gid, 10, 32)
	return uint32(a), uint32(b), errors.Join(err1, err2)
}

// killUser starts the guard as that user to kill all its processes. The kernel
// then decides what it may touch.
func killUser(p Paths, name string) error {
	uid, gid, err := uidOf(name)
	var unknown user.UnknownUserError
	if errors.As(err, &unknown) {
		return nil // The run user exists only once shell mode is installed.
	}
	if err != nil {
		return err
	}
	if uid == 0 {
		return errors.New("refusing to stop root's processes")
	}
	cmd := exec.Command(p.Self, "stop-own-processes")
	cmd.Env = cleanEnv("/", name)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid}}
	return cmd.Run()
}

// StopOwnProcesses is the other half of killUser.
func StopOwnProcesses() { killEverythingOwned() }

// AuditWriters lists who may add audit entries.
func AuditWriters(p Paths) ([]uint32, error) {
	uid, _, err := uidOf(p.LoginUser)
	if err != nil {
		return nil, err
	}
	return []uint32{0, uid}, nil
}

// Check looks for problems the policy parser cannot see.
func Check(p Paths) (*Policy, []string, error) {
	pol, err := LoadPolicy(p)
	if err != nil {
		return nil, nil, err
	}
	var warn []string
	for _, a := range pol.Actions {
		if err := p.checkProgram(a.Argv[0]); err != nil {
			return nil, nil, fmt.Errorf("actions: %s: %w", a.Name, err)
		}
	}
	for _, path := range pol.ReadPaths {
		if err := readable(path); err != nil {
			warn = append(warn, fmt.Sprintf("read_paths: %v", err))
		}
	}
	if pol.Mode == ModeShell {
		warn = append(warn, "shell mode is on. Only the permissions of the "+p.RunUser+" user limit what can be run")
	}
	return pol, warn, nil
}

// CheckProgram makes sure only root can change the program an action runs.
func CheckProgram(p Paths, path string) error { return p.checkProgram(path) }

// Sudoers writes the exact sudo rules the policy needs, and no others. Each
// rule names one action or log. The guard looks up what it means in the policy.
func Sudoers(p Paths, pol *Policy) string {
	var b strings.Builder
	b.WriteString("# Written by cooperpear-guard sudoers. Do not edit. Change the policy and run it again.\n")
	add := func(as string, args string) {
		fmt.Fprintf(&b, "%s ALL=(%s) NOPASSWD: %s %s\n", p.LoginUser, as, p.Self, args)
	}
	for _, l := range pol.Logs {
		add("root", "read-log "+l.Name)
	}
	if pol.Mode != ModeReadOnly {
		for _, a := range pol.Actions {
			if a.Sudo {
				add("root", "run-action "+a.Name)
			}
		}
	}
	if pol.Mode == ModeShell {
		add(p.RunUser, "shell-exec")
	}
	return b.String()
}
