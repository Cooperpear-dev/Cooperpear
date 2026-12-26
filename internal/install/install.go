// SPDX-License-Identifier: AGPL-3.0-only

// Package install shows a list of changes, asks, then makes them. Nothing is
// changed before the person says yes.
package install

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Change is one thing to do.
type Change struct {
	Text   string
	Detail string // Shown indented below, for example a file's contents.
	Do     func() error
}

// Plan is a list of changes, in order.
type Plan struct {
	Changes []Change
	// Short leaves the details out until the person asks for them.
	Short bool
}

// Add puts a change at the end.
func (p *Plan) Add(text string, do func() error) {
	p.Changes = append(p.Changes, Change{Text: text, Do: do})
}

// ErrDeclined means the person did not say yes.
var ErrDeclined = errors.New("nothing was changed")

// Run shows the plan, asks for a yes unless told not to, and carries it out.
func (p *Plan) Run(in io.Reader, out io.Writer, yes bool) error {
	if len(p.Changes) == 0 {
		fmt.Fprintln(out, "Nothing to change.")
		return nil
	}
	// With no question there is no chance to ask for the details.
	short := p.Short && !yes
	p.show(out, !short)
	if !yes {
		answers := bufio.NewReader(in)
		ask := func(question string) string {
			fmt.Fprint(out, question)
			answer, _ := answers.ReadString('\n')
			return strings.TrimSpace(strings.ToLower(answer))
		}
		const question = "\nType yes to go ahead: "
		answer := ""
		if short {
			answer = ask("\nType show to see what goes in each file." + question)
		} else {
			answer = ask(question)
		}
		if short && answer == "show" {
			p.show(out, true)
			answer = ask(question)
		}
		if answer != "yes" {
			return ErrDeclined
		}
	}
	for i, c := range p.Changes {
		if err := c.Do(); err != nil {
			return fmt.Errorf("step %d of %d failed (%s): %w. The steps before it were made. Fix the cause and run this again, or undo them by running uninstall from the same file", i+1, len(p.Changes), c.Text, err)
		}
	}
	return nil
}

func (p *Plan) show(out io.Writer, details bool) {
	fmt.Fprintln(out, "This will:")
	for i, c := range p.Changes {
		fmt.Fprintf(out, "%3d. %s\n", i+1, c.Text)
		if !details {
			continue
		}
		for line := range strings.Lines(c.Detail) {
			fmt.Fprintf(out, "       | %s\n", strings.TrimSuffix(line, "\n"))
		}
	}
}

// RootOnly makes sure only root can put a program in dir. Sudo and systemd run
// what is there as root.
func RootOnly(dir string) error {
	for cur := dir; ; cur = filepath.Dir(cur) {
		fi, err := os.Stat(cur)
		if err != nil {
			return err
		}
		if fi.Sys().(*syscall.Stat_t).Uid != 0 {
			return fmt.Errorf("%s does not belong to root, so nothing was changed. To fix it: sudo chown root %s", cur, cur)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("users other than root can write to %s, so nothing was changed. To fix it: sudo chmod go-w %s", cur, cur)
		}
		if cur == "/" {
			return nil
		}
	}
}

// Command runs a system program and puts what it printed in the error.
func Command(name string, args ...string) error {
	_, err := Output(name, args...)
	return err
}

// Output is Command, but returns what the program printed.
func Output(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "DEBIAN_FRONTEND=noninteractive"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

// File is a file the installer owns.
type File struct {
	Path  string
	Data  []byte
	Mode  os.FileMode
	Group string // The owner is always root. The group is root if empty.
	// Hide leaves the contents out of the plan, for programs.
	Hide bool
}

// Put adds a change that writes f, unless the file is already right.
func (p *Plan) Put(f File) {
	verb := "Create"
	switch old, err := os.ReadFile(f.Path); {
	case err == nil && bytes.Equal(old, f.Data) && f.ownedRight():
		return
	case !errors.Is(err, fs.ErrNotExist):
		verb = "Replace"
	}
	c := Change{Text: fmt.Sprintf("%s %s (root:%s, mode %04o)", verb, f.Path, f.group(), f.Mode), Do: f.write}
	if !f.Hide {
		c.Detail = string(f.Data)
	}
	p.Changes = append(p.Changes, c)
}

func (f File) group() string {
	if f.Group == "" {
		return "root"
	}
	return f.Group
}

func (f File) gid() (int, error) {
	if f.Group == "" {
		return 0, nil
	}
	return GroupID(f.Group)
}

func (f File) ownedRight() bool {
	fi, err := os.Lstat(f.Path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != f.Mode {
		return false
	}
	gid, err := f.gid()
	st := fi.Sys().(*syscall.Stat_t)
	return err == nil && st.Uid == 0 && int(st.Gid) == gid
}

// write swaps the file in whole, so nothing ever reads half of it.
func (f File) write() error {
	gid, err := f.gid()
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.Path), ".cooperpear-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // Fails harmlessly once renamed.
	defer tmp.Close()
	if _, err := tmp.Write(f.Data); err != nil {
		return err
	}
	if err := errors.Join(tmp.Chown(0, gid), tmp.Chmod(f.Mode), tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.Path)
}

// Dir adds a change that makes a folder, unless it is already right.
func (p *Plan) Dir(path, owner, group string, mode os.FileMode) {
	fi, err := os.Lstat(path)
	if err == nil && fi.IsDir() && fi.Mode().Perm() == mode {
		uid, uerr := UserID(owner)
		gid, gerr := GroupID(group)
		st := fi.Sys().(*syscall.Stat_t)
		if uerr == nil && gerr == nil && int(st.Uid) == uid && int(st.Gid) == gid {
			return
		}
	}
	verb := "Create"
	if err == nil {
		verb = "Set the owner and mode of"
	}
	p.Add(fmt.Sprintf("%s the folder %s (%s:%s, mode %04o)", verb, path, owner, group, mode), func() error {
		uid, uerr := UserID(owner)
		gid, gerr := GroupID(group)
		if err := errors.Join(uerr, gerr); err != nil {
			return err
		}
		if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if fi, err := os.Lstat(path); err != nil || !fi.IsDir() {
			return fmt.Errorf("%s is not a folder", path)
		}
		return errors.Join(os.Lchown(path, uid, gid), os.Chmod(path, mode))
	})
}

// Remove adds a change that deletes path and all in it, if it is there.
func (p *Plan) Remove(path string) {
	fi, err := os.Lstat(path)
	if err != nil {
		return
	}
	text := "Delete " + path
	if fi.IsDir() {
		text = "Delete the folder " + path + " and everything in it"
	}
	p.Add(text, func() error { return os.RemoveAll(path) })
}

// User adds a change that creates a system user, if it is missing.
func (p *Plan) User(name, home, shell string) {
	if _, err := user.Lookup(name); err == nil {
		return
	}
	p.Add(fmt.Sprintf("Create the system user %s, with no password and no extra groups (shell %s)", name, shell), func() error {
		if err := Command("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", home, "--shell", shell, name); err != nil {
			return err
		}
		// "*" means no password works. A locked "!" can also block key sign-in.
		return Command("usermod", "--password", "*", name)
	})
}

// DenyLine makes sure a list such as /etc/cron.deny holds each name.
func (p *Plan) DenyLine(path string, names ...string) {
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return
	}
	have := strings.Fields(string(data))
	var missing []string
	for _, n := range names {
		if !slices.Contains(have, n) {
			missing = append(missing, n)
		}
	}
	if len(missing) == 0 {
		return
	}
	p.Add(fmt.Sprintf("Add %s to %s", strings.Join(missing, " and "), path), func() error {
		if len(data) > 0 && data[len(data)-1] != '\n' {
			data = append(data, '\n')
		}
		return rewrite(path, append(data, strings.Join(missing, "\n")+"\n"...))
	})
}

// DropLine undoes DenyLine. An empty list is deleted.
func (p *Plan) DropLine(path string, names ...string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var keep []byte
	found := false
	for line := range strings.Lines(string(data)) {
		if slices.Contains(names, strings.TrimSpace(line)) {
			found = true
			continue
		}
		keep = append(keep, line...)
	}
	if !found {
		return
	}
	p.Add("Take "+strings.Join(names, " and ")+" out of "+path, func() error {
		if len(keep) == 0 {
			return os.Remove(path)
		}
		return rewrite(path, keep)
	})
}

// rewrite changes a file's contents and keeps its owner and mode.
func rewrite(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

// DeleteUser stops what a user is running, then deletes the user. A killed
// process can take a moment to go, so it tries for a while.
func DeleteUser(name string) error {
	var err error
	for range 20 {
		_ = Command("pkill", "-KILL", "-U", name) // It fails when there is nothing to stop.
		if err = Command("userdel", name); err == nil {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return err
}

// GiveToRoot makes root own a folder and all in it. It never follows a link.
func GiveToRoot(dir string) error {
	return filepath.WalkDir(dir, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(path, 0, 0)
	})
}

// UserID looks up a user's number.
func UserID(name string) (int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(u.Uid)
}

// GroupID looks up a group's number.
func GroupID(name string) (int, error) {
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(g.Gid)
}
