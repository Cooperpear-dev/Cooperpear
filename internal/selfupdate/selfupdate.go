// SPDX-License-Identifier: AGPL-3.0-only

// Package selfupdate fetches the latest release, checks its signature and
// upgrades to it. Only root on this machine can start it.
package selfupdate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"cooperpear"
	"cooperpear/internal/version"
)

const (
	// StateDir is where an update is downloaded and checked. Only root can use it.
	StateDir = "/var/lib/cooperpear-update"
	seenFile = "seen.json"
	// Wait is how long automatic updates leave a new release alone, so that a
	// bad one can be found and withdrawn first.
	Wait = 3 * 24 * time.Hour
)

// Options say what to update.
type Options struct {
	// Part is "guard" or "gateway".
	Part string
	// Current is the version that is running.
	Current string
	Yes     bool
	// Unattended is for the timer. It waits before it takes a new release, never
	// asks, and puts the old program back if the new one can't be installed.
	Unattended bool
}

// updater has the parts that tests replace.
type updater struct {
	Options
	dir    string
	script string
	env    []string
	now    time.Time
	// site is set in a guard that came from our own site.
	site *site
}

// Run updates this machine, or says that there is nothing to do.
func Run(o Options, in io.Reader, out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("run this as root, with sudo")
	}
	u := &updater{Options: o, dir: StateDir, script: cooperpear.InstallScript, now: time.Now(),
		env: []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}}
	if siteURL != "" {
		u.site = &site{url: siteURL, keys: siteKeys}
	}
	// A server that only reaches the internet through a proxy needs these.
	for _, name := range []string{"https_proxy", "HTTPS_PROXY", "no_proxy", "NO_PROXY"} {
		if v := os.Getenv(name); v != "" {
			u.env = append(u.env, name+"="+v)
		}
	}
	return u.run(in, out)
}

func (u *updater) run(in io.Reader, out io.Writer) error {
	if err := os.Mkdir(u.dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if fi, err := os.Lstat(u.dir); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("%s is not a folder that only root can use", u.dir)
	}
	work, err := os.MkdirTemp(u.dir, "new-")
	if err != nil {
		return err
	}
	defer func() {
		_ = os.RemoveAll(work)
		_ = os.Remove(u.dir) // Only works if it is empty.
	}()

	found, err := u.latest(work, out)
	if err != nil {
		return err
	}
	latest, ok := version.Parse(strings.TrimSpace(found))
	if !ok {
		return errors.New("the latest release has no valid version number")
	}
	// Never go back. An old release can have holes that a newer one fixed.
	if current, ok := version.Parse(u.Current); ok && !current.Before(latest) {
		fmt.Fprintf(out, "This is %s, and the latest release is %s. There is nothing to do.\n", current, latest)
		return nil
	}
	if u.Unattended {
		ready, err := u.waited(latest)
		if err != nil {
			return err
		}
		if !ready {
			fmt.Fprintf(out, "%s is new. It will be installed once it has been out for a few days.\n", latest)
			return nil
		}
	}
	if err := u.fetch(work, out, latest.String()); err != nil {
		return err
	}
	fresh := filepath.Join(work, "cooperpear-"+u.Part)
	// The signature covers the name of the release. Make sure the program agrees.
	said, err := u.command(work, fresh, "version").Output()
	if words := strings.Fields(string(said)); err != nil || len(words) < 2 || strings.TrimSuffix(words[1], ",") != latest.String() {
		return fmt.Errorf("the download does not say it is %s, so nothing was changed", latest)
	}
	// The new version must accept the settings that are here.
	if said, err := u.command(work, fresh, "check").CombinedOutput(); err != nil {
		return fmt.Errorf("%s does not accept the settings here, so nothing was changed: %s", latest, bytes.TrimSpace(said))
	}
	return u.install(work, fresh, in, out)
}

func (u *updater) latest(work string, out io.Writer) (string, error) {
	if u.site != nil {
		return u.site.latest(u, work, out)
	}
	return u.sh(work, io.Discard, "latest")
}

func (u *updater) fetch(work string, out io.Writer, latest string) error {
	if u.site != nil {
		return u.site.fetch(u, work, out)
	}
	_, err := u.sh(work, out, u.Part, latest)
	return err
}

func (u *updater) install(work, fresh string, in io.Reader, out io.Writer) error {
	args := []string{"install"}
	if u.Yes || u.Unattended {
		args = append(args, "-yes")
	}
	var old string
	if u.Unattended {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(exe)
		if err != nil {
			return err
		}
		old = filepath.Join(work, "old")
		if err := os.WriteFile(old, data, 0o700); err != nil {
			return err
		}
	}
	run := func(program string) error {
		cmd := u.command(work, program, args...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, os.Stderr
		return cmd.Run()
	}
	err := run(fresh)
	if err == nil {
		return nil
	}
	if old == "" {
		return errors.New("the update was not finished. The lines above say why")
	}
	if back := run(old); back != nil {
		return fmt.Errorf("the update failed (%w), and so did putting the old version back (%w). Run install from a release by hand", err, back)
	}
	return fmt.Errorf("the update failed, so the old version was put back: %w", err)
}

func (u *updater) command(dir, name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = append(append([]string{}, u.env...), "HOME="+dir, "TMPDIR="+dir)
	return cmd
}

// sh runs the download script that came with this program.
func (u *updater) sh(dir string, progress io.Writer, args ...string) (string, error) {
	cmd := u.command(dir, "/bin/sh", append([]string{"-s", "--"}, args...)...)
	cmd.Stdin = strings.NewReader(u.script)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = io.MultiWriter(&stdout, progress), &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("nothing was changed: %s", bytes.TrimSpace(stderr.Bytes()))
	}
	return stdout.String(), nil
}

// waited reports whether this server first saw the release long enough ago.
func (u *updater) waited(v version.Version) (bool, error) {
	path := filepath.Join(u.dir, seenFile)
	var seen struct {
		Version string    `json:"version"`
		Since   time.Time `json:"since"`
	}
	if data, err := os.ReadFile(path); err == nil && json.Unmarshal(data, &seen) == nil && seen.Version == v.String() && !seen.Since.After(u.now) {
		return u.now.Sub(seen.Since) >= Wait, nil
	}
	seen.Version, seen.Since = v.String(), u.now
	data, err := json.Marshal(seen)
	if err != nil {
		return false, err
	}
	return false, os.WriteFile(path, data, 0o600)
}
