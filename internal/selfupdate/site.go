// SPDX-License-Identifier: AGPL-3.0-only

package selfupdate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"cooperpear/internal/siteguard"
)

// A guard from our own site gets its updates there, not from GitHub. The build
// for the hosted version sets both. docs/RELEASES.md says more.
var (
	siteURL  string // Such as https://cooperpear.com/guard.
	siteKeys string // The public keys that may sign its list.
)

// quiet is how old a list may be before we say that something may be wrong.
// Whoever controls the site can't forge an update, but could hold one back.
const quiet = 180 * 24 * time.Hour

const maxProgram = 64 << 20

// site gets the guard from our own site. Nothing from there counts before the
// signature on the list and the checksum in it are right.
type site struct {
	url, keys string
	list      *siteguard.List
}

func (s *site) latest(u *updater, work string, out io.Writer) (string, error) {
	keys, err := siteguard.Keys(s.keys)
	if err != nil {
		return "", err
	}
	data, err := s.get(u, work, siteguard.Name, siteguard.MaxSize)
	if err != nil {
		return "", err
	}
	if s.list, err = siteguard.Open(data, keys); err != nil {
		return "", fmt.Errorf("%w, so nothing was changed", err)
	}
	if u.now.Sub(s.list.Day) > quiet {
		fmt.Fprintf(out, "The newest list is from %s. If you have heard of a newer version since, tell us, because something may be holding it back.\n", s.list.Day.Format(time.DateOnly))
	}
	return s.list.Version.String(), nil
}

func (s *site) fetch(u *updater, work string, out io.Writer) error {
	want := s.list.Sum(runtime.GOARCH)
	if want == "" {
		return fmt.Errorf("there is no build for %s", runtime.GOARCH)
	}
	fmt.Fprintf(out, "Downloading the guard, %s\n", s.list.Version)
	data, err := s.get(u, work, s.list.Version.String()+"/cooperpear-guard-linux-"+runtime.GOARCH, maxProgram)
	if err != nil {
		return err
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != want {
		return errors.New("the guard has the wrong checksum. Nothing was changed")
	}
	fmt.Fprintln(out, "Signature and checksum are right.")
	return os.WriteFile(filepath.Join(work, "cooperpear-guard"), data, 0o700)
}

// get uses curl, as the installer does, so the guard has no web client in it.
func (s *site) get(u *updater, work, name string, limit int64) ([]byte, error) {
	cmd := u.command(work, "curl", "-fsS", "--max-time", "300", "--max-filesize", fmt.Sprint(limit), s.url+"/"+name)
	var said bytes.Buffer
	cmd.Stderr = &said
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("could not run curl, so nothing was changed: %w", err)
	}
	// An older curl doesn't stop at the limit if the site hides the size.
	data, err := io.ReadAll(io.LimitReader(out, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errors.New("the download is too large")
	}
	if err != nil {
		_ = cmd.Process.Kill()
	}
	if ended := cmd.Wait(); err == nil && ended != nil {
		err = errors.New(string(bytes.TrimSpace(said.Bytes())))
	}
	if err != nil {
		return nil, fmt.Errorf("could not download from %s, so nothing was changed: %w", s.url, err)
	}
	return data, nil
}
