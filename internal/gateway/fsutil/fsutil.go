// SPDX-License-Identifier: AGPL-3.0-only

// Package fsutil reads secret files, and writes files so that a reader never
// sees half of one.
package fsutil

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// WriteFile replaces path in one step. An existing file keeps its owner, group
// and mode. A new one gets mode.
func WriteFile(path string, data []byte, mode fs.FileMode) (err error) {
	old, statErr := os.Lstat(path)
	if statErr != nil && !errors.Is(statErr, fs.ErrNotExist) {
		return statErr
	}
	if old != nil {
		if !old.Mode().IsRegular() {
			return errors.New(path + " is not a regular file")
		}
		mode = old.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if old != nil {
		var made fs.FileInfo
		if made, err = tmp.Stat(); err != nil {
			return err
		}
		was, is := old.Sys().(*syscall.Stat_t), made.Sys().(*syscall.Stat_t)
		// Only when they differ. A locked-down service is refused every chown,
		// even one that changes nothing.
		if was.Uid != is.Uid || was.Gid != is.Gid {
			if err = tmp.Chown(int(was.Uid), int(was.Gid)); err != nil {
				return err
			}
		}
	}
	if err = tmp.Chmod(mode); err != nil {
		return err
	}
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ReadSecret reads a small file that other users must not be able to read. Its
// errors name it as what, and never include what it holds.
func ReadSecret(path, what string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("the %s is not a regular file", what)
	}
	// Group read is allowed so root can own the file and the service can only
	// read it.
	if info.Mode().Perm()&0o037 != 0 {
		return nil, fmt.Errorf("the %s can be read or changed by other users, set its mode to 0400 or 0440", what)
	}
	return io.ReadAll(io.LimitReader(f, 64<<10))
}
