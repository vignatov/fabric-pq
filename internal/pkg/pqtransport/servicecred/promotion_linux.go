//go:build linux

// SPDX-License-Identifier: Apache-2.0

package servicecred

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// PromoteStaged atomically selects the already-provisioned staged snapshot.
// Replaying the operation is safe only for the same expected snapshot.
func PromoteStaged(path, expected string) error {
	root, err := Open(path)
	if err != nil {
		return err
	}
	defer root.Close()
	active, err := root.Selection("active")
	if err != nil {
		return err
	}
	staged, err := root.Selection("staged")
	if errors.Is(err, os.ErrNotExist) {
		if active == expected {
			return syncOpenDirectory(root.file)
		}
		return errors.New("approved credential handoff has no matching staged selector")
	}
	if err != nil {
		return err
	}
	if staged != expected {
		return fmt.Errorf("staged service credential snapshot %q conflicts with approval %q", staged, expected)
	}
	snapshot, err := root.Snapshot(expected)
	if err != nil {
		return err
	}
	if err := snapshot.Close(); err != nil {
		return err
	}
	if active != expected {
		temp, err := randomSelectorName()
		if err != nil {
			return err
		}
		if err := replacePrivateSelector(root.file, temp, expected); err != nil {
			return err
		}
	}
	if err := unix.Unlinkat(int(root.file.Fd()), "staged", 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove staged service credential selector: %w", err)
	}
	return syncOpenDirectory(root.file)
}

func randomSelectorName() (string, error) {
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return ".active-" + hex.EncodeToString(nonce[:]), nil
}

func replacePrivateSelector(dir *os.File, temp, snapshot string) error {
	fd, err := unix.Openat(int(dir.Fd()), temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("create service credential selector: %w", err)
	}
	file := os.NewFile(uintptr(fd), temp)
	remove := true
	defer func() {
		_ = file.Close()
		if remove {
			_ = unix.Unlinkat(int(dir.Fd()), temp, 0)
		}
	}()
	data := []byte(snapshot + "\n")
	for len(data) != 0 {
		n, err := file.Write(data)
		if err != nil {
			return fmt.Errorf("write service credential selector: %w", err)
		}
		data = data[n:]
	}
	if os.Geteuid() == 0 {
		info, err := dir.Stat()
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("cannot inspect service credential directory ownership")
		}
		if err := unix.Fchown(fd, int(stat.Uid), int(stat.Gid)); err != nil {
			return fmt.Errorf("set service credential selector ownership: %w", err)
		}
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync service credential selector: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close service credential selector: %w", err)
	}
	if err := unix.Renameat(int(dir.Fd()), temp, int(dir.Fd()), "active"); err != nil {
		return fmt.Errorf("replace active service credential selector: %w", err)
	}
	remove = false
	return syncOpenDirectory(dir)
}

func syncOpenDirectory(dir *os.File) error {
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync service credential directory: %w", err)
	}
	return nil
}
