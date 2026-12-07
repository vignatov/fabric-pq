//go:build linux

// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

func validateCredentialOwner(member *Member) error {
	account, err := user.Lookup(member.Unit.User)
	if err != nil {
		return err
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil {
		return err
	}
	info, err := os.Lstat(member.ServiceCredentials)
	if err != nil {
		return fmt.Errorf("inspect signed service credential directory: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot inspect service credential ownership")
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || uint64(stat.Uid) != uid ||
		info.Mode().Perm() != 0o700 {
		return fmt.Errorf("service credential directory must be owned by %s mode 0700", member.Unit.User)
	}
	return nil
}
