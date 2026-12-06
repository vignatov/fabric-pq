//go:build linux

// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

func ValidateProtectedInvocation(configPath string, config *Config) error {
	if os.Geteuid() != 0 {
		return errors.New("rollout supervisor must be invoked as root")
	}
	if err := validateRootPath(configPath, false); err != nil {
		return fmt.Errorf("rollout config: %w", err)
	}
	paths := []string{
		config.OSNAdmin.Path,
	}
	for i := range config.Members {
		member := &config.Members[i]
		paths = append(paths,
			member.Executable.Path, member.Unit.FragmentPath, member.Unit.Launcher,
			member.Unit.Enrollment.Authority, member.Unit.Enrollment.Manifest, member.Unit.Enrollment.History,
			member.CurrentClient.CA, member.CurrentClient.Certificate, member.CurrentClient.PrivateKey,
			member.Replacement.ReplacementClient.CA, member.Replacement.ReplacementClient.Certificate,
			member.Replacement.ReplacementClient.PrivateKey,
			member.Delivery.TLS.CA, member.Delivery.TLS.Certificate, member.Delivery.TLS.PrivateKey, member.Delivery.MSPDir,
		)
	}
	privateKeys := make(map[string]bool, len(config.Members)*2)
	for i := range config.Members {
		privateKeys[config.Members[i].CurrentClient.PrivateKey] = true
		privateKeys[config.Members[i].Replacement.ReplacementClient.PrivateKey] = true
		privateKeys[config.Members[i].Delivery.TLS.PrivateKey] = true
	}
	seen := make(map[string]bool, len(paths))
	for _, path := range paths {
		if seen[path] {
			continue
		}
		seen[path] = true
		if err := validateRootPath(path, privateKeys[path]); err != nil {
			return fmt.Errorf("protected rollout path %s: %w", path, err)
		}
	}
	for i := range config.Members {
		if err := validateDeliveryMSP(config.Members[i].Delivery.MSPDir); err != nil {
			return err
		}
	}
	return ValidateProtectedState(config.StateDir)
}

func ValidateProtectedState(path string) error {
	if err := validateRootPath(path, false); err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return errors.New("rollout state directory must be mode 0700")
	}
	return nil
}

func validateRootPath(path string, private bool) error {
	if err := cleanAbsolute("protected path", path); err != nil {
		return err
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	if resolved != path {
		return errors.New("symlink in protected rollout path")
	}
	for current := path; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("symlink in protected rollout path ancestry")
		}
		if private && current == path && (!info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Mode().Perm()&0o111 != 0) {
			return errors.New("private rollout key must be a root-only regular file")
		}
		if err := rejectExtendedACL(current); err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 {
			return errors.New("protected rollout path is not root-owned")
		}
		mode := info.Mode().Perm()
		if mode&0o022 != 0 {
			return errors.New("protected rollout path is writable by group or others")
		}
		if private && current == path && mode&0o077 != 0 {
			return errors.New("protected rollout path is not private")
		}
		if current == string(filepath.Separator) {
			break
		}
	}
	return nil
}

func rejectExtendedACL(path string) error {
	const attribute = "system.posix_acl_access"
	buffer := make([]byte, 1024)
	_, err := unix.Getxattr(path, attribute, buffer)
	switch {
	case err == nil:
		return errors.New("protected rollout path has an extended POSIX ACL")
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.ENOSYS):
		return nil
	default:
		return fmt.Errorf("inspect protected path ACL: %w", err)
	}
}

func validateDeliveryMSP(root string) error {
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		privateKey := info.Mode().IsRegular() && relative != "." &&
			filepath.Base(filepath.Dir(path)) == "keystore"
		return validateRootPath(path, privateKey)
	})
}
