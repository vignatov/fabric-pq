// SPDX-License-Identifier: Apache-2.0

package servicecred

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func openDirectory(path string) (*os.File, error) {
	parts := strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator))
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for i, part := range parts {
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil {
			unix.Close(fd)
			return nil, err
		}
		owned := os.Geteuid() == 0 || stat.Uid == uint32(os.Geteuid()) || stat.Uid == 0
		private := stat.Mode&0o777 == 0o700
		protected := stat.Mode&0o022 == 0 || (stat.Uid == 0 && stat.Mode&unix.S_ISVTX != 0)
		if !owned || !protected || (i == len(parts)-1 && !private) {
			unix.Close(fd)
			return nil, errors.New("unsafe service credential directory ownership or permissions")
		}
	}
	return os.NewFile(uintptr(fd), path), nil
}

func openPrivateAt(dir *os.File, name string, directory bool) (*os.File, error) {
	flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
	if directory {
		flags |= unix.O_DIRECTORY
	}
	fd, err := unix.Openat(int(dir.Fd()), name, flags, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		f.Close()
		return nil, err
	}
	if os.Geteuid() != 0 && stat.Uid != uint32(os.Geteuid()) && stat.Uid != 0 {
		f.Close()
		return nil, errors.New("unsafe service credential ownership")
	}
	mode := stat.Mode & (unix.S_IFMT | 0o777)
	if directory && mode == unix.S_IFDIR|0o700 {
		return f, nil
	}
	if !directory && mode == unix.S_IFREG|0o600 && stat.Nlink == 1 {
		return f, nil
	}
	f.Close()
	return nil, errors.New("unsafe service credential file type or permissions")
}
