//go:build !linux

// SPDX-License-Identifier: Apache-2.0

package rollout

import "errors"

type Lock struct{}

func AcquireLock(string) (*Lock, error) {
	return nil, errors.New("protected rollout requires Linux")
}

func (*Lock) Release() error {
	return nil
}
