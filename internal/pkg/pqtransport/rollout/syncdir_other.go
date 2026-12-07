//go:build !linux

// SPDX-License-Identifier: Apache-2.0

package rollout

func syncDirectory(string) error {
	return nil
}
