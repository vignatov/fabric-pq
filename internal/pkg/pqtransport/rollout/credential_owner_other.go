//go:build !linux

// SPDX-License-Identifier: Apache-2.0

package rollout

func validateCredentialOwner(*Member) error {
	return nil
}
