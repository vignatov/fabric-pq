//go:build !linux

// SPDX-License-Identifier: Apache-2.0

package servicecred

import "errors"

func PromoteStaged(string, string) error {
	return errors.New("service credential promotion requires Linux")
}
