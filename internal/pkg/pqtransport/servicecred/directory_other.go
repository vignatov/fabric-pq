// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package servicecred

import (
	"errors"
	"os"
)

var errUnsupported = errors.New("managed service credential provisioning requires Linux")

func openDirectory(string) (*os.File, error) {
	return nil, errUnsupported
}

func openPrivateAt(*os.File, string, bool) (*os.File, error) {
	return nil, errUnsupported
}
