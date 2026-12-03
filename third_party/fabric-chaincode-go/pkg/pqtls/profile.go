// SPDX-License-Identifier: Apache-2.0

// Package pqtls implements Fabric's PQ TLS profile for Go TLS clients.
package pqtls

import (
	"errors"
	"fmt"
	"os"
)

const (
	ProfileV1  = "pactway-pq-tls-v1"
	ProfileEnv = "FABRIC_PQ_TLS_PROFILE"
)

var errStrictTLSUnavailable = errors.New("strict TLS requires Go 1.27 or newer")

// RequiredByEnvironment reads the trusted local launch setting. An unset
// setting keeps ordinary Fabric behavior. An unrecognized or unavailable
// profile fails before the caller can configure a connection.
func RequiredByEnvironment() (bool, error) {
	profile, set := os.LookupEnv(ProfileEnv)
	if !set {
		return false, nil
	}
	if profile != ProfileV1 {
		return false, fmt.Errorf("unsupported %s %q", ProfileEnv, profile)
	}
	if !strictTLSAvailable {
		return false, errStrictTLSUnavailable
	}
	return true, nil
}
