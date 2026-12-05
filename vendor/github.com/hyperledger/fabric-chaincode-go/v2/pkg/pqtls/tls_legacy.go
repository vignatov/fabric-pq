// SPDX-License-Identifier: Apache-2.0

//go:build !go1.27

package pqtls

import (
	"crypto/tls"
	"crypto/x509"
)

const strictTLSAvailable = false

func CheckIdentity(*x509.Certificate) error {
	return errStrictTLSUnavailable
}

func CheckCertificate(*tls.Certificate) error {
	return errStrictTLSUnavailable
}

func CheckConnection(tls.ConnectionState) error {
	return errStrictTLSUnavailable
}

func CheckLocalCertificate(*tls.Certificate, x509.ExtKeyUsage) error {
	return errStrictTLSUnavailable
}

func ServerConfig(*tls.Config) (*tls.Config, error) {
	return nil, errStrictTLSUnavailable
}

func ClientConfig(*tls.Config) (*tls.Config, error) {
	return nil, errStrictTLSUnavailable
}
