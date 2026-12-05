/*
SPDX-License-Identifier: Apache-2.0
*/

package pqtransport

import (
	"crypto/tls"
	"crypto/x509"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
)

// CheckIdentity checks the TLS endpoint key without replacing X.509 verification.
func CheckIdentity(cert *x509.Certificate) error {
	return pqtls.CheckIdentity(cert)
}

// CheckCertificate checks the endpoint leaf in a local TLS credential.
func CheckCertificate(cert *tls.Certificate) error {
	return pqtls.CheckCertificate(cert)
}

// ServerTLSConfig applies the authenticated server profile.
func ServerTLSConfig(base *tls.Config, policy *Policy) (*tls.Config, error) {
	if err := policy.Check(); err != nil {
		return nil, err
	}
	return pqtls.ServerConfig(base)
}

// ClientTLSConfig applies the authenticated profile without bypassing normal
// server chain and hostname verification.
func ClientTLSConfig(base *tls.Config, policy *Policy) (*tls.Config, error) {
	if err := policy.Check(); err != nil {
		return nil, err
	}
	return pqtls.ClientConfig(base)
}
