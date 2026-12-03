/*
SPDX-License-Identifier: Apache-2.0
*/

package pqtransport

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"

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

// ServerTLSConfig applies the authenticated profile while retaining the
// listener's existing client-authentication requirement.
func ServerTLSConfig(base *tls.Config, policy *Policy) (*tls.Config, error) {
	if err := policy.Check(); err != nil {
		return nil, err
	}
	if base == nil {
		return nil, errors.New("missing server TLS configuration")
	}
	if base.Time != nil {
		return nil, errors.New("strict TLS does not allow certificate verification time overrides")
	}
	if base.GetConfigForClient != nil {
		return nil, errors.New("strict TLS does not support alternate server configurations")
	}
	if base.ClientAuth == tls.RequireAnyClientCert {
		return nil, errors.New("strict TLS requires verification of required client certificates")
	}
	if (base.ClientAuth == tls.RequireAndVerifyClientCert || base.ClientAuth == tls.VerifyClientCertIfGiven) && (base.ClientCAs == nil || len(base.ClientCAs.Subjects()) == 0) {
		return nil, errors.New("missing TLS client trust anchors")
	}
	if base.GetCertificate == nil && len(base.Certificates) == 0 {
		return nil, errors.New("missing TLS server certificate")
	}
	for i := range base.Certificates {
		if err := CheckCertificate(&base.Certificates[i]); err != nil {
			return nil, fmt.Errorf("server certificate: %w", err)
		}
	}

	config := base.Clone()
	config.MinVersion = tls.VersionTLS13
	config.MaxVersion = tls.VersionTLS13
	config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	config.SessionTicketsDisabled = true
	if getCertificate := config.GetCertificate; getCertificate != nil {
		config.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert, err := getCertificate(hello)
			if err != nil {
				return nil, err
			}
			if err := CheckCertificate(cert); err != nil {
				return nil, fmt.Errorf("server certificate: %w", err)
			}
			return cert, nil
		}
	}
	previous := config.VerifyConnection
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if err := pqtls.CheckConnection(state); err != nil {
			return err
		}
		if len(state.PeerCertificates) > 0 {
			if err := CheckIdentity(state.PeerCertificates[0]); err != nil {
				return fmt.Errorf("client certificate: %w", err)
			}
		}
		if previous != nil {
			return previous(state)
		}
		return nil
	}
	return config, nil
}

// ClientTLSConfig applies the authenticated profile without bypassing normal
// server chain and hostname verification.
func ClientTLSConfig(base *tls.Config, policy *Policy) (*tls.Config, error) {
	if err := policy.Check(); err != nil {
		return nil, err
	}
	return pqtls.ClientConfig(base)
}
