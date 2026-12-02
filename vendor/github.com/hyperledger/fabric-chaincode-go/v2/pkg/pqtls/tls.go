// SPDX-License-Identifier: Apache-2.0

// Package pqtls implements Fabric's PQ TLS profile for Go TLS clients.
package pqtls

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
)

const (
	ProfileV1  = "pactway-pq-tls-v1"
	ProfileEnv = "FABRIC_PQ_TLS_PROFILE"
)

// RequiredByEnvironment reads the trusted local launch setting. An unset
// setting keeps ordinary Fabric behavior, and any unrecognized value fails.
func RequiredByEnvironment() (bool, error) {
	profile, set := os.LookupEnv(ProfileEnv)
	if !set {
		return false, nil
	}
	if profile != ProfileV1 {
		return false, fmt.Errorf("unsupported %s %q", ProfileEnv, profile)
	}
	return true, nil
}

// CheckIdentity checks the TLS endpoint key without replacing X.509 verification.
func CheckIdentity(cert *x509.Certificate) error {
	if cert == nil {
		return errors.New("missing TLS endpoint certificate")
	}
	key, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok || key.Parameters() != mldsa.MLDSA65() {
		return errors.New("TLS endpoint identity is not ML-DSA-65")
	}
	return nil
}

// CheckCertificate checks the endpoint leaf in a local TLS credential.
func CheckCertificate(cert *tls.Certificate) error {
	if cert == nil || len(cert.Certificate) == 0 {
		return errors.New("missing TLS endpoint certificate")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse TLS endpoint certificate: %w", err)
	}
	return CheckIdentity(leaf)
}

// CheckConnection validates the negotiated TLS parameters.
func CheckConnection(state tls.ConnectionState) error {
	if state.DidResume {
		return errors.New("strict TLS rejects resumed sessions")
	}
	if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
		return errors.New("strict TLS requires TLS 1.3 and X25519MLKEM768")
	}
	return nil
}

// ClientConfig applies the strict profile with normal chain and hostname verification.
func ClientConfig(base *tls.Config) (*tls.Config, error) {
	if base == nil || base.InsecureSkipVerify || base.RootCAs == nil || len(base.RootCAs.Subjects()) == 0 {
		return nil, errors.New("strict TLS requires server verification and trust anchors")
	}
	if base.Time != nil {
		return nil, errors.New("strict TLS does not allow certificate verification time overrides")
	}
	if base.GetClientCertificate != nil {
		return nil, errors.New("strict TLS does not support dynamic client certificates")
	}
	for i := range base.Certificates {
		if err := CheckCertificate(&base.Certificates[i]); err != nil {
			return nil, fmt.Errorf("client certificate: %w", err)
		}
	}
	config := base.Clone()
	config.MinVersion = tls.VersionTLS13
	config.MaxVersion = tls.VersionTLS13
	config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	config.SessionTicketsDisabled = true
	config.ClientSessionCache = nil
	previous := config.VerifyConnection
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if err := CheckConnection(state); err != nil {
			return err
		}
		if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
			return errors.New("strict TLS requires a fresh verified server certificate chain")
		}
		if err := CheckIdentity(state.VerifiedChains[0][0]); err != nil {
			return fmt.Errorf("server certificate: %w", err)
		}
		if previous != nil {
			return previous(state)
		}
		return nil
	}
	return config, nil
}
