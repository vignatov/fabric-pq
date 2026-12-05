// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package pqtls

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"
)

const strictTLSAvailable = true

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

// CheckLocalCertificate checks the leaf's key, validity and intended TLS role
// before using a provisioned credential. The remote endpoint verifies its chain.
func CheckLocalCertificate(cert *tls.Certificate, usage x509.ExtKeyUsage) error {
	if err := CheckCertificate(cert); err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return err
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return errors.New("TLS endpoint certificate is outside its validity period")
	}
	if leaf.IsCA || (leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0) {
		return errors.New("TLS endpoint certificate has invalid key usage")
	}
	if (len(leaf.ExtKeyUsage) != 0 || len(leaf.UnknownExtKeyUsage) != 0) &&
		!slices.Contains(leaf.ExtKeyUsage, usage) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return errors.New("TLS endpoint certificate has invalid extended key usage")
	}
	return nil
}

// ServerConfig applies the strict profile while retaining the
// listener's existing client-authentication requirement.
func ServerConfig(base *tls.Config) (*tls.Config, error) {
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
		if err := CheckConnection(state); err != nil {
			return err
		}
		if (config.ClientAuth == tls.RequireAndVerifyClientCert ||
			(config.ClientAuth == tls.VerifyClientCertIfGiven && len(state.PeerCertificates) > 0)) &&
			(len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0) {
			return errors.New("strict TLS requires a fresh verified client certificate chain")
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
