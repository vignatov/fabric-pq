// SPDX-License-Identifier: Apache-2.0

package node

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"

	coreconfig "github.com/hyperledger/fabric/core/config"
	"github.com/hyperledger/fabric/core/peer"
	"github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
)

// Only the managed service manager requests a reload. The provisioner owns
// these startup-configured paths. A reload never reads roots or policy files.
func managedTLSLoader(host string, options comm.SecureOptions) (func() (tls.Certificate, tls.Certificate, error), error) {
	serverPath, serverKey := coreconfig.GetPath("peer.tls.cert.file"), coreconfig.GetPath("peer.tls.key.file")
	clientPath, clientKey, err := peer.ClientTLSPaths()
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	for _, pem := range append(slices.Clone(options.ServerRootCAs), options.ClientRootCAs...) {
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("invalid startup TLS anchor for managed peer rotation")
		}
	}
	return func() (tls.Certificate, tls.Certificate, error) {
		server, err := loadManagedTLSIdentity(serverPath, serverKey, x509.VerifyOptions{Roots: roots, DNSName: host, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		if err != nil {
			return tls.Certificate{}, tls.Certificate{}, fmt.Errorf("server identity: %w", err)
		}
		client, err := loadManagedTLSIdentity(clientPath, clientKey, x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		if err != nil {
			return tls.Certificate{}, tls.Certificate{}, fmt.Errorf("client identity: %w", err)
		}
		return server, client, nil
	}, nil
}

func loadManagedTLSIdentity(certPath, keyPath string, options x509.VerifyOptions) (tls.Certificate, error) {
	identity, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := pqtransport.CheckCertificate(&identity); err != nil {
		return tls.Certificate{}, err
	}
	options.Intermediates = x509.NewCertPool()
	for _, der := range identity.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return tls.Certificate{}, err
		}
		options.Intermediates.AddCert(cert)
	}
	leaf, err := x509.ParseCertificate(identity.Certificate[0])
	if err != nil {
		return tls.Certificate{}, err
	}
	if _, err := leaf.Verify(options); err != nil {
		return tls.Certificate{}, err
	}
	return identity, nil
}

func sameTLSChain(current, candidate tls.Certificate) bool {
	return slices.EqualFunc(current.Certificate, candidate.Certificate, bytes.Equal)
}
