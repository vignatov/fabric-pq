// SPDX-License-Identifier: Apache-2.0

package servicecred

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"slices"

	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
)

type serverDescriptor struct {
	KeyPair
	ServerName   string   `json:"server_name"`
	ClientRoots  string   `json:"client_roots"`
	ClientLeaves []string `json:"client_leaves"`
}

// Server holds startup TLS credentials for an independent service.
type Server struct {
	ServerName     string
	Identity       tls.Certificate
	CertificatePEM []byte
	KeyPEM         []byte
	ClientRoots    *x509.CertPool
	ClientRootsPEM []byte
	ClientLeaves   map[[sha256.Size]byte]struct{}
}

func (d *Directory) LoadServer() (*Server, error) {
	var descriptor serverDescriptor
	if err := d.Decode("server.json", &descriptor); err != nil {
		return nil, err
	}
	if err := pqtransport.ValidateServerName(descriptor.ServerName); err != nil {
		return nil, err
	}
	identity, certPEM, keyPEM, err := d.LoadKeyPair(descriptor.KeyPair, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return nil, err
	}
	if err := identity.Leaf.VerifyHostname(descriptor.ServerName); err != nil {
		return nil, errors.New("service certificate does not match the provisioned server name")
	}
	clientRoots, clientRootsPEM, err := d.LoadRoots(descriptor.ClientRoots)
	if err != nil {
		return nil, err
	}
	if len(descriptor.ClientLeaves) == 0 {
		return nil, errors.New("missing authorized service client identities")
	}
	pins := make(map[[sha256.Size]byte]struct{}, len(descriptor.ClientLeaves))
	for _, value := range descriptor.ClientLeaves {
		pin, err := LeafDigest(value)
		if err != nil {
			return nil, err
		}
		pins[pin] = struct{}{}
	}
	return &Server{
		ServerName: descriptor.ServerName, Identity: identity, CertificatePEM: certPEM, KeyPEM: keyPEM,
		ClientRoots: clientRoots, ClientRootsPEM: clientRootsPEM, ClientLeaves: pins,
	}, nil
}

// SnapshotIdentity records public information from one validated snapshot.
// It intentionally omits private-key bytes and private trust material.
type SnapshotIdentity struct {
	Name              string
	ServerName        string
	ServerLeaf        string
	CertificatePEM    []byte
	ClientRootsPEM    []byte
	AuthorizedClients []string
}

func InspectSnapshot(rootPath, name string) (*SnapshotIdentity, error) {
	root, err := Open(rootPath)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	snapshot, err := root.Snapshot(name)
	if err != nil {
		return nil, err
	}
	defer snapshot.Close()
	server, err := snapshot.LoadServer()
	if err != nil {
		return nil, err
	}
	clients := make([]string, 0, len(server.ClientLeaves))
	for leaf := range server.ClientLeaves {
		clients = append(clients, hex.EncodeToString(leaf[:]))
	}
	slices.Sort(clients)
	return &SnapshotIdentity{
		Name: name, ServerName: server.ServerName,
		ServerLeaf:        hex.EncodeToString(sha256Digest(server.Identity.Certificate[0])),
		CertificatePEM:    append([]byte(nil), server.CertificatePEM...),
		ClientRootsPEM:    append([]byte(nil), server.ClientRootsPEM...),
		AuthorizedClients: clients,
	}, nil
}

func sha256Digest(value []byte) []byte {
	digest := sha256.Sum256(value)
	return digest[:]
}

// MutualTLS returns the base TLS configuration for the authenticated profile.
func (s *Server) MutualTLS() *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{s.Identity},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    s.ClientRoots,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
				return errors.New("missing verified service client certificate")
			}
			digest := sha256.Sum256(state.VerifiedChains[0][0].Raw)
			if _, ok := s.ClientLeaves[digest]; !ok {
				return errors.New("service client certificate is not authorized")
			}
			return nil
		},
	}
}
