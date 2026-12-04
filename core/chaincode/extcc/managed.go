// SPDX-License-Identifier: Apache-2.0

package extcc

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/hyperledger/fabric/core/chaincode/persistence"
	"github.com/hyperledger/fabric/core/container/ccintf"
	"github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/servicecred"
)

type connectionDescriptor struct {
	servicecred.KeyPair
	Address     string `json:"address"`
	ServerName  string `json:"server_name"`
	ServerRoots string `json:"server_roots"`
	ServerLeaf  string `json:"server_leaf"`
}

type connectionCredential struct {
	address    string
	serverName string
	client     tls.Certificate
	roots      []byte
	serverLeaf [sha256.Size]byte
}

// Snapshot holds the immutable CCAAS credentials selected by the provisioner.
type Snapshot struct {
	connections map[string]connectionCredential
}

func LoadSnapshot(dir *servicecred.Directory) (*Snapshot, error) {
	var descriptor struct {
		Connections map[string]connectionDescriptor `json:"connections"`
	}
	if err := dir.Decode("peer.json", &descriptor); err != nil {
		return nil, err
	}
	if descriptor.Connections == nil {
		return nil, errors.New("managed CCAAS is missing its connections map")
	}
	connections := make(map[string]connectionCredential, len(descriptor.Connections))
	for id, conn := range descriptor.Connections {
		label, hash, ok := strings.Cut(id, ":")
		if !ok || persistence.ValidateLabel(label) != nil {
			return nil, errors.New("invalid provisioned CCAAS package ID")
		}
		if _, err := servicecred.LeafDigest(hash); err != nil {
			return nil, errors.New("invalid provisioned CCAAS package ID hash")
		}
		if err := pqtransport.ValidateServiceAddress(conn.Address); err != nil {
			return nil, fmt.Errorf("invalid provisioned CCAAS address: %w", err)
		}
		if err := pqtransport.ValidateServerName(conn.ServerName); err != nil {
			return nil, err
		}
		serverLeaf, err := servicecred.LeafDigest(conn.ServerLeaf)
		if err != nil {
			return nil, err
		}
		_, roots, err := dir.LoadRoots(conn.ServerRoots)
		if err != nil {
			return nil, fmt.Errorf("load CCAAS server roots: %w", err)
		}
		client, _, _, err := dir.LoadKeyPair(conn.KeyPair, x509.ExtKeyUsageClientAuth)
		if err != nil {
			return nil, fmt.Errorf("load CCAAS client identity: %w", err)
		}
		connections[id] = connectionCredential{address: conn.Address, serverName: conn.ServerName, client: client, roots: roots, serverLeaf: serverLeaf}
	}
	return &Snapshot{connections: connections}, nil
}

func (c connectionCredential) configure(policy *pqtransport.Policy, meta *ccintf.ChaincodeServerInfo) (comm.ClientConfig, error) {
	config := meta.ClientConfig
	if err := policy.Check(); err != nil {
		return config, err
	}
	if !meta.Managed || !config.SecOpts.UseTLS || !config.SecOpts.RequireClientCert {
		return config, errors.New("managed CCAAS requires validated metadata and mutual TLS")
	}
	if (meta.Address != "" && meta.Address != c.address) ||
		(config.SecOpts.ServerNameOverride != "" && config.SecOpts.ServerNameOverride != c.serverName) {
		return config, errors.New("CCAAS metadata conflicts with the provisioned endpoint")
	}
	config.SecOpts = comm.SecureOptions{
		UseTLS: true, RequireClientCert: true, TransportPolicy: policy,
		ServerNameOverride: c.serverName, ServerRootCAs: [][]byte{c.roots}, ClientIdentity: &c.client,
		VerifyCertificate: func(_ [][]byte, chains [][]*x509.Certificate) error {
			return servicecred.VerifyLeaf(chains, c.serverLeaf, "CCAAS server")
		},
	}
	config.AsyncConnect = false
	return config, nil
}

// Probe checks that the independent service is accepting fresh strict gRPC
// connections with the staged credentials. It opens no chaincode stream.
func (s *Snapshot) Probe(ctx context.Context, policy *pqtransport.Policy) error {
	for id, credential := range s.connections {
		meta := &ccintf.ChaincodeServerInfo{
			Managed: true,
			ClientConfig: comm.ClientConfig{
				DialTimeout: 3 * time.Second,
				SecOpts:     comm.SecureOptions{UseTLS: true, RequireClientCert: true},
			},
		}
		config, err := credential.configure(policy, meta)
		if err != nil {
			return err
		}
		conn, err := config.DialContext(ctx, credential.address)
		if err != nil {
			return fmt.Errorf("strict CCAAS readiness for %s: %w", id, err)
		}
		conn.Close()
	}
	return nil
}

type runtimeGeneration struct {
	context.Context
	cancel  context.CancelFunc
	streams sync.WaitGroup
}

// ManagedTransports gives the peer's publication worker ownership of the
// outbound connection fence. Its context is a process-local retirement token.
type ManagedTransports struct {
	mu         sync.Mutex
	snapshot   *Snapshot
	generation *runtimeGeneration
}

func NewManagedTransports(snapshot *Snapshot) *ManagedTransports {
	ctx, cancel := context.WithCancel(context.Background())
	return &ManagedTransports{snapshot: snapshot, generation: &runtimeGeneration{Context: ctx, cancel: cancel}}
}

func (m *ManagedTransports) acquire(id string) (connectionCredential, context.Context, func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	generation := m.generation
	if generation == nil {
		return connectionCredential{}, nil, nil, errors.New("managed CCAAS transport is fenced")
	}
	if m.snapshot != nil {
		if credential, ok := m.snapshot.connections[id]; ok {
			generation.streams.Add(1)
			return credential, generation.Context, generation.streams.Done, nil
		}
	}
	return connectionCredential{}, nil, nil, errors.New("managed CCAAS has no provisioned connection for this package")
}

func (m *ManagedTransports) HasPackage(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.snapshot == nil {
		return false
	}
	_, exists := m.snapshot.connections[id]
	return exists
}

// FenceAndRetire cancels dials and connections and waits for stream cleanup
// before the worker can publish a replacement.
func (m *ManagedTransports) FenceAndRetire() (func(), error) {
	m.mu.Lock()
	old := m.generation
	if old == nil {
		m.mu.Unlock()
		return nil, errors.New("managed CCAAS transport is already fenced")
	}
	m.generation = nil
	m.mu.Unlock()
	old.cancel()
	done := make(chan struct{})
	go func() {
		old.streams.Wait()
		close(done)
	}()
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		return nil, errors.New("managed CCAAS stream retirement did not complete")
	}
	return sync.OnceFunc(func() {
		ctx, cancel := context.WithCancel(context.Background())
		m.mu.Lock()
		m.generation = &runtimeGeneration{Context: ctx, cancel: cancel}
		m.mu.Unlock()
	}), nil
}

// Publish installs staged credentials while the publication worker owns the fence.
func (m *ManagedTransports) Publish(snapshot *Snapshot) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.generation != nil || snapshot == nil {
		return errors.New("CCAAS credential publication requires a fence and staged credentials")
	}
	m.snapshot = snapshot
	return nil
}
