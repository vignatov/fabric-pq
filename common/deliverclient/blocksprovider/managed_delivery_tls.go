// SPDX-License-Identifier: Apache-2.0

package blocksprovider

import (
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"sync"

	"github.com/hyperledger/fabric/internal/pkg/comm"
	"google.golang.org/grpc"
)

// ManagedDeliveryTLS owns the client identity and active CFT and BFT delivery
// connections for a managed peer. Its fence is held by the peer coordinator.
type ManagedDeliveryTLS struct {
	mu          sync.Mutex
	identity    tls.Certificate
	connections map[*grpc.ClientConn]uint64
	generation  uint64
	fenced      bool
}

func NewManagedDeliveryTLS(identity tls.Certificate) *ManagedDeliveryTLS {
	return &ManagedDeliveryTLS{identity: identity, connections: map[*grpc.ClientConn]uint64{}}
}

func (m *ManagedDeliveryTLS) dial(config comm.ClientConfig, address string) (*grpc.ClientConn, []byte, func(), error) {
	m.mu.Lock()
	identity, generation, fenced := m.identity, m.generation, m.fenced
	m.mu.Unlock()
	if fenced {
		return nil, nil, nil, errors.New("managed delivery transport publication in progress")
	}
	config.SecOpts.ClientIdentity = &identity
	conn, err := config.Dial(address)
	if err != nil {
		return nil, nil, nil, err
	}
	m.mu.Lock()
	if m.fenced || m.generation != generation {
		m.mu.Unlock()
		_ = conn.Close()
		return nil, nil, nil, errors.New("managed delivery dial crossed transport publication")
	}
	m.connections[conn] = generation
	m.mu.Unlock()
	hash := sha256.Sum256(identity.Certificate[0])
	return conn, hash[:], func() {
		m.mu.Lock()
		delete(m.connections, conn)
		m.mu.Unlock()
	}, nil
}

func (m *ManagedDeliveryTLS) clientGeneration(conn *grpc.ClientConn) (uint64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	generation, active := m.connections[conn]
	return generation, active
}

func (m *ManagedDeliveryTLS) Fence() (func(), error) {
	m.mu.Lock()
	m.fenced = true
	m.generation++
	retired := m.connections
	m.connections = map[*grpc.ClientConn]uint64{}
	m.mu.Unlock()
	for conn := range retired {
		_ = conn.Close()
	}
	return func() {
		m.mu.Lock()
		m.fenced = false
		m.mu.Unlock()
	}, nil
}

func (m *ManagedDeliveryTLS) Publish(identity tls.Certificate) {
	m.mu.Lock()
	m.identity = identity
	m.mu.Unlock()
}
