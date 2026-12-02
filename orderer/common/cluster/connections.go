/*
Copyright IBM Corp. 2017 All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package cluster

import (
	"crypto/x509"
	"strconv"
	"sync"

	"github.com/hyperledger/fabric-lib-go/common/metrics"
	"github.com/hyperledger/fabric/common/crypto"
	"github.com/pkg/errors"
	"google.golang.org/grpc"
)

// RemoteVerifier verifies the connection to the remote host
type RemoteVerifier func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error

//go:generate mockery --dir . --name SecureDialer --case underscore --output ./mocks/

// SecureDialer connects to a remote address
type SecureDialer interface {
	Dial(address string, verifyFunc RemoteVerifier) (*grpc.ClientConn, error)
}

// ConnectionMapper maps certificates to connections
type ConnectionMapper interface {
	Lookup(key []byte) (*grpc.ClientConn, bool)
	Put(key []byte, conn *grpc.ClientConn)
	Remove(key []byte)
	Size() int
}

// ConnectionStore stores connections to remote nodes
type ConnectionStore struct {
	lock        sync.RWMutex
	Connections ConnectionMapper
	dialer      SecureDialer
	generation  uint64
	fenced      bool
	keys        map[string]string
	pending     map[string]*pendingDial
}

type pendingDial struct {
	done        chan struct{}
	once        sync.Once
	certificate string
}

func (p *pendingDial) finish() { p.once.Do(func() { close(p.done) }) }

// NewConnectionStore creates a new ConnectionStore with the given SecureDialer
func NewConnectionStore(dialer SecureDialer, tlsConnectionCount metrics.Gauge) *ConnectionStore {
	connMapping := &ConnectionStore{
		Connections: &connMapperReporter{
			ConnectionMapper:          make(ConnByCertMap),
			tlsConnectionCountMetrics: tlsConnectionCount,
		},
		dialer:  dialer,
		keys:    make(map[string]string),
		pending: make(map[string]*pendingDial),
	}
	return connMapping
}

// verifyHandshake returns a predicate that verifies that the remote node authenticates
// itself with the given TLS certificate
func (c *ConnectionStore) verifyHandshake(endpoint string, certificate []byte) RemoteVerifier {
	return func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.Errorf("server %s presented no TLS certificate", endpoint)
		}
		err := crypto.CertificatesWithSamePublicKey(certificate, rawCerts[0])
		if err == nil {
			return nil
		}
		return errors.Errorf("public key of server certificate presented by %s doesn't match the expected public key",
			endpoint)
	}
}

// Disconnect closes the gRPC connection that is mapped to the given certificate
func (c *ConnectionStore) Disconnect(expectedServerCert []byte) {
	c.lock.Lock()
	certificate := string(expectedServerCert)
	for key, pending := range c.pending {
		if pending.certificate == certificate {
			delete(c.pending, key)
			pending.finish()
		}
	}
	var retired []*grpc.ClientConn
	for key, cert := range c.keys {
		if cert != certificate {
			continue
		}
		if conn, ok := c.Connections.Lookup([]byte(key)); ok {
			retired = append(retired, conn)
			c.Connections.Remove([]byte(key))
		}
		delete(c.keys, key)
	}
	c.lock.Unlock()
	for _, conn := range retired {
		_ = conn.Close()
	}
}

// FenceAndRetire prevents acquisition and closes all cached connections.
// The activation owner must close protected admission before calling it, and
// must publish validated trust before invoking the returned release function.
// An interrupted transition must leave the fence in place until recovery.
func (c *ConnectionStore) FenceAndRetire() (func(), error) {
	c.lock.Lock()
	if c.fenced {
		c.lock.Unlock()
		return nil, errors.New("cluster connection store is already fenced")
	}
	c.fenced = true
	c.generation++
	var retired []*grpc.ClientConn
	for key := range c.keys {
		if conn, ok := c.Connections.Lookup([]byte(key)); ok {
			retired = append(retired, conn)
			c.Connections.Remove([]byte(key))
		}
	}
	clear(c.keys)
	for _, pending := range c.pending {
		pending.finish()
	}
	clear(c.pending)
	c.lock.Unlock()
	for _, conn := range retired {
		_ = conn.Close()
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			c.lock.Lock()
			c.fenced = false
			c.lock.Unlock()
		})
	}, nil
}

// Connection returns a cached connection or dials outside the store lock.
// A dial from an earlier generation cannot publish after a fence.
func (c *ConnectionStore) Connection(endpoint string, expectedServerCert []byte) (*grpc.ClientConn, error) {
	// The endpoint is part of the hostname-verification context. Sharing a
	// connection solely because a certificate matches can reuse a connection
	// authenticated for a different endpoint.
	key := strconv.Itoa(len(endpoint)) + ":" + endpoint + string(expectedServerCert)
	lookupKey := []byte(key)
	for {
		c.lock.RLock()
		if c.fenced {
			c.lock.RUnlock()
			return nil, errors.New("cluster connection acquisition fenced during trust publication")
		}
		conn, ok := c.Connections.Lookup(lookupKey)
		c.lock.RUnlock()
		if ok {
			return conn, nil
		}
		c.lock.Lock()
		if c.fenced {
			c.lock.Unlock()
			return nil, errors.New("cluster connection acquisition fenced during trust publication")
		}
		if conn, ok := c.Connections.Lookup(lookupKey); ok {
			c.lock.Unlock()
			return conn, nil
		}
		if pending := c.pending[key]; pending != nil {
			c.lock.Unlock()
			<-pending.done
			continue
		}
		pending := &pendingDial{done: make(chan struct{}), certificate: string(expectedServerCert)}
		c.pending[key] = pending
		generation := c.generation
		c.lock.Unlock()

		conn, err := c.dialer.Dial(endpoint, c.verifyHandshake(endpoint, expectedServerCert))
		c.lock.Lock()
		current := c.pending[key] == pending
		if current {
			delete(c.pending, key)
		}
		pending.finish()
		if !current || c.fenced || c.generation != generation {
			c.lock.Unlock()
			if conn != nil {
				_ = conn.Close()
			}
			return nil, errors.New("cluster connection dial crossed trust generation")
		}
		if err != nil {
			c.lock.Unlock()
			return nil, err
		}
		c.Connections.Put(lookupKey, conn)
		c.keys[key] = string(expectedServerCert)
		c.lock.Unlock()
		return conn, nil
	}
}

type connMapperReporter struct {
	tlsConnectionCountMetrics metrics.Gauge
	ConnectionMapper
}

func (cmg *connMapperReporter) Put(cert []byte, conn *grpc.ClientConn) {
	cmg.ConnectionMapper.Put(cert, conn)
	cmg.reportSize()
}

func (cmg *connMapperReporter) Remove(cert []byte) {
	cmg.ConnectionMapper.Remove(cert)
	cmg.reportSize()
}

func (cmg *connMapperReporter) reportSize() {
	cmg.tlsConnectionCountMetrics.Set(float64(cmg.Size()))
}
