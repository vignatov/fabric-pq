/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package cluster

import (
	"sync"

	"github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/pkg/errors"
	"google.golang.org/grpc"
)

type ConnectionsCache map[string]*grpc.ClientConn

func (cbc ConnectionsCache) Lookup(key string) (*grpc.ClientConn, bool) {
	conn, ok := cbc[key]
	return conn, ok
}

func (cbc ConnectionsCache) Put(key string, conn *grpc.ClientConn) {
	cbc[key] = conn
}

func (cbc ConnectionsCache) Remove(key string) {
	delete(cbc, key)
}

func (cbc ConnectionsCache) Size() int {
	return len(cbc)
}

type ConnectionsMgr struct {
	lock        sync.RWMutex
	Connections ConnectionsCache
	dialer      comm.ClientConfig
	generation  uint64
	fenced      bool
}

func (c *ConnectionsMgr) Connect(endpoint string, serverRootCACert [][]byte) (*grpc.ClientConn, error) {
	if serverRootCACert == nil {
		return nil, errors.New("server root CA cert is nil")
	}

	c.lock.Lock()
	if c.fenced {
		c.lock.Unlock()
		return nil, errors.New("cluster connection acquisition fenced during trust publication")
	}
	conn, alreadyConnected := c.Connections.Lookup(endpoint)
	if alreadyConnected {
		c.lock.Unlock()
		return conn, nil
	}
	dialer := c.dialer.Clone()
	generation := c.generation
	c.lock.Unlock()

	dialer.SecOpts.ServerRootCAs = serverRootCACert
	newConn, err := dialer.Dial(endpoint)
	if err != nil {
		return nil, err
	}

	c.lock.Lock()
	if c.fenced || c.generation != generation {
		c.lock.Unlock()
		_ = newConn.Close()
		return nil, errors.New("cluster connection dial crossed trust generation")
	}
	// check again if someother goroutine successful meanwhile
	conn, alreadyConnected = c.Connections.Lookup(endpoint)
	if alreadyConnected {
		c.lock.Unlock()
		newConn.Close()
		return conn, nil
	}
	c.Connections.Put(endpoint, newConn)
	c.lock.Unlock()

	return newConn, nil
}

func (c *ConnectionsMgr) Disconnect(endpoint string) {
	c.lock.Lock()
	// A dial that started before a membership removal must not repopulate the
	// cache after the corresponding connection was disconnected.
	c.generation++

	conn, connected := c.Connections.Lookup(endpoint)
	if !connected {
		c.lock.Unlock()
		return
	}
	c.Connections.Remove(endpoint)
	c.lock.Unlock()
	_ = conn.Close()
}

// FenceAndRetire closes the complete shared pool and rejects old or new dials
// until release. The activation owner must fence protected admission first.
func (c *ConnectionsMgr) FenceAndRetire() (func(), error) {
	c.lock.Lock()
	if c.fenced {
		c.lock.Unlock()
		return nil, errors.New("cluster connection manager is already fenced")
	}
	c.fenced = true
	c.generation++
	retired := make([]*grpc.ClientConn, 0, len(c.Connections))
	for endpoint, conn := range c.Connections {
		retired = append(retired, conn)
		delete(c.Connections, endpoint)
	}
	c.lock.Unlock()
	for _, conn := range retired {
		_ = conn.Close()
	}
	return sync.OnceFunc(func() {
		c.lock.Lock()
		c.fenced = false
		c.lock.Unlock()
	}), nil
}

func NewConnectionMgr(dialer comm.ClientConfig) *ConnectionsMgr {
	connMapping := &ConnectionsMgr{
		Connections: make(ConnectionsCache),
		dialer:      dialer,
	}
	return connMapping
}
