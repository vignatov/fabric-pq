// SPDX-License-Identifier: Apache-2.0

package gossip

import (
	"testing"

	"github.com/hyperledger/fabric/gossip/comm"
	"github.com/stretchr/testify/require"
)

type transportFencingComm struct {
	comm.Comm
	release func()
}

func (c *transportFencingComm) FenceTransport() (func(), error) {
	return c.release, nil
}

func TestNodeDelegatesTransportFence(t *testing.T) {
	released := false
	node := &Node{comm: &transportFencingComm{release: func() { released = true }}}
	release, err := node.FenceTransport()
	require.NoError(t, err)
	release()
	require.True(t, released)

	node.comm = nil
	_, err = node.FenceTransport()
	require.Error(t, err)
}
