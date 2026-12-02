// SPDX-License-Identifier: Apache-2.0

package service

import (
	"testing"

	"github.com/stretchr/testify/require"
)

type transportFencingGossip struct {
	gossipSvc
	release func()
}

func (g *transportFencingGossip) FenceTransport() (func(), error) {
	return g.release, nil
}

func TestGossipServiceDelegatesTransportFence(t *testing.T) {
	released := false
	service := &GossipService{gossipSvc: &transportFencingGossip{release: func() { released = true }}}
	release, err := service.FenceTransport()
	require.NoError(t, err)
	release()
	require.True(t, released)

	service.gossipSvc = nil
	_, err = service.FenceTransport()
	require.Error(t, err)
}
