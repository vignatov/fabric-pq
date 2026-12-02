// SPDX-License-Identifier: Apache-2.0

package service

import (
	"testing"

	proto "github.com/hyperledger/fabric-protos-go-apiv2/gossip"
	"github.com/hyperledger/fabric/gossip/state"
	"github.com/stretchr/testify/require"
)

type transportRecoveryProvider struct{ marked bool }

func (*transportRecoveryProvider) AddPayload(*proto.Payload) error { return nil }
func (*transportRecoveryProvider) Stop()                           {}
func (p *transportRecoveryProvider) RequireProtectedRecovery()     { p.marked = true }

func TestRequireProtectedRecoveryMarksExistingProvider(t *testing.T) {
	provider := &transportRecoveryProvider{}
	service := &GossipService{chains: map[string]state.GossipStateProvider{"protected": provider}}
	service.RequireProtectedRecovery("missing")
	require.False(t, provider.marked)
	service.RequireProtectedRecovery("protected")
	require.True(t, provider.marked)
}
