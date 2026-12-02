// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"errors"
	"testing"

	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/stretchr/testify/require"
)

func TestCoordinateProtectedTransportRequiresBothLiveTransports(t *testing.T) {
	var absent *Peer
	require.ErrorContains(t, absent.coordinateProtectedTransportWithCallbacks(&activation.Store{}, nil, nil, nil, nil, nil), "requires a listener, gossip service and activation store")
	require.Error(t, (&Peer{}).coordinateProtectedTransportWithCallbacks(&activation.Store{}, nil, nil, nil, nil, nil))
	require.Error(t, (&Peer{server: &comm.GRPCServer{}}).coordinateProtectedTransportWithCallbacks(&activation.Store{}, nil, nil, nil, nil, nil))
}

func TestProtectedGroupFailureRejectsLaterRegistration(t *testing.T) {
	p := &Peer{}
	cause := errors.New("injected publication failure")
	require.ErrorIs(t, p.withProtectedGroup(func() error { return cause }), cause)
	err := p.AddProtectedConfigStage(func(*channelconfig.Bundle) (ProtectedConfigPublication, error) {
		return ProtectedConfigPublication{Publish: func() {}}, nil
	})
	require.ErrorContains(t, err, "unavailable during transport publication")
	other := &Peer{}
	require.ErrorIs(t, other.withProtectedGroup(func() error { return activation.ErrTransportRecoveryPending }), activation.ErrTransportRecoveryPending)
	require.NoError(t, other.AddProtectedConfigStage(func(*channelconfig.Bundle) (ProtectedConfigPublication, error) {
		return ProtectedConfigPublication{Publish: func() {}}, nil
	}))
}

func TestCoordinateBaselineTransportRequiresBothLiveTransportsAndRegistry(t *testing.T) {
	var absent *Peer
	require.Error(t, absent.coordinateBaselineTransportWithCallbacks(nil, nil, nil, nil, nil, nil, nil))
	require.Error(t, (&Peer{}).coordinateBaselineTransportWithCallbacks(nil, nil, nil, nil, nil, nil, nil))
	require.Error(t, (&Peer{server: &comm.GRPCServer{}}).coordinateBaselineTransportWithCallbacks(nil, nil, nil, nil, nil, nil, nil))
}

func TestManagedPeerWorkerRequiresLiveTransportsAndSnapshot(t *testing.T) {
	var absent *Peer
	_, err := absent.newManagedPeerTransportWorker(nil)
	require.Error(t, err)
	_, err = (&Peer{}).newManagedPeerTransportWorker(nil)
	require.Error(t, err)
}
