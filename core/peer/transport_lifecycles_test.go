// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"testing"
	"time"

	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/stretchr/testify/require"
)

func TestPeerTransportLifecycleSnapshotReservesRegistration(t *testing.T) {
	set := &peerTransportLifecycles{}
	lifecycle := func(id string) *protectedLifecycle {
		return &protectedLifecycle{serving: &Channel{activation: &activation.Channel{ID: id}}}
	}
	require.NoError(t, set.register(lifecycle("two")))
	require.NoError(t, set.register(lifecycle("one")))
	require.ErrorContains(t, set.register(lifecycle("one")), "already registered")
	entered, resume := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	observed := make(chan []string, 1)
	go func() {
		done <- set.withSnapshot(func(channels []*protectedLifecycle) error {
			var ids []string
			for _, channel := range channels {
				ids = append(ids, channel.serving.activation.ID)
			}
			observed <- ids
			close(entered)
			<-resume
			return nil
		})
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("snapshot did not start")
	}
	require.Equal(t, []string{"one", "two"}, <-observed)
	registered := make(chan error, 1)
	go func() { registered <- set.register(lifecycle("three")) }()
	select {
	case err := <-registered:
		require.ErrorContains(t, err, "unavailable during transport publication")
	case <-time.After(5 * time.Second):
		t.Fatal("registration blocked during an active publication snapshot")
	}
	close(resume)
	require.NoError(t, <-done)
	require.NoError(t, set.register(lifecycle("three")))
}

func TestManagedChannelCreationReservationRejectsReentry(t *testing.T) {
	p := &Peer{transportWorker: &peerTransportWorker{}}
	release, err := p.reserveManagedChannelCreation()
	require.NoError(t, err)
	_, err = p.reserveManagedChannelCreation()
	require.ErrorContains(t, err, "already active")
	err = p.CreateChannel("reentrant", nil, nil, nil, nil)
	require.ErrorContains(t, err, "already active")
	err = p.CreateChannelFromSnapshot("unused", nil, nil, nil)
	require.ErrorContains(t, err, "already active")
	release()
	release()
	again, err := p.reserveManagedChannelCreation()
	require.NoError(t, err)
	again()
}
