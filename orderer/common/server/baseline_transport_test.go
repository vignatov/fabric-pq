// SPDX-License-Identifier: Apache-2.0

package server

import (
	"errors"
	"testing"
	"time"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/enrollment"
	"github.com/hyperledger/fabric/orderer/common/cluster"
	"github.com/stretchr/testify/require"
)

func TestUnchangedBaselineReservationHeldUntilCommittedRecheck(t *testing.T) {
	fixture := testfixture.New(t)
	config := testfixture.Config(t, testfixture.Genesis(t))
	bundle, err := channelconfig.NewBundle(testfixture.ChannelID, config, fixture.Crypto)
	require.NoError(t, err)
	released := false
	w := &baselineTransportWorker{
		begin: func() (*activation.TransportAdmissionBarrier, error) {
			t.Fatal("unchanged trust must not start admission cancellation")
			return nil, nil
		},
		tryUnchanged: func(*channelconfig.Bundle) (func(), bool, error) {
			return func() { released = true }, true, nil
		},
	}
	finish, abort, err := w.start(testfixture.ChannelID, bundle)
	require.NoError(t, err)
	require.False(t, released)
	block := &cb.Block{Header: &cb.BlockHeader{Number: 1}}
	require.NoError(t, finish(block, bundle, func() error {
		require.False(t, released, "reservation must be held while rechecking committed block")
		return nil
	}))
	require.True(t, released)
	abort()
	require.ErrorContains(t, finish(block, bundle, func() error { return nil }), "already consumed")

	for _, tc := range []struct {
		name   string
		block  *cb.Block
		bundle *channelconfig.Bundle
		verify func() error
		want   string
	}{
		{name: "missing block", bundle: bundle, verify: func() error { return nil }, want: "candidate changed"},
		{name: "missing bundle", block: block, verify: func() error { return nil }, want: "candidate changed"},
		{name: "failed recheck", block: block, bundle: bundle, verify: func() error {
			return errors.New("ledger mismatch")
		}, want: "ledger mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			released = false
			finish, abort, err := w.start(testfixture.ChannelID, bundle)
			require.NoError(t, err)
			require.ErrorContains(t, finish(tc.block, tc.bundle, tc.verify), tc.want)
			require.True(t, released)
			released = false
			abort()
			require.False(t, released, "a failed handoff already released its reservation")
		})
	}

	finish, abort, err = w.start(testfixture.ChannelID, bundle)
	require.NoError(t, err)
	abort()
	require.True(t, released)
	released = false
	abort()
	require.ErrorContains(t, finish(block, bundle, func() error { return nil }), "already consumed")
	require.False(t, released, "cancellation releases the reservation once")
}

func TestUnchangedProtectedReservationHeldUntilHandoff(t *testing.T) {
	fixture := testfixture.New(t)
	bundle, err := channelconfig.NewBundle(testfixture.ChannelID, testfixture.Config(t, testfixture.Genesis(t)), fixture.Crypto)
	require.NoError(t, err)
	released := false
	w := &baselineTransportWorker{
		begin: func() (*activation.TransportAdmissionBarrier, error) {
			t.Fatal("unchanged protected trust must not start shared admission cancellation")
			return nil, nil
		},
		tryUnchanged: func(*channelconfig.Bundle) (func(), bool, error) {
			return func() { released = true }, true, nil
		},
	}
	finish, err := w.startProtected(&activation.Channel{ID: testfixture.ChannelID}, bundle)
	require.NoError(t, err)
	require.False(t, released, "reservation must stay held until the activation owner completes its commit")
	require.NoError(t, finish())
	require.True(t, released)
	require.ErrorContains(t, finish(), "already consumed")
}

func TestManagedOrdererWorkerRequiresEverySharedTransport(t *testing.T) {
	registry, mgr, dialer := &enrollment.Registry{}, &caManager{}, &cluster.PredicateDialer{}
	listener, other := &comm.GRPCServer{}, &comm.GRPCServer{}
	raft, bft := &cluster.Comm{}, &cluster.AuthCommMgr{}
	onError := func(string, error) {}
	_, err := newManagedOrdererTransportWorker(registry, mgr, dialer, nil, []*comm.GRPCServer{listener}, raft, nil, onError)
	require.ErrorContains(t, err, "both cluster communicators")
	_, err = newManagedOrdererTransportWorker(registry, mgr, dialer, nil, []*comm.GRPCServer{listener, nil}, raft, bft, onError)
	require.ErrorContains(t, err, "listener is missing")
	worker, err := newManagedOrdererTransportWorker(registry, mgr, dialer, nil, []*comm.GRPCServer{listener, other, listener}, raft, bft, onError)
	require.NoError(t, err)
	require.Len(t, worker.fences, 4, "two unique listeners and both cluster communicators must be fenced")
}

func TestBaselineWorkerQueuesWithoutWaitingForRetirement(t *testing.T) {
	store := &activation.Store{}
	entered, resume := make(chan struct{}), make(chan struct{})
	var fenceCalls int
	published := make(chan struct{}, 2)
	failed := make(chan error, 2)
	w, err := newBaselineTransportWorker(
		func() (*activation.TransportAdmissionBarrier, error) { return store.BeginTransportAdmission(), nil },
		store.CoordinateBaselineTransportAfterBarrier,
		func(*channelconfig.Bundle) (func() error, error) {
			return func() error { published <- struct{}{}; return nil }, nil
		},
		func(_ string, err error) { failed <- err },
		func() (func(), error) {
			fenceCalls++
			if fenceCalls == 1 {
				close(entered)
				<-resume
			}
			return func() {}, nil
		},
	)
	require.NoError(t, err)
	block := &cb.Block{Header: &cb.BlockHeader{Number: 1}}
	first, _, err := w.start("first", &channelconfig.Bundle{})
	require.NoError(t, err)
	require.NoError(t, first(block, &channelconfig.Bundle{}, func() error { return nil }))
	require.ErrorContains(t, first(block, &channelconfig.Bundle{}, func() error { return nil }), "already consumed")
	<-entered
	second, _, err := w.start("second", &channelconfig.Bundle{})
	require.NoError(t, err)
	enqueued := make(chan error, 1)
	go func() { enqueued <- second(block, &channelconfig.Bundle{}, func() error { return nil }) }()
	select {
	case err := <-enqueued:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		close(resume)
		t.Fatal("config handoff waited for connection retirement")
	}
	select {
	case <-published:
		close(resume)
		t.Fatal("trust published before transport retirement completed")
	default:
	}
	close(resume)
	for range 2 {
		select {
		case <-published:
		case err := <-failed:
			t.Fatal(err)
		case <-time.After(5 * time.Second):
			t.Fatal("queued publication did not complete")
		}
	}
}

func TestBaselineWorkerRechecksCommittedBlockUnderFence(t *testing.T) {
	store := &activation.Store{}
	failed := make(chan error, 1)
	published := make(chan struct{}, 1)
	w, err := newBaselineTransportWorker(
		func() (*activation.TransportAdmissionBarrier, error) { return store.BeginTransportAdmission(), nil },
		store.CoordinateBaselineTransportAfterBarrier,
		func(*channelconfig.Bundle) (func() error, error) {
			return func() error { published <- struct{}{}; return nil }, nil
		},
		func(_ string, err error) { failed <- err },
		func() (func(), error) { return func() {}, nil },
	)
	require.NoError(t, err)
	handoff, _, err := w.start("channel", &channelconfig.Bundle{})
	require.NoError(t, err)
	require.NoError(t, handoff(&cb.Block{Header: &cb.BlockHeader{}}, &channelconfig.Bundle{}, func() error {
		return errors.New("committed block changed")
	}))
	select {
	case err := <-failed:
		require.ErrorContains(t, err, "committed block changed")
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not report failed recheck")
	}
	select {
	case <-published:
		t.Fatal("worker published after the committed block recheck failed")
	default:
	}
	_, err = store.FenceTransportAdmission()
	require.ErrorContains(t, err, "already fenced")
}

func TestProtectedStagingFailureStopsSharedWorker(t *testing.T) {
	store := &activation.Store{}
	failed := make(chan error, 2)
	published := make(chan struct{}, 1)
	w, err := newBaselineTransportWorker(
		func() (*activation.TransportAdmissionBarrier, error) { return store.BeginTransportAdmission(), nil },
		store.CoordinateBaselineTransportAfterBarrier,
		func(*channelconfig.Bundle) (func() error, error) {
			return func() error { published <- struct{}{}; return nil }, nil
		},
		func(_ string, err error) { failed <- err },
		func() (func(), error) { return func() {}, nil },
	)
	require.NoError(t, err)
	protected, err := w.startProtected(&activation.Channel{ID: "protected", BootstrapError: errors.New("checkpoint unavailable")}, &channelconfig.Bundle{})
	require.NoError(t, err)
	require.NoError(t, protected())
	require.ErrorContains(t, protected(), "already consumed")
	select {
	case err := <-failed:
		require.ErrorContains(t, err, "checkpoint unavailable")
	case <-time.After(5 * time.Second):
		t.Fatal("protected staging failure was not reported")
	}
	baseline, _, err := w.start("baseline", &channelconfig.Bundle{})
	require.NoError(t, err)
	require.NoError(t, baseline(&cb.Block{Header: &cb.BlockHeader{}}, &channelconfig.Bundle{}, func() error { return nil }))
	select {
	case err := <-failed:
		require.ErrorContains(t, err, "requires recovery")
	case <-time.After(5 * time.Second):
		t.Fatal("later baseline work bypassed a failed protected transition")
	}
	select {
	case <-published:
		t.Fatal("baseline trust was published after a protected staging failure")
	default:
	}
}

func TestIncompleteBaselineHandoffRetainsAdmissionBarrier(t *testing.T) {
	store := &activation.Store{}
	protected := &activation.Channel{Store: store, Gate: &activation.Gate{}}
	require.False(t, protected.PeerAdmissionRetryable())
	w := &baselineTransportWorker{
		begin: func() (*activation.TransportAdmissionBarrier, error) { return store.BeginTransportAdmission(), nil },
	}
	finish, abort, err := w.start("channel", &channelconfig.Bundle{})
	require.NoError(t, err)
	require.Nil(t, abort, "only unchanged-trust reservations can be canceled")
	require.ErrorContains(t, finish(nil, nil, nil), "handoff is incomplete")
	require.Empty(t, w.queue)
	require.False(t, protected.Ready())
	require.True(t, protected.PeerAdmissionRetryable(), "the incomplete handoff must leave its admission barrier in place")
}
