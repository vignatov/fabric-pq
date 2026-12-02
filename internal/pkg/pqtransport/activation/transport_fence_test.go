/*
SPDX-License-Identifier: Apache-2.0
*/

package activation

import (
	"errors"
	"testing"
	"time"

	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/stretchr/testify/require"
)

func TestBeginTransportAdmissionDoesNotWaitForStoreOrLeases(t *testing.T) {
	gate := &Gate{}
	store := &Store{gates: map[string]*Gate{"channel": gate}}
	store.registerGate(gate)
	require.True(t, gate.publish(nil))
	_, ctx, releaseLease, ok := gate.Acquire()
	require.True(t, ok)
	store.mu.Lock()
	started := make(chan *TransportAdmissionBarrier, 1)
	go func() { started <- store.BeginTransportAdmission() }()
	var first *TransportAdmissionBarrier
	select {
	case first = <-started:
	case <-time.After(5 * time.Second):
		store.mu.Unlock()
		releaseLease()
		t.Fatal("begin waited for the activation store lock or serving lease")
	}
	store.mu.Unlock()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("begin did not cancel the serving generation")
	}
	_, _, _, ok = gate.Acquire()
	require.False(t, ok)
	require.False(t, gate.publish(nil))
	second := store.BeginTransportAdmission()
	drained := make(chan struct{})
	go func() { first.Drain(); close(drained) }()
	select {
	case <-drained:
		t.Fatal("drain returned while a lease was held")
	case <-time.After(20 * time.Millisecond):
	}
	releaseLease()
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
		t.Fatal("drain did not complete after lease release")
	}
	second.Drain()
	first.Release()
	first.Release()
	require.False(t, gate.publish(nil), "an overlapping barrier must keep admission closed")
	second.Release()
	require.False(t, gate.isOpen(), "release must not itself reopen admission")
	require.True(t, gate.publish(nil))
}

func TestTransportBarrierBlocksNewlyRegisteredGate(t *testing.T) {
	store := &Store{gates: make(map[string]*Gate)}
	barrier := store.BeginTransportAdmission()
	gate := &Gate{}
	store.mu.Lock()
	store.gates["new"] = gate
	store.registerGate(gate)
	require.False(t, gate.publish(nil))
	store.mu.Unlock()
	barrier.Drain()
	barrier.Release()
	require.True(t, gate.publish(nil))
}

func TestTransportBarrierRacingPublicationKeepsGateClosed(t *testing.T) {
	gate := &Gate{}
	store := &Store{gates: map[string]*Gate{"channel": gate}}
	store.registerGate(gate)
	var barrier *TransportAdmissionBarrier
	channel := &Channel{Store: store, Gate: gate, Publish: func(*channelconfig.Bundle) error {
		barrier = store.BeginTransportAdmission()
		return nil
	}}
	store.mu.Lock()
	err := channel.publishRecovered(nil)
	store.mu.Unlock()
	require.ErrorContains(t, err, "transport admission is fenced")
	require.ErrorIs(t, err, ErrTransportRecoveryPending)
	require.False(t, gate.isOpen())
	barrier.Drain()
	barrier.Release()
}

func TestTransportBarrierDrainsExistingPublicationAndRejectsNew(t *testing.T) {
	store := &Store{}
	end, err := store.beginPublication()
	require.NoError(t, err)
	barrier := store.BeginTransportAdmission()
	_, err = store.beginPublication()
	require.ErrorIs(t, err, ErrTransportRecoveryPending)
	drained := make(chan struct{})
	go func() { barrier.Drain(); close(drained) }()
	select {
	case <-drained:
		t.Fatal("barrier drained while an earlier publisher was running")
	case <-time.After(20 * time.Millisecond):
	}
	end()
	end()
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
		t.Fatal("barrier did not drain after the publisher finished")
	}
	barrier.Release()
	end, err = store.beginPublication()
	require.NoError(t, err)
	end()
}

func TestTransportBarrierOverlapsProtectedPublication(t *testing.T) {
	gate := &Gate{}
	store := &Store{gates: map[string]*Gate{"channel": gate}}
	store.registerGate(gate)
	entered, resume := make(chan struct{}), make(chan struct{})
	channel := &Channel{Store: store, Gate: gate, Publish: func(*channelconfig.Bundle) error {
		close(entered)
		<-resume
		return nil
	}}
	publication := make(chan error, 1)
	go func() {
		store.mu.Lock()
		defer store.mu.Unlock()
		publication <- channel.publishRecovered(nil)
	}()
	<-entered
	barrier := store.BeginTransportAdmission()
	drained := make(chan struct{})
	go func() { barrier.Drain(); close(drained) }()
	select {
	case <-drained:
		close(resume)
		t.Fatal("retirement must wait for the active protected publisher")
	case <-time.After(20 * time.Millisecond):
	}
	close(resume)
	err := <-publication
	require.ErrorContains(t, err, "transport admission is fenced")
	require.ErrorIs(t, err, ErrTransportRecoveryPending)
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
		t.Fatal("retirement did not observe publisher completion")
	}
	require.False(t, gate.isOpen())
	barrier.Release()
}

func TestPostCommitWorkerOwnsAdmissionBarrierUntilPublication(t *testing.T) {
	gate := &Gate{}
	store := &Store{gates: map[string]*Gate{"channel": gate}}
	store.registerGate(gate)
	require.True(t, gate.publish(nil))
	_, _, releaseLease, ok := gate.Acquire()
	require.True(t, ok)
	barrier := store.BeginTransportAdmission()
	barrier.Release() // Undrained leases must keep the barrier in place.
	require.False(t, gate.publish(nil))
	prepared := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- store.CoordinateBaselineTransportAfterBarrier(barrier, func() (func() error, error) {
			close(prepared)
			return func() error { return nil }, nil
		}, func() (func(), error) { return func() {}, nil })
	}()
	select {
	case <-prepared:
		t.Fatal("post-commit worker prepared before old leases drained")
	case <-time.After(20 * time.Millisecond):
	}
	barrier.Release() // A claimed barrier may only be released by its worker.
	require.False(t, gate.publish(nil))
	releaseLease()
	select {
	case err := <-result:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("post-commit worker did not finish")
	}
	require.False(t, gate.isOpen())
	require.True(t, gate.publish(nil))
	require.ErrorContains(t, store.CoordinateBaselineTransportAfterBarrier(barrier, nil), "unclaimed admission barrier")
}

func TestConcurrentTransportWorkersSerialize(t *testing.T) {
	store := &Store{}
	first, second := store.BeginTransportAdmission(), store.BeginTransportAdmission()
	entered, resume := make(chan struct{}), make(chan struct{})
	firstResult, secondResult := make(chan error, 1), make(chan error, 1)
	fence := func() (func(), error) { return func() {}, nil }
	go func() {
		firstResult <- store.CoordinateBaselineTransportAfterBarrier(first, func() (func() error, error) {
			close(entered)
			<-resume
			return func() error { return nil }, nil
		}, fence)
	}()
	<-entered
	secondPrepared := make(chan struct{})
	go func() {
		secondResult <- store.CoordinateBaselineTransportAfterBarrier(second, func() (func() error, error) {
			close(secondPrepared)
			return func() error { return nil }, nil
		}, fence)
	}()
	select {
	case <-secondPrepared:
		t.Fatal("concurrent publication prepared before the first finished")
	case <-secondResult:
		t.Fatal("concurrent publication failed instead of waiting")
	case <-time.After(20 * time.Millisecond):
	}
	close(resume)
	require.NoError(t, <-firstResult)
	require.NoError(t, <-secondResult)
	require.Zero(t, store.transportBarriers.Load())
}

func TestFailedTransportWorkerWakesWaitersAndRetainsAdmission(t *testing.T) {
	store := &Store{}
	first, second := store.BeginTransportAdmission(), store.BeginTransportAdmission()
	entered, resume := make(chan struct{}), make(chan struct{})
	firstResult, secondResult := make(chan error, 1), make(chan error, 1)
	go func() {
		firstResult <- store.CoordinateBaselineTransportAfterBarrier(first, func() (func() error, error) {
			return func() error { close(entered); <-resume; return errors.New("publication failed") }, nil
		}, func() (func(), error) { return func() {}, nil })
	}()
	<-entered
	go func() {
		secondResult <- store.CoordinateBaselineTransportAfterBarrier(second, func() (func() error, error) {
			t.Error("waiter prepared after a failed publication")
			return func() error { return nil }, nil
		}, func() (func(), error) { return func() {}, nil })
	}()
	close(resume)
	require.ErrorContains(t, <-firstResult, "publication failed")
	select {
	case err := <-secondResult:
		require.ErrorContains(t, err, "requires recovery")
	case <-time.After(5 * time.Second):
		t.Fatal("waiting worker did not observe failure")
	}
	require.GreaterOrEqual(t, store.transportBarriers.Load(), int64(2))
}

func TestPostCommitPreparationFailureBlocksLaterPublication(t *testing.T) {
	store := &Store{}
	first, second := store.BeginTransportAdmission(), store.BeginTransportAdmission()
	fence := func() (func(), error) { return func() {}, nil }
	err := store.CoordinateBaselineTransportAfterBarrier(first, func() (func() error, error) {
		return nil, errors.New("invalid committed configuration")
	}, fence)
	require.ErrorContains(t, err, "invalid committed configuration")
	err = store.CoordinateBaselineTransportAfterBarrier(second, func() (func() error, error) {
		t.Fatal("later publication cannot bypass a failed committed transition")
		return nil, nil
	}, fence)
	require.ErrorContains(t, err, "requires recovery")
	require.Equal(t, int64(2), store.transportBarriers.Load())
}

func TestFenceTransportAdmissionCancelsAllBeforeDraining(t *testing.T) {
	first, second := &Gate{}, &Gate{}
	first.publish(nil)
	second.publish(nil)
	_, firstContext, releaseFirst, ok := first.Acquire()
	require.True(t, ok)
	_, secondContext, releaseSecond, ok := second.Acquire()
	require.True(t, ok)
	store := &Store{gates: map[string]*Gate{"first": first, "second": second}}
	type result struct {
		release func()
		err     error
	}
	finished := make(chan result, 1)
	go func() {
		release, err := store.FenceTransportAdmission()
		finished <- result{release: release, err: err}
	}()
	for _, ctx := range []interface{ Done() <-chan struct{} }{firstContext, secondContext} {
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("transport fence did not cancel all generations")
		}
	}
	_, _, _, ok = first.Acquire()
	require.False(t, ok)
	_, _, _, ok = second.Acquire()
	require.False(t, ok)
	releaseFirst()
	select {
	case <-finished:
		t.Fatal("transport fence returned before all leases drained")
	case <-time.After(20 * time.Millisecond):
	}
	releaseSecond()
	var fence result
	select {
	case fence = <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("transport fence did not finish after leases drained")
	}
	require.NoError(t, fence.err)
	_, err := store.FenceTransportAdmission()
	require.ErrorContains(t, err, "already fenced")
	fence.release()
	fence.release()
	_, _, _, ok = first.Acquire()
	require.False(t, ok, "releasing the transport fence must not reopen admission")
	_, _, _, ok = second.Acquire()
	require.False(t, ok, "releasing the transport fence must not reopen admission")
}

func TestTransportFencePreventsRecoveredPublication(t *testing.T) {
	gate := &Gate{}
	store := &Store{gates: map[string]*Gate{"channel": gate}}
	called := 0
	channel := &Channel{Store: store, Gate: gate, Publish: func(*channelconfig.Bundle) error {
		called++
		return nil
	}}
	release, err := store.FenceTransportAdmission()
	require.NoError(t, err)
	store.mu.Lock()
	err = channel.publishRecovered(nil)
	store.mu.Unlock()
	require.ErrorContains(t, err, "transport admission is fenced")
	require.Zero(t, called)
	_, _, _, ok := gate.Acquire()
	require.False(t, ok)
	release()
	store.mu.Lock()
	err = channel.publishRecovered(nil)
	store.mu.Unlock()
	require.NoError(t, err)
	require.Equal(t, 1, called)
	_, _, done, ok := gate.Acquire()
	require.True(t, ok)
	done()
}

func TestTransportFenceBlocksOrdererReplayCompletion(t *testing.T) {
	gate := &Gate{}
	store := &Store{gates: map[string]*Gate{"channel": gate}}
	channel := &Channel{ID: "channel", Store: store, Gate: gate}
	release, err := store.FenceTransportAdmission()
	require.NoError(t, err)
	err = channel.CompleteOrdererReplay()
	require.ErrorContains(t, err, "protected transport admission is fenced")
	require.False(t, channel.Ready())
	release()
	require.False(t, channel.Ready(), "releasing the fence must not mark Raft ready")
}

func TestTransportFenceRejectsQueuedRaftReplay(t *testing.T) {
	gate := &Gate{}
	store := &Store{gates: map[string]*Gate{"channel": gate}}
	channel := &Channel{ID: "channel", Store: store, Gate: gate}
	previous := channel.TransportEpoch()
	release, err := store.FenceTransportAdmission()
	require.NoError(t, err)
	duringFence := channel.TransportEpoch()
	require.ErrorIs(t, channel.CompleteOrdererReplayAtTransportEpoch(previous), ErrTransportRecoveryPending)
	release()
	require.ErrorIs(t, channel.CompleteOrdererReplayAtTransportEpoch(previous), ErrTransportRecoveryPending)
	require.ErrorIs(t, channel.CompleteOrdererReplayAtTransportEpoch(duringFence), ErrTransportRecoveryPending)
	require.False(t, channel.Ready())
}

func TestBaselineTransportPublicationFailureRetainsFences(t *testing.T) {
	gate := &Gate{}
	gate.publish(nil)
	store := &Store{gates: map[string]*Gate{"channel": gate}}
	var released bool
	err := store.CoordinateBaselineTransport(func() (func() error, error) {
		require.True(t, gate.isOpen(), "preparation must happen before admission closes")
		return func() error {
			require.True(t, store.transportFenced)
			require.False(t, gate.isOpen())
			return errors.New("baseline block became stale")
		}, nil
	}, func() (func(), error) {
		require.False(t, gate.isOpen())
		return func() { released = true }, nil
	})
	require.ErrorContains(t, err, "baseline block became stale")
	require.True(t, store.transportFenced)
	require.False(t, released)
	err = store.CoordinateBaselineTransport(func() (func() error, error) { return func() error { return nil }, nil },
		func() (func(), error) { return func() {}, nil })
	require.ErrorContains(t, err, "requires recovery")
}
