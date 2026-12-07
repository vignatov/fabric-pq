//go:build linux

// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func workerBundle(t *testing.T) *channelconfig.Bundle {
	t.Helper()
	fixture := testfixture.New(t)
	genesis := testfixture.Genesis(t)
	bundle, err := channelconfig.NewBundle(testfixture.ChannelID, testfixture.Config(t, genesis), fixture.Crypto)
	require.NoError(t, err)
	return bundle
}

func TestPeerTransportWorkerHandsOffWithoutWaitingForRetirement(t *testing.T) {
	store := &activation.Store{}
	started, resume := make(chan struct{}), make(chan struct{})
	worker, err := newPeerTransportWorker(func() (*activation.TransportAdmissionBarrier, error) {
		return store.BeginTransportAdmission(), nil
	}, func(job peerTransportJob) error {
		close(started)
		<-resume
		job.barrier.Release()
		return nil
	}, func(string, error) { t.Error("unexpected worker error") })
	require.NoError(t, err)
	handoff, err := worker.start(testfixture.ChannelID, workerBundle(t), nil, false)
	require.NoError(t, err)
	select {
	case <-started:
		t.Fatal("worker ran before the durable-commit handoff")
	default:
	}
	require.NoError(t, handoff())
	require.ErrorContains(t, handoff(), "already consumed")
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not receive handoff")
	}
	close(resume)
}

func TestPeerTransportWorkerRecoveryWaitsAndRetainsFailure(t *testing.T) {
	store := &activation.Store{}
	started, resume := make(chan struct{}), make(chan struct{})
	failures := make(chan error, 1)
	worker, err := newPeerTransportWorker(func() (*activation.TransportAdmissionBarrier, error) {
		return store.BeginTransportAdmission(), nil
	}, func(peerTransportJob) error {
		close(started)
		<-resume
		return errors.New("injected publication failure")
	}, func(_ string, err error) { failures <- err })
	require.NoError(t, err)
	bundle := workerBundle(t)
	handoff, err := worker.start(testfixture.ChannelID, bundle, nil, true)
	require.NoError(t, err)
	result := make(chan error, 1)
	go func() { result <- handoff() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not start recovery")
	}
	select {
	case <-result:
		t.Fatal("recovery completed before publication")
	default:
	}
	close(resume)
	require.ErrorContains(t, <-result, "injected publication failure")
	require.ErrorContains(t, <-failures, "injected publication failure")
	_, err = worker.start(testfixture.ChannelID, bundle, nil, false)
	require.ErrorContains(t, err, "requires recovery")
}

func TestPeerTransportWorkerOverlapDoesNotPoisonLaterJobs(t *testing.T) {
	store := &activation.Store{}
	calls := 0
	firstProcessed := make(chan struct{})
	worker, err := newPeerTransportWorker(func() (*activation.TransportAdmissionBarrier, error) {
		return store.BeginTransportAdmission(), nil
	}, func(job peerTransportJob) error {
		calls++
		job.barrier.Release()
		if calls == 1 {
			close(firstProcessed)
			return activation.ErrTransportRecoveryPending
		}
		return nil
	}, func(string, error) {})
	require.NoError(t, err)
	bundle := workerBundle(t)
	first, err := worker.start(testfixture.ChannelID, bundle, nil, true)
	require.NoError(t, err)
	firstResult := make(chan error, 1)
	go func() { firstResult <- first() }()
	select {
	case <-firstProcessed:
	case <-time.After(5 * time.Second):
		t.Fatal("first overlapping publication did not run")
	}
	select {
	case <-firstResult:
		t.Fatal("recovery returned before the overlapping publication completed")
	default:
	}
	second, err := worker.start(testfixture.ChannelID, bundle, nil, true)
	require.NoError(t, err)
	require.NoError(t, second())
	require.NoError(t, <-firstResult)
}

func TestPeerTransportWorkerSerializesMixedHandoffs(t *testing.T) {
	fixture := testfixture.New(t)
	baseline, err := channelconfig.NewBundle("baseline", testfixture.Config(t, testfixture.Genesis(t)), fixture.Crypto)
	require.NoError(t, err)
	protected := workerBundle(t)
	store := &activation.Store{}
	entered := make(chan string, 2)
	completed := make(chan string, 2)
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	t.Cleanup(release)

	worker, err := newPeerTransportWorker(func() (*activation.TransportAdmissionBarrier, error) {
		return store.BeginTransportAdmission(), nil
	}, func(job peerTransportJob) error {
		entered <- job.channel
		if job.baseline != nil {
			<-resume
		}
		job.barrier.Release()
		completed <- job.channel
		return nil
	}, func(channel string, err error) { t.Errorf("%s: %v", channel, err) })
	require.NoError(t, err)
	baselineHandoff, err := worker.startBaseline("baseline", baseline,
		func(func() error) (func() error, error) { return func() error { return nil }, nil },
		func() error { return nil }, false, false)
	require.NoError(t, err)
	require.NoError(t, baselineHandoff())
	select {
	case channel := <-entered:
		require.Equal(t, "baseline", channel)
	case <-time.After(5 * time.Second):
		t.Fatal("baseline publication did not start")
	}
	protectedHandoff, err := worker.start(testfixture.ChannelID, protected, nil, false)
	require.NoError(t, err)
	require.NoError(t, protectedHandoff())
	worker.mu.Lock()
	queued := len(worker.queue)
	worker.mu.Unlock()
	require.Equal(t, 1, queued, "protected handoff must be queued while baseline publication is active")
	select {
	case channel := <-entered:
		t.Fatalf("%s entered publication while baseline was held", channel)
	default:
	}
	release()
	for _, expected := range []string{"baseline", testfixture.ChannelID} {
		select {
		case channel := <-completed:
			require.Equal(t, expected, channel)
		case <-time.After(5 * time.Second):
			t.Fatalf("%s publication did not finish", expected)
		}
	}
}

func TestPQ40B4PeerTransportWorkerQueuesCommittedHandoff(t *testing.T) {
	store := &activation.Store{}
	localEntered, allowLocal, networkEntered := make(chan struct{}), make(chan struct{}), make(chan struct{})
	allowPublication := sync.OnceFunc(func() { close(allowLocal) })
	t.Cleanup(allowPublication)
	worker, err := newPeerTransportWorker(func() (*activation.TransportAdmissionBarrier, error) {
		return store.BeginTransportAdmission(), nil
	}, func(job peerTransportJob) error {
		defer job.barrier.Release()
		if job.localTLS {
			return job.baselineAfter()
		}
		close(networkEntered)
		return nil
	}, func(channel string, err error) { t.Errorf("%s: %v", channel, err) })
	require.NoError(t, err)
	peer := &Peer{transportWorker: worker}
	localResult := make(chan error, 1)
	go func() {
		localResult <- peer.PublishLocalTransport(func() error {
			close(localEntered)
			<-allowLocal
			return nil
		})
	}()
	select {
	case <-localEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("local credential callback never acquired publication")
	}

	candidate := workerBundle(t)
	handoff, err := worker.start(testfixture.ChannelID, candidate, nil, false)
	require.NoError(t, err)
	worker.mu.Lock()
	beforeHandoff := len(worker.queue)
	worker.mu.Unlock()
	require.Zero(t, beforeHandoff, "a reservation alone must not publish a config")
	require.NoError(t, handoff())
	worker.mu.Lock()
	queued := append([]peerTransportJob(nil), worker.queue...)
	worker.mu.Unlock()
	require.Len(t, queued, 1)
	require.False(t, queued[0].localTLS)
	require.Equal(t, testfixture.ChannelID, queued[0].channel)
	require.True(t, proto.Equal(candidate.ConfigtxValidator().ConfigProto(), queued[0].expected))
	select {
	case <-networkEntered:
		t.Fatal("channel publication overlapped the held local publication")
	default:
	}

	allowPublication()
	select {
	case err := <-localResult:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("local credential publication did not return")
	}
	select {
	case <-networkEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("queued channel publication did not run after local publication")
	}
}

func TestPeerTransportWorkerPoisonClosesAdmissionOnce(t *testing.T) {
	store := &activation.Store{}
	begun := 0
	reported := make(chan error, 1)
	worker, err := newPeerTransportWorker(func() (*activation.TransportAdmissionBarrier, error) {
		begun++
		return store.BeginTransportAdmission(), nil
	}, func(peerTransportJob) error { return nil }, func(_ string, err error) { reported <- err })
	require.NoError(t, err)
	cause := errors.New("channel creation failed")
	worker.poison(cause)
	worker.poison(cause)
	require.Equal(t, 1, begun)
	require.ErrorIs(t, worker.check(), cause)
	require.ErrorIs(t, <-reported, cause)
	_, err = worker.start(testfixture.ChannelID, workerBundle(t), nil, false)
	require.ErrorIs(t, err, cause)
}

func TestPeerTransportWorkerPoisonUnblocksOverlappingRecovery(t *testing.T) {
	store := &activation.Store{}
	processed := make(chan struct{})
	worker, err := newPeerTransportWorker(func() (*activation.TransportAdmissionBarrier, error) {
		return store.BeginTransportAdmission(), nil
	}, func(job peerTransportJob) error {
		job.barrier.Release()
		close(processed)
		return activation.ErrTransportRecoveryPending
	}, func(string, error) {})
	require.NoError(t, err)
	handoff, err := worker.start(testfixture.ChannelID, workerBundle(t), nil, true)
	require.NoError(t, err)
	result := make(chan error, 1)
	go func() { result <- handoff() }()
	select {
	case <-processed:
	case <-time.After(5 * time.Second):
		t.Fatal("overlapping publication did not run")
	}
	cause := errors.New("another transition failed")
	worker.poison(cause)
	select {
	case err := <-result:
		require.ErrorIs(t, err, cause)
	case <-time.After(5 * time.Second):
		t.Fatal("failed overlap did not unblock recovery")
	}
}
