// SPDX-License-Identifier: Apache-2.0

package comm

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric/gossip/common"
	"github.com/hyperledger/fabric/gossip/protoext"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type fencedDialFactory struct {
	started chan struct{}
	resume  chan struct{}
	created *connection
}

func (f *fencedDialFactory) createConnection(_ string, id common.PKIidType) (*connection, error) {
	close(f.started)
	<-f.resume
	f.created = newConnection(nil, nil, nil, disabledMetrics, ConnConfig{})
	f.created.pkiID = id
	return f.created, nil
}

func TestTransportFenceRejectsDialCrossingPublication(t *testing.T) {
	factory := &fencedDialFactory{started: make(chan struct{}), resume: make(chan struct{})}
	store := newConnStore(factory, flogging.MustGetLogger("test"), ConnConfig{}, disabledMetrics)
	result := make(chan error, 1)
	go func() {
		_, err := store.getConnection(&RemotePeer{Endpoint: "example:7051", PKIID: []byte("peer")})
		result <- err
	}()
	<-factory.started
	release, err := store.fenceAndRetire()
	require.NoError(t, err)
	_, err = store.fenceAndRetire()
	require.Error(t, err)
	_, err = store.getConnection(&RemotePeer{Endpoint: "example:7051", PKIID: []byte("peer")})
	require.Error(t, err)
	release()
	close(factory.resume)
	require.Error(t, <-result)
	require.Zero(t, store.connNum())
	select {
	case <-factory.created.stopChan:
	default:
		t.Fatal("old-generation dial was not closed")
	}
	current, err := store.connectionGeneration()
	require.NoError(t, err)
	fresh, err := store.onConnectedAtGeneration(noopServerStream{}, &protoext.ConnectionInfo{ID: []byte("peer")}, disabledMetrics, current)
	require.NoError(t, err)
	reused, err := store.getConnection(&RemotePeer{Endpoint: "example:7051", PKIID: []byte("peer")})
	require.NoError(t, err)
	require.Same(t, fresh, reused)
	fresh.close()
}

func TestTransportFenceRetiresIncomingAndRejectsOldAuthentication(t *testing.T) {
	store := newConnStore(nil, flogging.MustGetLogger("test"), ConnConfig{}, disabledMetrics)
	info := &protoext.ConnectionInfo{ID: []byte("peer")}
	oldGeneration, err := store.connectionGeneration()
	require.NoError(t, err)
	_, directContext, err := store.directOperationGeneration()
	require.NoError(t, err)
	conn, err := store.onConnectedAtGeneration(noopServerStream{}, info, disabledMetrics, oldGeneration)
	require.NoError(t, err)
	release, err := store.fenceAndRetire()
	require.NoError(t, err)
	require.ErrorIs(t, directContext.Err(), context.Canceled)
	select {
	case <-conn.stopChan:
	default:
		t.Fatal("old inbound stream was not retired")
	}
	_, err = store.connectionGeneration()
	require.Error(t, err)
	release()
	release()
	require.Error(t, store.checkConnectionGeneration(oldGeneration))
	_, err = store.onConnectedAtGeneration(noopServerStream{}, info, disabledMetrics, oldGeneration)
	require.Error(t, err)
	current, err := store.connectionGeneration()
	require.NoError(t, err)
	require.NoError(t, store.checkConnectionGeneration(current))
	_, freshContext, err := store.directOperationGeneration()
	require.NoError(t, err)
	require.NoError(t, freshContext.Err())
	conn, err = store.onConnectedAtGeneration(noopServerStream{}, info, disabledMetrics, current)
	require.NoError(t, err)
	conn.close()
}

func TestTransportFencePreservesOutstandingReceiveAccounting(t *testing.T) {
	budget := &sharedRecvBudget{max: 1 << 20}
	store := newConnStore(nil, flogging.MustGetLogger("test"), ConnConfig{sharedRecvBudget: budget}, disabledMetrics)
	generation, err := store.connectionGeneration()
	require.NoError(t, err)
	conn, err := store.onConnectedAtGeneration(noopServerStream{}, &protoext.ConnectionInfo{ID: []byte("peer")}, disabledMetrics, generation)
	require.NoError(t, err)
	message, err := protoext.EnvelopeToGossipMessage(makeDataEnvelope(64))
	require.NoError(t, err)
	require.True(t, conn.admitReceivedBytes(message))
	charged := budget.inFlight.Load()
	require.Positive(t, charged)
	release, err := store.fenceAndRetire()
	require.NoError(t, err)
	require.Equal(t, charged, budget.deadTotal.Load())
	conn.releaseReceivedBytes(message)
	require.Zero(t, budget.inFlight.Load())
	require.Zero(t, budget.deadTotal.Load())
	release()
}

func TestTransportFenceRetiresRealGossipConnection(t *testing.T) {
	sender, _ := newCommInstance(t, naiveSec)
	receiver, port := newCommInstance(t, naiveSec)
	t.Cleanup(sender.Stop)
	t.Cleanup(receiver.Stop)
	endpoint := fmt.Sprintf("127.0.0.1:%d", port)
	peer := &RemotePeer{Endpoint: endpoint, PKIID: []byte(endpoint)}
	store := sender.(*commGRPC).connStore
	old, err := store.getConnection(peer)
	require.NoError(t, err)
	release, err := sender.(*commGRPC).FenceTransport()
	require.NoError(t, err)
	select {
	case <-old.stopChan:
	default:
		t.Fatal("established gossip connection was not retired")
	}
	_, err = store.getConnection(peer)
	require.Error(t, err)
	require.Error(t, sender.Probe(peer))
	_, err = sender.Handshake(peer)
	require.Error(t, err)
	release()
	fresh, err := store.getConnection(peer)
	require.NoError(t, err)
	require.NotSame(t, old, fresh)
	require.Eventually(t, func() bool { return sender.Probe(peer) == nil }, 5*time.Second, 100*time.Millisecond)
	require.Eventually(t, func() bool {
		_, err := sender.Handshake(peer)
		return err == nil
	}, 5*time.Second, 100*time.Millisecond)
}

func TestTransportFenceRejectsDirectOperationsStartedEarlier(t *testing.T) {
	for _, operation := range []string{"probe", "handshake"} {
		t.Run(operation, func(t *testing.T) {
			sender, _ := newCommInstance(t, naiveSec)
			receiver, port := newCommInstance(t, naiveSec)
			t.Cleanup(sender.Stop)
			t.Cleanup(receiver.Stop)
			impl := sender.(*commGRPC)
			impl.dialTimeout = 3 * time.Second
			impl.connTimeout = 3 * time.Second
			original := impl.secureDialOpts
			started, resume := make(chan struct{}), make(chan struct{})
			impl.secureDialOpts = func() []grpc.DialOption {
				close(started)
				<-resume
				return original()
			}
			endpoint := fmt.Sprintf("127.0.0.1:%d", port)
			peer := &RemotePeer{Endpoint: endpoint, PKIID: []byte(endpoint)}
			result := make(chan error, 1)
			go func() {
				if operation == "probe" {
					result <- sender.Probe(peer)
				} else {
					_, err := sender.Handshake(peer)
					result <- err
				}
			}()
			<-started
			release, err := impl.FenceTransport()
			require.NoError(t, err)
			release()
			close(resume)
			require.ErrorContains(t, <-result, "crossed a trust publication")
		})
	}
}
