/*
Copyright IBM Corp. 2017 All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package cluster_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hyperledger/fabric-lib-go/common/metrics/disabled"
	"github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	commutils "github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/hyperledger/fabric/orderer/common/cluster"
	"github.com/hyperledger/fabric/orderer/common/cluster/mocks"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

type gatedAcceptListener struct {
	net.Listener
	accepted chan struct{}
	resume   chan struct{}
	once     sync.Once
}

func (l *gatedAcceptListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.once.Do(func() { close(l.accepted) })
	<-l.resume
	return conn, nil
}

func TestAuthConnectionManagerRejectsDialCrossingFence(t *testing.T) {
	keypair, err := ca.NewServerCertKeyPair("127.0.0.1")
	require.NoError(t, err)
	certificate, err := tls.X509KeyPair(keypair.Cert, keypair.Key)
	require.NoError(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	accepted, resume := make(chan struct{}), make(chan struct{})
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{certificate}})))
	defer server.Stop()
	go server.Serve(&gatedAcceptListener{Listener: listener, accepted: accepted, resume: resume})
	manager := cluster.NewConnectionMgr(commutils.ClientConfig{
		DialTimeout: 5 * time.Second,
		SecOpts:     commutils.SecureOptions{UseTLS: true},
	})
	result := make(chan error, 1)
	go func() {
		_, err := manager.Connect(listener.Addr().String(), [][]byte{ca.CertBytes()})
		result <- err
	}()
	select {
	case <-accepted:
	case <-time.After(5 * time.Second):
		close(resume)
		t.Fatal("connection did not reach TLS handshake")
	}
	release, err := manager.FenceAndRetire()
	require.NoError(t, err)
	release()
	close(resume)
	select {
	case err := <-result:
		require.ErrorContains(t, err, "dial crossed trust generation")
	case <-time.After(10 * time.Second):
		t.Fatal("dial did not complete")
	}
}

func TestRemoteContextRetireCancelsPendingAndRejectsNewStreams(t *testing.T) {
	started := make(chan struct{})
	rc := &cluster.RemoteContext{
		ProbeConn: func(*grpc.ClientConn) error { return nil },
		GetStreamFunc: func(ctx context.Context) (cluster.StepClientStream, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	result := make(chan error, 1)
	go func() {
		_, err := rc.NewStream(time.Second)
		result <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("stream creation did not start")
	}
	rc.Retire()
	select {
	case err := <-result:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("abort did not cancel stream creation")
	}
	_, err := rc.NewStream(time.Second)
	require.ErrorContains(t, err, "aborted")
}

func TestRemoteContextRetireCancelsStreamAuthentication(t *testing.T) {
	started := make(chan struct{})
	rc := &cluster.RemoteContext{
		ProbeConn: func(*grpc.ClientConn) error { return nil },
		GetStreamFunc: func(ctx context.Context) (cluster.StepClientStream, error) {
			stream := &mocks.StepClientStream{}
			stream.On("Context").Return(ctx)
			stream.On("Auth").Run(func(mock.Arguments) {
				close(started)
				<-ctx.Done()
			}).Return(context.Canceled)
			return stream, nil
		},
	}
	result := make(chan error, 1)
	go func() {
		_, err := rc.NewStream(time.Second)
		result <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("stream authentication did not start")
	}
	rc.Retire()
	select {
	case err := <-result:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("retirement did not cancel stream authentication")
	}
}

func TestRemoteContextRetireClosesEstablishedStream(t *testing.T) {
	node1 := newTestNode(t)
	defer node1.stop()
	node2 := newTestNode(t)
	defer node2.stop()
	nodes := []cluster.RemoteNode{node1.nodeInfo, node2.nodeInfo}
	node1.c.Configure(testChannel, nodes)
	node2.c.Configure(testChannel, nodes)
	rc, err := node1.c.Remote(testChannel, node2.nodeInfo.ID)
	require.NoError(t, err)
	stream := assertEventualEstablishStream(t, rc)
	require.False(t, stream.Canceled())
	rc.Retire()
	require.True(t, stream.Canceled())
	require.ErrorContains(t, stream.Send(&orderer.StepRequest{}), "aborted")
	_, err = rc.NewStream(time.Second)
	require.ErrorContains(t, err, "aborted")
}

func TestCommFenceRetiresRemoteContextsAndReconnects(t *testing.T) {
	node1 := newTestNode(t)
	defer node1.stop()
	node2 := newTestNode(t)
	defer node2.stop()
	nodes := []cluster.RemoteNode{node1.nodeInfo, node2.nodeInfo}
	node1.c.Configure(testChannel, nodes)
	node2.c.Configure(testChannel, nodes)
	secondChannel := testChannel + "-second"
	node1.c.Configure(secondChannel, nodes)
	node2.c.Configure(secondChannel, nodes)
	old, err := node1.c.Remote(testChannel, node2.nodeInfo.ID)
	require.NoError(t, err)
	stream := assertEventualEstablishStream(t, old)
	second, err := node1.c.Remote(secondChannel, node2.nodeInfo.ID)
	require.NoError(t, err)
	secondStream := assertEventualEstablishStream(t, second)
	release, err := node1.c.FenceAndRetireConnections()
	require.NoError(t, err)
	require.True(t, stream.Canceled())
	require.True(t, secondStream.Canceled())
	require.ErrorContains(t, stream.Send(&orderer.StepRequest{}), "aborted")
	_, err = node1.c.Remote(testChannel, node2.nodeInfo.ID)
	require.ErrorContains(t, err, "acquisition fenced")
	release()
	fresh, err := node1.c.Remote(testChannel, node2.nodeInfo.ID)
	require.NoError(t, err)
	require.NotSame(t, old, fresh)
	newStream := assertEventualEstablishStream(t, fresh)
	require.False(t, newStream.Canceled())
}

func TestCommFenceRejectsActiveContextWhileAnotherDialIsPending(t *testing.T) {
	node1 := newTestNode(t)
	defer node1.stop()
	node2 := newTestNode(t)
	defer node2.stop()
	nodes := []cluster.RemoteNode{node1.nodeInfo, node2.nodeInfo}
	node1.c.Configure(testChannel, nodes)
	mapping := node1.c.Chan2Members[testChannel]
	mapping.ByID(node2.nodeInfo.ID).Deactivate()
	started, complete := make(chan struct{}), make(chan struct{})
	var completeOnce sync.Once
	defer completeOnce.Do(func() { close(complete) })
	conn, err := grpc.NewClient("passthrough:///127.0.0.1:1", grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	dialer := &mocks.SecureDialer{}
	dialer.On("Dial", mock.Anything, mock.Anything).Run(func(mock.Arguments) {
		close(started)
		<-complete
	}).Return(conn, nil).Once()
	oldStore := node1.c.Connections
	defer func() { _, _ = oldStore.FenceAndRetire() }()
	node1.c.Connections = cluster.NewConnectionStore(dialer, &disabled.Gauge{})
	dialResult := make(chan error, 1)
	go func() {
		_, err := node1.c.Remote(testChannel, node2.nodeInfo.ID)
		dialResult <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("dial did not start")
	}
	type fenceResult struct {
		release func()
		err     error
	}
	fenced := make(chan fenceResult, 1)
	go func() {
		release, err := node1.c.FenceAndRetireConnections()
		fenced <- fenceResult{release, err}
	}()
	require.Eventually(t, func() bool {
		_, err := node1.c.Remote(testChannel, node1.nodeInfo.ID)
		return err != nil && strings.Contains(err.Error(), "acquisition fenced")
	}, 5*time.Second, time.Millisecond, "an already-active context bypassed the communicator fence")
	completeOnce.Do(func() { close(complete) })
	select {
	case err := <-dialResult:
		require.ErrorContains(t, err, "crossed trust generation")
	case <-time.After(5 * time.Second):
		t.Fatal("old dial did not finish")
	}
	select {
	case result := <-fenced:
		require.NoError(t, result.err)
		result.release()
	case <-time.After(5 * time.Second):
		t.Fatal("retirement did not finish")
	}
}

func TestCommFenceFailureKeepsActiveContextClosed(t *testing.T) {
	node := newTestNode(t)
	defer node.stop()
	node.c.Configure(testChannel, []cluster.RemoteNode{node.nodeInfo})
	_, err := node.c.Remote(testChannel, node.nodeInfo.ID)
	require.NoError(t, err)
	releaseStore, err := node.c.Connections.FenceAndRetire()
	require.NoError(t, err)
	defer releaseStore()
	_, err = node.c.FenceAndRetireConnections()
	require.ErrorContains(t, err, "already fenced")
	_, err = node.c.Remote(testChannel, node.nodeInfo.ID)
	require.ErrorContains(t, err, "acquisition fenced")
	_, err = node.c.FenceAndRetireConnections()
	require.ErrorContains(t, err, "already fenced")
}

func TestConnectionStoreFencesOldDial(t *testing.T) {
	started := make(chan struct{})
	complete := make(chan struct{})
	dialer := &mocks.SecureDialer{}
	conn, err := grpc.NewClient("passthrough:///127.0.0.1:1", grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	dialer.On("Dial", mock.Anything, mock.Anything).Run(func(mock.Arguments) {
		close(started)
		<-complete
	}).Return(conn, nil).Once()
	store := cluster.NewConnectionStore(dialer, &disabled.Gauge{})
	result := make(chan error, 1)
	go func() {
		_, err := store.Connection("endpoint", []byte("certificate"))
		result <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("dial did not start")
	}
	release, err := store.FenceAndRetire()
	require.NoError(t, err)
	_, err = store.Connection("endpoint", []byte("certificate"))
	require.ErrorContains(t, err, "acquisition fenced")
	release()
	close(complete)
	select {
	case err := <-result:
		require.ErrorContains(t, err, "crossed trust generation")
	case <-time.After(5 * time.Second):
		t.Fatal("old-generation dial did not return")
	}
	require.Equal(t, connectivity.Shutdown, conn.GetState())
	require.Equal(t, 0, store.Connections.Size())
}

func TestConnectionStoreOldDialCannotReplaceNewGeneration(t *testing.T) {
	started := make(chan struct{})
	complete := make(chan struct{})
	dialer := &mocks.SecureDialer{}
	oldConn, err := grpc.NewClient("passthrough:///127.0.0.1:1", grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	newConn, err := grpc.NewClient("passthrough:///127.0.0.1:2", grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = newConn.Close() })
	dialer.On("Dial", mock.Anything, mock.Anything).Run(func(mock.Arguments) {
		close(started)
		<-complete
	}).Return(oldConn, nil).Once()
	dialer.On("Dial", mock.Anything, mock.Anything).Return(newConn, nil).Once()
	store := cluster.NewConnectionStore(dialer, &disabled.Gauge{})
	result := make(chan error, 1)
	go func() {
		_, err := store.Connection("endpoint", []byte("certificate"))
		result <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("old dial did not start")
	}
	release, err := store.FenceAndRetire()
	require.NoError(t, err)
	release()
	fresh, err := store.Connection("endpoint", []byte("certificate"))
	require.NoError(t, err)
	require.Same(t, newConn, fresh)
	close(complete)
	select {
	case err := <-result:
		require.ErrorContains(t, err, "crossed trust generation")
	case <-time.After(5 * time.Second):
		t.Fatal("old dial did not return")
	}
	reused, err := store.Connection("endpoint", []byte("certificate"))
	require.NoError(t, err)
	require.Same(t, newConn, reused)
	require.Equal(t, connectivity.Shutdown, oldConn.GetState())
}

func TestConnectionStoreRetiresCachedConnection(t *testing.T) {
	dialer := &mocks.SecureDialer{}
	conn, err := grpc.NewClient("passthrough:///127.0.0.1:1", grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	dialer.On("Dial", mock.Anything, mock.Anything).Return(conn, nil).Once()
	store := cluster.NewConnectionStore(dialer, &disabled.Gauge{})
	obtained, err := store.Connection("endpoint", []byte("certificate"))
	require.NoError(t, err)
	require.Same(t, conn, obtained)
	release, err := store.FenceAndRetire()
	require.NoError(t, err)
	require.Equal(t, connectivity.Shutdown, conn.GetState())
	require.Equal(t, 0, store.Connections.Size())
	_, err = store.Connection("endpoint", []byte("certificate"))
	require.ErrorContains(t, err, "acquisition fenced")
	release()
}

func TestConnectionStoreSeparatesEndpointsAndDisconnectsCertificate(t *testing.T) {
	dialer := &mocks.SecureDialer{}
	first, err := grpc.NewClient("passthrough:///127.0.0.1:1", grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	second, err := grpc.NewClient("passthrough:///127.0.0.1:2", grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	dialer.On("Dial", "first", mock.Anything).Return(first, nil).Once()
	dialer.On("Dial", "second", mock.Anything).Return(second, nil).Once()
	store := cluster.NewConnectionStore(dialer, &disabled.Gauge{})
	certificate := []byte("same certificate")
	gotFirst, err := store.Connection("first", certificate)
	require.NoError(t, err)
	gotSecond, err := store.Connection("second", certificate)
	require.NoError(t, err)
	require.Same(t, first, gotFirst)
	require.Same(t, second, gotSecond)
	store.Disconnect(certificate)
	require.Equal(t, connectivity.Shutdown, first.GetState())
	require.Equal(t, connectivity.Shutdown, second.GetState())
	require.Zero(t, store.Connections.Size())
}

func TestConnectionStoreRejectsMissingRemoteCertificate(t *testing.T) {
	dialer := &mocks.SecureDialer{}
	dialer.On("Dial", "endpoint", mock.Anything).Run(func(args mock.Arguments) {
		verify := args.Get(1).(cluster.RemoteVerifier)
		require.ErrorContains(t, verify(nil, [][]*x509.Certificate{}), "presented no TLS certificate")
	}).Return(nil, errors.New("handshake rejected")).Once()
	store := cluster.NewConnectionStore(dialer, &disabled.Gauge{})
	_, err := store.Connection("endpoint", []byte("expected certificate"))
	require.ErrorContains(t, err, "handshake rejected")
}

func TestConnectionStoreDisconnectInvalidatesPendingDial(t *testing.T) {
	started := make(chan struct{})
	complete := make(chan struct{})
	dialer := &mocks.SecureDialer{}
	conn, err := grpc.NewClient("passthrough:///127.0.0.1:1", grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	dialer.On("Dial", mock.Anything, mock.Anything).Run(func(mock.Arguments) {
		close(started)
		<-complete
	}).Return(conn, nil).Once()
	store := cluster.NewConnectionStore(dialer, &disabled.Gauge{})
	result := make(chan error, 1)
	go func() {
		_, err := store.Connection("endpoint", []byte("certificate"))
		result <- err
	}()
	<-started
	store.Disconnect([]byte("certificate"))
	close(complete)
	require.ErrorContains(t, <-result, "crossed trust generation")
	require.Equal(t, connectivity.Shutdown, conn.GetState())
}

func TestConcurrentConnections(t *testing.T) {
	// Scenario: Have 100 goroutines try to create a connection together at the same time,
	// wait until one of them succeeds, and then wait until they all return,
	// and also ensure they all return the same connection reference
	n := 100
	var wg sync.WaitGroup
	errs := make(chan error, n)
	dialer := &mocks.SecureDialer{}
	conn := &grpc.ClientConn{}
	dialer.On("Dial", mock.Anything, mock.Anything).Return(conn, nil)
	connStore := cluster.NewConnectionStore(dialer, &disabled.Gauge{})
	for range n {
		wg.Go(func() {
			conn2, err := connStore.Connection("", nil)
			if err != nil {
				errs <- err
				return
			}
			if conn2 != conn {
				errs <- errors.New("connections differ")
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	dialer.AssertNumberOfCalls(t, "Dial", 1)
}

type connectionMapperSpy struct {
	lookupDelay   chan struct{}
	lookupInvoked chan struct{}
	cluster.ConnectionMapper
}

func (cms *connectionMapperSpy) Lookup(cert []byte) (*grpc.ClientConn, bool) {
	// Signal that Lookup() has been invoked
	select {
	case cms.lookupInvoked <- struct{}{}:
	default:
	}
	// Wait for the main test to signal to advance.
	// This is needed because we need to ensure that all instances
	// of the connectionMapperSpy invoked Lookup()
	<-cms.lookupDelay
	return cms.ConnectionMapper.Lookup(cert)
}

func TestConcurrentLookupMiss(t *testing.T) {
	// Scenario: 2 concurrent connection attempts are made,
	// and the first 2 Lookup operations are delayed,
	// which makes the connection store attempt to connect
	// at the same time twice.
	// A single connection should be created regardless.

	dialer := &mocks.SecureDialer{}
	conn := &grpc.ClientConn{}
	dialer.On("Dial", mock.Anything, mock.Anything).Return(conn, nil)

	connStore := cluster.NewConnectionStore(dialer, &disabled.Gauge{})
	// Wrap the connection mapping with a spy that intercepts Lookup() invocations
	spy := &connectionMapperSpy{
		ConnectionMapper: connStore.Connections,
		lookupDelay:      make(chan struct{}, 2),
		lookupInvoked:    make(chan struct{}, 2),
	}
	connStore.Connections = spy

	var goroutinesExited sync.WaitGroup
	errs := make(chan error, 2)

	for range 2 {
		goroutinesExited.Go(func() {
			conn2, err := connStore.Connection("", nil)
			if err != nil {
				errs <- err
				return
			}
			if conn2 != conn {
				errs <- errors.New("connections differ")
			}
		})
	}
	// Wait for the Lookup() to be invoked by both
	// goroutines
	<-spy.lookupInvoked
	<-spy.lookupInvoked
	// Signal the goroutines to finish the Lookup() invocations
	spy.lookupDelay <- struct{}{}
	spy.lookupDelay <- struct{}{}
	// Close the channel so that subsequent Lookup() operations won't be blocked
	close(spy.lookupDelay)
	// Wait for all goroutines to exit
	goroutinesExited.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
}
