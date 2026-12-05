// SPDX-License-Identifier: Apache-2.0

package extcc

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/hyperledger/fabric/core/container/ccintf"
	"github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/stretchr/testify/require"
)

func TestPQ40B3CCAASFenceRetiresPendingWork(t *testing.T) {
	const id = "package"
	manager := NewManagedTransports(&Snapshot{connections: map[string]connectionCredential{id: {address: "old:1000"}}})
	initial, generation, retire, err := manager.acquire(id)
	require.NoError(t, err)
	require.Equal(t, "old:1000", initial.address)
	type result struct {
		open func()
		err  error
	}
	retired := make(chan result, 1)
	go func() {
		open, err := manager.FenceAndRetire()
		retired <- result{open, err}
	}()
	select {
	case <-generation.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("pending work was never cancelled")
	}
	require.ErrorIs(t, generation.Err(), context.Canceled)
	_, _, _, err = manager.acquire(id)
	require.ErrorContains(t, err, "fenced")
	select {
	case <-retired:
		t.Fatal("fence opened before the old generation released its work")
	default:
	}
	retire()
	completed := <-retired
	require.NoError(t, completed.err)
	require.NoError(t, manager.Publish(&Snapshot{connections: map[string]connectionCredential{id: {address: "new:1000"}}}))
	completed.open()
	next, nextGeneration, release, err := manager.acquire(id)
	require.NoError(t, err)
	defer release()
	require.NoError(t, nextGeneration.Err())
	require.Equal(t, "new:1000", next.address)
}

// An actual dial stays pending at a live listener until the existing peer
// publication boundary retires it. No stream can register using that dial.
func TestPQ40B3PendingCCAASTLSHandshakeIsRetired(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	ca, err := tlsgen.NewMLDSA65CA()
	require.NoError(t, err)
	pair, err := ca.NewClientCertKeyPair()
	require.NoError(t, err)
	client, err := tls.X509KeyPair(pair.Cert, pair.Key)
	require.NoError(t, err)
	const id = "b3-race"
	old := &Snapshot{connections: map[string]connectionCredential{id: {
		address: listener.Addr().String(), serverName: "127.0.0.1", client: client, roots: ca.CertBytes(),
	}}}
	manager := NewManagedTransports(old)
	runtime := &ExternalChaincodeRuntime{TransportPolicy: testManagedPolicy(t), Managed: manager}
	built := &ccintf.ChaincodeServerInfo{Managed: true, ClientConfig: comm.ClientConfig{
		DialTimeout: 10 * time.Second, SecOpts: comm.SecureOptions{UseTLS: true, RequireClientCert: true},
	}}
	var handlerCalled atomic.Bool
	dial := make(chan error, 1)
	go func() {
		dial <- runtime.Stream(id, built, trackedStreamHandler{called: &handlerCalled})
	}()
	tcp, ok := listener.(*net.TCPListener)
	require.True(t, ok)
	require.NoError(t, tcp.SetDeadline(time.Now().Add(3*time.Second)))
	accepted, err := listener.Accept()
	require.NoError(t, err)
	defer accepted.Close()
	require.NoError(t, accepted.SetReadDeadline(time.Now().Add(3*time.Second)))
	// The TLS record arrived but the server deliberately left the handshake pending.
	header := make([]byte, 1)
	_, err = accepted.Read(header)
	require.NoError(t, err)
	require.Equal(t, byte(22), header[0])
	open, err := manager.FenceAndRetire()
	require.NoError(t, err)
	require.ErrorContains(t, <-dial, "context canceled")
	require.False(t, handlerCalled.Load())
	require.NoError(t, manager.Publish(&Snapshot{connections: map[string]connectionCredential{}}))
	open()
	err = runtime.Stream(id, built, trackedStreamHandler{called: &handlerCalled})
	require.ErrorContains(t, err, "no provisioned connection")
	require.False(t, handlerCalled.Load())
}

type trackedStreamHandler struct{ called *atomic.Bool }

func (h trackedStreamHandler) HandleChaincodeStream(ccintf.ChaincodeStream) error {
	h.called.Store(true)
	return nil
}

func testManagedPolicy(t *testing.T) *pqtransport.Policy {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	doc := pqtransport.Document{Network: "b3-network", Node: "b3-peer", Version: 1, Profile: pqtransport.ProfileV1}
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	sig, err := key.Sign(rand.Reader, raw, nil)
	require.NoError(t, err)
	policy, err := pqtransport.Authenticate(raw, sig, key.Public().(*mldsa.PublicKey),
		&pqtransport.Checkpoint{Version: 1, Digest: sha256.Sum256(raw)}, doc.Network, doc.Node)
	require.NoError(t, err)
	return policy
}
