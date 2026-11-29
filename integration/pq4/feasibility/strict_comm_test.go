/*
SPDX-License-Identifier: Apache-2.0
*/

package feasibility

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/hyperledger/fabric-lib-go/common/flogging/floggingtest"
	"github.com/hyperledger/fabric-lib-go/common/metrics/disabled"
	"github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/orderer/common/cluster"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/peer"
)

func TestCoordinatedStrictListenerAndSharedConnectionStores(t *testing.T) {
	policy := authenticatedCommPolicy(t)
	ca := newAuthority(t)
	serverCert := ca.leaf(t, x509.ExtKeyUsageServerAuth, false)
	certPEM, keyPEM := pemPair(t, serverCert)
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
	server, err := comm.NewGRPCServer("127.0.0.1:0", comm.ServerConfig{
		HealthCheckEnabled: true,
		SecOpts:            comm.SecureOptions{UseTLS: true, Certificate: certPEM, Key: keyPEM, TransportPolicy: policy},
	})
	require.NoError(t, err)
	serveErrors := make(chan error, 1)
	go func() { serveErrors <- server.Start() }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-serveErrors) })
	config := comm.ClientConfig{DialTimeout: 5 * time.Second, SecOpts: comm.SecureOptions{
		UseTLS: true, ServerRootCAs: [][]byte{root}, TransportPolicy: policy,
	}}
	raftStore := cluster.NewConnectionStore(&cluster.PredicateDialer{Config: config}, &disabled.Gauge{})
	bftStore := cluster.NewConnectionMgr(config)
	raftConn, err := raftStore.Connection(server.Address(), serverCert.Certificate[0])
	require.NoError(t, err)
	bftConn, err := bftStore.Connect(server.Address(), [][]byte{root})
	require.NoError(t, err)
	for _, conn := range []*grpc.ClientConn{raftConn, bftConn} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
		cancel()
		require.NoError(t, err)
	}
	store := &activation.Store{}
	barrier := store.BeginTransportAdmission()
	fenced, resume := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-resume:
		default:
			close(resume)
		}
	}()
	result := make(chan error, 1)
	go func() {
		result <- store.CoordinateBaselineTransportAfterBarrier(barrier, func() (func() error, error) {
			return func() error {
				close(fenced)
				<-resume
				return nil
			}, nil
		}, server.FenceAndRetireConnections, raftStore.FenceAndRetire, bftStore.FenceAndRetire)
	}()
	select {
	case <-fenced:
	case err := <-result:
		close(resume)
		t.Fatalf("coordination failed before publication: %v", err)
	case <-time.After(5 * time.Second):
		close(resume)
		t.Fatal("coordination did not reach publication")
	}
	require.Equal(t, connectivity.Shutdown, raftConn.GetState())
	require.Equal(t, connectivity.Shutdown, bftConn.GetState())
	_, err = raftStore.Connection(server.Address(), serverCert.Certificate[0])
	require.ErrorContains(t, err, "acquisition fenced")
	_, err = bftStore.Connect(server.Address(), [][]byte{root})
	require.ErrorContains(t, err, "acquisition fenced")
	_, tlsConfig := configs(ca, serverCert, tls.Certificate{}, false)
	tlsConfig.NextProtos = []string{"h2"}
	blocked, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", server.Address(), tlsConfig)
	if blocked != nil {
		_ = blocked.Close()
	}
	require.Error(t, err)
	var netErr net.Error
	require.False(t, errors.As(err, &netErr) && netErr.Timeout(), "fenced listener timed out instead of rejecting")
	close(resume)
	require.NoError(t, <-result)
	fresh, err := raftStore.Connection(server.Address(), serverCert.Certificate[0])
	require.NoError(t, err)
	defer raftStore.Disconnect(serverCert.Certificate[0])
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = healthpb.NewHealthClient(fresh).Check(ctx, &healthpb.HealthCheckRequest{})
	require.NoError(t, err)
}

func TestCoordinatedStrictListenerRemovesClientRoot(t *testing.T) {
	policy := authenticatedCommPolicy(t)
	oldCA, newCA := newAuthority(t), newAuthority(t)
	serverCert := oldCA.leaf(t, x509.ExtKeyUsageServerAuth, false)
	oldClient := oldCA.leaf(t, x509.ExtKeyUsageClientAuth, false)
	newClient := newCA.leaf(t, x509.ExtKeyUsageClientAuth, false)
	certPEM, keyPEM := pemPair(t, serverCert)
	oldRoot := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: oldCA.cert.Raw})
	newRoot := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newCA.cert.Raw})
	server, err := comm.NewGRPCServer("127.0.0.1:0", comm.ServerConfig{SecOpts: comm.SecureOptions{
		UseTLS: true, RequireClientCert: true, Certificate: certPEM, Key: keyPEM,
		ClientRootCAs: [][]byte{oldRoot}, TransportPolicy: policy,
	}})
	require.NoError(t, err)
	serveErrors := make(chan error, 1)
	go func() { serveErrors <- server.Start() }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-serveErrors) })
	_, clientConfig := configs(oldCA, serverCert, oldClient, true)
	clientConfig.NextProtos = []string{"h2"}
	dial := func(config *tls.Config) (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", server.Address(), config)
	}
	old, err := dial(clientConfig)
	require.NoError(t, err)
	defer old.Close()
	require.NoError(t, old.SetReadDeadline(time.Now().Add(3*time.Second)))
	_, err = old.Read(make([]byte, 1))
	require.NoError(t, err, "initial client must complete mutual TLS")
	require.Equal(t, uint16(tls.VersionTLS13), old.ConnectionState().Version)
	require.Equal(t, tls.X25519MLKEM768, old.ConnectionState().CurveID)
	store := &activation.Store{}
	barrier := store.BeginTransportAdmission()
	err = store.CoordinateBaselineTransportAfterBarrier(barrier, func() (func() error, error) {
		publish, err := server.PrepareClientRootCAs([][]byte{newRoot})
		if err != nil {
			return nil, err
		}
		return func() error { publish(); return nil }, nil
	}, server.FenceAndRetireConnections)
	require.NoError(t, err)
	require.NoError(t, old.SetReadDeadline(time.Now().Add(3*time.Second)))
	for {
		_, err = old.Read(make([]byte, 1024))
		if err != nil {
			break
		}
	}
	require.Error(t, err)
	var netErr net.Error
	require.False(t, errors.As(err, &netErr) && netErr.Timeout(), "old connection timed out instead of retiring")
	removed, err := dial(clientConfig)
	if err == nil {
		defer removed.Close()
		require.NoError(t, removed.SetReadDeadline(time.Now().Add(3*time.Second)))
		_, err = removed.Read(make([]byte, 1))
	}
	require.Error(t, err, "a client under the removed root must be rejected")
	require.False(t, errors.As(err, &netErr) && netErr.Timeout(), "removed-root rejection timed out")
	require.Contains(t, err.Error(), "certificate", "expected a TLS certificate rejection")
	freshConfig := clientConfig.Clone()
	freshConfig.Certificates = []tls.Certificate{newClient}
	fresh, err := dial(freshConfig)
	require.NoError(t, err)
	defer fresh.Close()
	require.NoError(t, fresh.SetReadDeadline(time.Now().Add(3*time.Second)))
	_, err = fresh.Read(make([]byte, 1))
	require.NoError(t, err, "replacement client must complete TLS and receive HTTP/2 data")
	require.Equal(t, uint16(tls.VersionTLS13), fresh.ConnectionState().Version)
	require.Equal(t, tls.X25519MLKEM768, fresh.ConnectionState().CurveID)
}

func authenticatedCommPolicy(t *testing.T) *pqtransport.Policy {
	t.Helper()
	signer, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	public, ok := signer.Public().(*mldsa.PublicKey)
	require.True(t, ok)
	payload, err := json.Marshal(pqtransport.Document{
		Network: "network-a",
		Node:    "node-a",
		Version: 1,
		Profile: pqtransport.ProfileV1,
	})
	require.NoError(t, err)
	signature, err := signer.Sign(rand.Reader, payload, nil)
	require.NoError(t, err)
	checkpoint := &pqtransport.Checkpoint{Version: 1, Digest: sha256.Sum256(payload)}
	policy, err := pqtransport.Authenticate(payload, signature, public, checkpoint, "network-a", "node-a")
	require.NoError(t, err)
	return policy
}

func TestStrictCommListenerFence(t *testing.T) {
	policy := authenticatedCommPolicy(t)
	ca := newAuthority(t)
	serverCert := ca.leaf(t, x509.ExtKeyUsageServerAuth, false)
	clientCert := ca.leaf(t, x509.ExtKeyUsageClientAuth, false)
	serverPEM, serverKey := pemPair(t, serverCert)
	server, err := comm.NewGRPCServer("127.0.0.1:0", comm.ServerConfig{SecOpts: comm.SecureOptions{
		UseTLS: true, Certificate: serverPEM, Key: serverKey, TransportPolicy: policy,
	}})
	require.NoError(t, err)
	serveErrors := make(chan error, 1)
	go func() { serveErrors <- server.Start() }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-serveErrors) })
	_, config := configs(ca, serverCert, clientCert, false)
	config.NextProtos = []string{"h2"}
	config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	dial := func() (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", server.Address(), config)
	}
	old, err := dial()
	require.NoError(t, err)
	defer old.Close()
	release, err := server.FenceAndRetireConnections()
	require.NoError(t, err)
	require.NoError(t, old.SetReadDeadline(time.Now().Add(3*time.Second)))
	for {
		_, err = old.Read(make([]byte, 1024))
		if err != nil {
			break
		}
	}
	var netErr net.Error
	require.False(t, errors.As(err, &netErr) && netErr.Timeout(), "retired connection timed out instead of closing")
	blocked, err := dial()
	if blocked != nil {
		_ = blocked.Close()
	}
	require.Error(t, err)
	require.False(t, errors.As(err, &netErr) && netErr.Timeout(), "fenced handshake timed out instead of being rejected")
	release()
	fresh, err := dial()
	require.NoError(t, err)
	defer fresh.Close()
	state := fresh.ConnectionState()
	require.Equal(t, uint16(tls.VersionTLS13), state.Version)
	require.Equal(t, tls.X25519MLKEM768, state.CurveID)
	require.NotEmpty(t, state.VerifiedChains)
	require.NoError(t, pqtransport.CheckIdentity(state.VerifiedChains[0][0]))
}

func TestAuthenticatedPolicyFabricComm(t *testing.T) {
	policy := authenticatedCommPolicy(t)
	ca := newAuthority(t)
	serverCert := ca.leaf(t, x509.ExtKeyUsageServerAuth, false)
	clientCert := ca.leaf(t, x509.ExtKeyUsageClientAuth, false)
	serverPEM, serverKey := pemPair(t, serverCert)
	clientPEM, clientKey := pemPair(t, clientCert)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})

	for _, requireClient := range []bool{false, true} {
		name := "server authentication"
		if requireClient {
			name = "mutual authentication"
		}
		t.Run(name, func(t *testing.T) {
			logger, logs := floggingtest.NewTestLogger(t)
			serverStates := make(chan tls.ConnectionState, 1)
			server, err := comm.NewGRPCServer("127.0.0.1:0", comm.ServerConfig{
				Logger:             logger,
				HealthCheckEnabled: true,
				SecOpts: comm.SecureOptions{
					UseTLS:            true,
					RequireClientCert: requireClient,
					Certificate:       serverPEM,
					Key:               serverKey,
					ClientRootCAs:     [][]byte{caPEM},
					TransportPolicy:   policy,
				},
				UnaryInterceptors: []grpc.UnaryServerInterceptor{
					func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
						p, ok := peer.FromContext(ctx)
						if ok {
							if auth, ok := p.AuthInfo.(credentials.TLSInfo); ok {
								serverStates <- auth.State
							}
						}
						return handler(ctx, req)
					},
				},
			})
			require.NoError(t, err)
			serveErrors := make(chan error, 1)
			go func() { serveErrors <- server.Start() }()
			defer func() {
				server.Stop()
				require.NoError(t, <-serveErrors)
			}()

			secure := comm.SecureOptions{
				UseTLS:             true,
				RequireClientCert:  requireClient,
				Certificate:        clientPEM,
				Key:                clientKey,
				ServerRootCAs:      [][]byte{caPEM},
				ServerNameOverride: "pq4.example",
				TransportPolicy:    policy,
			}
			client := comm.ClientConfig{SecOpts: secure, KaOpts: comm.DefaultKeepaliveOptions}
			options, err := client.Clone().DialOptions()
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := grpc.DialContext(ctx, server.Address(), options...)
			require.NoError(t, err)
			defer conn.Close()
			var remote peer.Peer
			_, err = healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{}, grpc.Peer(&remote))
			require.NoError(t, err)
			clientState := remote.AuthInfo.(credentials.TLSInfo).State
			serverState := <-serverStates
			require.Equal(t, uint16(tls.VersionTLS13), clientState.Version)
			require.Equal(t, tls.X25519MLKEM768, clientState.CurveID)
			require.Equal(t, tls.X25519MLKEM768, serverState.CurveID)
			require.NotEmpty(t, clientState.VerifiedChains)
			require.NoError(t, pqtransport.CheckIdentity(clientState.VerifiedChains[0][0]))
			require.False(t, clientState.DidResume)
			if requireClient {
				require.NotEmpty(t, serverState.VerifiedChains)
				require.NoError(t, pqtransport.CheckIdentity(serverState.VerifiedChains[0][0]))
			} else {
				require.Empty(t, serverState.PeerCertificates)
				require.Empty(t, serverState.VerifiedChains)
			}
			t.Logf("Fabric comm: TLS 1.3, %s, verified ML-DSA-65 server, mutual=%t", clientState.CurveID, requireClient)

			_, baseClient := configs(ca, serverCert, clientCert, requireClient)
			baseClient.NextProtos = []string{"h2"}
			for _, test := range []struct {
				name  string
				edit  func(*tls.Config)
				cause string
			}{
				{"TLS 1.2", func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 }, "unsupported versions"},
				{"classical-only key exchange", func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }, "key exchange"},
			} {
				t.Run(test.name, func(t *testing.T) {
					logs.Reset()
					weak := baseClient.Clone()
					test.edit(weak)
					probe, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", server.Address(), weak)
					if err == nil {
						_ = probe.SetReadDeadline(time.Now().Add(3 * time.Second))
						_, err = probe.Read(make([]byte, 1))
						_ = probe.Close()
					}
					require.Error(t, err)
					require.Eventually(t, func() bool {
						return len(logs.MessagesContaining(test.cause)) > 0
					}, 3*time.Second, 10*time.Millisecond, "server did not report expected cause %q: %v", test.cause, logs.Messages())
				})
			}
			if requireClient {
				for _, test := range []struct {
					name  string
					certs []tls.Certificate
					cause string
				}{
					{"classical client identity", []tls.Certificate{ca.classicalLeaf(t, x509.ExtKeyUsageClientAuth)}, "client certificate: TLS endpoint identity is not ML-DSA-65"},
					{"missing client identity", nil, "client didn't provide a certificate"},
				} {
					t.Run(test.name, func(t *testing.T) {
						logs.Reset()
						weak := baseClient.Clone()
						weak.Certificates = test.certs
						probe, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", server.Address(), weak)
						if err == nil {
							_ = probe.SetReadDeadline(time.Now().Add(3 * time.Second))
							_, err = probe.Read(make([]byte, 1))
							_ = probe.Close()
						}
						require.Error(t, err)
						require.Eventually(t, func() bool {
							return len(logs.MessagesContaining(test.cause)) > 0
						}, 3*time.Second, 10*time.Millisecond, "server did not report expected cause %q: %v", test.cause, logs.Messages())
					})
				}
			}
			t.Run("replacement certificate cannot weaken server identity", func(t *testing.T) {
				err := server.SetServerCertificate(ca.classicalLeaf(t, x509.ExtKeyUsageServerAuth))
				require.ErrorContains(t, err, "invalid strict server certificate: TLS endpoint identity is not ML-DSA-65")
				probe, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", server.Address(), baseClient)
				require.NoError(t, err)
				require.Equal(t, serverCert.Certificate[0], probe.ConnectionState().PeerCertificates[0].Raw)
				require.NoError(t, probe.Close())
			})
			t.Run("valid replacement retains strict transport", func(t *testing.T) {
				replacement := ca.leaf(t, x509.ExtKeyUsageServerAuth, false)
				require.NoError(t, server.SetServerCertificate(replacement))
				t.Cleanup(func() { require.NoError(t, server.SetServerCertificate(serverCert)) })
				probe, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", server.Address(), baseClient)
				require.NoError(t, err)
				defer probe.Close()
				state := probe.ConnectionState()
				require.Equal(t, replacement.Certificate[0], state.PeerCertificates[0].Raw)
				require.Equal(t, uint16(tls.VersionTLS13), state.Version)
				require.Equal(t, tls.X25519MLKEM768, state.CurveID)
			})
		})
	}
}

func TestStrictCommListenerRestart(t *testing.T) {
	policy := authenticatedCommPolicy(t)
	ca := newAuthority(t)
	serverCert := ca.leaf(t, x509.ExtKeyUsageServerAuth, false)
	clientCert := ca.leaf(t, x509.ExtKeyUsageClientAuth, false)
	serverPEM, serverKey := pemPair(t, serverCert)
	logger, logs := floggingtest.NewTestLogger(t)
	config := comm.ServerConfig{
		Logger: logger,
		SecOpts: comm.SecureOptions{
			UseTLS: true, Certificate: serverPEM, Key: serverKey, TransportPolicy: policy,
		},
	}
	_, baseClient := configs(ca, serverCert, clientCert, false)
	baseClient.NextProtos = []string{"h2"}
	address := "127.0.0.1:0"

	for attempt := range 2 {
		server, err := comm.NewGRPCServer(address, config)
		require.NoError(t, err)
		address = server.Address()
		serveErrors := make(chan error, 1)
		go func() { serveErrors <- server.Start() }()
		t.Cleanup(func() { server.Stop() })

		approved := baseClient.Clone()
		approved.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
		probe, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", address, approved)
		require.NoError(t, err)
		state := probe.ConnectionState()
		require.Equal(t, uint16(tls.VersionTLS13), state.Version)
		require.Equal(t, tls.X25519MLKEM768, state.CurveID)
		require.NotEmpty(t, state.VerifiedChains)
		require.NoError(t, pqtransport.CheckIdentity(state.VerifiedChains[0][0]))
		require.NoError(t, probe.Close())

		logs.Reset()
		weak := baseClient.Clone()
		weak.CurvePreferences = []tls.CurveID{tls.X25519}
		probe, err = tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", address, weak)
		if err == nil {
			_ = probe.Close()
		}
		require.Error(t, err)
		require.Eventually(t, func() bool {
			return len(logs.MessagesContaining("key exchange")) > 0
		}, 3*time.Second, 10*time.Millisecond, "server did not report rejected key exchange on attempt %d: %v", attempt, logs.Messages())
		server.Stop()
		require.NoError(t, <-serveErrors)
	}
}

func TestStrictCommClientVerifiesServer(t *testing.T) {
	policy := authenticatedCommPolicy(t)
	ca := newAuthority(t)
	serverCert := ca.leaf(t, x509.ExtKeyUsageServerAuth, false)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})

	for _, test := range []struct {
		name       string
		serverCert tls.Certificate
		serverName string
		root       []byte
		cause      string
	}{
		{"classical server identity", ca.classicalLeaf(t, x509.ExtKeyUsageServerAuth), "pq4.example", caPEM, "server certificate: TLS endpoint identity is not ML-DSA-65"},
		{"wrong hostname", serverCert, "wrong.example", caPEM, "not wrong.example"},
		{"untrusted authority", serverCert, "pq4.example", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newAuthority(t).cert.Raw}), "unknown authority"},
	} {
		t.Run(test.name, func(t *testing.T) {
			serverPEM, serverKey := pemPair(t, test.serverCert)
			server, err := comm.NewGRPCServer("127.0.0.1:0", comm.ServerConfig{
				SecOpts: comm.SecureOptions{UseTLS: true, Certificate: serverPEM, Key: serverKey},
			})
			require.NoError(t, err)
			serveErrors := make(chan error, 1)
			go func() { serveErrors <- server.Start() }()
			defer func() {
				server.Stop()
				require.NoError(t, <-serveErrors)
			}()
			secure := comm.SecureOptions{
				UseTLS:             true,
				ServerRootCAs:      [][]byte{test.root},
				ServerNameOverride: test.serverName,
				TransportPolicy:    policy,
			}
			config, err := secure.TLSConfig()
			require.NoError(t, err)
			config.NextProtos = []string{"h2"}
			probe, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", server.Address(), config)
			if err == nil {
				_ = probe.Close()
			}
			require.ErrorContains(t, err, test.cause)
		})
	}

	t.Run("no plaintext or missing policy", func(t *testing.T) {
		_, err := (comm.SecureOptions{TransportPolicy: policy}).TLSConfig()
		require.ErrorContains(t, err, "requires TLS")
		_, err = (comm.SecureOptions{UseTLS: true, TransportPolicy: &pqtransport.Policy{}}).TLSConfig()
		require.ErrorContains(t, err, "authenticated")
	})
}

func TestStrictCommRejectsInvalidServerConfiguration(t *testing.T) {
	policy := authenticatedCommPolicy(t)
	ca := newAuthority(t)
	serverCert := ca.leaf(t, x509.ExtKeyUsageServerAuth, false)
	serverPEM, serverKey := pemPair(t, serverCert)
	classicalPEM, classicalKey := pemPair(t, ca.classicalLeaf(t, x509.ExtKeyUsageServerAuth))

	for _, test := range []struct {
		name  string
		opts  comm.SecureOptions
		cause string
	}{
		{"TLS disabled", comm.SecureOptions{TransportPolicy: policy}, "requires TLS"},
		{"invalid policy", comm.SecureOptions{UseTLS: true, TransportPolicy: &pqtransport.Policy{}}, "authenticated"},
		{"classical server credential", comm.SecureOptions{
			UseTLS: true, Certificate: classicalPEM, Key: classicalKey, TransportPolicy: policy,
		}, "invalid strict server certificate"},
		{"missing mTLS roots", comm.SecureOptions{
			UseTLS: true, RequireClientCert: true, Certificate: serverPEM, Key: serverKey, TransportPolicy: policy,
		}, "missing TLS client trust anchors"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, err := comm.NewGRPCServer("127.0.0.1:0", comm.ServerConfig{SecOpts: test.opts})
			require.Nil(t, server)
			require.ErrorContains(t, err, test.cause)
		})
	}
}
