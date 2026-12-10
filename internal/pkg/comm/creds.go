/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package comm

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"go.uber.org/zap/zapcore"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

var (
	ErrClientHandshakeNotImplemented = errors.New("core/comm: client handshakes are not implemented with serverCreds")
	ErrServerHandshakeNotImplemented = errors.New("core/comm: server handshakes are not implemented with clientCreds")
	ErrOverrideHostnameNotSupported  = errors.New("core/comm: OverrideServerName is not supported")

	// alpnProtoStr are the specified application level protocols for gRPC.
	alpnProtoStr = []string{"h2"}

	// Logger for TLS client connections
	tlsLogger = flogging.MustGetLogger("comm.tls")
)

// NewServerTransportCredentials returns a new initialized
// grpc/credentials.TransportCredentials
func NewServerTransportCredentials(
	serverConfig *TLSConfig,
	logger *flogging.FabricLogger,
) credentials.TransportCredentials {
	// NOTE: unlike the default grpc/credentials implementation, we do not
	// clone the tls.Config which allows us to update it dynamically
	serverConfig.config.NextProtos = alpnProtoStr
	if serverConfig.config.MinVersion < tls.VersionTLS13 {
		serverConfig.config.MinVersion = tls.VersionTLS12
	}

	if logger == nil {
		logger = tlsLogger
	}

	return &serverCreds{
		serverConfig: serverConfig,
		logger:       logger,
	}
}

// serverCreds is an implementation of grpc/credentials.TransportCredentials.
type serverCreds struct {
	serverConfig *TLSConfig
	logger       *flogging.FabricLogger
}

type TLSConfig struct {
	config *tls.Config
	lock   sync.RWMutex
}

func NewTLSConfig(config *tls.Config) *TLSConfig {
	return &TLSConfig{
		config: config,
	}
}

func (t *TLSConfig) Config() tls.Config {
	t.lock.RLock()
	defer t.lock.RUnlock()

	if t.config != nil {
		return *t.config.Clone()
	}

	return tls.Config{}
}

func (t *TLSConfig) AddClientRootCA(cert *x509.Certificate) {
	t.lock.Lock()
	defer t.lock.Unlock()

	t.config.ClientCAs.AddCert(cert)
}

func (t *TLSConfig) SetClientCAs(certPool *x509.CertPool) {
	t.lock.Lock()
	defer t.lock.Unlock()

	t.config.ClientCAs = certPool
}

// ClientHandshake is not implemented for `serverCreds`.
func (sc *serverCreds) ClientHandshake(context.Context, string, net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, ErrClientHandshakeNotImplemented
}

// ServerHandshake does the authentication handshake for servers.
func (sc *serverCreds) ServerHandshake(rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	serverConfig := sc.serverConfig.Config()

	conn := tls.Server(rawConn, &serverConfig)
	l := sc.logger.With("remote address", conn.RemoteAddr().String())
	start := time.Now()
	if err := conn.Handshake(); err != nil {
		l.Errorf("Server TLS handshake failed in %s with error %s", time.Since(start), err)
		return nil, nil, err
	}
	l.Debugf("Server TLS handshake completed in %s", time.Since(start))
	state := conn.ConnectionState()
	if tlsLogger.IsEnabledFor(zapcore.DebugLevel) && len(state.VerifiedChains) > 0 {
		tlsLogger.Debugf("Verified server-side TLS client remote=%s local=%s leaf=%x version=%#x group=%v resumed=%t",
			conn.RemoteAddr(), conn.LocalAddr(), sha256.Sum256(state.VerifiedChains[0][0].Raw), state.Version, state.CurveID, state.DidResume)
	}
	return conn, credentials.TLSInfo{State: state}, nil
}

// Info provides the ProtocolInfo of this TransportCredentials.
func (sc *serverCreds) Info() credentials.ProtocolInfo {
	version := "1.2"
	if sc.serverConfig.Config().MinVersion >= tls.VersionTLS13 {
		version = "1.3"
	}
	return credentials.ProtocolInfo{
		SecurityProtocol: "tls",
		SecurityVersion:  version,
	}
}

// Clone makes a copy of this TransportCredentials.
func (sc *serverCreds) Clone() credentials.TransportCredentials {
	config := sc.serverConfig.Config()
	serverConfig := NewTLSConfig(&config)
	return NewServerTransportCredentials(serverConfig, sc.logger)
}

// OverrideServerName overrides the server name used to verify the hostname
// on the returned certificates from the server.
func (sc *serverCreds) OverrideServerName(string) error {
	return ErrOverrideHostnameNotSupported
}

type DynamicClientCredentials struct {
	TLSConfig *tls.Config
}

func (dtc *DynamicClientCredentials) latestConfig() *tls.Config {
	return dtc.TLSConfig.Clone()
}

func (dtc *DynamicClientCredentials) ClientHandshake(ctx context.Context, authority string, rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	l := tlsLogger.With("remote address", rawConn.RemoteAddr().String())
	creds := credentials.NewTLS(dtc.latestConfig())
	start := time.Now()
	conn, auth, err := creds.ClientHandshake(ctx, authority, rawConn)
	if err != nil {
		l.Errorf("Client TLS handshake failed after %s with error: %s", time.Since(start), err)
	} else {
		if info, ok := auth.(credentials.TLSInfo); ok {
			l.Debugf("Client TLS handshake completed in %s version=%#x group=%v", time.Since(start), info.State.Version, info.State.CurveID)
			if l.IsEnabledFor(zapcore.DebugLevel) && len(info.State.VerifiedChains) > 0 {
				l.Debugf("Verified client-side TLS peer remote=%s leaf=%x version=%#x group=%v resumed=%t",
					rawConn.RemoteAddr(), sha256.Sum256(info.State.VerifiedChains[0][0].Raw), info.State.Version, info.State.CurveID, info.State.DidResume)
			}
		} else {
			l.Debugf("Client TLS handshake completed in %s", time.Since(start))
		}
	}
	return conn, auth, err
}

func (dtc *DynamicClientCredentials) ServerHandshake(rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, ErrServerHandshakeNotImplemented
}

func (dtc *DynamicClientCredentials) Info() credentials.ProtocolInfo {
	return credentials.NewTLS(dtc.latestConfig()).Info()
}

func (dtc *DynamicClientCredentials) Clone() credentials.TransportCredentials {
	return credentials.NewTLS(dtc.latestConfig())
}

func (dtc *DynamicClientCredentials) OverrideServerName(name string) error {
	dtc.TLSConfig.ServerName = name
	return nil
}

type clientTransportGenerationKey struct{}

// WithClientTransportGeneration records the managed dial's generation on the
// stream context. It is used locally for transport evidence.
func WithClientTransportGeneration(ctx context.Context, generation uint64) context.Context {
	return context.WithValue(ctx, clientTransportGenerationKey{}, generation)
}

// LogDeliverTransport correlates a verified block or header with its authenticated gRPC connection.
// Call it only after the receiver has accepted the response.
func LogDeliverTransport(logger *flogging.FabricLogger, streamContext func() context.Context, content, channel string, number uint64) {
	if !logger.IsEnabledFor(zapcore.DebugLevel) {
		return
	}
	ctx := streamContext()
	if ctx == nil {
		return
	}
	remote, ok := peer.FromContext(ctx)
	if !ok {
		return
	}
	info, ok := remote.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.VerifiedChains) == 0 || len(info.State.VerifiedChains[0]) == 0 ||
		info.State.Version != tls.VersionTLS13 || info.State.CurveID != tls.X25519MLKEM768 || info.State.DidResume {
		return
	}
	leaf := info.State.VerifiedChains[0][0]
	if pqtransport.CheckIdentity(leaf) != nil {
		return
	}
	dialGeneration := ""
	if generation, ok := ctx.Value(clientTransportGenerationKey{}).(uint64); ok {
		dialGeneration = fmt.Sprintf(" client_generation=%d", generation)
	}
	logger.Debugf("Native Deliver %s tls channel=%s block=%d remote=%s local=%s leaf=%x verified=ML-DSA-65 version=%#x group=%v resumed=%t%s",
		content, channel, number, remote.Addr, remote.LocalAddr, sha256.Sum256(leaf.Raw), info.State.Version, info.State.CurveID, info.State.DidResume, dialGeneration)
}
