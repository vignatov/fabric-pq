/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package comm

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/pkg/errors"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

type GRPCServer struct {
	// Listen address for the server specified as hostname:port
	address string
	// Listener for handling network requests
	listener net.Listener
	// GRPC server
	server *grpc.Server
	// Certificate presented by the server for TLS communication
	// stored as an atomic reference
	serverCertificate    atomic.Value
	transportRevision    atomic.Uint64
	transportReservation sync.RWMutex
	// lock to protect concurrent access to append / remove
	lock *sync.Mutex
	// TLS configuration used by the grpc server
	tls *TLSConfig
	// Server for gRPC Health Check Protocol.
	healthServer *health.Server
	// strictTransport rejects a weaker certificate before it is published.
	strictTransport bool
}

// NewGRPCServer creates a new implementation of a GRPCServer given a
// listen address
func NewGRPCServer(address string, serverConfig ServerConfig) (*GRPCServer, error) {
	if address == "" {
		return nil, errors.New("missing address parameter")
	}
	// create our listener
	lis, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	server, err := NewGRPCServerFromListener(lis, serverConfig)
	if err != nil {
		if closeErr := lis.Close(); closeErr != nil {
			return nil, errors.Wrapf(err, "failed to close listener: %v", closeErr)
		}
		return nil, err
	}
	return server, nil
}

// NewGRPCServerFromListener creates a new implementation of a GRPCServer given
// an existing net.Listener instance using default keepalive
func NewGRPCServerFromListener(listener net.Listener, serverConfig ServerConfig) (*GRPCServer, error) {
	grpcServer := &GRPCServer{
		address:  listener.Addr().String(),
		listener: listener,
		lock:     &sync.Mutex{},
	}

	// set up our server options
	var serverOpts []grpc.ServerOption

	secureConfig := serverConfig.SecOpts
	grpcServer.strictTransport = secureConfig.TransportPolicy != nil
	if secureConfig.TransportPolicy != nil {
		if err := secureConfig.TransportPolicy.Check(); err != nil {
			return nil, err
		}
		if secureConfig.TimeShift != 0 {
			return nil, errors.New("strict TLS does not allow certificate verification time shifts")
		}
		if !secureConfig.UseTLS {
			return nil, errors.New("authenticated PQ transport policy requires TLS")
		}
	}
	if secureConfig.UseTLS {
		// both key and cert are required
		if secureConfig.Key != nil && secureConfig.Certificate != nil {
			// load server public and private keys
			cert, err := tls.X509KeyPair(secureConfig.Certificate, secureConfig.Key)
			if err != nil {
				return nil, err
			}
			if secureConfig.TransportPolicy != nil {
				if err := pqtransport.CheckCertificate(&cert); err != nil {
					return nil, errors.WithMessage(err, "invalid strict server certificate")
				}
			}

			grpcServer.serverCertificate.Store(cert)

			// set up our TLS config
			if len(secureConfig.CipherSuites) == 0 {
				secureConfig.CipherSuites = DefaultTLSCipherSuites
			}
			getCert := func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
				cert := grpcServer.serverCertificate.Load().(tls.Certificate)
				return &cert, nil
			}

			grpcServer.tls = NewTLSConfig(&tls.Config{
				VerifyPeerCertificate:  secureConfig.VerifyCertificate,
				GetCertificate:         getCert,
				SessionTicketsDisabled: true,
				CipherSuites:           secureConfig.CipherSuites,
			})

			if serverConfig.SecOpts.TimeShift > 0 {
				timeShift := serverConfig.SecOpts.TimeShift
				grpcServer.tls.config.Time = func() time.Time {
					return time.Now().Add((-1) * timeShift)
				}
			}
			grpcServer.tls.config.ClientAuth = tls.RequestClientCert
			// check if client authentication is required
			if secureConfig.RequireClientCert {
				// require TLS client auth
				grpcServer.tls.config.ClientAuth = tls.RequireAndVerifyClientCert
				// if we have client root CAs, create a certPool
				if len(secureConfig.ClientRootCAs) > 0 {
					grpcServer.tls.config.ClientCAs = x509.NewCertPool()
					for _, clientRootCA := range secureConfig.ClientRootCAs {
						err = grpcServer.appendClientRootCA(clientRootCA)
						if err != nil {
							return nil, err
						}
					}
				}
			}

			if secureConfig.TransportPolicy != nil {
				strict, err := pqtransport.ServerTLSConfig(grpcServer.tls.config, secureConfig.TransportPolicy)
				if err != nil {
					return nil, err
				}
				grpcServer.tls.config = strict
				grpcServer.listener = &revocableListener{Listener: listener}
			}

			// create credentials and add to server options
			creds := NewServerTransportCredentials(grpcServer.tls, serverConfig.Logger)
			serverOpts = append(serverOpts, grpc.Creds(creds))
		} else {
			return nil, errors.New("serverConfig.SecOpts must contain both Key and Certificate when UseTLS is true")
		}
	}

	// set max send and recv msg sizes
	maxSendMsgSize := DefaultMaxSendMsgSize
	if serverConfig.MaxSendMsgSize != 0 {
		maxSendMsgSize = serverConfig.MaxSendMsgSize
	}
	maxRecvMsgSize := DefaultMaxRecvMsgSize
	if serverConfig.MaxRecvMsgSize != 0 {
		maxRecvMsgSize = serverConfig.MaxRecvMsgSize
	}
	serverOpts = append(serverOpts, grpc.MaxSendMsgSize(maxSendMsgSize))
	serverOpts = append(serverOpts, grpc.MaxRecvMsgSize(maxRecvMsgSize))
	// set the keepalive options
	serverOpts = append(serverOpts, serverConfig.KaOpts.ServerKeepaliveOptions()...)
	// set connection timeout
	if serverConfig.ConnectionTimeout <= 0 {
		serverConfig.ConnectionTimeout = DefaultConnectionTimeout
	}
	serverOpts = append(
		serverOpts,
		grpc.ConnectionTimeout(serverConfig.ConnectionTimeout),
	)
	// set the interceptors
	if len(serverConfig.StreamInterceptors) > 0 {
		serverOpts = append(
			serverOpts,
			grpc.ChainStreamInterceptor(serverConfig.StreamInterceptors...),
		)
	}

	if len(serverConfig.UnaryInterceptors) > 0 {
		serverOpts = append(
			serverOpts,
			grpc.ChainUnaryInterceptor(serverConfig.UnaryInterceptors...),
		)
	}

	if serverConfig.ServerStatsHandler != nil {
		serverOpts = append(serverOpts, grpc.StatsHandler(serverConfig.ServerStatsHandler))
	}

	grpcServer.server = grpc.NewServer(serverOpts...)

	if serverConfig.HealthCheckEnabled {
		grpcServer.healthServer = health.NewServer()
		healthpb.RegisterHealthServer(grpcServer.server, grpcServer.healthServer)
	}

	return grpcServer, nil
}

// FenceAndRetireConnections fences the strict listener and closes its accepted
// connections. The caller owns admission and must release only after publishing
// the authenticated trust snapshot.
func (gServer *GRPCServer) FenceAndRetireConnections() (func(), error) {
	listener, ok := gServer.listener.(*revocableListener)
	if !ok {
		return nil, errors.New("connection retirement requires a strict listener")
	}
	return listener.FenceAndRetire()
}

// SetServerCertificate assigns the current TLS certificate to be the peer's server certificate
func (gServer *GRPCServer) SetServerCertificate(cert tls.Certificate) error {
	if gServer.strictTransport {
		if err := pqtransport.CheckCertificate(&cert); err != nil {
			return errors.WithMessage(err, "invalid strict server certificate")
		}
	}
	gServer.transportReservation.RLock()
	defer gServer.transportReservation.RUnlock()
	gServer.lock.Lock()
	defer gServer.lock.Unlock()
	gServer.serverCertificate.Store(cloneServerCertificate(cert))
	gServer.transportRevision.Add(1)
	return nil
}

// Address returns the listen address for this GRPCServer instance
func (gServer *GRPCServer) Address() string {
	return gServer.address
}

// Listener returns the net.Listener for the GRPCServer instance
func (gServer *GRPCServer) Listener() net.Listener {
	return gServer.listener
}

// Server returns the grpc.Server for the GRPCServer instance
func (gServer *GRPCServer) Server() *grpc.Server {
	return gServer.server
}

// ServerCertificate returns the tls.Certificate used by the grpc.Server
func (gServer *GRPCServer) ServerCertificate() tls.Certificate {
	return cloneServerCertificate(gServer.serverCertificate.Load().(tls.Certificate))
}

func cloneServerCertificate(cert tls.Certificate) tls.Certificate {
	cert.Certificate = cloneCertificates(cert.Certificate)
	cert.OCSPStaple = bytes.Clone(cert.OCSPStaple)
	cert.SignedCertificateTimestamps = cloneCertificates(cert.SignedCertificateTimestamps)
	return cert
}

// ListenerTransportState is a copied observation of a strict listener. It is
// not a publication fence and does not authorize a transport change.
type ListenerTransportState struct {
	Revision               uint64
	Certificates           [][]byte
	ClientCAs              *x509.CertPool
	MinVersion             uint16
	MaxVersion             uint16
	Curves                 []tls.CurveID
	ClientAuth             tls.ClientAuthType
	SessionTicketsDisabled bool
	TimeOverride           bool
	CustomPeerVerification bool
	AlternateConfig        bool
}

// ListenerTransportSnapshot returns copied public identity and TLS settings.
// Callers must synchronize with updates before relying on the result.
func (gServer *GRPCServer) ListenerTransportSnapshot() (ListenerTransportState, error) {
	if gServer == nil || gServer.tls == nil || !gServer.strictTransport {
		return ListenerTransportState{}, errors.New("strict TLS listener is required")
	}
	gServer.lock.Lock()
	defer gServer.lock.Unlock()
	certificate := gServer.ServerCertificate()
	chain := make([][]byte, len(certificate.Certificate))
	for i, der := range certificate.Certificate {
		chain[i] = bytes.Clone(der)
	}
	config := gServer.tls.Config()
	var roots *x509.CertPool
	if config.ClientCAs != nil {
		roots = config.ClientCAs.Clone()
	}
	return ListenerTransportState{
		Revision: gServer.transportRevision.Load(), Certificates: chain, ClientCAs: roots,
		MinVersion: config.MinVersion, MaxVersion: config.MaxVersion, Curves: slices.Clone(config.CurvePreferences),
		ClientAuth: config.ClientAuth, SessionTicketsDisabled: config.SessionTicketsDisabled,
		TimeOverride: config.Time != nil, CustomPeerVerification: config.VerifyPeerCertificate != nil,
		AlternateConfig: config.GetConfigForClient != nil,
	}, nil
}

// ListenerTransportRevision changes after every public identity or trust-root
// update. The token detects a concurrent update but is not an authorization.
func (gServer *GRPCServer) ListenerTransportRevision() uint64 {
	return gServer.transportRevision.Load()
}

// TryReserveTransport prevents listener identity and trust updates until the
// returned release is called. It never waits for another update or reservation
// and does not block accepted connections or TLS handshakes.
func (gServer *GRPCServer) TryReserveTransport() (func(), bool) {
	if gServer == nil || !gServer.transportReservation.TryLock() {
		return nil, false
	}
	return sync.OnceFunc(gServer.transportReservation.Unlock), true
}

// TLSEnabled is a flag indicating whether or not TLS is enabled for the
// GRPCServer instance
func (gServer *GRPCServer) TLSEnabled() bool {
	return gServer.tls != nil
}

// MutualTLSRequired is a flag indicating whether or not client certificates
// are required for this GRPCServer instance
func (gServer *GRPCServer) MutualTLSRequired() bool {
	return gServer.TLSEnabled() &&
		gServer.tls.Config().ClientAuth == tls.RequireAndVerifyClientCert
}

// Start starts the underlying grpc.Server
func (gServer *GRPCServer) Start() error {
	// if health check is enabled, set the health status for all registered services
	if gServer.healthServer != nil {
		for name := range gServer.server.GetServiceInfo() {
			gServer.healthServer.SetServingStatus(
				name,
				healthpb.HealthCheckResponse_SERVING,
			)
		}

		gServer.healthServer.SetServingStatus(
			"",
			healthpb.HealthCheckResponse_SERVING,
		)
	}
	return gServer.server.Serve(gServer.listener)
}

// Stop stops the underlying grpc.Server
func (gServer *GRPCServer) Stop() {
	gServer.server.Stop()
}

// internal function to add a PEM-encoded clientRootCA
func (gServer *GRPCServer) appendClientRootCA(clientRoot []byte) error {
	certs, err := pemToX509Certs(clientRoot)
	if err != nil {
		return errors.WithMessage(err, "failed to append client root certificate(s)")
	}

	if len(certs) < 1 {
		return errors.New("no client root certificates found")
	}

	for _, cert := range certs {
		gServer.tls.AddClientRootCA(cert)
	}

	return nil
}

// parse PEM-encoded certs
func pemToX509Certs(pemCerts []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate

	// it's possible that multiple certs are encoded
	for len(pemCerts) > 0 {
		var block *pem.Block
		block, pemCerts = pem.Decode(pemCerts)
		if block == nil {
			break
		}

		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}

		certs = append(certs, cert)
	}

	return certs, nil
}

// SetClientRootCAs sets the list of authorities used to verify client
// certificates based on a list of PEM-encoded X509 certificate authorities
func (gServer *GRPCServer) SetClientRootCAs(clientRoots [][]byte) error {
	publish, err := gServer.PrepareClientRootCAs(clientRoots)
	if err != nil {
		return err
	}
	publish()
	return nil
}

// PrepareClientRootCAs builds a private pool and returns its infallible
// installation operation for an authorized publication.
func (gServer *GRPCServer) PrepareClientRootCAs(clientRoots [][]byte) (func(), error) {
	publish, err := gServer.prepareClientRootCAs(clientRoots, nil)
	if err != nil {
		return nil, err
	}
	return func() { _ = publish() }, nil
}

// PrepareJoinClientRootCAs checks existing listener trust at installation,
// under the same lock that protects root and certificate changes. retire
// must fence the listener until the caller completes authenticated publication.
func (gServer *GRPCServer) PrepareJoinClientRootCAs(clientRoots [][]byte, retire func() error) (func() error, error) {
	if retire == nil {
		return nil, errors.New("join root publication requires a listener retirement function")
	}
	return gServer.prepareClientRootCAs(clientRoots, retire)
}

func (gServer *GRPCServer) prepareClientRootCAs(clientRoots [][]byte, retire func() error) (func() error, error) {
	certPool := x509.NewCertPool()
	roots := make([][]byte, 0, len(clientRoots))
	for _, clientRoot := range clientRoots {
		if !certPool.AppendCertsFromPEM(clientRoot) {
			return nil, errors.New("failed to set client root certificate(s)")
		}
		if retire != nil {
			roots = append(roots, bytes.Clone(clientRoot))
		}
	}
	return func() error {
		gServer.transportReservation.RLock()
		defer gServer.transportReservation.RUnlock()
		gServer.lock.Lock()
		defer gServer.lock.Unlock()
		if retire != nil {
			current := gServer.tls.Config().ClientCAs
			preserved := false
			if current != nil {
				union := current.Clone()
				for _, root := range roots {
					union.AppendCertsFromPEM(root)
				}
				preserved = certPool.Equal(union)
			}
			if !preserved {
				if err := retire(); err != nil {
					return err
				}
			}
		}
		gServer.tls.SetClientCAs(certPool)
		gServer.transportRevision.Add(1)
		return nil
	}, nil
}
