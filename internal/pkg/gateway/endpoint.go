/*
Copyright 2021 IBM All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package gateway

import (
	"context"
	"fmt"
	"time"

	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	"github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"github.com/hyperledger/fabric/common/deliverclient/orderers"
	"github.com/hyperledger/fabric/gossip/common"
	"github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/stats"
)

type endorser struct {
	transportGeneration uint64
	client              peer.EndorserClient
	closeConnection     func() error
	channel             string
	*endpointConfig
}

type orderer struct {
	transportGeneration uint64
	client              ab.AtomicBroadcastClient
	closeConnection     func() error
	*endpointConfig
}

type endpointConfig struct {
	pkiid        common.PKIidType
	address      string
	logAddress   string
	mspid        string
	tlsRootCerts [][]byte
}

type (
	endorserConnector func(conn grpc.ClientConnInterface) peer.EndorserClient
	ordererConnector  func(conn grpc.ClientConnInterface) ab.AtomicBroadcastClient
)

//go:generate counterfeiter -o mocks/dialer.go --fake-name Dialer . dialer
type dialer func(ctx context.Context, target string, opts ...grpc.DialOption) (*grpc.ClientConn, error)

type endpointFactory struct {
	timeout                  time.Duration
	connectEndorser          endorserConnector
	connectOrderer           ordererConnector
	dialer                   dialer
	clientCert               []byte
	clientKey                []byte
	managedClient            *comm.CredentialSupport
	transportPolicy          *pqtransport.Policy
	ordererEndpointOverrides map[string]*orderers.Endpoint
}

func (ef *endpointFactory) newEndorser(pkiid common.PKIidType, address, mspid string, tlsRootCerts [][]byte) (*endorser, error) {
	conn, err := ef.newConnection(address, tlsRootCerts, "endorsement")
	if err != nil {
		return nil, err
	}
	connectEndorser := ef.connectEndorser
	if connectEndorser == nil {
		connectEndorser = peer.NewEndorserClient
	}
	close := func() error {
		if conn != nil && conn.GetState() != connectivity.Shutdown {
			logger.Infow("Closing connection to remote endorser", "address", address, "mspid", mspid)
			return conn.Close()
		}
		return nil
	}
	return &endorser{
		client:          connectEndorser(conn),
		closeConnection: close,
		endpointConfig:  &endpointConfig{pkiid: pkiid, address: address, logAddress: address, mspid: mspid, tlsRootCerts: tlsRootCerts},
	}, nil
}

func (ef *endpointFactory) newOrderer(address, mspid string, tlsRootCerts [][]byte) (*orderer, error) {
	connAddress := address
	logAddess := address
	connCerts := tlsRootCerts
	if override, ok := ef.ordererEndpointOverrides[address]; ok {
		connAddress = override.Address
		connCerts = override.RootCerts
		logAddess = fmt.Sprintf("%s (mapped from %s)", connAddress, address)
		logger.Debugw("Overriding orderer endpoint address", "from", address, "to", connAddress)
	}
	conn, err := ef.newConnection(connAddress, connCerts, "submit")
	if err != nil {
		return nil, err
	}
	connectOrderer := ef.connectOrderer
	if connectOrderer == nil {
		connectOrderer = ab.NewAtomicBroadcastClient
	}
	close := func() error {
		if conn == nil || conn.GetState() == connectivity.Shutdown {
			return nil
		}
		return conn.Close()
	}
	return &orderer{
		client:          connectOrderer(conn),
		closeConnection: close,
		endpointConfig:  &endpointConfig{address: address, logAddress: logAddess, mspid: mspid, tlsRootCerts: tlsRootCerts},
	}, nil
}

func (ef *endpointFactory) newConnection(address string, tlsRootCerts [][]byte, kind string) (*grpc.ClientConn, error) {
	config := comm.ClientConfig{
		SecOpts: comm.SecureOptions{
			UseTLS:            ef.transportPolicy != nil || len(tlsRootCerts) > 0,
			ServerRootCAs:     tlsRootCerts,
			RequireClientCert: true,
			Certificate:       ef.clientCert,
			Key:               ef.clientKey,
			TransportPolicy:   ef.transportPolicy,
		},
		DialTimeout:  ef.timeout,
		AsyncConnect: true,
	}
	if ef.managedClient != nil {
		identity := ef.managedClient.GetClientCertificate()
		config.SecOpts.ClientIdentity = &identity
	}
	dialOpts, err := config.DialOptions()
	if err != nil {
		return nil, err
	}

	if ef.transportPolicy != nil && logger.IsEnabledFor(zap.DebugLevel) {
		dialOpts = append(dialOpts, grpc.WithStatsHandler(gatewayCloseStats{kind: kind, endpoint: address}))
	}

	ctx, cancel := context.WithTimeout(context.Background(), ef.timeout)
	defer cancel()

	dialer := ef.dialer
	if dialer == nil {
		dialer = grpc.DialContext
	}
	conn, err := dialer(ctx, address, dialOpts...)
	if err != nil {
		return nil, fmt.Errorf("failed to create new connection: %w", err)
	}
	return conn, nil
}

// gatewayCloseStats correlates a strict Gateway RPC's TCP tuple with closure
// of that exact transport. It does not retain application messages.
type gatewayCloseStats struct {
	kind, endpoint string
}

type gatewayConnTag struct{}

func (gatewayCloseStats) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	return ctx
}

func (gatewayCloseStats) HandleRPC(context.Context, stats.RPCStats) {}

func (gatewayCloseStats) TagConn(ctx context.Context, info *stats.ConnTagInfo) context.Context {
	return context.WithValue(ctx, gatewayConnTag{}, info)
}

func (s gatewayCloseStats) HandleConn(ctx context.Context, event stats.ConnStats) {
	if _, ok := event.(*stats.ConnEnd); !ok {
		return
	}
	if info, ok := ctx.Value(gatewayConnTag{}).(*stats.ConnTagInfo); ok {
		logger.Debugf("Gateway transport closed kind=%s endpoint=%s local=%v remote=%v", s.kind, s.endpoint, info.LocalAddr, info.RemoteAddr)
	}
}
