/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package blocksprovider

import (
	"context"

	"github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	"github.com/hyperledger/fabric/internal/pkg/comm"
	"google.golang.org/grpc"
)

type DialerAdapter struct {
	ClientConfig comm.ClientConfig
	ManagedTLS   *ManagedDeliveryTLS
}

func (da DialerAdapter) Dial(address string, rootCerts [][]byte) (*grpc.ClientConn, error) {
	cc := da.ClientConfig
	cc.SecOpts.ServerRootCAs = rootCerts
	return cc.Clone().Dial(address)
}

type deliveryTLSBinding struct {
	hash       []byte
	generation *uint64
}

func (da DialerAdapter) DialWithBinding(address string, roots [][]byte, fallback []byte) (*grpc.ClientConn, deliveryTLSBinding, func(), error) {
	if da.ManagedTLS == nil {
		conn, err := da.Dial(address, roots)
		return conn, deliveryTLSBinding{hash: fallback}, func() {}, err
	}
	cc := da.ClientConfig
	cc.SecOpts.ServerRootCAs = roots
	return da.ManagedTLS.dial(cc.Clone(), address)
}

type DeliverAdapter struct{}

func (DeliverAdapter) Deliver(ctx context.Context, clientConn *grpc.ClientConn) (orderer.AtomicBroadcast_DeliverClient, error) {
	return orderer.NewAtomicBroadcastClient(clientConn).Deliver(ctx)
}
