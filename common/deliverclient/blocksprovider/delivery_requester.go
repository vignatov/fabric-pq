/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package blocksprovider

import (
	"bytes"
	"context"
	"math"

	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	"github.com/hyperledger/fabric/common/deliverclient/orderers"
	"github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/hyperledger/fabric/internal/pkg/identity"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/pkg/errors"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

// DeliveryRequester is used to connect to an orderer and request the delivery of various types of block delivery
// streams. The type of stream requested depends upon the orderer.SeekInfo created.
type DeliveryRequester struct {
	channelID       string
	signer          identity.SignerSerializer
	tlsCertHash     []byte
	dialer          Dialer
	deliverStreamer DeliverStreamer
}

func NewDeliveryRequester(
	channelID string,
	signer identity.SignerSerializer,
	tlsCertHash []byte,
	dialer Dialer,
	deliverStreamer DeliverStreamer,
) *DeliveryRequester {
	return &DeliveryRequester{
		channelID:       channelID,
		signer:          signer,
		tlsCertHash:     tlsCertHash,
		dialer:          dialer,
		deliverStreamer: deliverStreamer,
	}
}

// SeekInfoBlocksFrom produces a signed SeekInfo envelope requesting a stream of blocks from a certain block number.
func (dr *DeliveryRequester) SeekInfoBlocksFrom(ledgerHeight uint64) (*common.Envelope, error) {
	return protoutil.CreateSignedEnvelopeWithTLSBinding(
		common.HeaderType_DELIVER_SEEK_INFO,
		dr.channelID,
		dr.signer,
		seekInfoFrom(ledgerHeight, orderer.SeekInfo_BLOCK),
		int32(0),
		uint64(0),
		dr.tlsCertHash,
	)
}

// SeekInfoHeadersFrom produces a signed SeekInfo envelope requesting a stream of headers (block attestations) from
// a certain block number.
func (dr *DeliveryRequester) SeekInfoHeadersFrom(ledgerHeight uint64) (*common.Envelope, error) {
	return protoutil.CreateSignedEnvelopeWithTLSBinding(
		common.HeaderType_DELIVER_SEEK_INFO,
		dr.channelID,
		dr.signer,
		seekInfoFrom(ledgerHeight, orderer.SeekInfo_HEADER_WITH_SIG),
		int32(0),
		uint64(0),
		dr.tlsCertHash,
	)
}

func seekInfoFrom(height uint64, contentType orderer.SeekInfo_SeekContentType) *orderer.SeekInfo {
	return &orderer.SeekInfo{
		Start: &orderer.SeekPosition{
			Type: &orderer.SeekPosition_Specified{
				Specified: &orderer.SeekSpecified{
					Number: height,
				},
			},
		},
		Stop: &orderer.SeekPosition{
			Type: &orderer.SeekPosition_Specified{
				Specified: &orderer.SeekSpecified{
					Number: math.MaxUint64,
				},
			},
		},
		Behavior:    orderer.SeekInfo_BLOCK_UNTIL_READY,
		ContentType: contentType,
	}
}

// SeekInfoNewestHeader produces a signed SeekInfo envelope requesting the newest header (block attestation) available
// to the orderer. Only a single header is expected in response, not a stream.
func (dr *DeliveryRequester) SeekInfoNewestHeader() (*common.Envelope, error) {
	// TODO
	return nil, errors.New("not implemented yet")
}

func (dr *DeliveryRequester) Connect(seekInfoEnv *common.Envelope, endpoint *orderers.Endpoint) (orderer.AtomicBroadcast_DeliverClient, func(), error) {
	var conn *grpc.ClientConn
	var err error
	binding := dr.tlsCertHash
	release := func() {}
	if dialer, ok := dr.dialer.(interface {
		DialWithBinding(string, [][]byte, []byte) (*grpc.ClientConn, []byte, func(), error)
	}); ok {
		conn, binding, release, err = dialer.DialWithBinding(endpoint.Address, endpoint.RootCerts, binding)
	} else {
		conn, err = dr.dialer.Dial(endpoint.Address, endpoint.RootCerts)
	}
	if err != nil {
		return nil, nil, errors.WithMessagef(err, "could not dial endpoint '%s'", endpoint.Address)
	}

	closeConnection := func() {
		_ = conn.Close()
		release()
	}
	if !bytes.Equal(binding, dr.tlsCertHash) {
		seekInfoEnv, err = dr.bindSeek(seekInfoEnv, binding)
		if err != nil {
			closeConnection()
			return nil, nil, err
		}
	}

	ctx, ctxCancel := context.WithCancel(context.Background())
	if dialer, ok := dr.dialer.(interface {
		clientGeneration(*grpc.ClientConn) (uint64, bool)
	}); ok {
		if generation, active := dialer.clientGeneration(conn); active {
			ctx = comm.WithClientTransportGeneration(ctx, generation)
		}
	}

	deliverClient, err := dr.deliverStreamer.Deliver(ctx, conn)
	if err != nil {
		closeConnection()
		ctxCancel()
		return nil, nil, errors.WithMessagef(err, "could not create deliver client to endpoints '%s'", endpoint.Address)
	}

	err = deliverClient.Send(seekInfoEnv)
	if err != nil {
		_ = deliverClient.CloseSend()
		closeConnection()
		ctxCancel()
		return nil, nil, errors.WithMessagef(err, "could not send deliver seek info handshake to '%s'", endpoint.Address)
	}

	cancelFunc := func() {
		_ = deliverClient.CloseSend()
		ctxCancel()
		closeConnection()
	}

	return deliverClient, cancelFunc, nil
}

// bindSeek binds the request to the exact client identity selected for this dial.
func (dr *DeliveryRequester) bindSeek(envelope *common.Envelope, binding []byte) (*common.Envelope, error) {
	payload, err := protoutil.UnmarshalPayload(envelope.GetPayload())
	if err != nil {
		return nil, err
	}
	if payload.GetHeader() == nil {
		return nil, errors.New("deliver seek envelope is missing its header")
	}
	header, err := protoutil.UnmarshalChannelHeader(payload.GetHeader().GetChannelHeader())
	if err != nil {
		return nil, err
	}
	header.TlsCertHash = binding
	payload.Header.ChannelHeader = protoutil.MarshalOrPanic(header)
	raw, err := proto.Marshal(payload)
	if err != nil {
		return nil, err
	}
	signature, err := dr.signer.Sign(raw)
	if err != nil {
		return nil, err
	}
	return &common.Envelope{Payload: raw, Signature: signature}, nil
}
