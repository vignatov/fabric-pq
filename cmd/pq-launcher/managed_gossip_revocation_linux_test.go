// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	gossippb "github.com/hyperledger/fabric-protos-go-apiv2/gossip"
	mb "github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"github.com/hyperledger/fabric/gossip/protoext"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	grpcpeer "google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// gRPC's static stream receive window and server write quota are both 64 KiB.
const gossipProbeWindow = 64 * 1024

func openManagedGossipStateStream(t *testing.T, sender, receiver *managedOrgPeer, config *tls.Config) (gossippb.Gossip_GossipStreamClient, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 75*time.Second)
	t.Cleanup(cancel)
	conn, err := grpc.NewClient(receiver.address, grpc.WithTransportCredentials(credentials.NewTLS(config.Clone())),
		grpc.WithStaticStreamWindowSize(gossipProbeWindow), grpc.WithStaticConnWindowSize(gossipProbeWindow))
	require.NoError(t, err)
	closeStream := func() {
		cancel()
		_ = conn.Close()
	}
	t.Cleanup(closeStream)
	stream, err := gossippb.NewGossipClient(conn).GossipStream(ctx)
	require.NoError(t, err)

	identity, err := sender.admin.Serialize()
	require.NoError(t, err)
	serialized := &mb.SerializedIdentity{}
	require.NoError(t, proto.Unmarshal(identity, serialized))
	pkiID := sha256.Sum256(append([]byte(serialized.GetMspid()), serialized.GetIdBytes()...))
	leaf := sha256.Sum256(config.Certificates[0].Certificate[0])
	hello := &protoext.SignedGossipMessage{GossipMessage: &gossippb.GossipMessage{
		Tag: gossippb.GossipMessage_EMPTY,
		Content: &gossippb.GossipMessage_Conn{Conn: &gossippb.ConnEstablish{
			PkiId: pkiID[:], Identity: identity, TlsCertHash: leaf[:],
		}},
	}}
	envelope, err := hello.Sign(sender.admin.Sign)
	require.NoError(t, err)
	require.NoError(t, stream.Send(envelope))
	response, err := stream.Recv()
	require.NoError(t, err)
	serverHello, err := protoext.EnvelopeToGossipMessage(response)
	require.NoError(t, err)
	require.Equal(t, receiver.serverHash[:], serverHello.GetConn().GetTlsCertHash())
	transport, ok := grpcpeer.FromContext(stream.Context())
	require.True(t, ok)
	info, ok := transport.AuthInfo.(credentials.TLSInfo)
	require.True(t, ok)
	require.Equal(t, uint16(tls.VersionTLS13), info.State.Version)
	require.Equal(t, tls.X25519MLKEM768, info.State.CurveID)
	require.False(t, info.State.DidResume)
	require.NotEmpty(t, info.State.VerifiedChains)
	require.Equal(t, receiver.serverHash, sha256.Sum256(info.State.VerifiedChains[0][0].Raw))
	return stream, closeStream
}

func sendManagedGossipStateRequest(t *testing.T, stream gossippb.Gossip_GossipStreamClient, nonce, start, end uint64) {
	t.Helper()
	request, err := protoext.NoopSign(&gossippb.GossipMessage{
		Nonce: nonce, Tag: gossippb.GossipMessage_CHAN_OR_ORG, Channel: []byte(testfixture.ChannelID),
		Content: &gossippb.GossipMessage_StateRequest{StateRequest: &gossippb.RemoteStateRequest{
			StartSeqNum: start, EndSeqNum: end,
		}},
	})
	require.NoError(t, err)
	require.NoError(t, stream.Send(request.Envelope))
}

func holdManagedGossipStateReply(t *testing.T, sender, receiver *managedOrgPeer, config *tls.Config) func() {
	t.Helper()
	// Measure the legitimate reply on a control stream with the same range.
	// The held stream receives only the authentication message. Without
	// reads, it cannot replenish its HTTP/2 stream window.
	control, closeControl := openManagedGossipStateStream(t, sender, receiver, config)
	const start, end = 0, 2
	sendManagedGossipStateRequest(t, control, 1, start, end)
	sample, err := control.Recv()
	require.NoError(t, err)
	message, err := protoext.EnvelopeToGossipMessage(sample)
	require.NoError(t, err)
	require.Equal(t, uint64(1), message.GetNonce())
	require.Len(t, message.GetStateResponse().GetPayloads(), end-start+1)
	replySize := proto.Size(sample)
	closeControl()

	stream, _ := openManagedGossipStateStream(t, sender, receiver, config)
	first := uint64(time.Now().UnixNano())
	// Exceed both the receive window and the server's buffered write quota,
	// then issue another request whose reply must wait in the live writer.
	requests := 2*gossipProbeWindow/replySize + 3
	for i := range requests {
		sendManagedGossipStateRequest(t, stream, first+uint64(i), start, end)
	}

	marker := func(nonce uint64, event string) string {
		return fmt.Sprintf("Protected gossip state reply nonce=%d %s", nonce, event)
	}
	var held uint64
	var observed time.Time
	require.Eventually(t, func() bool {
		log, err := os.ReadFile(receiver.logPath)
		if err != nil {
			return false
		}
		for i := range requests {
			nonce := first + uint64(i)
			if strings.Contains(string(log), marker(nonce, "writing")) &&
				!strings.Contains(string(log), marker(nonce, "write finished")) {
				if held != nonce {
					held, observed = nonce, time.Now()
					return false
				}
				return time.Since(observed) >= 300*time.Millisecond
			}
		}
		held = 0
		return false
	}, 12*time.Second, 75*time.Millisecond, "no authenticated state reply stayed blocked in the protected writer")
	t.Logf("%s to %s state reply nonce=%d held in the protected writer with HTTP/2 flow control", receiver.mspID, sender.mspID, held)

	return func() {
		t.Helper()
		require.Eventually(t, func() bool {
			log, err := os.ReadFile(receiver.logPath)
			return err == nil && strings.Contains(string(log), marker(held, "canceled during write"))
		}, 25*time.Second, 75*time.Millisecond, "the held response was not canceled by its retired generation")
		// Read only after observing cancellation. Replies that finished
		// before the fence may already be buffered on the old client.
		for {
			envelope, err := stream.Recv()
			if err != nil {
				require.Equal(t, codes.Unavailable, status.Code(err), "expected retirement of the old stream: %v", err)
				break
			}
			received, err := protoext.EnvelopeToGossipMessage(envelope)
			require.NoError(t, err)
			require.NotEqual(t, held, received.GetNonce(), "the old stream delivered the canceled reply")
		}
		t.Logf("revocation canceled protected gossip reply nonce=%d and closed the old stream without delivering that reply", held)
	}
}

func verifyRecoveredGossipStateReply(t *testing.T, sender, receiver *managedOrgPeer, config *tls.Config, committed *cb.Block) {
	t.Helper()
	stream, closeStream := openManagedGossipStateStream(t, sender, receiver, config)
	defer closeStream()
	number := committed.GetHeader().GetNumber()
	const nonce = 2
	sendManagedGossipStateRequest(t, stream, nonce, number, number)
	envelope, err := stream.Recv()
	require.NoError(t, err)
	response, err := protoext.EnvelopeToGossipMessage(envelope)
	require.NoError(t, err)
	require.EqualValues(t, nonce, response.GetNonce())
	payloads := response.GetStateResponse().GetPayloads()
	require.Len(t, payloads, 1)
	require.Equal(t, number, payloads[0].GetSeqNum())
	block, err := protoutil.UnmarshalBlock(payloads[0].GetData())
	require.NoError(t, err)
	require.True(t, proto.Equal(committed.GetHeader(), block.GetHeader()))
	require.True(t, proto.Equal(committed.GetData(), block.GetData()))
	t.Logf("fresh authenticated cross-organization gossip returned the signed rotation block %d", number)
}
