// SPDX-License-Identifier: Apache-2.0

package chaincode

import (
	"context"
	"io"
	"testing"
	"time"

	pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"github.com/hyperledger/fabric/core/common/ccprovider"
	"github.com/hyperledger/fabric/core/ledger"
	"github.com/stretchr/testify/require"
)

type b4InvocationStream struct {
	ctx  context.Context
	sent chan *pb.ChaincodeMessage
}

func (s *b4InvocationStream) Context() context.Context          { return s.ctx }
func (*b4InvocationStream) ManagedPackageID() string            { return "b4-test-package" }
func (*b4InvocationStream) Recv() (*pb.ChaincodeMessage, error) { return nil, io.EOF }
func (s *b4InvocationStream) Send(msg *pb.ChaincodeMessage) error {
	s.sent <- msg
	return nil
}

type b4InvocationLedger struct{}

func (b4InvocationLedger) GetLedger(string) ledger.PeerLedger { return nil }

func TestPQ40B4CCAASInvocationRejectsLateCompletion(t *testing.T) {
	for _, tc := range []struct {
		name          string
		retireService bool
		reason        string
	}{
		{name: "channel fence", reason: "protected CCAAS invocation generation closed"},
		{name: "service retirement", retireService: true, reason: ErrorStreamTerminated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport, retireTransport := context.WithCancel(t.Context())
			defer retireTransport()
			generation, fence := context.WithCancel(t.Context())
			defer fence()

			stream := &b4InvocationStream{ctx: transport, sent: make(chan *pb.ChaincodeMessage, 1)}
			contexts := NewTransactionContexts()
			handler := &Handler{chatStream: stream, TXContexts: contexts, LedgerGetter: b4InvocationLedger{}}
			request := &pb.ChaincodeMessage{ChannelId: "channel", Txid: "b4-invocation", Type: pb.ChaincodeMessage_TRANSACTION}
			params := &ccprovider.TransactionParams{ChannelID: request.GetChannelId(), TxID: request.GetTxid()}
			type outcome struct {
				response *pb.ChaincodeMessage
				err      error
			}
			completed := make(chan outcome, 1)
			go func() {
				response, err := handler.executeWithGeneration(params, "assets", request, time.Minute, generation)
				completed <- outcome{response, err}
			}()
			select {
			case sent := <-stream.sent:
				require.Equal(t, request.GetTxid(), sent.GetTxid())
			case <-time.After(5 * time.Second):
				t.Fatal("native handler did not dispatch the invocation to the managed stream")
			}
			require.NotNil(t, contexts.Get(request.GetChannelId(), request.GetTxid()))
			select {
			case got := <-completed:
				t.Fatalf("invocation completed before cancellation: %v", got.err)
			default:
			}

			if tc.retireService {
				retireTransport()
			} else {
				fence()
			}
			handler.Notify(&pb.ChaincodeMessage{
				ChannelId: request.GetChannelId(), Txid: request.GetTxid(),
				Type: pb.ChaincodeMessage_COMPLETED, Payload: []byte("late result"),
			})
			select {
			case got := <-completed:
				require.EqualError(t, got.err, tc.reason)
				require.Nil(t, got.response)
			case <-time.After(5 * time.Second):
				t.Fatal("managed invocation did not observe cancellation")
			}
			require.Nil(t, contexts.Get(request.GetChannelId(), request.GetTxid()))
			if tc.retireService {
				require.NoError(t, generation.Err(), "the channel generation was left live")
			} else {
				require.NoError(t, transport.Err(), "the transport was left live")
			}
		})
	}
}
