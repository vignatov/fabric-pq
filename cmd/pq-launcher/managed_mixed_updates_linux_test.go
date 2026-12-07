// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/orderer/common/types"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	grpcpeer "google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func submitManagedMixedUpdates(t *testing.T, fixture testfixture.Fixture, config *tls.Config, endpoints [2]string,
	updates [2]*cb.Envelope, expected [2]*cb.Config,
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	var clients [2]ab.AtomicBroadcastClient
	var seeks [2]*cb.Envelope
	channels := [2]string{testfixture.ChannelID, mixedBaselineChannel}
	for i, endpoint := range endpoints {
		conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(credentials.NewTLS(config.Clone())))
		require.NoError(t, err)
		defer conn.Close()
		clients[i] = ab.NewAtomicBroadcastClient(conn)
		seeks[i] = managedConfigBlockSeek(t, fixture, config, channels[i], expected[i].GetSequence())
	}
	var wg sync.WaitGroup
	var results [2]error
	begin := make(chan struct{})
	for i, client := range clients {
		wg.Go(func() {
			<-begin
			results[i] = commitManagedConfig(ctx, client, channels[i], expected[i].GetSequence(), updates[i], seeks[i], expected[i])
		})
	}
	close(begin)
	wg.Wait()
	require.NoError(t, results[0], "concurrent protected config submission")
	require.NoError(t, results[1], "concurrent baseline config submission")
	t.Log("both signed config blocks were durable at the orderers while managed peers were paused")
}

func managedConfigBlockSeek(t *testing.T, fixture testfixture.Fixture, config *tls.Config, channel string, number uint64) *cb.Envelope {
	t.Helper()
	hash := sha256.Sum256(config.Certificates[0].Certificate[0])
	position := &ab.SeekPosition{Type: &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: number}}}
	seek, err := protoutil.CreateSignedEnvelopeWithTLSBinding(cb.HeaderType_DELIVER_SEEK_INFO, channel, fixture.Fabric,
		&ab.SeekInfo{Start: position, Stop: position, Behavior: ab.SeekInfo_FAIL_IF_NOT_READY}, 0, 0, hash[:])
	require.NoError(t, err)
	return seek
}

func commitManagedConfig(ctx context.Context, client ab.AtomicBroadcastClient, channel string, number uint64,
	update, seek *cb.Envelope, expected *cb.Config,
) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error
	var earlierAttemptMayHaveCommitted, rejected bool
	var nextSubmit time.Time
	for {
		if !rejected && !time.Now().Before(nextSubmit) {
			response, err := broadcastManagedConfig(ctx, client, update)
			switch {
			case err == nil && response.GetStatus() == cb.Status_SUCCESS:
				// An acknowledgement precedes commitment, and the leader may
				// change in between. Give Raft time to commit before retrying.
				earlierAttemptMayHaveCommitted = true
				nextSubmit = time.Now().Add(2 * time.Second)
			case err == nil:
				lastErr = fmt.Errorf("broadcast status %s: %s", response.GetStatus(), response.GetInfo())
				switch response.GetStatus() {
				case cb.Status_SERVICE_UNAVAILABLE:
					earlierAttemptMayHaveCommitted = true
				case cb.Status_BAD_REQUEST:
					// The registrar can reject a request before Broadcast
					// acquires its protected admission lease.
					if response.GetInfo() == types.ErrProtectedAdmissionClosed.Error() {
						break
					}
					if !earlierAttemptMayHaveCommitted {
						return lastErr
					}
					// An earlier attempt may have advanced the config
					// sequence. Require its exact committed block.
					rejected = true
				default:
					return lastErr
				}
			default:
				lastErr = err
				switch status.Code(err) {
				case codes.Unavailable, codes.Canceled, codes.DeadlineExceeded:
					earlierAttemptMayHaveCommitted = true
				default:
					if !errors.Is(err, io.EOF) {
						return err
					}
					earlierAttemptMayHaveCommitted = true
				}
			}
		}

		// Check the ledger before retrying the same signed config update.
		block := readManagedConfigBlock(ctx, client, seek)
		if block != nil {
			envelope, err := protoutil.ExtractEnvelope(block, 0)
			if err != nil {
				return err
			}
			actual := &cb.ConfigEnvelope{}
			header, err := protoutil.UnmarshalEnvelopeOfType(envelope, cb.HeaderType_CONFIG, actual)
			if err != nil {
				return err
			}
			if block.GetHeader().GetNumber() != number || header.GetChannelId() != channel || !proto.Equal(expected, actual.GetConfig()) {
				return fmt.Errorf("orderer delivered a different config block for %s", channel)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("orderer did not deliver the exact signed update for %s: %w", channel, errors.Join(ctx.Err(), lastErr))
		case <-ticker.C:
		}
	}
}

func broadcastManagedConfig(ctx context.Context, client ab.AtomicBroadcastClient, update *cb.Envelope) (*ab.BroadcastResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	stream, err := client.Broadcast(ctx)
	if err != nil {
		return nil, err
	}
	if err := stream.Send(update); err != nil {
		return nil, err
	}
	return stream.Recv()
}

func readManagedConfigBlock(ctx context.Context, client ab.AtomicBroadcastClient, seek *cb.Envelope) *cb.Block {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	stream, err := client.Deliver(ctx)
	if err != nil || stream.Send(seek) != nil {
		return nil
	}
	response, err := stream.Recv()
	if err != nil {
		return nil
	}
	return response.GetBlock()
}

func verifyManagedBlockNotFound(t *testing.T, endpoint string, config *tls.Config, fixture testfixture.Fixture, number uint64) {
	t.Helper()
	conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(credentials.NewTLS(config.Clone())))
	require.NoError(t, err)
	defer conn.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stream, err := ab.NewAtomicBroadcastClient(conn).Deliver(ctx)
	require.NoError(t, err)
	seek := managedConfigBlockSeek(t, fixture, config, testfixture.ChannelID, number)
	require.NoError(t, stream.Send(seek))
	reply, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, cb.Status_NOT_FOUND, reply.GetStatus())
	require.Nil(t, reply.GetBlock())
	remote, ok := grpcpeer.FromContext(stream.Context())
	require.True(t, ok)
	verifyManagedRPCTransport(t, "B4-R06 pre-resubmission Deliver", remote, nil)
	t.Logf("B4-R06 endpoint=%s refused block %d as NOT_FOUND before fresh proposal", endpoint, number)
}

func holdManagedPeerDeliver(t *testing.T, peer *managedOrgPeer, fixture testfixture.Fixture, channels ...string) func() {
	t.Helper()
	config := peer.clientTLS.Clone()
	hash := sha256.Sum256(config.Certificates[0].Certificate[0])
	var dials atomic.Int32
	conn, err := grpc.NewClient(peer.address, grpc.WithTransportCredentials(credentials.NewTLS(config)),
		grpc.WithContextDialer(func(ctx context.Context, address string) (net.Conn, error) {
			if dials.Add(1) != 1 {
				return nil, errors.New("mixed channel retirement probe cannot redial")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", address)
		}))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	t.Cleanup(cancel)

	var streams []pb.Deliver_DeliverClient
	for _, channel := range channels {
		seek, err := protoutil.CreateSignedEnvelopeWithTLSBinding(cb.HeaderType_DELIVER_SEEK_INFO, channel, fixture.Fabric,
			&ab.SeekInfo{
				Start:    &ab.SeekPosition{Type: &ab.SeekPosition_Oldest{Oldest: &ab.SeekOldest{}}},
				Stop:     &ab.SeekPosition{Type: &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: math.MaxUint64}}},
				Behavior: ab.SeekInfo_BLOCK_UNTIL_READY,
			}, 0, 0, hash[:])
		require.NoError(t, err)
		stream, err := pb.NewDeliverClient(conn).Deliver(ctx)
		require.NoError(t, err)
		require.NoError(t, stream.Send(seek))
		first, err := stream.Recv()
		require.NoError(t, err)
		require.NotNil(t, first.GetBlock(), "no Deliver block on %s: %s", channel, first.GetStatus())
		streams = append(streams, stream)
	}
	require.EqualValues(t, 1, dials.Load())
	return func() {
		t.Helper()
		for i, stream := range streams {
			for {
				reply, err := stream.Recv()
				if err != nil {
					require.Equal(t, codes.Unavailable, status.Code(err), "expected retirement on %s: %v", channels[i], err)
					break
				}
				if reply.GetBlock() == nil {
					require.Equal(t, cb.Status_SERVICE_UNAVAILABLE, reply.GetStatus(), "expected retirement on %s", channels[i])
					break
				}
			}
		}
		t.Logf("%s retired Deliver streams on the shared pre-update connection for %v", peer.mspID, channels)
	}
}

func requireMixedServingConfig(t *testing.T, peer *managedOrgPeer, channel string, expected *cb.Config) {
	t.Helper()
	signed := peer.configProposal(t, channel)
	require.Eventually(t, func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		response, err := pb.NewEndorserClient(peer.conn).ProcessProposal(ctx, signed)
		if err != nil || response.GetResponse().GetStatus() != 200 {
			return false
		}
		config := &cb.Config{}
		return proto.Unmarshal(response.GetResponse().GetPayload(), config) == nil && proto.Equal(expected, config)
	}, 35*time.Second, 100*time.Millisecond, "%s did not serve the exact committed configuration for %s", peer.mspID, channel)
}

func verifyMixedPublicationOrder(t *testing.T, peer *managedOrgPeer, offset int) {
	t.Helper()
	log, err := os.ReadFile(peer.logPath)
	require.NoError(t, err)
	var active string
	reserved := make(map[string]bool)
	finished := make(map[string]bool)
	overlap := false
	for line := range strings.SplitSeq(string(log[offset:]), "\n") {
		_, event, ok := strings.Cut(line, "Peer transport publication ")
		if !ok {
			continue
		}
		action, job, _ := strings.Cut(event, " ")
		if job != "channel="+testfixture.ChannelID+" sequence=3" && job != "channel="+mixedBaselineChannel+" sequence=1" {
			continue
		}
		switch action {
		case "reserved":
			require.False(t, reserved[job], "duplicate publication reservation for %s", job)
			reserved[job] = true
			overlap = overlap || len(reserved) == 2 && len(finished) == 0
		case "started":
			require.True(t, reserved[job], "publication started before reservation: %s", job)
			require.Empty(t, active, "%s started with %s still publishing", job, active)
			active = job
		case "finished":
			require.Equal(t, active, job)
			require.False(t, finished[job])
			finished[job] = true
			active = ""
		}
	}
	require.Empty(t, active)
	require.Len(t, finished, 2, "%s did not finish both publications", peer.mspID)
	t.Logf("%s serialized baseline sequence 1 and protected sequence 3 transport publications (overlapping reservations=%t)", peer.mspID, overlap)
}

func exerciseManagedMixedTransportUpdates(t *testing.T, fixture testfixture.Fixture, peers []*managedOrgPeer,
	baseline *cb.Block, ca tlsgen.CA, expected [2]*cb.Config, oldTrust, newTrust [2]*tls.Config, submit func(),
) {
	t.Helper()
	for _, peer := range peers {
		verifyManagedMixedPeer(t, peer, baseline)
		peer.waitForConfig(t, testfixture.ChannelID, expected[0].GetSequence()-1)
		verifyManagedPeerTLSNegatives(t, peer.address, peer.clientTLS, ca)
		t.Logf("B4-N03 shared listener %s endpoint=%s refused TLS 1.2, X25519 only and missing client certificate", peer.mspID, peer.address)
	}
	verifyManagedMixedACL(t, peers[0], peers[1].admin, baseline)
	waitManagedBilateralGossip(t, peers, 3)
	for _, config := range oldTrust {
		verifyGossipClientTrust(t, peers, config, nil)
	}
	before := captureManagedGossipCache(t, peers)
	offsets := make([]int, len(peers))
	retired := make([]func(), len(peers))
	for i, peer := range peers {
		retired[i] = holdManagedPeerDeliver(t, peer, fixture, testfixture.ChannelID, mixedBaselineChannel)
		log, err := os.ReadFile(peer.logPath)
		require.NoError(t, err)
		offsets[i] = len(log)
	}
	// Let both committed configurations become available to the peer's
	// independent Deliver clients, then release normal peer scheduling.
	for _, peer := range peers {
		require.NoError(t, peer.process.Signal(syscall.SIGSTOP))
		defer peer.process.Signal(syscall.SIGCONT)
	}
	submit()
	for _, peer := range peers {
		require.NoError(t, peer.process.Signal(syscall.SIGCONT))
	}

	for i, peer := range peers {
		requireMixedServingConfig(t, peer, testfixture.ChannelID, expected[0])
		requireMixedServingConfig(t, peer, mixedBaselineChannel, expected[1])
		retired[i]()
	}
	for i, config := range oldTrust {
		verifyGossipClientTrust(t, peers, config, newTrust[i])
	}
	waitManagedBilateralGossip(t, peers, 4)
	verifyManagedGossipCacheRetirement(t, peers, before)
	for i, peer := range peers {
		verifyMixedPublicationOrder(t, peer, offsets[i])
	}
}
