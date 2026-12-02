// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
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
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func submitManagedMixedUpdates(t *testing.T, config *tls.Config, endpoints [2]string, updates [2]*cb.Envelope) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	var streams [2]ab.AtomicBroadcast_BroadcastClient
	for i, endpoint := range endpoints {
		conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(credentials.NewTLS(config.Clone())))
		require.NoError(t, err)
		defer conn.Close()
		streams[i], err = ab.NewAtomicBroadcastClient(conn).Broadcast(ctx)
		require.NoError(t, err)
	}
	var wg sync.WaitGroup
	var results [2]error
	begin := make(chan struct{})
	for i, stream := range streams {
		wg.Go(func() {
			<-begin
			err := stream.Send(updates[i])
			if err != nil {
				results[i] = err
				return
			}
			response, err := stream.Recv()
			if err == nil && response.GetStatus() != cb.Status_SUCCESS {
				err = fmt.Errorf("broadcast status %s: %s", response.GetStatus(), response.GetInfo())
			}
			results[i] = err
		})
	}
	close(begin)
	wg.Wait()
	require.NoError(t, results[0], "concurrent protected config submission")
	require.NoError(t, results[1], "concurrent baseline config submission")
}

func waitManagedMixedOrdererConfigs(t *testing.T, fixture testfixture.Fixture, config *tls.Config, endpoints [2]string, expected [2]*cb.Config) {
	t.Helper()
	for i, channel := range [2]string{testfixture.ChannelID, mixedBaselineChannel} {
		number := expected[i].GetSequence()
		hash := sha256.Sum256(config.Certificates[0].Certificate[0])
		seek, err := protoutil.CreateSignedEnvelopeWithTLSBinding(cb.HeaderType_DELIVER_SEEK_INFO, channel, fixture.Fabric,
			&ab.SeekInfo{
				Start:    &ab.SeekPosition{Type: &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: number}}},
				Stop:     &ab.SeekPosition{Type: &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: number}}},
				Behavior: ab.SeekInfo_BLOCK_UNTIL_READY,
			}, 0, 0, hash[:])
		require.NoError(t, err)
		conn, err := grpc.NewClient(endpoints[i], grpc.WithTransportCredentials(credentials.NewTLS(config.Clone())))
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		require.Eventually(t, func() bool {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			deliver, err := ab.NewAtomicBroadcastClient(conn).Deliver(ctx)
			if err != nil || deliver.Send(seek) != nil {
				return false
			}
			response, err := deliver.Recv()
			if err != nil || response.GetBlock().GetHeader().GetNumber() != number {
				return false
			}
			envelope, err := protoutil.ExtractEnvelope(response.GetBlock(), 0)
			if err != nil {
				return false
			}
			actual := &cb.ConfigEnvelope{}
			header, err := protoutil.UnmarshalEnvelopeOfType(envelope, cb.HeaderType_CONFIG, actual)
			return err == nil && header.GetChannelId() == channel && proto.Equal(expected[i], actual.GetConfig())
		}, 25*time.Second, 100*time.Millisecond, "orderers did not deliver the exact signed update for %s", channel)
	}
	t.Log("both signed config blocks were durable at the orderers while managed peers were paused")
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
	baseline *cb.Block, expected [2]*cb.Config, oldTrust, newTrust [2]*tls.Config, submit func(),
) {
	t.Helper()
	for _, peer := range peers {
		verifyManagedMixedPeer(t, peer, baseline)
	}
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
