// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	gp "github.com/hyperledger/fabric-protos-go-apiv2/gateway"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"github.com/hyperledger/fabric/common/capabilities"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/msp"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	grpcpeer "google.golang.org/grpc/peer"
	"google.golang.org/protobuf/proto"
)

func verifyPQ43FreshEnrollment(t *testing.T, genesis *cb.Block, stateDir string) {
	t.Helper()
	require.NotNil(t, genesis.GetHeader())
	require.Zero(t, genesis.GetHeader().GetNumber())
	config := testfixture.Config(t, genesis)
	value := config.GetChannelGroup().GetValues()[channelconfig.CapabilitiesKey]
	require.NotNil(t, value)
	advertised := &cb.Capabilities{}
	require.NoError(t, proto.Unmarshal(value.GetValue(), advertised))
	require.Contains(t, advertised.GetCapabilities(), capabilities.PactwayPQTransportV1)
	record, err := os.ReadFile(filepath.Join(stateDir, "genesis-classification"))
	require.NoError(t, err)
	var classification activation.GenesisClassification
	require.NoError(t, json.Unmarshal(record, &classification))
	require.Equal(t, activation.GenesisClassificationVersion, classification.FormatVersion)
	require.Equal(t, testfixture.Network, classification.Network)
	require.NotEmpty(t, classification.Node)
	require.Empty(t, classification.CutoverID)
	require.Empty(t, classification.AuthorityDigest)
	require.Zero(t, classification.RosterVersion)
	require.Empty(t, classification.RosterDigest)
	require.Empty(t, classification.Channels)
	t.Logf("authenticated fresh enrollment node=%s channel=%s block_zero=%x capability=%s",
		classification.Node, testfixture.ChannelID, protoutil.BlockHeaderHash(genesis.GetHeader()), capabilities.PactwayPQTransportV1)
}

func managedRaftLeader(logPath string) uint64 {
	contents, err := os.ReadFile(logPath)
	if err != nil {
		return 0
	}
	var leader uint64
	for line := range strings.SplitSeq(string(contents), "\n") {
		_, change, found := strings.Cut(line, "Raft leader changed: ")
		if !found || strings.Contains(line, "channel="+mixedBaselineChannel) ||
			strings.Contains(line, "\"channel\":\""+mixedBaselineChannel+"\"") ||
			strings.Contains(line, "\"channel\": \""+mixedBaselineChannel+"\"") {
			continue
		}
		_, next, _ := strings.Cut(change, " -> ")
		fields := strings.Fields(next)
		if len(fields) != 0 {
			leader, _ = strconv.ParseUint(fields[0], 10, 64)
		}
	}
	return leader
}

func verifyPQ43RaftSubmit(t *testing.T, path, port string, followerLeaf []byte, txID string) {
	t.Helper()
	expected := []string{
		"Raft submit RPC tls channel=" + testfixture.ChannelID + " ",
		"local=127.0.0.1:" + port + " ",
		fmt.Sprintf("leaf=%x ", sha256.Sum256(followerLeaf)),
		"verified=ML-DSA-65 version=0x304 group=X25519MLKEM768 resumed=false generation=",
		fmt.Sprintf(" txid=%q", txID),
	}
	var proof string
	require.Eventually(t, func() bool {
		log, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		for line := range strings.SplitSeq(string(log), "\n") {
			if containsAll(line, expected) {
				proof = line
				return true
			}
		}
		return false
	}, 10*time.Second, 100*time.Millisecond, "leader did not dispatch the matching Submit from the authenticated follower")
	t.Log(proof)
}

func containsAll(line string, fields []string) bool {
	for _, field := range fields {
		if !strings.Contains(line, field) {
			return false
		}
	}
	return true
}

func verifyPQ43MixedOrderer(t *testing.T, address string, config *tls.Config, fixture testfixture.Fixture, clientHash, leaf []byte, genesis *cb.Block) {
	t.Helper()
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(config.Clone())))
	require.NoError(t, err)
	defer conn.Close()
	stream, block := managedDeliver(t, ab.NewAtomicBroadcastClient(conn), fixture, mixedBaselineChannel, 0, clientHash)
	require.Equal(t, protoutil.BlockHeaderHash(genesis.GetHeader()), protoutil.BlockHeaderHash(block.GetHeader()))
	remote, ok := grpcpeer.FromContext(stream.Context())
	require.True(t, ok)
	verifyManagedRPCTransport(t, "authorized baseline-channel orderer Deliver", remote, leaf)
	require.NoError(t, stream.CloseSend())
}

const pq43EventChaincode = "topology-sample-after"

func pq43EventSigners(t *testing.T, peers []*managedOrgPeer) []msp.SigningIdentity {
	t.Helper()
	signers := make([]msp.SigningIdentity, 0, len(peers))
	for _, peer := range peers {
		signers = append(signers, managedFixtureSigner(t, peer.mspDir, peer.mspID))
	}
	return signers
}

// Produce an endorsed, event-only test transaction for the chaincode definition
// committed by the topology fixture. The native peer still validates the
// endorsements and publishes the event only after committing the transaction.
func submitPQ43Event(t *testing.T, fixture testfixture.Fixture, signers []msp.SigningIdentity, broadcast func(*cb.Envelope), name string) *pb.ChaincodeEvent {
	t.Helper()
	creator, err := fixture.Fabric.Serialize()
	require.NoError(t, err)
	chaincode := &pb.ChaincodeID{Name: pq43EventChaincode, Version: "1"}
	proposal, txID, err := protoutil.CreateChaincodeProposal(cb.HeaderType_ENDORSER_TRANSACTION, testfixture.ChannelID,
		&pb.ChaincodeInvocationSpec{ChaincodeSpec: &pb.ChaincodeSpec{ChaincodeId: chaincode}}, creator)
	require.NoError(t, err)
	event := &pb.ChaincodeEvent{ChaincodeId: pq43EventChaincode, TxId: txID, EventName: name, Payload: []byte(name)}
	response := &pb.Response{Status: 200}
	endorsements := make([]*pb.ProposalResponse, 0, len(signers))
	for _, signer := range signers {
		endorsement, err := protoutil.CreateProposalResponse(proposal.GetHeader(), proposal.GetPayload(), response,
			nil, protoutil.MarshalOrPanic(event), chaincode, signer)
		require.NoError(t, err)
		endorsements = append(endorsements, endorsement)
	}
	tx, err := protoutil.CreateSignedTx(proposal, fixture.Fabric, endorsements...)
	require.NoError(t, err)
	broadcast(tx)
	return event
}

func openPQ43Events(t *testing.T, ctx context.Context, conn *grpc.ClientConn, fixture testfixture.Fixture, block uint64) gp.Gateway_ChaincodeEventsClient {
	t.Helper()
	creator, err := fixture.Fabric.Serialize()
	require.NoError(t, err)
	payload := protoutil.MarshalOrPanic(&gp.ChaincodeEventsRequest{
		ChannelId: testfixture.ChannelID, ChaincodeId: pq43EventChaincode, Identity: creator,
		StartPosition: &ab.SeekPosition{Type: &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: block}}},
	})
	signature, err := fixture.Fabric.Sign(payload)
	require.NoError(t, err)
	stream, err := gp.NewGatewayClient(conn).ChaincodeEvents(ctx, &gp.SignedChaincodeEventsRequest{Request: payload, Signature: signature})
	require.NoError(t, err)
	return stream
}

type pq43Session struct {
	client     string
	generation uint64
}

func verifyPQ43Event(t *testing.T, stream gp.Gateway_ChaincodeEventsClient, peer *managedOrgPeer, want *pb.ChaincodeEvent, block uint64) pq43Session {
	t.Helper()
	event, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, block, event.GetBlockNumber())
	require.Len(t, event.GetEvents(), 1)
	require.True(t, proto.Equal(want, event.GetEvents()[0]), "unexpected committed event: %v", event.GetEvents()[0])
	remote, ok := grpcpeer.FromContext(stream.Context())
	require.True(t, ok)
	verifyManagedRPCTransport(t, "Gateway/ChaincodeEvents "+want.GetTxId(), remote, nil)
	info := remote.AuthInfo.(credentials.TLSInfo)
	require.Equal(t, peer.serverHash, sha256.Sum256(info.State.VerifiedChains[0][0].Raw))
	client := remote.LocalAddr.String()
	generation := verifyPQ43ResponseGeneration(t, peer.logPath, gp.Gateway_ChaincodeEvents_FullMethodName, peer.address, client, peer.clientHash)
	t.Logf("Gateway delivered committed event txid=%s block=%d socket=%s generation=%d", want.GetTxId(), block, client, generation)
	return pq43Session{client: client, generation: generation}
}

func verifyPQ43ResponseGeneration(t *testing.T, path, method, listener, client string, clientLeaf [32]byte) uint64 {
	t.Helper()
	fields := []string{
		"Managed RPC response transport method=" + method + " ", "local=" + listener + " ",
		"remote=" + client + " ", fmt.Sprintf("client_leaf=%x", clientLeaf),
	}
	var generation uint64
	require.Eventually(t, func() bool {
		log, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		for line := range strings.SplitSeq(string(log), "\n") {
			if !containsAll(line, fields) {
				continue
			}
			var ok bool
			generation, ok = pq43LogGeneration(line, "generation")
			return ok
		}
		return false
	}, 6*time.Second, 100*time.Millisecond, "no authenticated response for %s on %s from %s", method, listener, client)
	return generation
}

func verifyPQ43PeerAPISession(t *testing.T, peer *managedOrgPeer, fixture testfixture.Fixture, session pq43Session, txID string, block uint64) {
	t.Helper()
	creator, err := fixture.Fabric.Serialize()
	require.NoError(t, err)
	observation := verifyManagedPeerDiscoveryAndEvents(t, peer.conn, fixture, creator,
		peer.clientTLS.Certificates[0].Certificate[0], nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	payload := protoutil.MarshalOrPanic(&gp.CommitStatusRequest{
		ChannelId: testfixture.ChannelID, TransactionId: txID, Identity: creator,
	})
	signature, err := fixture.Fabric.Sign(payload)
	require.NoError(t, err)
	var transport grpcpeer.Peer
	result, err := gp.NewGatewayClient(peer.conn).CommitStatus(ctx,
		&gp.SignedCommitStatusRequest{Request: payload, Signature: signature}, grpc.Peer(&transport))
	require.NoError(t, err)
	require.Equal(t, pb.TxValidationCode_VALID, result.GetResult())
	require.Equal(t, block, result.GetBlockNumber())
	verifyManagedRPCTransport(t, "Gateway/CommitStatus "+txID, &transport, nil)
	observation[gp.Gateway_CommitStatus_FullMethodName] = &transport
	for method, transport := range observation {
		info := transport.AuthInfo.(credentials.TLSInfo)
		require.Equal(t, peer.serverHash, sha256.Sum256(info.State.VerifiedChains[0][0].Raw))
		require.Equal(t, session.client, transport.LocalAddr.String(), "persistent peer client changed sessions")
		generation := verifyPQ43ResponseGeneration(t, peer.logPath, method, peer.address, session.client, peer.clientHash)
		require.Equal(t, session.generation, generation)
		t.Logf("peer RPC %s socket=%s generation=%d", method, session.client, generation)
	}
}

func pq43LogGeneration(line, field string) (uint64, bool) {
	for part := range strings.FieldsSeq(line) {
		if value, ok := strings.CutPrefix(part, field+"="); ok {
			generation, err := strconv.ParseUint(value, 10, 64)
			return generation, err == nil
		}
	}
	return 0, false
}

func verifyPQ43ClientGeneration(t *testing.T, path, field string, match []string) uint64 {
	t.Helper()
	log, err := os.ReadFile(path)
	require.NoError(t, err)
	for line := range strings.SplitSeq(string(log), "\n") {
		if containsAll(line, match) {
			if generation, ok := pq43LogGeneration(line, field); ok {
				t.Log(line)
				return generation
			}
		}
	}
	t.Fatalf("no %s evidence for %v", field, match)
	return 0
}

func pq43DeliveryGeneration(t *testing.T, peer *managedOrgPeer, block uint64, transport string) uint64 {
	t.Helper()
	return verifyPQ43ClientGeneration(t, peer.logPath, "client_generation", []string{
		fmt.Sprintf("Native Deliver block tls channel=%s block=%d ", testfixture.ChannelID, block), transport,
	})
}

func pq43GatewayPoolGeneration(t *testing.T, peer *managedOrgPeer, link gatewayTopologyLink) uint64 {
	t.Helper()
	return verifyPQ43ClientGeneration(t, peer.logPath, "pool_generation", []string{
		"Gateway " + link.kind + " RPC tls ", "endpoint=" + link.endpoint + " ", "local=" + link.local + " ",
	})
}

func verifyPQ43GatewayListenerGenerations(t *testing.T, source *managedOrgPeer,
	links map[gatewayTopologyLink]bool, logs map[string]string,
) map[string]uint64 {
	t.Helper()
	generations := make(map[string]uint64)
	for link := range links {
		method := pb.Endorser_ProcessProposal_FullMethodName
		if link.kind == "submit" {
			method = ab.AtomicBroadcast_Broadcast_FullMethodName
		}
		path := logs[link.endpoint]
		require.NotEmpty(t, path, "no listener log for %s", link.endpoint)
		generation := verifyPQ43ResponseGeneration(t, path, method, link.endpoint, link.local, source.clientHash)
		generations[link.endpoint] = max(generations[link.endpoint], generation)
		t.Logf("successful Gateway %s caller=%s receiver=%s socket=%s receiver_generation=%d",
			link.kind, source.mspID, link.endpoint, link.local, generation)
	}
	return generations
}
