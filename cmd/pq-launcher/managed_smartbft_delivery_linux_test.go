// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	lb "github.com/hyperledger/fabric-protos-go-apiv2/peer/lifecycle"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
)

func verifyManagedSmartBFTPeerDelivery(t *testing.T, peer *managedOrgPeer, fixture testfixture.Fixture, channel string,
	orderer ab.AtomicBroadcastClient, clientHash [32]byte, orderers map[string][32]byte, verifyBlock protoutil.BlockVerifierFunc,
) {
	t.Helper()
	peer.waitForConfig(t, channel, 1)
	// The header monitor starts asynchronously. Let it start all three
	// streams before publishing an ordinary block that they can attest.
	require.Eventually(t, func() bool {
		data, err := os.ReadFile(peer.logPath)
		if err != nil {
			return false
		}
		log := string(data)
		if !strings.Contains(log, "Creating a BFT (byzantine fault tolerant) BlockDeliverer for channel `"+channel+"`") {
			return false
		}
		started := 0
		for endpoint := range orderers {
			if strings.Contains(log, fmt.Sprintf("[%s][%s] Starting to deliver headers", channel, endpoint)) {
				started++
			}
		}
		return started >= len(orderers)-1
	}, 20*time.Second, 100*time.Millisecond, "native SmartBFT header receivers did not start")

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
	defer cancel()
	creator, err := fixture.Fabric.Serialize()
	require.NoError(t, err)
	approval := protoutil.MarshalOrPanic(&lb.ApproveChaincodeDefinitionForMyOrgArgs{
		Name: "smartbft-delivery-proof", Sequence: 1, Version: "1",
		Source: &lb.ChaincodeSource{Type: &lb.ChaincodeSource_Unavailable_{Unavailable: &lb.ChaincodeSource_Unavailable{}}},
	})
	proposal, txID, err := protoutil.CreateChaincodeProposal(cb.HeaderType_ENDORSER_TRANSACTION, channel,
		&pb.ChaincodeInvocationSpec{ChaincodeSpec: &pb.ChaincodeSpec{
			ChaincodeId: &pb.ChaincodeID{Name: "_lifecycle"},
			Input:       &pb.ChaincodeInput{Args: [][]byte{[]byte("ApproveChaincodeDefinitionForMyOrg"), approval}},
		}}, creator)
	require.NoError(t, err)
	signed, err := protoutil.GetSignedProposal(proposal, fixture.Fabric)
	require.NoError(t, err)
	response, err := pb.NewEndorserClient(peer.conn).ProcessProposal(ctx, signed)
	require.NoError(t, err)
	require.Equal(t, int32(200), response.GetResponse().GetStatus(), response.GetResponse().GetMessage())
	tx, err := protoutil.CreateSignedTx(proposal, fixture.Fabric, response)
	require.NoError(t, err)
	broadcast, err := orderer.Broadcast(ctx)
	require.NoError(t, err)
	require.NoError(t, broadcast.Send(tx))
	ack, err := broadcast.Recv()
	require.NoError(t, err)
	require.Equal(t, cb.Status_SUCCESS, ack.GetStatus(), ack.GetInfo())
	require.NoError(t, broadcast.CloseSend())
	const number uint64 = 2
	require.Equal(t, number, verifyManagedTransactionCommitted(t, ctx, peer, fixture, channel, txID))
	stream, block := managedDeliver(t, orderer, fixture, channel, number, clientHash[:])
	require.NoError(t, stream.CloseSend())
	require.False(t, protoutil.IsConfigBlock(block))
	require.Equal(t, [][]byte{protoutil.MarshalOrPanic(tx)}, block.GetData().GetData())
	require.NoError(t, verifyBlock(block.GetHeader(), block.GetMetadata()))
	t.Logf("native SmartBFT peer committed VALID transaction %s in quorum-verified non-config block %d hash=%x",
		txID, number, protoutil.BlockHeaderHash(block.GetHeader()))

	var blockSources, headerSources map[string]string
	require.Eventually(t, func() bool {
		data, err := os.ReadFile(peer.logPath)
		if err != nil {
			return false
		}
		blockSources = managedSmartBFTDeliveryEvidence(string(data), "block", channel, number, orderers)
		headerSources = managedSmartBFTDeliveryEvidence(string(data), "header", channel, number, orderers)
		return len(blockSources) == 1 && len(headerSources) == len(orderers)-1
	}, 18*time.Second, 100*time.Millisecond, "missing native strict full block or header-only delivery for block %d", number)
	for endpoint, line := range blockSources {
		require.NotContains(t, headerSources, endpoint, "the full block source is distinct from the header witnesses")
		t.Log(line)
	}
	for _, line := range headerSources {
		t.Log(line)
	}
}

func managedSmartBFTDeliveryEvidence(log, content, channel string, number uint64, orderers map[string][32]byte) map[string]string {
	sources := make(map[string]string)
	prefix := fmt.Sprintf("Native Deliver %s tls channel=%s block=%d ", content, channel, number)
	for line := range strings.SplitSeq(log, "\n") {
		_, details, found := strings.Cut(line, prefix)
		if !found {
			continue
		}
		fields := strings.Fields(details)
		if len(fields) < 7 {
			continue
		}
		endpoint, found := strings.CutPrefix(fields[0], "remote=")
		leaf, trusted := orderers[endpoint]
		if found && trusted && fields[2] == fmt.Sprintf("leaf=%x", leaf) &&
			strings.Join(fields[3:7], " ") == "verified=ML-DSA-65 version=0x304 group=X25519MLKEM768 resumed=false" {
			sources[endpoint] = prefix + strings.Join(fields[:7], " ")
		}
	}
	return sources
}
