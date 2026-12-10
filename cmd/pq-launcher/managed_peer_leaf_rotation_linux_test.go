// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

func verifyManagedLivePeerLeaves(t *testing.T, peers []*managedOrgPeer, ca tlsgen.CA, fixture testfixture.Fixture,
	broadcast func(*cb.Envelope), beforeBlock uint64, orderers map[string][32]byte, logs map[string]string,
) {
	t.Helper()
	eventCtx, cancelEvent := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancelEvent()
	eventPeer := peers[0]
	signers := pq43EventSigners(t, peers)
	oldEvents := openPQ43Events(t, eventCtx, eventPeer.conn, fixture, beforeBlock+1)
	beforeBlock++
	firstEvent := submitPQ43Event(t, fixture, signers, broadcast, "before-reload")
	oldSession := verifyPQ43Event(t, oldEvents, eventPeer, firstEvent, beforeBlock)
	verifyPQ43PeerAPISession(t, eventPeer, fixture, oldSession, firstEvent.GetTxId(), beforeBlock)

	gossip := captureManagedGossipCache(t, peers)
	gateway := make([]gatewayTopologySnapshot, len(peers))
	ordererDelivery := make([]loopbackTCPLink, len(peers))
	deliveryGeneration := make([]uint64, len(peers))
	poolGeneration := make([]uint64, len(peers))
	held := make([]func(), len(peers))
	for i, peer := range peers {
		gateway[i] = captureGatewayTopology(t, peer, peers[1-i])
		held[i] = holdManagedPeerDeliver(t, peer, fixture, testfixture.ChannelID, mixedBaselineChannel)
		transport := verifyNativeDeliverTransport(t, peer.logPath, beforeBlock, orderers)
		_, _, ordererDelivery[i] = peerDeliverySocket(t, transport)
		deliveryGeneration[i] = pq43DeliveryGeneration(t, peer, beforeBlock, transport)
		for link := range gateway[i].active {
			poolGeneration[i] = max(poolGeneration[i], pq43GatewayPoolGeneration(t, peer, link))
		}
	}
	active, err := readEstablishedLoopbackTCP()
	require.NoError(t, err)
	for _, link := range ordererDelivery {
		require.True(t, active[link], "native pre-rotation Deliver socket is not established: %+v", link)
	}

	classical, err := tlsgen.NewCA()
	require.NoError(t, err)
	weak, err := classical.NewClientCertKeyPair()
	require.NoError(t, err)
	stagePeerTLSKeyPair(t, peers[0].root, "client", weak)
	require.NoError(t, peers[0].process.Signal(syscall.SIGHUP))
	require.Eventually(t, func() bool {
		log, err := os.ReadFile(peers[0].logPath)
		return err == nil && strings.Contains(string(log), "Rejected managed peer TLS rotation: client identity:")
	}, 8*time.Second, 50*time.Millisecond, "managed peer must reject a staged classical TLS client key pair")
	for i, peer := range peers {
		_, closed, _, err := readGatewayTopologyLinks(peer, gateway[i].offset)
		require.NoError(t, err)
		require.Empty(t, closed, "invalid candidate must leave Gateway connections intact")
	}

	staged := stageManagedPeerTLSLeaves(t, peers, ca)
	publicationOffsets := make([]int64, len(peers))
	for i, peer := range peers {
		log, err := os.Stat(peer.logPath)
		require.NoError(t, err)
		publicationOffsets[i] = log.Size()
		require.NoError(t, peer.process.Signal(syscall.SIGHUP))
	}
	gatewayOffsets := make([]int, len(peers))
	for i, peer := range peers {
		held[i]()
		gatewayOffsets[i] = verifyGatewayTopologyClosed(t, peer, gateway[i])
		require.Eventually(t, func() bool {
			active, err := readEstablishedLoopbackTCP()
			return err == nil && !active[ordererDelivery[i]]
		}, 10*time.Second, 100*time.Millisecond, "%s kept its old native orderer delivery connection", peer.mspID)
		require.Eventually(t, func() bool {
			events, _, err := readManagedGossipCache(peer, peers[1-i], gossip[i].offset)
			if err != nil || !events.fenced {
				return false
			}
			for link := range gossip[i].active {
				if !events.closed[link] {
					return false
				}
			}
			return true
		}, 15*time.Second, 100*time.Millisecond, "%s kept a pre-rotation gossip connection", peer.mspID)
	}
	_, err = oldEvents.Recv()
	require.Equal(t, codes.Unavailable, status.Code(err), "peer reload must terminate the established Gateway event stream")
	require.NoError(t, eventCtx.Err(), "event stream must terminate before its deadline")
	t.Logf("retired Gateway event stream socket=%s generation=%d", oldSession.client, oldSession.generation)

	for i, peer := range peers {
		require.Equal(t, staged[i].pid, peer.process.Pid)
		require.NoError(t, peer.process.Signal(syscall.Signal(0)))
		// Retirement closes the old sockets while the listener is still fenced.
		// Wait for the worker to reopen admission before dialing the replacement.
		require.Eventually(t, func() bool {
			log, err := os.ReadFile(peer.logPath)
			offset := publicationOffsets[i]
			return err == nil && int64(len(log)) >= offset &&
				strings.Contains(string(log[offset:]), "Published managed peer TLS rotation")
		}, 15*time.Second, 50*time.Millisecond, "%s did not finish publishing its rotated TLS identity", peer.mspID)
		config := peer.clientTLS.Clone()
		config.Certificates = []tls.Certificate{staged[i].client}
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", peer.address, config)
		require.NoError(t, err)
		state := conn.ConnectionState()
		_ = conn.Close()
		verifyManagedTLSState(t, peer.mspID+" rotated listener", &state, nil)
		require.Equal(t, staged[i].serverHash, sha256.Sum256(state.VerifiedChains[0][0].Raw))
		peer.clientTLS, peer.clientHash, peer.serverHash = config, staged[i].clientHash, staged[i].serverHash
		testConn, err := grpc.NewClient(peer.address, grpc.WithTransportCredentials(credentials.NewTLS(config)))
		require.NoError(t, err)
		old := peer.conn
		peer.conn = testConn
		require.NoError(t, old.Close())
		peer.waitForConfig(t, mixedBaselineChannel, 0)
	}
	newEvents := openPQ43Events(t, eventCtx, eventPeer.conn, fixture, beforeBlock+1)
	secondEvent := submitPQ43Event(t, fixture, signers, broadcast, "after-reload")
	require.NotEqual(t, firstEvent.GetTxId(), secondEvent.GetTxId())
	newSession := verifyPQ43Event(t, newEvents, eventPeer, secondEvent, beforeBlock+1)
	require.Greater(t, newSession.generation, oldSession.generation)
	require.NotEqual(t, oldSession.client, newSession.client)
	verifyPQ43PeerAPISession(t, eventPeer, fixture, newSession, secondEvent.GetTxId(), beforeBlock+1)

	waitManagedBilateralGossip(t, peers, beforeBlock+1)
	for i, peer := range peers {
		require.Eventually(t, func() bool {
			events, _, err := readManagedGossipCache(peer, peers[1-i], gossip[i].offset)
			return err == nil && len(events.cached) > 0
		}, 15*time.Second, 100*time.Millisecond, "%s must cache gossip using a replacement TLS leaf", peer.mspID)
	}
	exerciseManagedLifecycleTransaction(t, peers, fixture, broadcast, "leaf-sample-after", "")
	exerciseManagedLifecycleTransaction(t, []*managedOrgPeer{peers[1], peers[0]}, fixture, broadcast, "leaf-second-after", "")
	for i, peer := range peers {
		verifyFreshGatewayTopology(t, peer, peers[1-i], gateway[i], gatewayOffsets[i])
		links, _, _, err := readGatewayTopologyLinks(peer, gatewayOffsets[i])
		require.NoError(t, err)
		for link := range links {
			require.Greater(t, pq43GatewayPoolGeneration(t, peer, link), poolGeneration[i])
			verifyIncomingPeerLeaf(t, logs[link.endpoint], link.endpoint, link.local, peer.clientHash)
		}
		transport := verifyNativeDeliverTransport(t, peer.logPath, beforeBlock+1, orderers)
		remote, local, fresh := peerDeliverySocket(t, transport)
		require.NotEqual(t, ordererDelivery[i], fresh)
		require.Greater(t, pq43DeliveryGeneration(t, peer, beforeBlock+1, transport), deliveryGeneration[i])
		verifyIncomingPeerLeaf(t, logs[remote], remote, local, peer.clientHash)
	}
}

func peerDeliverySocket(t *testing.T, transport string) (string, string, loopbackTCPLink) {
	t.Helper()
	fields := strings.Fields(transport)
	require.Len(t, fields, 2)
	remote, err := netip.ParseAddrPort(strings.TrimPrefix(fields[0], "remote="))
	require.NoError(t, err)
	local, err := netip.ParseAddrPort(strings.TrimPrefix(fields[1], "local="))
	require.NoError(t, err)
	return remote.String(), local.String(), loopbackTCPLink{local: local.Port(), remote: remote.Port()}
}

func verifyIncomingPeerLeaf(t *testing.T, log, endpoint, source string, leaf [32]byte) {
	t.Helper()
	evidence := fmt.Sprintf("Verified server-side TLS client remote=%s local=%s leaf=%x version=0x304 group=X25519MLKEM768 resumed=false",
		source, endpoint, leaf)
	require.Eventually(t, func() bool {
		raw, err := os.ReadFile(log)
		return err == nil && strings.Contains(string(raw), evidence)
	}, 10*time.Second, 100*time.Millisecond, "missing native receiver evidence in %s: %s", log, evidence)
	t.Log(evidence)
}
