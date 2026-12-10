// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	grpcpeer "google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

type stagedManagedPeerLeaves struct {
	pid                    int
	serverHash, clientHash [32]byte
	client                 tls.Certificate
}

// Stage valid credentials on disk and use a real roots-only publication to
// exercise the running processes across transport retirement.
func stageManagedPeerTLSLeaves(t *testing.T, peers []*managedOrgPeer, ca tlsgen.CA) []stagedManagedPeerLeaves {
	t.Helper()
	staged := make([]stagedManagedPeerLeaves, len(peers))
	for i, peer := range peers {
		server, err := ca.NewServerCertKeyPair("127.0.0.1")
		require.NoError(t, err)
		client, err := ca.NewClientCertKeyPair()
		require.NoError(t, err)
		clientPair := mustManagedKeyPair(t, client)
		leaves := stagedManagedPeerLeaves{
			client:     clientPair,
			pid:        peer.process.Pid,
			serverHash: sha256.Sum256(mustManagedKeyPair(t, server).Certificate[0]),
			clientHash: sha256.Sum256(clientPair.Certificate[0]),
		}
		require.NotEqual(t, peer.serverHash, leaves.serverHash)
		require.NotEqual(t, peer.clientHash, leaves.clientHash)
		stagePeerTLSKeyPair(t, peer.root, "server", server)
		stagePeerTLSKeyPair(t, peer.root, "client", client)
		staged[i] = leaves
		t.Logf("%s PID %d staged server=%x client=%x (startup server=%x client=%x)",
			peer.mspID, leaves.pid, leaves.serverHash, leaves.clientHash, peer.serverHash, peer.clientHash)
	}
	return staged
}

func stagePeerTLSKeyPair(t *testing.T, root, name string, pair *tlsgen.CertKeyPair) {
	t.Helper()
	for suffix, material := range map[string][]byte{".crt": pair.Cert, ".key": pair.Key} {
		path := filepath.Join(root, name+suffix)
		require.NoError(t, os.WriteFile(path+".new", material, 0o600))
		require.NoError(t, os.Rename(path+".new", path))
	}
}

func verifyManagedPeerLeavesStillActive(t *testing.T, peers []*managedOrgPeer, staged []stagedManagedPeerLeaves) {
	t.Helper()
	for i, peer := range peers {
		require.Equal(t, staged[i].pid, peer.process.Pid)
		require.NoError(t, peer.process.Signal(syscall.Signal(0)))
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", peer.address, peer.clientTLS.Clone())
		require.NoError(t, err)
		state := conn.ConnectionState()
		_ = conn.Close()
		verifyManagedTLSState(t, peer.mspID+" fresh listener handshake with staged leaves", &state, nil)
		observed := sha256.Sum256(state.VerifiedChains[0][0].Raw)
		require.Equal(t, peer.serverHash, observed)
		t.Logf("%s PID %d served fresh strict TLS with startup server leaf %x", peer.mspID, staged[i].pid, observed)
	}
}

func verifyFreshGossipStillUsesStartupClientLeaf(t *testing.T, peers []*managedOrgPeer, before []gossipCacheSnapshot) {
	t.Helper()
	var observed gossipTLSLink
	var receiver, sender string
	require.Eventually(t, func() bool {
		for i, peer := range peers {
			remote := peers[1-i]
			events, _, err := readManagedGossipCache(peer, remote, before[i].offset)
			if err != nil {
				return false
			}
			for link := range events.cached {
				if !before[i].active[link] && link.local == peer.address && link.leaf == hex.EncodeToString(remote.clientHash[:]) {
					observed, receiver, sender = link, peer.mspID, remote.mspID
					return true
				}
			}
		}
		return false
	}, 15*time.Second, 100*time.Millisecond, "fresh incoming strict gossip must identify the native peer TLS client")
	t.Logf("%s accepted a fresh strict gossip connection from %s with its startup client leaf: %+v", receiver, sender, observed)
}

type gatewayTopologyLink struct {
	kind, endpoint, local string
}

type gatewayTopologySnapshot struct {
	active map[gatewayTopologyLink]bool
	offset int
}

func readGatewayTopologyLinks(node *managedOrgPeer, offset int) (map[gatewayTopologyLink]bool, map[gatewayTopologyLink]bool, int, error) {
	active, closed := make(map[gatewayTopologyLink]bool), make(map[gatewayTopologyLink]bool)
	log, err := os.ReadFile(node.logPath)
	if err != nil {
		return nil, nil, offset, err
	}
	window := string(log[offset:])
	if end := strings.LastIndexByte(window, '\n'); end >= 0 {
		window = window[:end+1]
	} else {
		window = ""
	}
	for line := range strings.SplitSeq(window, "\n") {
		var kind, fields string
		var closing, matched bool
		switch {
		case strings.Contains(line, "Gateway transport closed "):
			_, fields, _ = strings.Cut(line, "Gateway transport closed ")
			closing = true
		case strings.Contains(line, "Gateway endorsement RPC tls "):
			_, fields, _ = strings.Cut(line, "Gateway endorsement RPC tls ")
			kind = "endorsement"
			matched = true
		case strings.Contains(line, "Gateway submit RPC tls "):
			_, fields, _ = strings.Cut(line, "Gateway submit RPC tls ")
			kind = "submit"
			matched = true
		}
		if !closing && (!matched || !strings.Contains(fields, "verified=ML-DSA-65 version=0x304 group=X25519MLKEM768 resumed=false")) {
			continue
		}
		link := gatewayTopologyLink{kind: kind}
		for field := range strings.FieldsSeq(fields) {
			switch {
			case strings.HasPrefix(field, "kind="):
				link.kind = strings.TrimPrefix(field, "kind=")
			case strings.HasPrefix(field, "endpoint="):
				link.endpoint = strings.TrimPrefix(field, "endpoint=")
			case strings.HasPrefix(field, "local="):
				link.local = strings.TrimPrefix(field, "local=")
			}
		}
		if link.kind == "" || link.endpoint == "" || link.local == "" {
			continue
		}
		if closing {
			closed[link] = true
			delete(active, link)
		} else {
			active[link] = true
		}
	}
	return active, closed, offset + len(window), nil
}

func gatewayTopologyHasBoth(active map[gatewayTopologyLink]bool, remote string) bool {
	var endorsement, submission bool
	for link := range active {
		endorsement = endorsement || link.kind == "endorsement" && link.endpoint == remote
		submission = submission || link.kind == "submit"
	}
	return endorsement && submission
}

func captureGatewayTopology(t *testing.T, node, remote *managedOrgPeer) gatewayTopologySnapshot {
	t.Helper()
	var snapshot gatewayTopologySnapshot
	require.Eventually(t, func() bool {
		active, _, offset, err := readGatewayTopologyLinks(node, 0)
		if err != nil || !gatewayTopologyHasBoth(active, remote.address) {
			return false
		}
		snapshot = gatewayTopologySnapshot{active, offset}
		return true
	}, 10*time.Second, 100*time.Millisecond, "%s needs active authenticated Gateway endorsement and submit connections", node.mspID)
	return snapshot
}

func verifyGatewayTopologyClosed(t *testing.T, node *managedOrgPeer, before gatewayTopologySnapshot) int {
	t.Helper()
	var offset int
	require.Eventually(t, func() bool {
		_, closed, next, err := readGatewayTopologyLinks(node, before.offset)
		if err != nil {
			return false
		}
		for link := range before.active {
			if !closed[link] {
				return false
			}
		}
		offset = next
		return true
	}, 15*time.Second, 100*time.Millisecond, "%s did not close both previously authenticated Gateway pool connections", node.mspID)
	t.Logf("%s closed the exact pre-rotation Gateway endorsement and submit sockets: %+v", node.mspID, before.active)
	return offset
}

func verifyFreshGatewayTopology(t *testing.T, node, remote *managedOrgPeer, before gatewayTopologySnapshot, offset int) {
	t.Helper()
	active, _, _, err := readGatewayTopologyLinks(node, offset)
	require.NoError(t, err)
	require.True(t, gatewayTopologyHasBoth(active, remote.address), "%s did not establish fresh authenticated endorsement and submit connections", node.mspID)
	for link := range active {
		require.False(t, before.active[link], "%s reused a closed Gateway transport: %+v", node.mspID, link)
	}
	t.Logf("%s used fresh strict Gateway endorsement and submit sockets: %+v", node.mspID, active)
}

func holdTopologyOrdererDeliver(t *testing.T, endpoint string, config *tls.Config, fixture testfixture.Fixture, hash []byte, before uint64) (func(), *grpcpeer.Peer) {
	t.Helper()
	conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(credentials.NewTLS(config.Clone())))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	t.Cleanup(cancel)
	stream, err := ab.NewAtomicBroadcastClient(conn).Deliver(ctx)
	require.NoError(t, err)
	seek, err := protoutil.CreateSignedEnvelopeWithTLSBinding(cb.HeaderType_DELIVER_SEEK_INFO, testfixture.ChannelID, fixture.Fabric,
		&ab.SeekInfo{
			Start:    &ab.SeekPosition{Type: &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: before}}},
			Stop:     &ab.SeekPosition{Type: &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: math.MaxUint64}}},
			Behavior: ab.SeekInfo_BLOCK_UNTIL_READY, ErrorResponse: ab.SeekInfo_BEST_EFFORT,
		}, 0, 0, hash)
	require.NoError(t, err)
	require.NoError(t, stream.Send(seek))
	first, err := stream.Recv()
	require.NoError(t, err)
	require.NotNil(t, first.GetBlock())
	require.Equal(t, before, first.GetBlock().GetHeader().GetNumber())
	remote, ok := grpcpeer.FromContext(stream.Context())
	require.True(t, ok)
	return func() {
		t.Helper()
		for {
			response, err := stream.Recv()
			if err != nil {
				require.Equal(t, codes.Unavailable, status.Code(err), "orderer stream did not retire: %v", err)
				break
			}
			if block := response.GetBlock(); block != nil {
				require.Equal(t, before+1, block.GetHeader().GetNumber(), "old connection served after rotation")
				continue
			}
			require.Equal(t, cb.Status_SERVICE_UNAVAILABLE, response.GetStatus())
			break
		}
		t.Logf("%s retired the held Deliver stream using the removed CA (leaf=%s)", endpoint, hex.EncodeToString(hash))
	}, remote
}

// loopbackTCPLink identifies an IPv4 TCP transport in the shared Linux
// network namespace of the fixture and the managed orderers.
type loopbackTCPLink struct {
	local, remote uint16
}

func readEstablishedLoopbackTCP() (map[loopbackTCPLink]bool, error) {
	sockets, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return nil, err
	}
	connections := make(map[loopbackTCPLink]bool)
	port := func(endpoint string) uint16 {
		address, value, _ := strings.Cut(endpoint, ":")
		if address != "0100007F" {
			return 0
		}
		number, _ := strconv.ParseUint(value, 16, 16)
		return uint16(number)
	}
	for line := range strings.SplitSeq(string(sockets), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[3] != "01" { // TCP_ESTABLISHED
			continue
		}
		link := loopbackTCPLink{local: port(fields[1]), remote: port(fields[2])}
		if link.local != 0 && link.remote != 0 {
			connections[link] = true
		}
	}
	return connections, nil
}

func raftLoopbackTCPLink(t *testing.T, receiverPort, senderAddress string) loopbackTCPLink {
	t.Helper()
	local, err := strconv.ParseUint(receiverPort, 10, 16)
	require.NoError(t, err)
	remote, err := netip.ParseAddrPort(senderAddress)
	require.NoError(t, err)
	require.True(t, remote.Addr().IsLoopback())
	return loopbackTCPLink{local: uint16(local), remote: remote.Port()}
}

func verifyTopologyRaftTCPRetired(t *testing.T, retired map[loopbackTCPLink]bool) {
	t.Helper()
	require.Eventually(t, func() bool {
		active, err := readEstablishedLoopbackTCP()
		if err != nil {
			return false
		}
		for link := range retired {
			if active[link] {
				return false
			}
		}
		return true
	}, 15*time.Second, 100*time.Millisecond, "a previously authenticated native Raft TCP connection stayed established")
	t.Logf("closed %d previously established native Raft TCP connections across all receivers", len(retired))
}
