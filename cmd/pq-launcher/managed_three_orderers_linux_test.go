//go:build linux

// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
	"github.com/hyperledger/fabric-lib-go/common/metrics/disabled"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	mb "github.com/hyperledger/fabric-protos-go-apiv2/msp"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	raftpb "github.com/hyperledger/fabric-protos-go-apiv2/orderer/etcdraft"
	"github.com/hyperledger/fabric/common/capabilities"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	commongenesis "github.com/hyperledger/fabric/common/genesis"
	"github.com/hyperledger/fabric/common/ledger/blockledger/fileledger"
	"github.com/hyperledger/fabric/core/aclmgmt/resources"
	"github.com/hyperledger/fabric/core/config/configtest"
	coreledger "github.com/hyperledger/fabric/core/ledger"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/orderer/common/types"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	raftwire "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	grpcpeer "google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// TestPQ40B2ManagedThreeOrderers exercises real managed orderers, including
// authenticated trust rotation with active Deliver and Raft connections.
func TestPQ40B2ManagedThreeOrderers(t *testing.T) {
	testPQ40B2ManagedThreeOrderers(t, "", false, false, managedPeerTransaction, "")
}

const mixedBaselineChannel = "mixed-baseline"

type managedRaftNode struct {
	root, state, ledger, port, raftPort, admin, operations string
	unit, fragment                                         string
	pair                                                   *tlsgen.CertKeyPair
	env                                                    []string
	cmd                                                    *exec.Cmd
	done                                                   chan error
	log                                                    *os.File
	b3Admin                                                *b3AdminCredentials
}

type managedPeerTopologyMode int

const (
	managedPeerTransaction managedPeerTopologyMode = iota
	managedPeerDialRevocation
	managedPeerMixedUpdates
	managedPeerTopologyRotation
	managedPeerLeafRotation
	managedPeerDockerChaincode
	managedPeerCCAAS
	managedPeerCCAASPublication
	managedOrdererStaleRead
)

func TestPQ40B2ManagedSeparateRaftListener(t *testing.T) {
	testPQ40B2ManagedThreeOrderers(t, "", true, false, managedPeerTransaction, "")
}

func TestPQ40B2ManagedLeaderCertificateRotation(t *testing.T) {
	testPQ40B2ManagedThreeOrderers(t, "", true, true, managedPeerTransaction, "")
}

func TestPQ40B2ManagedTwoOrganizationTransaction(t *testing.T) {
	peer := os.Getenv("PQ40E_MANAGED_PEER")
	if peer == "" {
		t.Skip("set PQ40E_MANAGED_PEER to the built peer")
	}
	testPQ40B2ManagedThreeOrderers(t, peer, false, false, managedPeerTransaction, "")
}

func TestPQ43ManagedSeparateTwoOrganizationTransaction(t *testing.T) {
	peer := os.Getenv("PQ40E_MANAGED_PEER")
	if peer == "" {
		t.Skip("set PQ40E_MANAGED_PEER to the built peer")
	}
	testPQ40B2ManagedThreeOrderers(t, peer, true, false, managedPeerTransaction, "")
}

func TestPQ40B2ManagedGossipDialRevocation(t *testing.T) {
	peer := os.Getenv("PQ40E_MANAGED_PEER")
	if peer == "" {
		t.Skip("set PQ40E_MANAGED_PEER to the built peer")
	}
	testPQ40B2ManagedThreeOrderers(t, peer, false, false, managedPeerDialRevocation, "")
}

func TestPQ40B2ManagedConcurrentMixedTransportUpdates(t *testing.T) {
	peer := os.Getenv("PQ40E_MANAGED_PEER")
	if peer == "" {
		t.Skip("set PQ40E_MANAGED_PEER to the built peer")
	}
	testPQ40B2ManagedThreeOrderers(t, peer, false, false, managedPeerMixedUpdates, "")
}

func TestPQ40B2ManagedTrustPublicationFailure(t *testing.T) {
	peer := os.Getenv("PQ40E_MANAGED_PEER")
	if peer == "" || os.Getenv("PQ40E_MANAGED_ORDERER") == "" {
		t.Skip("set PQ40E_MANAGED_PEER and PQ40E_MANAGED_ORDERER to the built binaries")
	}
	testPQ40B2ManagedThreeOrderers(t, peer, false, false, managedPeerTransaction, buildManagedPublicationFailurePeer(t))
}

func TestPQ40B2ManagedTopologyTrustRotation(t *testing.T) {
	peer := os.Getenv("PQ40E_MANAGED_PEER")
	if peer == "" {
		t.Skip("set PQ40E_MANAGED_PEER to the built peer")
	}
	testPQ40B2ManagedThreeOrderers(t, peer, false, false, managedPeerTopologyRotation, "")
}

func TestPQ40B2ManagedPeerTLSRotation(t *testing.T) {
	peer := os.Getenv("PQ40E_MANAGED_PEER")
	if peer == "" {
		t.Skip("set PQ40E_MANAGED_PEER to the built peer")
	}
	testPQ40B2ManagedThreeOrderers(t, peer, false, false, managedPeerLeafRotation, "")
}

func testPQ40B2ManagedThreeOrderers(t *testing.T, peerBinary string, separateClusterListener, rotateLeaderCertificate bool, peerMode managedPeerTopologyMode, failedPeerBinary string) {
	t.Helper()
	binary := os.Getenv("PQ40E_MANAGED_ORDERER")
	if binary == "" {
		t.Skip("set PQ40E_MANAGED_ORDERER to the built orderer")
	}
	var replayProbeDir, replayProbeBinary string
	if peerMode == managedOrdererStaleRead {
		replayProbeDir = t.TempDir()
		replayProbeBinary = buildManagedReplayProbeOrderer(t)
	}
	withCCAAS := peerMode == managedPeerCCAAS || peerMode == managedPeerCCAASPublication
	fixture := testfixture.New(t)
	ca, err := tlsgen.NewMLDSA65CA()
	require.NoError(t, err)
	clientPair, err := ca.NewClientCertKeyPair()
	require.NoError(t, err)
	clientCert, err := tls.X509KeyPair(clientPair.Cert, clientPair.Key)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(ca.CertBytes()))
	clientTLS := &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{clientCert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	clientHash := sha256.Sum256(clientCert.Certificate[0])
	var operationsCA tlsgen.CA
	var operationsRoots string
	var operationsTLS *tls.Config
	if peerMode == managedPeerCCAAS {
		var operationsIdentity tls.Certificate
		operationsCA, operationsIdentity, operationsRoots = pq44OperationsIdentity(t)
		operationsTLS = pq44OperationsClient(clientTLS, operationsIdentity)
	}
	pq45Root := os.Getenv("PQ45_VM_ROOT")
	nodes := make([]*managedRaftNode, 3)
	usedPorts := make(map[string]struct{})
	port := func() string {
		for {
			p := unusedPort(t)
			if _, exists := usedPorts[p]; !exists {
				usedPorts[p] = struct{}{}
				return p
			}
		}
	}
	for i := range nodes {
		pair, err := ca.NewServerCertKeyPair("127.0.0.1")
		require.NoError(t, err)
		root := t.TempDir()
		if pq45Root != "" {
			root = filepath.Join(pq45Root, fmt.Sprintf("orderer-%d", i))
			require.NoError(t, os.Mkdir(root, 0o700))
		}
		nodes[i] = &managedRaftNode{root: root, state: filepath.Join(root, "state"), ledger: filepath.Join(root, "ledger"), port: port(), admin: port(), operations: port(), pair: pair}
		nodes[i].raftPort = nodes[i].port
		if separateClusterListener {
			nodes[i].raftPort = port()
		}
		require.NoError(t, os.Mkdir(nodes[i].state, 0o700))
		require.NoError(t, os.Mkdir(nodes[i].ledger, 0o700))
	}
	genesis := managedGenesis(t, fixture, ca.CertBytes(), nodes[0].pair.Cert, nodes[0].port, true)
	config := testfixture.Config(t, genesis)
	var peers []*managedOrgPeer
	if peerBinary != "" {
		peers = prepareManagedOrganizations(t, config, fixture, port, peerMode == managedPeerDialRevocation)
	}
	if peerBinary != "" || rotateLeaderCertificate {
		// A rotated node can restart as a follower and must pull its missing
		// config block from these general endpoints, not the Raft ports.
		for _, org := range config.GetChannelGroup().GetGroups()["Orderer"].GetGroups() {
			org.Values["Endpoints"].Value = protoutil.MarshalOrPanic(&cb.OrdererAddresses{
				Addresses: []string{"127.0.0.1:" + nodes[0].port, "127.0.0.1:" + nodes[1].port, "127.0.0.1:" + nodes[2].port},
			})
		}
	}
	previousCA, err := tlsgen.NewMLDSA65CA()
	require.NoError(t, err)
	nextCA, err := tlsgen.NewMLDSA65CA()
	require.NoError(t, err)
	setChannelTLSRoots := func(config *cb.Config, extra []byte) {
		t.Helper()
		for _, role := range []string{"Application", "Orderer"} {
			for _, org := range config.GetChannelGroup().GetGroups()[role].GetGroups() {
				value := org.GetValues()["MSP"]
				outer, inner := &mb.MSPConfig{}, &mb.FabricMSPConfig{}
				require.NoError(t, proto.Unmarshal(value.GetValue(), outer))
				require.NoError(t, proto.Unmarshal(outer.GetConfig(), inner))
				inner.TlsRootCerts = [][]byte{ca.CertBytes()}
				if extra != nil {
					inner.TlsRootCerts = append(inner.TlsRootCerts, extra)
				}
				outer.Config = protoutil.MarshalOrPanic(inner)
				value.Value = protoutil.MarshalOrPanic(outer)
			}
		}
	}
	setOrgTLSRoots := func(config *cb.Config, org string, extra []byte) {
		t.Helper()
		for _, role := range []string{"Application", "Orderer"} {
			entry := config.GetChannelGroup().GetGroups()[role].GetGroups()[org]
			if entry == nil {
				continue
			}
			value := entry.GetValues()["MSP"]
			outer, inner := &mb.MSPConfig{}, &mb.FabricMSPConfig{}
			require.NoError(t, proto.Unmarshal(value.GetValue(), outer))
			require.NoError(t, proto.Unmarshal(outer.GetConfig(), inner))
			inner.TlsRootCerts = [][]byte{ca.CertBytes(), extra}
			outer.Config = protoutil.MarshalOrPanic(inner)
			value.Value = protoutil.MarshalOrPanic(outer)
		}
	}
	if len(peers) == 0 {
		setChannelTLSRoots(config, previousCA.CertBytes())
	} else {
		// Only SecondOrg should contribute the root revoked by the update.
		setChannelTLSRoots(config, nil)
		setOrgTLSRoots(config, "SecondOrg", previousCA.CertBytes())
	}
	rotationClient := func(pair *tlsgen.CertKeyPair) (*tls.Config, [32]byte) {
		t.Helper()
		cert, err := tls.X509KeyPair(pair.Cert, pair.Key)
		require.NoError(t, err)
		config := clientTLS.Clone()
		config.Certificates = []tls.Certificate{cert}
		return config, sha256.Sum256(cert.Certificate[0])
	}
	oldPair, err := previousCA.NewClientCertKeyPair()
	require.NoError(t, err)
	newPair, err := nextCA.NewClientCertKeyPair()
	require.NoError(t, err)
	oldTLS, oldHash := rotationClient(oldPair)
	newTLS, newHash := rotationClient(newPair)
	consenters := make([]*raftpb.Consenter, 0, len(nodes))
	for _, node := range nodes {
		n, err := net.LookupPort("tcp", node.raftPort)
		require.NoError(t, err)
		consenters = append(consenters, &raftpb.Consenter{Host: "127.0.0.1", Port: uint32(n), ClientTlsCert: node.pair.Cert, ServerTlsCert: node.pair.Cert})
	}
	metadata := &raftpb.ConfigMetadata{Options: &raftpb.Options{TickInterval: "50ms", HeartbeatTick: 1, ElectionTick: 5, MaxInflightBlocks: 4}, Consenters: consenters}
	config.GetChannelGroup().GetGroups()["Orderer"].GetValues()["ConsensusType"].Value = protoutil.MarshalOrPanic(&ab.ConsensusType{Type: "etcdraft", Metadata: protoutil.MarshalOrPanic(metadata)})
	genesis.Data.Data[0] = protoutil.MarshalOrPanic(fixture.Envelope(t, &cb.ConfigEnvelope{Config: config}))
	genesis.Header.DataHash = protoutil.ComputeBlockDataHash(genesis.GetData())
	base := testfixture.Config(t, genesis)
	update := fixture.Update(t, base)
	updateAfterRestart := fixture.Update(t, update.GetConfig())
	transitions := [][2]*cb.Config{{base, update.GetConfig()}, {update.GetConfig(), updateAfterRestart.GetConfig()}}
	rotation := proto.CloneOf(updateAfterRestart.GetConfig())
	rotationSigner := fixture
	if len(peers) == 0 {
		setChannelTLSRoots(rotation, nextCA.CertBytes())
	} else {
		// Change the remote endorser's channel trust roots while retaining its
		// endpoint and leaf. SecondOrg authorizes its own MSP update.
		setOrgTLSRoots(rotation, "SecondOrg", nextCA.CertBytes())
		rotationSigner.Fabric = peers[1].admin
	}
	rotationUpdate := rotationSigner.UpdateTo(t, updateAfterRestart.GetConfig(), rotation)
	transitions = append(transitions, [2]*cb.Config{updateAfterRestart.GetConfig(), rotationUpdate.GetConfig()})
	var baselineGenesis *cb.Block
	var baselineUpdate *cb.ConfigEnvelope
	var baselineOldTLS, baselineNewTLS *tls.Config
	if peerMode == managedPeerMixedUpdates {
		baselinePrevious, err := tlsgen.NewMLDSA65CA()
		require.NoError(t, err)
		baselineNext, err := tlsgen.NewMLDSA65CA()
		require.NoError(t, err)
		oldClient, err := baselinePrevious.NewClientCertKeyPair()
		require.NoError(t, err)
		newClient, err := baselineNext.NewClientCertKeyPair()
		require.NoError(t, err)
		baselineOldTLS, _ = rotationClient(oldClient)
		baselineNewTLS, _ = rotationClient(newClient)
		baselineConfig := managedBaselineConfig(t, base)
		acl := channelconfig.ACLValues(map[string]string{
			resources.Cscc_GetConfigBlock: "/Channel/Application/SampleOrg/Admins",
		})
		baselineConfig.GetChannelGroup().GetGroups()["Application"].GetValues()[acl.Key()] = &cb.ConfigValue{
			Value:     protoutil.MarshalOrPanic(acl.Value()),
			ModPolicy: "Admins",
		}
		setChannelTLSRoots(baselineConfig, nil)
		setOrgTLSRoots(baselineConfig, "SampleOrg", baselinePrevious.CertBytes())
		baselineGenesis = commongenesis.NewFactoryImpl(baselineConfig.GetChannelGroup()).Block(mixedBaselineChannel)
		next := proto.CloneOf(baselineConfig)
		setOrgTLSRoots(next, "SampleOrg", baselineNext.CertBytes())
		baselineUpdate = fixture.UpdateChannelTo(t, mixedBaselineChannel, baselineConfig, next)
	} else if peerBinary != "" && peerMode == managedPeerTransaction && failedPeerBinary == "" {
		baselineConfig := managedBaselineConfig(t, base)
		setChannelTLSRoots(baselineConfig, nil)
		baselineGenesis = commongenesis.NewFactoryImpl(baselineConfig.GetChannelGroup()).Block(mixedBaselineChannel)
	}
	channelHash := sha256.Sum256([]byte(testfixture.ChannelID))
	write := func(root, name string, data []byte) string {
		t.Helper()
		path := filepath.Join(root, name)
		require.NoError(t, os.WriteFile(path, data, 0o600))
		return path
	}
	for i, node := range nodes {
		factory, err := fileledger.New(node.ledger, coreledger.GoLevelDB, &disabled.Provider{})
		require.NoError(t, err)
		channel, err := factory.GetOrCreate(testfixture.ChannelID)
		require.NoError(t, err)
		require.NoError(t, channel.Append(genesis))
		if baselineGenesis != nil {
			baseline, err := factory.GetOrCreate(mixedBaselineChannel)
			require.NoError(t, err)
			require.NoError(t, baseline.Append(baselineGenesis))
		}
		factory.Close()
		store, err := activation.OpenStore(node.state, nil)
		require.NoError(t, err)
		nodeID := fmt.Sprintf("proof-orderer-%d", i)
		fixture.ProvisionForNode(t, store, base, nodeID)
		anchor, err := json.Marshal(hex.EncodeToString(protoutil.BlockHeaderHash(genesis.GetHeader())))
		require.NoError(t, err)
		write(node.state, "genesis-"+hex.EncodeToString(channelHash[:]), anchor)
		for version, pair := range transitions {
			authorization, err := json.Marshal(fixture.AuthorizeForNode(t, uint64(version+1), pair[0], pair[1], nodeID))
			require.NoError(t, err)
			write(node.state, fmt.Sprintf("approval-%x-%d", channelHash, version+2), authorization)
		}
		certFile := write(node.root, "tls.crt", node.pair.Cert)
		keyFile := write(node.root, "tls.key", node.pair.Key)
		caFile := write(node.root, "ca.crt", ca.CertBytes())
		var serviceCredentials string
		if withCCAAS {
			if pq45Root == "" {
				node.b3Admin = newB3AdminCredentials(t)
			} else {
				dir := filepath.Join(node.root, "admin")
				require.NoError(t, os.Mkdir(dir, 0o700))
				node.b3Admin = newB3AdminCredentialsIn(t, dir)
			}
			serviceCredentials = node.b3Admin.dir
		}
		executable := binary
		if replayProbeBinary != "" && i == 0 {
			executable = replayProbeBinary
		}
		node.env = append(managedEvidenceForNode(t, node.root, node.state, node.ledger, executable, []string{"start"}, fixture, store, nodeID, serviceCredentials),
			"FABRIC_CFG_PATH="+configtest.GetDevConfigDir(), "FABRIC_LOGGING_SPEC=comm.tls=debug:orderer.common.cluster.step=debug:orderer.common.cluster.puller=debug:info", "ORDERER_GENERAL_BOOTSTRAPMETHOD=none",
			"ORDERER_GENERAL_LOCALMSPDIR="+configtest.GetDevMspDir(), "ORDERER_GENERAL_LISTENADDRESS=127.0.0.1",
			"ORDERER_GENERAL_LISTENPORT="+node.port, "ORDERER_FILELEDGER_LOCATION="+node.ledger,
			"ORDERER_GENERAL_TLS_ENABLED=true", "ORDERER_GENERAL_TLS_CLIENTAUTHREQUIRED=true",
			"ORDERER_GENERAL_TLS_CERTIFICATE="+certFile, "ORDERER_GENERAL_TLS_PRIVATEKEY="+keyFile,
			"ORDERER_GENERAL_TLS_ROOTCAS="+caFile, "ORDERER_GENERAL_TLS_CLIENTROOTCAS="+caFile,
			"ORDERER_GENERAL_CLUSTER_ROOTCAS="+caFile, "ORDERER_GENERAL_CLUSTER_CLIENTCERTIFICATE="+certFile, "ORDERER_GENERAL_CLUSTER_CLIENTPRIVATEKEY="+keyFile,
			"ORDERER_ADMIN_LISTENADDRESS=127.0.0.1:"+node.admin, "ORDERER_ADMIN_TLS_ENABLED=true",
			"ORDERER_ADMIN_TLS_CERTIFICATE="+certFile, "ORDERER_ADMIN_TLS_PRIVATEKEY="+keyFile,
			"ORDERER_ADMIN_TLS_CLIENTAUTHREQUIRED=true", "ORDERER_ADMIN_TLS_CLIENTROOTCAS="+caFile,
			"ORDERER_OPERATIONS_LISTENADDRESS=127.0.0.1:"+node.operations, "ORDERER_OPERATIONS_TLS_ENABLED=true",
			"ORDERER_OPERATIONS_TLS_CERTIFICATE="+certFile, "ORDERER_OPERATIONS_TLS_PRIVATEKEY="+keyFile,
			"ORDERER_OPERATIONS_TLS_CLIENTAUTHREQUIRED=true", "ORDERER_OPERATIONS_TLS_CLIENTROOTCAS="+caFile,
			"ORDERER_CONSENSUS_WALDIR="+filepath.Join(node.ledger, "wal"), "ORDERER_CONSENSUS_SNAPDIR="+filepath.Join(node.ledger, "snap"))
		if operationsCA != nil {
			node.env = append(node.env, "ORDERER_OPERATIONS_TLS_CLIENTROOTCAS="+operationsRoots)
		}
		if executable == replayProbeBinary {
			node.env = append(node.env, "PQ40B4_REPLAY_PROBE_DIR="+replayProbeDir)
		}
		if withCCAAS {
			node.env = append(node.env, "FABRIC_LOGGING_SPEC=comm.tls=debug:orderer.common.server=debug:orderer.common.cluster.step=debug:orderer.common.cluster.puller=debug:info")
		}
		if separateClusterListener {
			node.env = append(node.env,
				"ORDERER_GENERAL_CLUSTER_LISTENADDRESS=127.0.0.1",
				"ORDERER_GENERAL_CLUSTER_LISTENPORT="+node.raftPort,
				"ORDERER_GENERAL_CLUSTER_SERVERCERTIFICATE="+certFile,
				"ORDERER_GENERAL_CLUSTER_SERVERPRIVATEKEY="+keyFile,
			)
		}
	}
	start := func(node *managedRaftNode) {
		t.Helper()
		node.cmd = exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPQ40EManagedOrdererRestart$")
		node.cmd.Env = append(os.Environ(), node.env...)
		node.log, err = os.CreateTemp(node.root, "orderer-*.log")
		require.NoError(t, err)
		node.cmd.Stdout, node.cmd.Stderr = node.log, node.log
		require.NoError(t, node.cmd.Start())
		node.done = make(chan error, 1)
		go func(cmd *exec.Cmd, done chan error) { done <- cmd.Wait() }(node.cmd, node.done)
	}
	if withCCAAS {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPQ40EManagedOrdererRestart$")
		cmd.Env = append(os.Environ(), nodes[0].env...)
		requireManagedStartupRejected(t, cmd, "ORDERER_ADMIN_TLS_ENABLED=false", "prepared HTTP credentials require an authenticated strict mutual TLS policy")
		cancel()
		t.Log("B3-N16 managed orderer refused to start with admin TLS disabled")
	}
	if separateClusterListener {
		for _, rejected := range []struct{ setting, reason string }{
			{"ORDERER_GENERAL_CLUSTER_LISTENPORT=0", "should be defined altogether"},
			{"ORDERER_GENERAL_CLUSTER_TLSHANDSHAKETIMESHIFT=1h", "strict TLS does not allow certificate verification time shifts"},
		} {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPQ40EManagedOrdererRestart$")
			cmd.Env = append(os.Environ(), nodes[0].env...)
			requireManagedStartupRejected(t, cmd, rejected.setting, rejected.reason)
			cancel()
			t.Logf("managed separate listener startup refused %s", rejected.setting)
		}
	}
	for i, node := range nodes {
		if pq45Root == "" {
			start(node)
		} else {
			pq45StartOrderer(t, node, i)
		}
	}
	t.Cleanup(func() {
		for _, node := range nodes {
			if node.unit != "" {
				continue
			}
			if node.cmd != nil && node.cmd.Process != nil {
				_ = node.cmd.Process.Kill()
			}
			if node.log != nil {
				_ = node.log.Close()
				if t.Failed() {
					contents, _ := os.ReadFile(node.log.Name())
					t.Logf("orderer %s log:\n%s", node.port, contents)
				}
			}
		}
	})
	transport := &http.Transport{TLSClientConfig: clientTLS.Clone()}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: time.Second}
	waitActive := func(node *managedRaftNode) {
		t.Helper()
		url := "https://127.0.0.1:" + node.admin + "/participation/v1/channels/" + testfixture.ChannelID
		adminClient := client
		if node.b3Admin != nil {
			adminTransport := &http.Transport{TLSClientConfig: node.b3Admin.current.clientTLS(t), DisableKeepAlives: true}
			defer adminTransport.CloseIdleConnections()
			adminClient = &http.Client{Transport: adminTransport, Timeout: time.Second}
		}
		require.Eventually(t, func() bool {
			response, err := adminClient.Get(url)
			if err != nil {
				return false
			}
			defer response.Body.Close()
			var info types.ChannelInfo
			return response.StatusCode == http.StatusOK && response.TLS.CurveID == tls.X25519MLKEM768 && json.NewDecoder(response.Body).Decode(&info) == nil && info.Status == types.StatusActive
		}, 60*time.Second, 200*time.Millisecond)
	}
	for _, node := range nodes {
		if node == nodes[0] && replayProbeDir != "" {
			verifyManagedReplayProbe(t, replayProbeDir, "127.0.0.1:"+node.port, clientTLS,
				mustManagedKeyPair(t, node.pair).Certificate[0], fixture, genesis, update.GetLastUpdate())
		}
		waitActive(node)
		verifyPQ43FreshEnrollment(t, genesis, node.state)
	}
	waitManagedHandshake := func(from *managedRaftNode) {
		t.Helper()
		require.Eventually(t, func() bool {
			contents, err := os.ReadFile(from.log.Name())
			if err != nil {
				return false
			}
			for line := range strings.SplitSeq(string(contents), "\n") {
				if !strings.Contains(line, "Client TLS handshake completed") || !strings.Contains(line, "version=0x304 group=X25519MLKEM768") {
					continue
				}
				for _, to := range nodes {
					if from != to && strings.Contains(line, "127.0.0.1:"+to.raftPort) {
						t.Logf("observed managed orderer client TLS %s -> %s: TLS 1.3, X25519MLKEM768", from.raftPort, to.raftPort)
						return true
					}
				}
			}
			return false
		}, 30*time.Second, 200*time.Millisecond)
	}
	for _, from := range nodes {
		waitManagedHandshake(from)
	}
	if peerBinary == "" && !rotateLeaderCertificate {
		distinct := make(map[string]bool)
		for _, node := range nodes {
			for _, port := range []string{node.port, node.raftPort} {
				address := "127.0.0.1:" + port
				if !distinct[address] {
					verifyManagedListenerDisablesTickets(t, address, clientTLS)
					distinct[address] = true
				}
			}
		}
	}
	for _, from := range nodes {
		cert, err := tls.X509KeyPair(from.pair.Cert, from.pair.Key)
		require.NoError(t, err)
		for _, to := range nodes {
			if from == to {
				continue
			}
			probe := clientTLS.Clone()
			probe.Certificates = []tls.Certificate{cert}
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", "127.0.0.1:"+to.raftPort, probe)
			require.NoError(t, err)
			require.Equal(t, tls.X25519MLKEM768, conn.ConnectionState().CurveID)
			t.Logf("direct TLS probe %s -> %s: version=%#x group=%v", from.raftPort, to.raftPort, conn.ConnectionState().Version, conn.ConnectionState().CurveID)
			require.NoError(t, conn.Close())
		}
	}
	classical := newManagedClassicalClientCertificate(t, ca)
	otherCA, err := tlsgen.NewMLDSA65CA()
	require.NoError(t, err)
	otherRoots := x509.NewCertPool()
	require.True(t, otherRoots.AppendCertsFromPEM(otherCA.CertBytes()))
	for i, node := range nodes {
		listeners := []struct{ role, port string }{{"general", node.port}}
		if node.raftPort != node.port {
			listeners = append(listeners, struct{ role, port string }{"cluster", node.raftPort})
		}
		for _, listener := range listeners {
			for _, tc := range []struct {
				name, cause string
				mutate      func(*tls.Config)
				clientAuth  bool
			}{
				{"tls12", "protocol version", func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 }, false},
				{"classical-key-exchange", "handshake", func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }, false},
				{"untrusted-server-root", "unknown authority", func(c *tls.Config) { c.RootCAs = otherRoots }, false},
				{"wrong-server-name", "wrong.example", func(c *tls.Config) { c.ServerName = "wrong.example" }, false},
				{"missing-client-certificate", "certificate", func(c *tls.Config) { c.Certificates = nil }, true},
				{"classical-client-certificate", "certificate", func(c *tls.Config) {
					c.Certificates = []tls.Certificate{classical}
				}, true},
			} {
				t.Run(fmt.Sprintf("orderer-%d/%s/%s", i+1, listener.role, tc.name), func(t *testing.T) {
					cfg := clientTLS.Clone()
					cfg.NextProtos = []string{"h2"}
					tc.mutate(cfg)
					conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", "127.0.0.1:"+listener.port, cfg)
					if conn != nil {
						defer conn.Close()
					}
					if tc.clientAuth && err == nil {
						require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
						_, err = conn.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
						if err == nil {
							_, err = conn.Read(make([]byte, 1))
						}
					}
					require.Error(t, err, "incompatible TLS must be rejected")
					require.Contains(t, strings.ToLower(err.Error()), tc.cause, "rejection must correspond to the incompatible TLS offer")
					if networkError, ok := errors.AsType[net.Error](err); ok {
						require.False(t, networkError.Timeout(), "timeout is not rejection evidence")
					}
				})
			}
		}
	}
	broadcastTo := func(node *managedRaftNode, envelope *cb.Envelope) {
		t.Helper()
		conn, err := grpc.NewClient("127.0.0.1:"+node.port, grpc.WithTransportCredentials(credentials.NewTLS(clientTLS.Clone())))
		require.NoError(t, err)
		defer conn.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		stream, err := ab.NewAtomicBroadcastClient(conn).Broadcast(ctx)
		require.NoError(t, err)
		require.NoError(t, stream.Send(envelope))
		response, err := stream.Recv()
		require.NoError(t, err)
		require.Equal(t, cb.Status_SUCCESS, response.GetStatus(), response.GetInfo())
		remote, ok := grpcpeer.FromContext(stream.Context())
		require.True(t, ok)
		verifyManagedRPCTransport(t, "AtomicBroadcast/Broadcast", remote, mustManagedKeyPair(t, node.pair).Certificate[0])
	}
	broadcast := func(envelope *cb.Envelope) {
		t.Helper()
		broadcastTo(nodes[0], envelope)
	}
	broadcastCommitted := func(update *cb.ConfigEnvelope, number uint64) {
		t.Helper()
		conn, err := grpc.NewClient("127.0.0.1:"+nodes[0].port, grpc.WithTransportCredentials(credentials.NewTLS(clientTLS.Clone())))
		require.NoError(t, err)
		defer conn.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		seek := managedConfigBlockSeek(t, fixture, clientTLS, testfixture.ChannelID, number)
		require.NoError(t, commitManagedConfig(ctx, ab.NewAtomicBroadcastClient(conn), testfixture.ChannelID, number,
			update.GetLastUpdate(), seek, update.GetConfig()))
	}
	checkBlock := func(number, sequence uint64) []*cb.Block {
		t.Helper()
		blocks := make([]*cb.Block, 0, len(nodes))
		for _, node := range nodes {
			conn, err := grpc.NewClient("127.0.0.1:"+node.port, grpc.WithTransportCredentials(credentials.NewTLS(clientTLS.Clone())))
			require.NoError(t, err)
			_, block := managedDeliver(t, ab.NewAtomicBroadcastClient(conn), fixture, testfixture.ChannelID, number, clientHash[:])
			require.Equal(t, sequence, testfixture.Config(t, block).GetSequence())
			blocks = append(blocks, block)
			require.NoError(t, conn.Close())
		}
		return blocks
	}
	if pq45Root != "" {
		pq45ExerciseCandidate(t, peerBinary, fixture, peers, nodes, genesis, ca, clientPair, clientTLS,
			clientHash, transitions, update, updateAfterRestart, rotationUpdate, broadcastCommitted, checkBlock, port)
		return
	}
	if replayProbeDir != "" {
		broadcastCommitted(update, 1)
		blocks := checkBlock(1, 1)
		hash := protoutil.BlockHeaderHash(blocks[0].GetHeader())
		for _, block := range blocks {
			envelope, err := protoutil.ExtractEnvelope(block, 0)
			require.NoError(t, err)
			committed := &cb.ConfigEnvelope{}
			header, err := protoutil.UnmarshalEnvelopeOfType(envelope, cb.HeaderType_CONFIG, committed)
			require.NoError(t, err)
			require.Equal(t, testfixture.ChannelID, header.GetChannelId())
			require.True(t, proto.Equal(update.GetConfig(), committed.GetConfig()))
			require.True(t, proto.Equal(update.GetLastUpdate(), committed.GetLastUpdate()))
			dataHash, err := protoutil.BlockDataHash(block.GetData())
			require.NoError(t, err)
			require.Equal(t, dataHash, block.GetHeader().GetDataHash())
			require.Equal(t, protoutil.BlockHeaderHash(genesis.GetHeader()), block.GetHeader().GetPreviousHash())
			require.Equal(t, hash, protoutil.BlockHeaderHash(block.GetHeader()))
		}
		t.Logf("B4-R06 all three native orderers served the exact authorized block 1 after fresh replay hash=%x signed_update_sha256=%x",
			hash, sha256.Sum256(protoutil.MarshalOrPanic(update.GetLastUpdate())))
		return
	}
	// A batch-size update advances the checkpoint without changing trust.
	// Hold an idle authenticated connection with redial disabled so delivery
	// after the update can only succeed on the original TCP connection.
	var dials atomic.Int32
	dialOnce := func(ctx context.Context, address string) (net.Conn, error) {
		if dials.Add(1) != 1 {
			return nil, errors.New("unchanged-trust fixture cannot reconnect")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", address)
	}
	stable, err := grpc.NewClient("127.0.0.1:"+nodes[0].port,
		grpc.WithTransportCredentials(credentials.NewTLS(clientTLS.Clone())),
		grpc.WithContextDialer(dialOnce),
	)
	require.NoError(t, err)
	defer stable.Close()
	stable.Connect()
	require.Eventually(t, func() bool { return stable.GetState() == connectivity.Ready }, 10*time.Second, 50*time.Millisecond)
	broadcastCommitted(update, 1)
	checkBlock(1, 1)
	_, unchangedBlock := managedDeliver(t, ab.NewAtomicBroadcastClient(stable), fixture, testfixture.ChannelID, 1, clientHash[:])
	require.Equal(t, uint64(1), testfixture.Config(t, unchangedBlock).GetSequence())
	require.Equal(t, int32(1), dials.Load(), "batch-size change retired unchanged listener trust")
	require.NoError(t, stable.Close())
	t.Log("all three orderers delivered block 1 and the original strict connection survived unchanged trust")
	require.NoError(t, nodes[2].cmd.Process.Signal(syscall.SIGTERM))
	select {
	case err := <-nodes[2].done:
		require.NoError(t, err)
	case <-time.After(15 * time.Second):
		t.Fatal("managed orderer did not stop")
	}
	require.NoError(t, nodes[2].log.Close())
	start(nodes[2])
	waitActive(nodes[2])
	broadcastCommitted(updateAfterRestart, 2)
	checkBlock(2, 2)
	waitManagedHandshake(nodes[2])
	verifyPQ43FreshEnrollment(t, genesis, nodes[2].state)
	t.Log("all three orderers delivered configuration block 2 after the third restarted")
	identities := make(map[string]*managedRaftNode, len(nodes))
	for _, node := range nodes {
		cert, err := tls.X509KeyPair(node.pair.Cert, node.pair.Key)
		require.NoError(t, err)
		identities[fmt.Sprintf("%x", sha256.Sum256(cert.Certificate[0]))] = node
	}
	type raftTransport struct {
		leaf, remote string
		generation   uint64
	}
	readAcceptedRaft := func(node *managedRaftNode, offset int) ([]raftTransport, int) {
		contents, err := os.ReadFile(node.log.Name())
		if err != nil || len(contents) < offset {
			return nil, offset
		}
		var transports []raftTransport
		for line := range strings.SplitSeq(string(contents[offset:]), "\n") {
			_, fields, found := strings.Cut(line, "Raft consensus RPC tls channel="+testfixture.ChannelID+" ")
			if !found || !strings.Contains(fields, "local=127.0.0.1:"+node.raftPort+" ") ||
				!strings.Contains(fields, "verified=ML-DSA-65 version=0x304 group=X25519MLKEM768 resumed=false") {
				continue
			}
			generation, ok := pq43LogGeneration(fields, "generation")
			if !ok {
				continue
			}
			transport := raftTransport{generation: generation}
			for field := range strings.FieldsSeq(fields) {
				if value, ok := strings.CutPrefix(field, "leaf="); ok {
					transport.leaf = value
				}
				if value, ok := strings.CutPrefix(field, "remote="); ok {
					transport.remote = value
				}
			}
			if source := identities[transport.leaf]; source != nil && source != node && transport.remote != "" {
				transports = append(transports, transport)
			}
		}
		return transports, len(contents)
	}
	// Keep the authenticated bidirectional Step RPC open across rotation.
	// A term-one heartbeat response is ignored by the running Raft group.
	// Match the accepted dispatch to this probe's exact TCP address.
	openRaftProbe := func(from, to uint64) (ab.Cluster_StepClient, raftTransport) {
		t.Helper()
		sender, receiver := nodes[from-1], nodes[to-1]
		cert := mustManagedKeyPair(t, sender.pair)
		probeTLS := clientTLS.Clone()
		probeTLS.Certificates = []tls.Certificate{cert}
		local := make(chan string, 1)
		var dialed atomic.Bool
		probeConn, err := grpc.NewClient("127.0.0.1:"+receiver.raftPort,
			grpc.WithTransportCredentials(credentials.NewTLS(probeTLS)),
			grpc.WithContextDialer(func(ctx context.Context, address string) (net.Conn, error) {
				if !dialed.CompareAndSwap(false, true) {
					return nil, errors.New("Raft retirement probe cannot redial")
				}
				raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
				if err != nil {
					return nil, err
				}
				local <- raw.LocalAddr().String()
				return raw, nil
			}),
		)
		require.NoError(t, err)
		t.Cleanup(func() { _ = probeConn.Close() })
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		t.Cleanup(cancel)
		_, offset := readAcceptedRaft(receiver, 0)
		step, err := ab.NewClusterClient(probeConn).Step(ctx)
		require.NoError(t, err)
		require.NoError(t, step.Send(&ab.StepRequest{Payload: &ab.StepRequest_ConsensusRequest{
			ConsensusRequest: &ab.ConsensusRequest{Channel: testfixture.ChannelID, Payload: protoutil.MarshalOrPanic(&raftwire.Message{
				Type: new(raftwire.MsgHeartbeatResp), From: &from, To: &to, Term: new(uint64(1)),
			})},
		}}))
		expected := raftTransport{leaf: fmt.Sprintf("%x", sha256.Sum256(cert.Certificate[0]))}
		select {
		case expected.remote = <-local:
		case <-ctx.Done():
			t.Fatal("Raft probe did not open a TCP connection")
		}
		require.Eventually(t, func() bool {
			transports, _ := readAcceptedRaft(receiver, offset)
			for _, transport := range transports {
				if transport.leaf == expected.leaf && transport.remote == expected.remote {
					expected = transport
					return true
				}
			}
			return false
		}, 8*time.Second, 50*time.Millisecond, "no accepted strict Raft Step dispatch on probe connection %v", expected)
		return step, expected
	}

	if len(peers) != 0 {
		if withCCAAS {
			liveLogs := make(map[int]string, len(nodes))
			for i, member := range nodes {
				liveLogs[i+1] = member.log.Name()
			}
			submitter := b3WaitRaftLeader(t, liveLogs) - 1
			var retiringRaftAddress string
			var checkPublication func(uint64) *cb.Config
			var confirmTransaction func(uint64, string, *cb.Envelope)
			ordererTLS := func(member *managedRaftNode) *tls.Config {
				if peerMode != managedPeerCCAASPublication {
					return clientTLS
				}
				config := clientTLS.Clone()
				fingerprint := sha256.Sum256(mustManagedKeyPair(t, member.pair).Certificate[0])
				config.VerifyConnection = func(state tls.ConnectionState) error {
					if len(state.VerifiedChains) == 0 || sha256.Sum256(state.VerifiedChains[0][0].Raw) != fingerprint {
						return errors.New("unexpected orderer TLS identity")
					}
					return nil
				}
				strict, err := pqtls.ClientConfig(config)
				require.NoError(t, err)
				return strict
			}
			if peerMode == managedPeerCCAASPublication {
				checkPublication = func(number uint64) *cb.Config {
					broadcastCommitted(rotationUpdate, number)
					config := rotationUpdate.GetConfig()
					for _, block := range checkBlock(number, config.GetSequence()) {
						require.True(t, proto.Equal(config, testfixture.Config(t, block)))
					}
					t.Logf("B4-N02 all orderers served the exact committed channel transition block=%d sequence=%d", number, config.GetSequence())
					requireMixedServingConfig(t, peers[1], testfixture.ChannelID, config)
					submitter = b3WaitRaftLeader(t, liveLogs) - 1
					return config
				}
				confirmTransaction = func(number uint64, txID string, tx *cb.Envelope) {
					var committedHash []byte
					for _, member := range nodes {
						address := "127.0.0.1:" + member.port
						conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(ordererTLS(member))))
						require.NoError(t, err)
						t.Cleanup(func() { _ = conn.Close() })
						stream, block := managedDeliver(t, ab.NewAtomicBroadcastClient(conn), fixture, testfixture.ChannelID, number, clientHash[:])
						require.NoError(t, stream.CloseSend())
						require.NoError(t, conn.Close())
						require.True(t, slices.ContainsFunc(block.GetData().GetData(), func(data []byte) bool {
							envelope, err := protoutil.GetEnvelopeFromBlock(data)
							return err == nil && proto.Equal(envelope, tx)
						}), "orderer %s block %d does not contain transaction %s", address, number, txID)
						hash := protoutil.BlockHeaderHash(block.GetHeader())
						if committedHash == nil {
							committedHash = hash
						}
						require.Equal(t, committedHash, hash)
						t.Logf("B4-P01 orderer=%s client_leaf=%x server_leaf=%s block=%d block_hash=%x tx=%s",
							address, clientHash, b3Leaf(t, member.pair), number, hash, txID)
					}
				}
			}
			invoke := exerciseB3CCAAS(t, peerBinary, fixture, peers, genesis, ca, transitions, func(tx *cb.Envelope) {
				b3Broadcast(t, "127.0.0.1:"+nodes[submitter].port, retiringRaftAddress, ordererTLS(nodes[submitter]), tx)
			}, port, checkPublication, confirmTransaction)
			if peerMode == managedPeerCCAASPublication {
				return
			}
			t.Run("operations-orderer", func(t *testing.T) {
				node := nodes[0]
				pair := mustManagedKeyPair(t, node.pair)
				pq44VerifyOperations(t, "127.0.0.1:"+node.operations, node.log.Name(), operationsTLS, operationsCA, &clientCert, sha256.Sum256(pair.Certificate[0]))
			})
			for i, node := range nodes {
				address := "127.0.0.1:" + node.admin
				node.b3Admin.current.checkCLI(t, address)
				node.b3Admin.current.checkListenerEvidence(t, node.log.Name(), address)
				node.b3Admin.current.checkClassicalRejected(t, address)
				node.b3Admin.current.checkMissingAndClassicalClientRejected(t, address)
				t.Run(fmt.Sprintf("orderer-%d-admin-allowlist", i), func(t *testing.T) {
					node.b3Admin.current.checkUnlisted(t, address, node.log.Name())
				})
				held := node.b3Admin.current.holdConnection(t, address)
				require.NoError(t, node.cmd.Process.Signal(syscall.SIGTERM))
				select {
				case err := <-node.done:
					require.NoError(t, err)
				case <-time.After(15 * time.Second):
					t.Fatal("managed administration member did not stop")
				}
				require.NoError(t, node.log.Close())
				require.NoError(t, held.SetReadDeadline(time.Now().Add(3*time.Second)))
				_, err := held.Read(make([]byte, 1))
				require.Error(t, err)
				if networkError, ok := errors.AsType[net.Error](err); ok {
					require.False(t, networkError.Timeout(), "old admin connection did not retire")
				}
				require.NoError(t, held.Close())
				delete(liveLogs, i+1)
				submitter = b3WaitRaftLeader(t, liveLogs) - 1
				retiringRaftAddress = "127.0.0.1:" + node.raftPort
				offlineBlock := invoke(fmt.Sprintf("admin-roll-offline-%d", i))
				retiringRaftAddress = ""
				old := node.b3Admin.current
				node.b3Admin.activate(t)
				if i == 1 {
					b3Write(t, node.b3Admin.dir, "staged", []byte("snapshot-next\n"))
					ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
					probe := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPQ40EManagedOrdererRestart$")
					probe.Env = append(os.Environ(), node.env...)
					requireManagedStartupRejected(t, probe, "GOFIPS140=off", "service credential handoff requires supervised recovery")
					cancel()
					require.NoError(t, os.Remove(filepath.Join(node.b3Admin.dir, "staged")))
				}
				start(node)
				waitActive(node)
				liveLogs[i+1] = node.log.Name()
				submitter = b3WaitRaftLeader(t, liveLogs) - 1
				node.b3Admin.current.checkCLI(t, address)
				node.b3Admin.current.checkListenerEvidence(t, node.log.Name(), address)
				node.b3Admin.current.checkRejected(t, address, old.client)
				b3VerifyOperations(t, "127.0.0.1:"+node.operations, operationsTLS)
				number := invoke(fmt.Sprintf("admin-roll-%d", i))
				for _, member := range nodes {
					conn, err := grpc.NewClient("127.0.0.1:"+member.port, grpc.WithTransportCredentials(credentials.NewTLS(clientTLS.Clone())))
					require.NoError(t, err)
					_, block := managedDeliver(t, ab.NewAtomicBroadcastClient(conn), fixture, testfixture.ChannelID, number, clientHash[:])
					require.Equal(t, number, block.GetHeader().GetNumber())
					require.NoError(t, conn.Close())
				}
				require.Greater(t, number, offlineBlock)
				t.Logf("B3-P09 B3-R03 B3-R07 orderer=%d strict admin rotated, old connection retired, quorum blocks=%d,%d", i, offlineBlock, number)
			}
			return
		}
		if peerMode == managedPeerDockerChaincode {
			exerciseManagedDockerChaincode(t, peerBinary, fixture, peers, genesis, ca, transitions, broadcast)
			return
		}
		for i, peer := range peers {
			executable := peerBinary
			if i == 0 && failedPeerBinary != "" {
				executable = failedPeerBinary
			}
			peer.start(t, executable, fixture, genesis, ca, transitions)
		}
		if failedPeerBinary != "" {
			exerciseManagedPublicationFailure(t, fixture, peers, rotationUpdate.GetConfig(), oldTLS, newTLS,
				func() { broadcast(rotationUpdate.GetLastUpdate()) },
				func() *cb.Block { return checkBlock(3, 3)[0] })
			return
		}
		if peerMode == managedPeerDialRevocation {
			exerciseManagedGossipDialRevocation(t, peers, oldTLS, newTLS, func() {
				broadcast(rotationUpdate.GetLastUpdate())
			})
			return
		}
		if peerMode == managedPeerMixedUpdates {
			exerciseManagedMixedTransportUpdates(t, fixture, peers, baselineGenesis, ca,
				[2]*cb.Config{rotationUpdate.GetConfig(), baselineUpdate.GetConfig()},
				[2]*tls.Config{oldTLS, baselineOldTLS}, [2]*tls.Config{newTLS, baselineNewTLS}, func() {
					endpoints := [2]string{"127.0.0.1:" + nodes[0].port, "127.0.0.1:" + nodes[1].port}
					submitManagedMixedUpdates(t, fixture, clientTLS, endpoints,
						[2]*cb.Envelope{rotationUpdate.GetLastUpdate(), baselineUpdate.GetLastUpdate()},
						[2]*cb.Config{rotationUpdate.GetConfig(), baselineUpdate.GetConfig()})
				})
			return
		}
		baseline := baselineGenesis
		if baseline == nil {
			baselineConfig := managedBaselineConfig(t, base)
			setChannelTLSRoots(baselineConfig, nil)
			baseline = commongenesis.NewFactoryImpl(baselineConfig.GetChannelGroup()).Block(mixedBaselineChannel)
		}
		t.Run("mixed-peer-listeners", func(t *testing.T) {
			for _, peer := range peers {
				verifyManagedMixedPeer(t, peer, baseline)
			}
		})
		if baselineGenesis != nil {
			t.Run("mixed-orderer-listeners", func(t *testing.T) {
				for _, node := range nodes {
					verifyPQ43MixedOrderer(t, "127.0.0.1:"+node.port, clientTLS, fixture, clientHash[:],
						mustManagedKeyPair(t, node.pair).Certificate[0], baselineGenesis)
				}
			})
		}
		if peerMode == managedPeerTopologyRotation || peerMode == managedPeerLeafRotation {
			waitManagedBilateralGossip(t, peers, 3)
			reverse := []*managedOrgPeer{peers[1], peers[0]}
			exerciseManagedLifecycleTransaction(t, peers, fixture, broadcast, "topology-sample-before", "")
			exerciseManagedLifecycleTransaction(t, reverse, fixture, broadcast, "topology-second-before", "")
			gatewayBefore := []gatewayTopologySnapshot{
				captureGatewayTopology(t, peers[0], peers[1]),
				captureGatewayTopology(t, peers[1], peers[0]),
			}
			gossipBefore := captureManagedGossipCache(t, peers)
			verifyGossipClientTrust(t, peers, oldTLS, nil)
			peerDeliver := []func(){
				holdManagedPeerDeliver(t, peers[0], fixture, testfixture.ChannelID),
				holdManagedPeerDeliver(t, peers[1], fixture, testfixture.ChannelID),
			}
			const rotationNumber = 9 // Six verified lifecycle transactions follow configuration block 2.
			ordererDelivery := make(map[string][32]byte)
			listenerLogs := make(map[string]string, len(nodes)+len(peers))
			for _, node := range nodes {
				pair := mustManagedKeyPair(t, node.pair)
				address := "127.0.0.1:" + node.port
				ordererDelivery[address] = sha256.Sum256(pair.Certificate[0])
				listenerLogs[address] = node.log.Name()
			}
			for _, peer := range peers {
				listenerLogs[peer.address] = peer.logPath
			}
			previousDelivery := make([]string, len(peers))
			for i, peer := range peers {
				t.Logf("checking native block delivery for %s before rotation", peer.mspID)
				previousDelivery[i] = verifyNativeDeliverTransport(t, peer.logPath, rotationNumber-1, ordererDelivery)
			}
			stagedPeerLeaves := stageManagedPeerTLSLeaves(t, peers, ca)
			verifyManagedPeerLeavesStillActive(t, peers, stagedPeerLeaves)
			ordererDeliver := make([]func(), len(nodes))
			raftStreams := make([]ab.Cluster_StepClient, len(nodes))
			raftHeld := make([]raftTransport, len(nodes))
			raftBefore := make([]map[raftTransport]bool, len(nodes))
			oldListenerGenerations := make(map[string]uint64, len(nodes))
			for i, node := range nodes {
				raftBefore[i] = make(map[raftTransport]bool)
				observed, _ := readAcceptedRaft(node, 0)
				for _, transport := range observed {
					raftBefore[i][transport] = true
				}
				require.NotEmpty(t, raftBefore[i], "no native Raft traffic before rotation on %s", node.raftPort)
				raftStreams[i], raftHeld[i] = openRaftProbe(uint64((i+1)%len(nodes)+1), uint64(i+1))
				raftBefore[i][raftHeld[i]] = true
				address := "127.0.0.1:" + node.port
				var transport *grpcpeer.Peer
				ordererDeliver[i], transport = holdTopologyOrdererDeliver(t, address, oldTLS, fixture, oldHash[:], rotationNumber-1)
				verifyManagedRPCTransport(t, "held orderer Deliver", transport, mustManagedKeyPair(t, node.pair).Certificate[0])
				oldListenerGenerations[address] = verifyPQ43ResponseGeneration(t, listenerLogs[address],
					ab.AtomicBroadcast_Deliver_FullMethodName, address, transport.LocalAddr.String(), oldHash)
			}
			oldGatewayGenerations := make([]map[string]uint64, len(peers))
			for i, peer := range peers {
				oldGatewayGenerations[i] = verifyPQ43GatewayListenerGenerations(t, peer, gatewayBefore[i].active, listenerLogs)
				address, local, _ := peerDeliverySocket(t, previousDelivery[i])
				generation := verifyPQ43ResponseGeneration(t, listenerLogs[address], ab.AtomicBroadcast_Deliver_FullMethodName,
					address, local, peer.clientHash)
				require.Equal(t, oldListenerGenerations[address], generation)
			}

			nativeBefore := make(map[loopbackTCPLink]bool)
			active, err := readEstablishedLoopbackTCP()
			require.NoError(t, err)
			for i, node := range nodes {
				captured := 0
				for transport := range raftBefore[i] {
					if transport == raftHeld[i] {
						continue
					}
					link := raftLoopbackTCPLink(t, node.raftPort, transport.remote)
					if active[link] {
						nativeBefore[link] = true
						captured++
					}
				}
				require.Positive(t, captured, "no established authenticated native Raft socket at %s", node.raftPort)
			}
			broadcastCommitted(rotationUpdate, rotationNumber)
			var rotated *cb.Block
			for i, node := range nodes {
				_, err := raftStreams[i].Recv()
				require.Equal(t, codes.Unavailable, status.Code(err), "expected closure of authenticated Raft Step at %s: %v", node.raftPort, err)
				t.Logf("%s closed the held authenticated Raft Step on %s", node.raftPort, raftHeld[i].remote)
				ordererDeliver[i]()
				address := "127.0.0.1:" + node.port
				block, transport := checkRotatedManagedDelivery(t, address, newTLS, fixture, newHash[:], rotationNumber)
				verifyManagedRPCTransport(t, "recovered orderer Deliver", transport, mustManagedKeyPair(t, node.pair).Certificate[0])
				generation := verifyPQ43ResponseGeneration(t, listenerLogs[address], ab.AtomicBroadcast_Deliver_FullMethodName,
					address, transport.LocalAddr.String(), newHash)
				require.Greater(t, generation, oldListenerGenerations[address])
				require.True(t, proto.Equal(rotationUpdate.GetConfig(), testfixture.Config(t, block)))
				if rotated == nil {
					rotated = block
				} else {
					require.Equal(t, protoutil.BlockHeaderHash(rotated.GetHeader()), protoutil.BlockHeaderHash(block.GetHeader()))
				}
			}
			verifyTopologyRaftTCPRetired(t, nativeBefore)
			gatewayOffsets := make([]int, len(peers))
			for i, peer := range peers {
				requireMixedServingConfig(t, peer, testfixture.ChannelID, rotationUpdate.GetConfig())
				peerDeliver[i]()
				gatewayOffsets[i] = verifyGatewayTopologyClosed(t, peer, gatewayBefore[i])
			}
			verifyGossipClientTrust(t, peers, oldTLS, newTLS)
			waitManagedBilateralGossip(t, peers, rotationNumber+1)
			verifyManagedGossipCacheRetirement(t, peers, gossipBefore)
			verifyManagedPeerLeavesStillActive(t, peers, stagedPeerLeaves)
			verifyFreshGossipStillUsesStartupClientLeaf(t, peers, gossipBefore)
			for i, node := range nodes {
				_, offset := readAcceptedRaft(node, 0)
				require.Eventually(t, func() bool {
					transports, _ := readAcceptedRaft(node, offset)
					return len(transports) != 0
				}, 15*time.Second, 100*time.Millisecond, "no native post-rotation Raft transport on %s", node.raftPort)
				transports, _ := readAcceptedRaft(node, offset)
				for _, transport := range transports {
					require.False(t, raftBefore[i][transport], "receiver %s reused a pre-rotation Raft connection", node.raftPort)
				}
				_, probe := openRaftProbe(uint64((i+1)%len(nodes)+1), uint64(i+1))
				require.Equal(t, raftHeld[i].leaf, probe.leaf)
				require.NotEqual(t, raftHeld[i].remote, probe.remote)
				require.Greater(t, probe.generation, raftHeld[i].generation)
				t.Logf("%s accepted Raft Step after block %d from the same member leaf: socket %s -> %s generation %d -> %d",
					node.raftPort, rotationNumber, raftHeld[i].remote, probe.remote, raftHeld[i].generation, probe.generation)
			}
			exerciseManagedLifecycleTransaction(t, peers, fixture, broadcast, "topology-sample-after", "")
			exerciseManagedLifecycleTransaction(t, reverse, fixture, broadcast, "topology-second-after", "")
			for i, peer := range peers {
				verifyFreshGatewayTopology(t, peer, peers[1-i], gatewayBefore[i], gatewayOffsets[i])
				fresh, _, _, err := readGatewayTopologyLinks(peer, gatewayOffsets[i])
				require.NoError(t, err)
				for address, generation := range verifyPQ43GatewayListenerGenerations(t, peer, fresh, listenerLogs) {
					before, found := oldGatewayGenerations[i][address]
					if !found {
						before, found = oldListenerGenerations[address]
					}
					require.True(t, found)
					require.Greater(t, generation, before)
				}
			}
			for i, peer := range peers {
				t.Logf("checking native block delivery for %s after rotation", peer.mspID)
				freshDelivery := verifyNativeDeliverTransport(t, peer.logPath, rotationNumber+1, ordererDelivery)
				require.NotEqual(t, previousDelivery[i], freshDelivery, "%s reused its pre-rotation Deliver connection", peer.mspID)
				address, local, _ := peerDeliverySocket(t, freshDelivery)
				generation := verifyPQ43ResponseGeneration(t, listenerLogs[address], ab.AtomicBroadcast_Deliver_FullMethodName,
					address, local, peer.clientHash)
				require.Greater(t, generation, oldListenerGenerations[address])
			}
			t.Logf("one authenticated rotation at block %d retired listener, gossip, Gateway and Raft transports across the managed topology", rotationNumber)
			if peerMode == managedPeerLeafRotation {
				logs := make(map[string]string, len(nodes)+len(peers))
				for _, node := range nodes {
					logs["127.0.0.1:"+node.port] = node.log.Name()
				}
				for _, peer := range peers {
					logs[peer.address] = peer.logPath
				}
				t.Run("chaincode-events-reload", func(t *testing.T) {
					verifyManagedLivePeerLeaves(t, peers, ca, fixture, broadcast, rotationNumber+6, ordererDelivery, logs)
				})
			}
			return
		}
		waitManagedBilateralGossip(t, peers, 3)
		t.Run("follower-forwarded-submit", func(t *testing.T) {
			forwarded := func(envelope *cb.Envelope) {
				t.Helper()
				var leader uint64
				require.Eventually(t, func() bool {
					leader = managedRaftLeader(nodes[0].log.Name())
					return leader > 0 && leader <= uint64(len(nodes)) &&
						managedRaftLeader(nodes[1].log.Name()) == leader && managedRaftLeader(nodes[2].log.Name()) == leader
				}, 10*time.Second, 100*time.Millisecond, "orderers did not agree on the protected Raft leader")
				receiver := nodes[leader-1]
				follower := nodes[leader%uint64(len(nodes))]
				header, err := protoutil.ChannelHeader(envelope)
				require.NoError(t, err)
				require.NotEmpty(t, header.GetTxId())
				broadcastTo(follower, envelope)
				t.Logf("follower Broadcast accepted txid=%s endpoint=127.0.0.1:%s", header.GetTxId(), follower.port)
				verifyPQ43RaftSubmit(t, receiver.log.Name(), receiver.raftPort,
					mustManagedKeyPair(t, follower.pair).Certificate[0], header.GetTxId())
			}
			exerciseManagedLifecycleTransaction(t, peers, fixture, forwarded, "pq4-transport-proof", "")
		})
		old := gatewayRemoteTransports(t, peers[0], peers[1].address)
		require.NotEmpty(t, old, "Gateway remote endorsement did not log strict RPC transport")

		verifyGossipClientTrust(t, peers, oldTLS, nil)
		verifyHeldReply := holdManagedGossipStateReply(t, peers[1], peers[0], oldTLS)
		beforeGossip := captureManagedGossipCache(t, peers)
		broadcast(rotationUpdate.GetLastUpdate())
		verifyHeldReply()
		for _, peer := range peers {
			peer.waitForConfig(t, testfixture.ChannelID, 3)
		}
		waitManagedBilateralGossip(t, peers, 7)
		verifyGossipClientTrust(t, peers, oldTLS, newTLS)
		verifyManagedGossipCacheRetirement(t, peers, beforeGossip)
		verifyRecoveredGossipStateReply(t, peers[1], peers[0], newTLS, checkBlock(6, 3)[0])
		exerciseManagedLifecycleTransaction(t, peers, fixture, broadcast, "pq4-transport-after-rotation", "")
		replaced := false
		for local := range gatewayRemoteTransports(t, peers[0], peers[1].address) {
			if !old[local] {
				t.Logf("Gateway strict remote endorsement reconnected after SecondOrg root change: endpoint=%s local=%s", peers[1].address, local)
				replaced = true
			}
		}
		require.True(t, replaced, "Gateway reused all prior remote endorsement transports after a root change")
		return
	}

	if rotateLeaderCertificate {
		leader := func(node *managedRaftNode) uint64 { return managedRaftLeader(node.log.Name()) }
		var original uint64
		require.Eventually(t, func() bool {
			original = leader(nodes[0])
			return original > 0 && original <= uint64(len(nodes)) && leader(nodes[1]) == original && leader(nodes[2]) == original
		}, 10*time.Second, 100*time.Millisecond, "orderers did not agree on a leader before rotation")
		target := nodes[original-1]
		replacement, err := ca.NewServerCertKeyPair("127.0.0.1")
		require.NoError(t, err)
		current := updateAfterRestart.GetConfig()
		rotated := proto.CloneOf(rotation)
		value := rotated.GetChannelGroup().GetGroups()["Orderer"].GetValues()["ConsensusType"]
		consensus := &ab.ConsensusType{}
		require.NoError(t, proto.Unmarshal(value.GetValue(), consensus))
		configMetadata := &raftpb.ConfigMetadata{}
		require.NoError(t, proto.Unmarshal(consensus.GetMetadata(), configMetadata))
		consenter := configMetadata.GetConsenters()[original-1]
		consenter.ClientTlsCert, consenter.ServerTlsCert = replacement.Cert, replacement.Cert
		consensus.Metadata = protoutil.MarshalOrPanic(configMetadata)
		value.Value = protoutil.MarshalOrPanic(consensus)
		combined := fixture.UpdateTo(t, current, rotated)
		followUp := fixture.Update(t, combined.GetConfig())
		for i, node := range nodes {
			nodeID := fmt.Sprintf("proof-orderer-%d", i)
			for j, pair := range [][2]*cb.Config{{current, combined.GetConfig()}, {combined.GetConfig(), followUp.GetConfig()}} {
				approval, err := json.Marshal(fixture.AuthorizeForNode(t, uint64(3+j), pair[0], pair[1], nodeID))
				require.NoError(t, err)
				write(node.state, fmt.Sprintf("approval-%x-%d", channelHash, 4+j), approval)
			}
		}

		var survivors []*managedRaftNode
		for _, node := range nodes {
			if node != target {
				survivors = append(survivors, node)
			}
		}
		oldClient, err := grpc.NewClient("127.0.0.1:"+survivors[0].port, grpc.WithTransportCredentials(credentials.NewTLS(oldTLS)))
		require.NoError(t, err)
		defer oldClient.Close()
		oldStream, _ := managedDeliver(t, ab.NewAtomicBroadcastClient(oldClient), fixture, testfixture.ChannelID, 2, oldHash[:])
		broadcastTo(target, combined.GetLastUpdate())
		var elected uint64
		require.Eventually(t, func() bool {
			elected = leader(survivors[0])
			return elected != 0 && elected != original && elected <= uint64(len(nodes)) && leader(survivors[1]) == elected
		}, 20*time.Second, 100*time.Millisecond, "the certificate rotation did not transfer Raft leadership")

		// The transfer invalidates the old admission generation. Confirm its
		// forwarding attempt was fenced before explicitly submitting the
		// original Fabric-signed update to the new leader for fresh admission.
		require.Eventually(t, func() bool {
			log, err := os.ReadFile(target.log.Name())
			if err != nil {
				return false
			}
			for line := range strings.SplitSeq(string(log), "\n") {
				if strings.Contains(line, "Reconfiguration transaction forwarding failed") &&
					strings.Contains(line, "protected channel admission is closed or stale") {
					return true
				}
			}
			return false
		}, 15*time.Second, 100*time.Millisecond, "no stale-generation rejection from the old leader")
		t.Log("B4-R06 old leader forwarding was refused as protected admission closed or stale")
		// Stop the former leader before the rotation commits so restart must
		// fetch the missing block through the native follower Deliver path.
		require.NoError(t, target.cmd.Process.Signal(syscall.SIGTERM))
		select {
		case err := <-target.done:
			require.NoError(t, err)
		case <-time.After(15 * time.Second):
			t.Fatal("old leader did not stop")
		}
		require.NoError(t, target.log.Close())
		waitActive(nodes[elected-1])
		// Verify the quorum still serves the last committed block and has no
		// rotation block before the new leader receives the authorized update.
		for _, node := range survivors {
			endpoint := "127.0.0.1:" + node.port
			conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(credentials.NewTLS(clientTLS.Clone())))
			require.NoError(t, err)
			_, block := managedDeliver(t, ab.NewAtomicBroadcastClient(conn), fixture, testfixture.ChannelID, 2, clientHash[:])
			require.True(t, proto.Equal(current, testfixture.Config(t, block)))
			require.NoError(t, conn.Close())
			verifyManagedBlockNotFound(t, endpoint, clientTLS, fixture, 3)
		}
		broadcastTo(nodes[elected-1], combined.GetLastUpdate())
		var rotatedHash []byte
		for _, node := range survivors {
			block, _ := checkRotatedManagedDelivery(t, "127.0.0.1:"+node.port, newTLS, fixture, newHash[:], 3)
			require.True(t, proto.Equal(combined.GetConfig(), testfixture.Config(t, block)))
			hash := protoutil.BlockHeaderHash(block.GetHeader())
			if rotatedHash == nil {
				rotatedHash = hash
			} else {
				require.Equal(t, rotatedHash, hash, "quorum disagreed on the authenticated rotation block")
			}
		}
		t.Logf("combined trust and certificate update transferred Raft leadership %d -> %d and reached surviving quorum", original, elected)
		response, err := oldStream.Recv()
		if err == nil && response.GetBlock() != nil {
			require.Equal(t, uint64(3), response.GetBlock().GetHeader().GetNumber())
			response, err = oldStream.Recv()
		}
		if err == nil {
			require.Equal(t, cb.Status_SERVICE_UNAVAILABLE, response.GetStatus())
		} else {
			require.NotErrorIs(t, err, context.DeadlineExceeded)
			require.NotEqual(t, codes.DeadlineExceeded, status.Code(err), "a timeout does not prove retirement")
		}

		// The retired consenter leaf still chains to a trusted CA. Raft must
		// reject it at the membership check on an authenticated TLS connection.
		stale := clientTLS.Clone()
		stale.Certificates = []tls.Certificate{mustManagedKeyPair(t, target.pair)}
		staleConn, err := grpc.NewClient("127.0.0.1:"+survivors[0].raftPort, grpc.WithTransportCredentials(credentials.NewTLS(stale)))
		require.NoError(t, err)
		defer staleConn.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		step, err := ab.NewClusterClient(staleConn).Step(ctx)
		require.NoError(t, err)
		require.NoError(t, step.Send(&ab.StepRequest{Payload: &ab.StepRequest_ConsensusRequest{
			ConsensusRequest: &ab.ConsensusRequest{Channel: testfixture.ChannelID},
		}}))
		_, err = step.Recv()
		require.ErrorContains(t, err, "certificate extracted from TLS connection isn't authorized")
		write(target.root, "tls.crt", replacement.Cert)
		write(target.root, "tls.key", replacement.Key)
		start(target)
		waitActive(target)
		replacementKey := mustManagedKeyPair(t, replacement)
		leaf := fmt.Sprintf("%x", sha256.Sum256(replacementKey.Certificate[0]))
		require.Eventually(t, func() bool {
			for _, receiver := range survivors {
				contents, err := os.ReadFile(receiver.log.Name())
				if err != nil {
					continue
				}
				for line := range strings.SplitSeq(string(contents), "\n") {
					if strings.Contains(line, "Raft consensus RPC tls channel="+testfixture.ChannelID+" ") &&
						strings.Contains(line, "local=127.0.0.1:"+receiver.raftPort+" ") &&
						strings.Contains(line, "leaf="+leaf+" verified=ML-DSA-65 version=0x304 group=X25519MLKEM768 resumed=false") {
						return true
					}
				}
			}
			return false
		}, 25*time.Second, 100*time.Millisecond, "no accepted strict Raft RPC identified the replacement certificate")
		survivorDelivery := make(map[string][32]byte)
		for _, node := range survivors {
			pair := mustManagedKeyPair(t, node.pair)
			survivorDelivery["127.0.0.1:"+node.port] = sha256.Sum256(pair.Certificate[0])
		}
		verifyNativeDeliverTransport(t, target.log.Name(), 3, survivorDelivery)
		recovered, _ := checkRotatedManagedDelivery(t, "127.0.0.1:"+target.port, newTLS, fixture, newHash[:], 3)
		require.Equal(t, rotatedHash, protoutil.BlockHeaderHash(recovered.GetHeader()))
		require.True(t, proto.Equal(combined.GetConfig(), testfixture.Config(t, recovered)))
		t.Logf("strict Raft accepted the replacement leaf %s and refused the old member certificate", leaf)
		broadcastTo(nodes[elected-1], followUp.GetLastUpdate())
		for _, block := range checkBlock(4, 4) {
			require.Equal(t, rotatedHash, block.GetHeader().GetPreviousHash(), "follow-up skipped the rotation block")
			require.True(t, proto.Equal(followUp.GetConfig(), testfixture.Config(t, block)))
		}
		t.Logf("B4-R06 former-leader forwarding refused, surviving quorum retained block 2, fresh proposal committed block 3 hash=%x, former leader fetched it over strict Deliver, all members served exact block 4", rotatedHash)
		return
	}

	previousTransports := make(map[*managedRaftNode]map[raftTransport]bool, len(nodes))
	for _, node := range nodes {
		require.Eventually(t, func() bool {
			transports, _ := readAcceptedRaft(node, 0)
			return len(transports) != 0
		}, 15*time.Second, 100*time.Millisecond, "no strict Raft RPC was accepted by %s", node.port)
		previousTransports[node] = make(map[raftTransport]bool)
		transports, _ := readAcceptedRaft(node, 0)
		for _, transport := range transports {
			previousTransports[node][transport] = true
		}
	}

	endpoint := "127.0.0.1:" + nodes[0].port
	oldConn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(credentials.NewTLS(oldTLS)))
	require.NoError(t, err)
	defer oldConn.Close()
	oldStream, _ := managedDeliver(t, ab.NewAtomicBroadcastClient(oldConn), fixture, testfixture.ChannelID, 2, oldHash[:])
	oldRemote, ok := grpcpeer.FromContext(oldStream.Context())
	require.True(t, ok)
	serverLeaf := mustManagedKeyPair(t, nodes[0].pair).Certificate[0]
	verifyManagedRPCTransport(t, "old orderer Deliver", oldRemote, serverLeaf)
	oldDeliverGeneration := verifyPQ43ResponseGeneration(t, nodes[0].log.Name(), ab.AtomicBroadcast_Deliver_FullMethodName,
		endpoint, oldRemote.LocalAddr.String(), oldHash)
	const probeFrom, probeTo = 2, 1
	oldStep, oldRaft := openRaftProbe(probeFrom, probeTo)
	previousTransports[nodes[probeTo-1]][oldRaft] = true
	stepEnded := make(chan error, 1)
	go func() {
		_, err := oldStep.Recv()
		stepEnded <- err
	}()
	select {
	case err := <-stepEnded:
		t.Fatalf("Raft Step ended before authenticated trust rotation: %v", err)
	default:
	}
	broadcast(rotationUpdate.GetLastUpdate())
	select {
	case err := <-stepEnded:
		require.Equal(t, codes.Unavailable, status.Code(err), "expected transport closure on the in-flight Raft Step: %v", err)
		t.Logf("revocation closed the in-flight authenticated Raft Step: receiver=%s remote=%s leaf=%s error=%v",
			nodes[probeTo-1].raftPort, oldRaft.remote, oldRaft.leaf, err)
	case <-time.After(15 * time.Second):
		t.Fatal("in-flight authenticated Raft Step survived live trust revocation")
	}
	response, err := oldStream.Recv()
	if err == nil && response.GetBlock() != nil {
		// The rotation block itself may have been sent before retirement.
		require.Equal(t, uint64(3), response.GetBlock().GetHeader().GetNumber())
		response, err = oldStream.Recv()
	}
	if err == nil {
		require.Nil(t, response.GetBlock(), "retired client received another block")
		require.Equal(t, cb.Status_SERVICE_UNAVAILABLE, response.GetStatus())
	} else {
		require.NotErrorIs(t, err, context.DeadlineExceeded)
		require.NotEqual(t, codes.DeadlineExceeded, status.Code(err), "timeout cannot prove active retirement")
	}
	t.Logf("existing Deliver stream ended after authenticated root removal: status=%v error=%v", response.GetStatus(), err)

	for i, node := range nodes {
		address := "127.0.0.1:" + node.port
		_, remote := checkRotatedManagedDelivery(t, address, newTLS, fixture, newHash[:], 3)
		verifyManagedRPCTransport(t, "replacement orderer Deliver", remote, mustManagedKeyPair(t, node.pair).Certificate[0])
		generation := verifyPQ43ResponseGeneration(t, node.log.Name(), ab.AtomicBroadcast_Deliver_FullMethodName,
			address, remote.LocalAddr.String(), newHash)
		if i == 0 {
			require.NotEqual(t, oldRemote.LocalAddr.String(), remote.LocalAddr.String())
			require.Greater(t, generation, oldDeliverGeneration)
			t.Logf("orderer Deliver listener %s generation %d -> %d", address, oldDeliverGeneration, generation)
		}
	}

	raw, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", endpoint, oldTLS)
	if err == nil {
		defer raw.Close()
		require.NoError(t, raw.SetReadDeadline(time.Now().Add(3*time.Second)))
		_, err = io.ReadFull(raw, make([]byte, 1))
	}
	require.ErrorContains(t, err, "certificate")
	// A new leader may change directed RPC traffic. Require every receiver
	// to see a fresh connection, and independently require a before/after
	// match for at least one sender and receiver using the retained leaf.
	matchedRetainedLeaf := false
	for _, node := range nodes {
		_, offset := readAcceptedRaft(node, 0)
		require.Eventually(t, func() bool {
			transports, _ := readAcceptedRaft(node, offset)
			return len(transports) > 0
		}, 20*time.Second, 100*time.Millisecond, "no strict Raft transport on %s after rotation", node.raftPort)
		transports, _ := readAcceptedRaft(node, offset)
		for _, next := range transports {
			require.False(t, previousTransports[node][next], "receiver %s accepted a previously observed TLS connection after rotation", node.raftPort)
			for previous := range previousTransports[node] {
				if next.leaf == previous.leaf && !matchedRetainedLeaf {
					t.Logf("accepted Raft RPC after root rotation: %s -> %s leaf=%s old-remote=%s new-remote=%s TLS 1.3 X25519MLKEM768 verified ML-DSA-65",
						identities[next.leaf].raftPort, node.raftPort, next.leaf, previous.remote, next.remote)
					matchedRetainedLeaf = true
				}
			}
		}
	}
	require.True(t, matchedRetainedLeaf, "no Raft sender and receiver demonstrated replacement using a retained leaf")
	_, newRaft := openRaftProbe(probeFrom, probeTo)
	require.Equal(t, oldRaft.leaf, newRaft.leaf)
	require.NotEqual(t, oldRaft.remote, newRaft.remote)
	require.Greater(t, newRaft.generation, oldRaft.generation)
	t.Logf("recovered Raft Step dispatched on fresh connection: receiver=%s old-remote=%s new-remote=%s leaf=%s generation=%d->%d",
		nodes[probeTo-1].raftPort, oldRaft.remote, newRaft.remote, newRaft.leaf, oldRaft.generation, newRaft.generation)
}

func managedBaselineConfig(t *testing.T, base *cb.Config) *cb.Config {
	t.Helper()
	config := proto.CloneOf(base)
	value := config.GetChannelGroup().GetValues()[channelconfig.CapabilitiesKey]
	caps := &cb.Capabilities{}
	require.NoError(t, proto.Unmarshal(value.GetValue(), caps))
	delete(caps.GetCapabilities(), capabilities.PactwayPQTransportV1)
	value.Value = protoutil.MarshalOrPanic(caps)
	return config
}

func mustManagedKeyPair(t *testing.T, pair *tlsgen.CertKeyPair) tls.Certificate {
	t.Helper()
	cert, err := tls.X509KeyPair(pair.Cert, pair.Key)
	require.NoError(t, err)
	return cert
}

func checkRotatedManagedDelivery(t *testing.T, endpoint string, config *tls.Config, fixture testfixture.Fixture, hash []byte, number uint64) (*cb.Block, *grpcpeer.Peer) {
	t.Helper()
	conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(credentials.NewTLS(config.Clone())))
	require.NoError(t, err)
	defer conn.Close()
	seek, err := protoutil.CreateSignedEnvelopeWithTLSBinding(cb.HeaderType_DELIVER_SEEK_INFO, testfixture.ChannelID, fixture.Fabric,
		&ab.SeekInfo{
			Start:    &ab.SeekPosition{Type: &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: number}}},
			Stop:     &ab.SeekPosition{Type: &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: number}}},
			Behavior: ab.SeekInfo_BLOCK_UNTIL_READY,
		}, 0, 0, hash)
	require.NoError(t, err)
	var committed *cb.Block
	var transport *grpcpeer.Peer
	require.Eventually(t, func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		stream, err := ab.NewAtomicBroadcastClient(conn).Deliver(ctx, grpc.WaitForReady(true))
		if err != nil || stream.Send(seek) != nil {
			return false
		}
		response, err := stream.Recv()
		if err != nil || response.GetBlock() == nil {
			return false
		}
		block := response.GetBlock()
		if block.GetHeader().GetNumber() != number || testfixture.Config(t, block).GetSequence() != 3 {
			return false
		}
		var ok bool
		transport, ok = grpcpeer.FromContext(stream.Context())
		if !ok {
			return false
		}
		committed = block
		return true
	}, 20*time.Second, 100*time.Millisecond, "new root did not reach committed rotation at %s", endpoint)
	return committed, transport
}

func verifyNativeDeliverTransport(t *testing.T, path string, block uint64, knownServers map[string][32]byte) string {
	t.Helper()
	prefix := fmt.Sprintf("Native Deliver block tls channel=%s block=%d ", testfixture.ChannelID, block)
	var evidence, transport string
	require.Eventually(t, func() bool {
		contents, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		for line := range strings.SplitSeq(string(contents), "\n") {
			_, details, found := strings.Cut(line, prefix)
			if !found {
				continue
			}
			fields := strings.Fields(details)
			if len(fields) < 7 {
				continue
			}
			endpoint, found := strings.CutPrefix(fields[0], "remote=")
			leaf, known := knownServers[endpoint]
			if found && known && fields[2] == fmt.Sprintf("leaf=%x", leaf) &&
				strings.Join(fields[3:7], " ") == "verified=ML-DSA-65 version=0x304 group=X25519MLKEM768 resumed=false" {
				transport = strings.Join(fields[:2], " ")
				evidence = prefix + strings.Join(fields, " ")
				return true
			}
		}
		return false
	}, 20*time.Second, 100*time.Millisecond, "no authenticated native Deliver evidence for block %d in %s", block, path)
	t.Log(evidence)
	return transport
}
