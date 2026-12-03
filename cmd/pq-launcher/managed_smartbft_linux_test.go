// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hyperledger/fabric-lib-go/common/metrics/disabled"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	mb "github.com/hyperledger/fabric-protos-go-apiv2/msp"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	raftpb "github.com/hyperledger/fabric-protos-go-apiv2/orderer/etcdraft"
	obft "github.com/hyperledger/fabric-protos-go-apiv2/orderer/smartbft"
	"github.com/hyperledger/fabric/common/capabilities"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	commongenesis "github.com/hyperledger/fabric/common/genesis"
	"github.com/hyperledger/fabric/common/ledger/blockledger/fileledger"
	"github.com/hyperledger/fabric/common/policies"
	"github.com/hyperledger/fabric/common/policydsl"
	"github.com/hyperledger/fabric/core/config/configtest"
	coreledger "github.com/hyperledger/fabric/core/ledger"
	"github.com/hyperledger/fabric/internal/configtxgen/genesisconfig"
	cryptoca "github.com/hyperledger/fabric/internal/cryptogen/ca"
	cryptomsp "github.com/hyperledger/fabric/internal/cryptogen/msp"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/msp"
	"github.com/hyperledger/fabric/orderer/common/types"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
)

func TestPQ40B2ManagedSmartBFTConsensusTransport(t *testing.T) {
	binary := os.Getenv("PQ40E_MANAGED_ORDERER")
	if binary == "" {
		t.Skip("set PQ40E_MANAGED_ORDERER to the built orderer")
	}
	t.Run("shared", func(t *testing.T) { testManagedSmartBFTConsensusTransport(t, binary, "", false) })
	t.Run("separate", func(t *testing.T) { testManagedSmartBFTConsensusTransport(t, binary, "", true) })
}

func TestPQ40B2ManagedSmartBFTPeerDeliveryTransport(t *testing.T) {
	orderer, peer := os.Getenv("PQ40E_MANAGED_ORDERER"), os.Getenv("PQ40E_MANAGED_PEER")
	if orderer == "" || peer == "" {
		t.Skip("set PQ40E_MANAGED_ORDERER and PQ40E_MANAGED_PEER to the built binaries")
	}
	t.Run("shared", func(t *testing.T) { testManagedSmartBFTConsensusTransport(t, orderer, peer, false) })
	t.Run("separate", func(t *testing.T) { testManagedSmartBFTConsensusTransport(t, orderer, peer, true) })
}

func testManagedSmartBFTConsensusTransport(t *testing.T, binary, peerBinary string, separateListener bool) {
	t.Helper()
	const mspID = "SmartBFTOrdererMSP"
	const smartBFTChannel = "smartbft-transport"
	fixture := testfixture.New(t)
	ca, err := tlsgen.NewMLDSA65CA()
	require.NoError(t, err)
	signCA, err := cryptoca.NewCA(t.TempDir(), mspID, "smartbft-sign-ca", "", "", "", "", "", "", "ecdsa")
	require.NoError(t, err)
	type replica struct {
		id                       string
		port, clusterPort, admin string
		operations, dir, mspDir  string
		leaf                     [32]byte
		tls                      *tlsgen.CertKeyPair
		log                      *os.File
		offset                   int
	}
	nodes := make([]replica, 4)
	consenters := make([]*cb.Consenter, len(nodes))
	usedPorts := map[string]bool{}
	port := func() string {
		for {
			candidate := unusedPort(t)
			if !usedPorts[candidate] {
				usedPorts[candidate] = true
				return candidate
			}
		}
	}
	var endpoints []string
	for i := range nodes {
		n := &nodes[i]
		n.id = fmt.Sprintf("smartbft-orderer-%d", i+1)
		n.dir = t.TempDir()
		n.mspDir = filepath.Join(n.dir, "msp")
		require.NoError(t, cryptomsp.GenerateLocalMSP(n.dir, n.id, nil, signCA, signCA, cryptomsp.ORDERER, true, "ecdsa"))
		identity, err := os.ReadFile(filepath.Join(n.mspDir, "signcerts", n.id+"-cert.pem"))
		require.NoError(t, err)
		n.port, n.admin, n.operations = port(), port(), port()
		n.clusterPort = n.port
		if separateListener {
			n.clusterPort = port()
		}
		n.tls, err = ca.NewServerCertKeyPair("127.0.0.1")
		require.NoError(t, err)
		n.leaf = sha256.Sum256(n.tls.TLSCert.Raw)
		p, err := strconv.ParseUint(n.clusterPort, 10, 32)
		require.NoError(t, err)
		consenters[i] = &cb.Consenter{
			Id: uint32(i + 1), Host: "127.0.0.1", Port: uint32(p), MspId: mspID, Identity: identity,
			ClientTlsCert: n.tls.Cert, ServerTlsCert: n.tls.Cert,
		}
		endpoints = append(endpoints, "127.0.0.1:"+n.port)
	}
	protectedGenesis := managedGenesis(t, fixture, ca.CertBytes(), nodes[0].tls.Cert, nodes[0].port, true)
	protected := testfixture.Config(t, protectedGenesis)
	config := testfixture.Config(t, managedGenesis(t, fixture, ca.CertBytes(), nodes[0].tls.Cert, nodes[0].port))
	channel := config.GetChannelGroup()
	delete(channel.GetValues(), channelconfig.OrdererAddressesKey)
	caps := &cb.Capabilities{}
	require.NoError(t, proto.Unmarshal(channel.GetValues()[channelconfig.CapabilitiesKey].GetValue(), caps))
	caps.Capabilities[capabilities.ChannelV3_0] = &cb.Capability{}
	channel.Values[channelconfig.CapabilitiesKey].Value = protoutil.MarshalOrPanic(caps)
	ordererGroup := channel.GetGroups()["Orderer"]
	require.Len(t, ordererGroup.GetGroups(), 1)
	for name, org := range ordererGroup.GetGroups() {
		mspConfig, err := msp.GetVerifyingMspConfig(nodes[0].mspDir, mspID, "bccsp")
		require.NoError(t, err)
		fabric := &mb.FabricMSPConfig{}
		require.NoError(t, proto.Unmarshal(mspConfig.GetConfig(), fabric))
		fabric.TlsRootCerts = [][]byte{ca.CertBytes()}
		mspConfig.Config = protoutil.MarshalOrPanic(fabric)
		org.Values["MSP"].Value = protoutil.MarshalOrPanic(mspConfig)
		org.Values["Endpoints"] = &cb.ConfigValue{ModPolicy: "Admins", Value: protoutil.MarshalOrPanic(&cb.OrdererAddresses{Addresses: endpoints})}
		// SampleOrg can administer the fixture. Writers also include the
		// consenters that sign the outer envelopes for config updates.
		writers, err := policydsl.FromString("OR('SampleOrg.member', 'SmartBFTOrdererMSP.member')")
		require.NoError(t, err)
		org.Policies["Writers"].Policy = &cb.Policy{
			Type: int32(cb.Policy_SIGNATURE), Value: protoutil.MarshalOrPanic(writers),
		}
		delete(ordererGroup.GetGroups(), name)
		ordererGroup.Groups[mspID] = org
		break
	}
	metadata := genesisconfig.Load("SampleAppChannelSmartBft", configtest.GetDevConfigDir()).Orderer.SmartBFT
	metadata.LeaderRotation = obft.Options_ROTATION_OFF
	ordererGroup.Values["ConsensusType"].Value = protoutil.MarshalOrPanic(&ab.ConsensusType{Type: "BFT", Metadata: protoutil.MarshalOrPanic(metadata)})
	ordererGroup.Values["Orderers"] = &cb.ConfigValue{ModPolicy: "Admins", Value: protoutil.MarshalOrPanic(&cb.Orderers{ConsenterMapping: consenters})}
	policies.EncodeBFTBlockVerificationPolicy(consenters, ordererGroup)
	bundle, err := channelconfig.NewBundle(smartBFTChannel, config, fixture.Crypto)
	require.NoError(t, err)
	blockPolicy, ok := bundle.PolicyManager().GetPolicy("/Channel/Orderer/BlockValidation")
	require.True(t, ok)
	genesis := commongenesis.NewFactoryImpl(channel).Block(smartBFTChannel)
	update := fixture.UpdateChannelTo(t, smartBFTChannel, config, fixture.Update(t, config).GetConfig())
	t.Logf("four-consenter SmartBFT genesis SHA-256 %x", sha256.Sum256(protoutil.MarshalOrPanic(genesis)))

	// Managed activation supports protected Raft. The baseline SmartBFT
	// channel shares the strict cluster transport, while retaining its own
	// consensus and channel policy.
	protectedOrderer := protected.GetChannelGroup().GetGroups()["Orderer"]
	for org := range protectedOrderer.GetGroups() {
		delete(protectedOrderer.GetGroups(), org)
	}
	protectedOrderer.Groups[mspID] = proto.CloneOf(ordererGroup.GetGroups()[mspID])
	protectedOrderer.Policies["BlockValidation"].Policy = &cb.Policy{
		Type: int32(cb.Policy_SIGNATURE), Value: protoutil.MarshalOrPanic(policydsl.SignedByMspMember(mspID)),
	}
	raftConfig := &raftpb.ConfigMetadata{Options: &raftpb.Options{
		TickInterval: "50ms", HeartbeatTick: 1, ElectionTick: 5, MaxInflightBlocks: 4,
	}}
	for _, c := range consenters {
		raftConfig.Consenters = append(raftConfig.Consenters, &raftpb.Consenter{
			Host: c.GetHost(), Port: c.GetPort(), ClientTlsCert: c.GetClientTlsCert(), ServerTlsCert: c.GetServerTlsCert(),
		})
	}
	protectedOrderer.Values["ConsensusType"].Value = protoutil.MarshalOrPanic(&ab.ConsensusType{Type: "etcdraft", Metadata: protoutil.MarshalOrPanic(raftConfig)})
	protectedGenesis.Data.Data[0] = protoutil.MarshalOrPanic(fixture.Envelope(t, &cb.ConfigEnvelope{Config: protected}))
	protectedGenesis.Header.DataHash = protoutil.ComputeBlockDataHash(protectedGenesis.GetData())
	channelHash := sha256.Sum256([]byte(testfixture.ChannelID))

	write := func(dir, name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, data, 0o600))
		return path
	}
	for i := range nodes {
		n := &nodes[i]
		state, ledger := filepath.Join(n.dir, "state"), filepath.Join(n.dir, "ledger")
		require.NoError(t, os.Mkdir(state, 0o700))
		require.NoError(t, os.Mkdir(ledger, 0o700))
		factory, err := fileledger.New(ledger, coreledger.GoLevelDB, &disabled.Provider{})
		require.NoError(t, err)
		protectedLedger, err := factory.GetOrCreate(testfixture.ChannelID)
		require.NoError(t, err)
		require.NoError(t, protectedLedger.Append(protectedGenesis))
		bftLedger, err := factory.GetOrCreate(smartBFTChannel)
		require.NoError(t, err)
		require.NoError(t, bftLedger.Append(genesis))
		factory.Close()
		store, err := activation.OpenStore(state, nil)
		require.NoError(t, err)
		fixture.ProvisionForNode(t, store, protected, n.id)
		hash := hex.EncodeToString(channelHash[:])
		anchor, err := json.Marshal(hex.EncodeToString(protoutil.BlockHeaderHash(protectedGenesis.GetHeader())))
		require.NoError(t, err)
		write(state, "genesis-"+hash, anchor)

		certFile, keyFile := write(n.dir, "tls.crt", n.tls.Cert), write(n.dir, "tls.key", n.tls.Key)
		caFile := write(n.dir, "tls-ca.crt", ca.CertBytes())
		env := append(managedEvidenceForNode(t, n.dir, state, ledger, binary, []string{"start"}, fixture, store, n.id),
			"FABRIC_CFG_PATH="+configtest.GetDevConfigDir(), "FABRIC_LOGGING_SPEC=orderer.common.cluster.step=debug:info",
			"ORDERER_GENERAL_BOOTSTRAPMETHOD=none", "ORDERER_GENERAL_LOCALMSPID="+mspID, "ORDERER_GENERAL_LOCALMSPDIR="+n.mspDir,
			"ORDERER_GENERAL_LISTENADDRESS=127.0.0.1", "ORDERER_GENERAL_LISTENPORT="+n.port, "ORDERER_FILELEDGER_LOCATION="+ledger,
			"ORDERER_GENERAL_TLS_ENABLED=true", "ORDERER_GENERAL_TLS_CLIENTAUTHREQUIRED=true",
			"ORDERER_GENERAL_TLS_CERTIFICATE="+certFile, "ORDERER_GENERAL_TLS_PRIVATEKEY="+keyFile,
			"ORDERER_GENERAL_TLS_ROOTCAS="+caFile, "ORDERER_GENERAL_TLS_CLIENTROOTCAS="+caFile,
			"ORDERER_GENERAL_CLUSTER_ROOTCAS="+caFile,
			"ORDERER_GENERAL_CLUSTER_CLIENTCERTIFICATE="+certFile, "ORDERER_GENERAL_CLUSTER_CLIENTPRIVATEKEY="+keyFile,
			"ORDERER_ADMIN_LISTENADDRESS=127.0.0.1:"+n.admin, "ORDERER_ADMIN_TLS_ENABLED=true",
			"ORDERER_ADMIN_TLS_CERTIFICATE="+certFile, "ORDERER_ADMIN_TLS_PRIVATEKEY="+keyFile,
			"ORDERER_ADMIN_TLS_CLIENTAUTHREQUIRED=true", "ORDERER_ADMIN_TLS_CLIENTROOTCAS="+caFile,
			"ORDERER_OPERATIONS_LISTENADDRESS=127.0.0.1:"+n.operations, "ORDERER_OPERATIONS_TLS_ENABLED=true",
			"ORDERER_OPERATIONS_TLS_CERTIFICATE="+certFile, "ORDERER_OPERATIONS_TLS_PRIVATEKEY="+keyFile,
			"ORDERER_OPERATIONS_TLS_CLIENTAUTHREQUIRED=true", "ORDERER_OPERATIONS_TLS_CLIENTROOTCAS="+caFile,
			"ORDERER_CONSENSUS_WALDIR="+filepath.Join(ledger, "wal"), "ORDERER_CONSENSUS_SNAPDIR="+filepath.Join(ledger, "snap"))
		if separateListener {
			env = append(env, "ORDERER_GENERAL_CLUSTER_LISTENADDRESS=127.0.0.1", "ORDERER_GENERAL_CLUSTER_LISTENPORT="+n.clusterPort,
				"ORDERER_GENERAL_CLUSTER_SERVERCERTIFICATE="+certFile, "ORDERER_GENERAL_CLUSTER_SERVERPRIVATEKEY="+keyFile)
		}
		n.log, err = os.Create(filepath.Join(n.dir, "orderer.log"))
		require.NoError(t, err)
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPQ40EManagedOrdererRestart$")
		cmd.Env = append(os.Environ(), env...)
		cmd.Stdout, cmd.Stderr = n.log, n.log
		require.NoError(t, cmd.Start())
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			<-done
			_ = n.log.Close()
			if t.Failed() {
				log, _ := os.ReadFile(n.log.Name())
				t.Logf("%s log:\n%s", n.id, log)
			}
		})
	}
	pair, err := ca.NewClientCertKeyPair()
	require.NoError(t, err)
	clientCert := mustManagedKeyPair(t, pair)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(ca.CertBytes()))
	clientTLS := &tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{clientCert}, MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	clientHash := sha256.Sum256(clientCert.Certificate[0])
	transport := &http.Transport{TLSClientConfig: clientTLS}
	t.Cleanup(transport.CloseIdleConnections)
	admin := &http.Client{Transport: transport, Timeout: time.Second}
	clients := make([]ab.AtomicBroadcastClient, len(nodes))
	for i := range nodes {
		n := &nodes[i]
		for _, channel := range []string{testfixture.ChannelID, smartBFTChannel} {
			url := "https://127.0.0.1:" + n.admin + "/participation/v1/channels/" + channel
			require.Eventually(t, func() bool {
				response, err := admin.Get(url)
				if err != nil {
					return false
				}
				defer response.Body.Close()
				var info types.ChannelInfo
				return response.StatusCode == http.StatusOK && json.NewDecoder(response.Body).Decode(&info) == nil && info.Status == types.StatusActive
			}, 35*time.Second, 100*time.Millisecond, "%s did not activate channel %s", n.id, channel)
		}
		classical := clientTLS.Clone()
		classical.CurvePreferences = []tls.CurveID{tls.X25519}
		_, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", "127.0.0.1:"+n.clusterPort, classical)
		require.ErrorContains(t, err, "handshake")
		conn, err := grpc.NewClient("127.0.0.1:"+n.port, grpc.WithTransportCredentials(credentials.NewTLS(clientTLS.Clone())))
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		clients[i] = ab.NewAtomicBroadcastClient(conn)
	}
	var deliveryPeer *managedOrgPeer
	if peerBinary != "" {
		address := "127.0.0.1:" + port()
		deliveryPeer = &managedOrgPeer{
			mspID: "SampleOrg", node: "smartbft-delivery-peer", mspDir: configtest.GetDevMspDir(), adminMSPDir: configtest.GetDevMspDir(),
			address: address, gossipAddress: address, operations: "127.0.0.1:" + port(), chaincode: "127.0.0.1:" + port(), admin: fixture.Fabric,
			extraEnv: []string{
				"FABRIC_LOGGING_SPEC=BlockReceiver=debug:BFTHeaderReceiver=debug:info",
				"CORE_PEER_DELIVERYCLIENT_POLICY=cluster",
			},
		}
		transitions := [][2]*cb.Config{{protected, fixture.Update(t, protected).GetConfig()}}
		deliveryPeer.start(t, peerBinary, fixture, protectedGenesis, ca, transitions)
		deliveryPeer.join(genesis)
		deliveryPeer.waitForConfig(t, smartBFTChannel, 0)
	}

	// Active participation can precede the first successful consensus
	// message between newly started replicas. Wait for the initial
	// leader's native traffic before submitting the configuration update.
	for _, node := range nodes[1:] {
		prefix := fmt.Sprintf("SmartBFT consensus RPC tls channel=%s sender=1 local=127.0.0.1:%s ", smartBFTChannel, node.clusterPort)
		require.Eventually(t, func() bool {
			log, err := os.ReadFile(node.log.Name())
			return err == nil && strings.Contains(string(log), prefix)
		}, 20*time.Second, 100*time.Millisecond, "%s did not receive native traffic from the initial SmartBFT leader", node.id)
	}
	for i := range nodes {
		info, err := nodes[i].log.Stat()
		require.NoError(t, err)
		nodes[i].offset = int(info.Size())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	broadcast, err := clients[0].Broadcast(ctx)
	require.NoError(t, err)
	require.NoError(t, broadcast.Send(update.GetLastUpdate()))
	ack, err := broadcast.Recv()
	require.NoError(t, err)
	require.Equal(t, cb.Status_SUCCESS, ack.GetStatus(), ack.GetInfo())

	verifyBlock := protoutil.BlockSignatureVerifier(true, consenters, blockPolicy)
	var digest []byte
	for i := range nodes {
		stream, block := managedDeliver(t, clients[i], fixture, smartBFTChannel, 1, clientHash[:])
		require.NoError(t, stream.CloseSend())
		require.NoError(t, verifyBlock(block.GetHeader(), block.GetMetadata()))
		require.True(t, proto.Equal(update.GetConfig(), testfixture.Config(t, block)))
		hash := protoutil.BlockHeaderHash(block.GetHeader())
		if i == 0 {
			digest = hash
		}
		require.Equal(t, digest, hash, "replicas disagreed on the SmartBFT decision")
	}
	t.Logf("all four SmartBFT orderers served quorum-verified block 1 hash=%x", digest)

	// A block decision needs a quorum of three, including the local vote.
	// A particular decision does not require traffic on all twelve links.
	var evidence []string
	require.Eventually(t, func() bool {
		evidence = nil
		senders := make(map[int]bool)
		for receiver, node := range nodes {
			log, err := os.ReadFile(node.log.Name())
			if err != nil || node.offset >= len(log) {
				return false
			}
			inbound := 0
			for sender, remote := range nodes {
				if sender == receiver {
					continue
				}
				prefix := fmt.Sprintf("SmartBFT consensus RPC tls channel=%s sender=%d local=127.0.0.1:%s remote=", smartBFTChannel, sender+1, node.clusterPort)
				suffix := fmt.Sprintf(" leaf=%x verified=ML-DSA-65 version=0x304 group=X25519MLKEM768 resumed=false", remote.leaf)
				for line := range strings.SplitSeq(string(log[node.offset:]), "\n") {
					_, details, found := strings.Cut(line, prefix)
					if found && strings.HasSuffix(details, suffix) {
						evidence = append(evidence, prefix+details)
						senders[sender] = true
						inbound++
						break
					}
				}
			}
			if inbound < 2 {
				return false
			}
		}
		return len(senders) == len(nodes)
	}, 10*time.Second, 50*time.Millisecond, "expected at least two verified inbound SmartBFT links per replica and evidence for every sender")
	for _, line := range evidence {
		t.Log(line)
	}
	t.Logf("verified %d native SmartBFT links across four sending and receiving orderers", len(evidence))
	if deliveryPeer != nil {
		knownOrderers := make(map[string][32]byte, len(nodes))
		for _, node := range nodes {
			knownOrderers["127.0.0.1:"+node.port] = node.leaf
		}
		verifyManagedSmartBFTPeerDelivery(t, deliveryPeer, fixture, smartBFTChannel, clients[0], clientHash, knownOrderers, verifyBlock)
	}
}
