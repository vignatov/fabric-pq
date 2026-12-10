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
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hyperledger/fabric-lib-go/bccsp/sw"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	dp "github.com/hyperledger/fabric-protos-go-apiv2/discovery"
	gp "github.com/hyperledger/fabric-protos-go-apiv2/gateway"
	gossippb "github.com/hyperledger/fabric-protos-go-apiv2/gossip"
	mb "github.com/hyperledger/fabric-protos-go-apiv2/msp"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	lb "github.com/hyperledger/fabric-protos-go-apiv2/peer/lifecycle"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/hyperledger/fabric/core/config/configtest"
	"github.com/hyperledger/fabric/core/scc/cscc"
	"github.com/hyperledger/fabric/internal/configtxgen/encoder"
	"github.com/hyperledger/fabric/internal/configtxgen/genesisconfig"
	cryptoca "github.com/hyperledger/fabric/internal/cryptogen/ca"
	cryptomsp "github.com/hyperledger/fabric/internal/cryptogen/msp"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/msp"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	grpcpeer "google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type managedOrgPeer struct {
	mspID, node, mspDir, adminMSPDir string
	address, operations, chaincode   string
	gossipAddress                    string
	gossipRelay                      *managedGossipRelay
	admin                            msp.SigningIdentity
	clientTLS                        *tls.Config
	clientHash, serverHash           [32]byte
	conn                             *grpc.ClientConn
	join                             func(*cb.Block)
	logPath                          string
	process                          *os.Process
	root                             string
	launchEnvironment                []string
	extraEnv                         []string
	serviceCredentials               string
	launch, stop                     func()
}

func prepareManagedOrganizations(t *testing.T, config *cb.Config, fixture testfixture.Fixture, port func() string, holdGossipDial bool) []*managedOrgPeer {
	t.Helper()
	root := t.TempDir()
	ca, err := cryptoca.NewCA(filepath.Join(root, "ca"), "SecondOrg", "second-org-ca", "", "", "", "", "", "", "ecdsa")
	require.NoError(t, err)
	peerDir, adminDir := filepath.Join(root, "peer"), filepath.Join(root, "admin")
	require.NoError(t, cryptomsp.GenerateLocalMSP(peerDir, "second-peer", nil, ca, ca, cryptomsp.PEER, true, "ecdsa"))
	require.NoError(t, cryptomsp.GenerateLocalMSP(adminDir, "second-admin", nil, ca, ca, cryptomsp.ADMIN, true, "ecdsa"))
	adminMSP := filepath.Join(adminDir, "msp")
	secondAdmin := managedFixtureSigner(t, adminMSP, "SecondOrg")

	address := func() string { return "127.0.0.1:" + port() }
	peers := []*managedOrgPeer{
		{mspID: "SampleOrg", node: "transaction-peer-one", mspDir: configtest.GetDevMspDir(), adminMSPDir: configtest.GetDevMspDir(), address: address(), operations: address(), chaincode: address(), admin: fixture.Fabric},
		{mspID: "SecondOrg", node: "transaction-peer-two", mspDir: filepath.Join(peerDir, "msp"), adminMSPDir: adminMSP, address: address(), operations: address(), chaincode: address(), admin: secondAdmin},
	}
	app := config.GetChannelGroup().GetGroups()[channelconfig.ApplicationGroupKey]
	group, err := encoder.NewApplicationOrgGroup(&genesisconfig.Organization{
		Name: "SecondOrg", ID: "SecondOrg", MSPDir: peers[1].mspDir, MSPType: "bccsp",
		Policies: map[string]*genesisconfig.Policy{
			"Readers":     {Type: "Signature", Rule: "OR('SecondOrg.member')"},
			"Writers":     {Type: "Signature", Rule: "OR('SecondOrg.member')"},
			"Admins":      {Type: "Signature", Rule: "OR('SecondOrg.admin')"},
			"Endorsement": {Type: "Signature", Rule: "OR('SecondOrg.peer')"},
		},
	})
	require.NoError(t, err)
	app.Groups["SecondOrg"] = group
	for _, node := range peers {
		node.gossipAddress = node.address
		if holdGossipDial {
			node.gossipAddress = address()
			node.gossipRelay = newManagedGossipRelay(t, node.gossipAddress, node.address)
		}
		host, port, err := net.SplitHostPort(node.gossipAddress)
		require.NoError(t, err)
		number, err := strconv.ParseInt(port, 10, 32)
		require.NoError(t, err)
		app.Groups[node.mspID].Values[channelconfig.AnchorPeersKey] = &cb.ConfigValue{
			ModPolicy: channelconfig.AdminsPolicyKey,
			Value:     protoutil.MarshalOrPanic(&pb.AnchorPeers{AnchorPeers: []*pb.AnchorPeer{{Host: host, Port: int32(number)}}}),
		}
	}
	return peers
}

func managedFixtureSigner(t *testing.T, dir, mspID string) msp.SigningIdentity {
	t.Helper()
	keyStore, err := sw.NewFileBasedKeyStore(nil, filepath.Join(dir, "keystore"), true)
	require.NoError(t, err)
	crypto, err := sw.NewDefaultSecurityLevelWithKeystore(keyStore)
	require.NoError(t, err)
	local, err := msp.New(&msp.BCCSPNewOpts{Version: msp.MSPv3_0}, crypto)
	require.NoError(t, err)
	config, err := msp.GetLocalMspConfig(dir, nil, mspID)
	require.NoError(t, err)
	require.NoError(t, local.Setup(config))
	signer, err := local.GetDefaultSigningIdentity()
	require.NoError(t, err)
	return signer
}

func (n *managedOrgPeer) start(t *testing.T, binary string, fixture testfixture.Fixture, genesis *cb.Block, ca tlsgen.CA, transitions [][2]*cb.Config) {
	t.Helper()
	root := t.TempDir()
	n.root = root
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(root, name)
		require.NoError(t, os.WriteFile(path, data, 0o600))
		return path
	}
	ledgerRoot := filepath.Join(root, "peer", "ledgersData")
	state := filepath.Join(root, "authenticated")
	require.NoError(t, os.MkdirAll(ledgerRoot, 0o700))
	require.NoError(t, os.Mkdir(state, 0o700))
	store, err := activation.OpenStore(state, nil)
	require.NoError(t, err)
	fixture.ProvisionForNode(t, store, testfixture.Config(t, genesis), n.node)
	channelHash := sha256.Sum256([]byte(testfixture.ChannelID))
	anchor, err := json.Marshal(hex.EncodeToString(protoutil.BlockHeaderHash(genesis.GetHeader())))
	require.NoError(t, err)
	write(filepath.Join("authenticated", "genesis-"+hex.EncodeToString(channelHash[:])), anchor)
	for version, pair := range transitions {
		authorization, err := json.Marshal(fixture.AuthorizeForNode(t, uint64(version+1), pair[0], pair[1], n.node))
		require.NoError(t, err)
		write(filepath.Join("authenticated", fmt.Sprintf("approval-%x-%d", channelHash, version+2)), authorization)
	}
	server, err := ca.NewServerCertKeyPair("127.0.0.1")
	require.NoError(t, err)
	client, err := ca.NewClientCertKeyPair()
	require.NoError(t, err)
	serverCert, serverKey := write("server.crt", server.Cert), write("server.key", server.Key)
	clientCert, clientKey := write("client.crt", client.Cert), write("client.key", client.Key)
	rootFile := write("ca.crt", ca.CertBytes())
	pair, err := tls.X509KeyPair(client.Cert, client.Key)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(ca.CertBytes()))
	n.clientTLS = &tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	n.clientHash = sha256.Sum256(pair.Certificate[0])
	serverPair := mustManagedKeyPair(t, server)
	n.serverHash = sha256.Sum256(serverPair.Certificate[0])
	env := append(os.Environ(),
		"FABRIC_CFG_PATH="+configtest.GetDevConfigDir(), "FABRIC_LOGGING_SPEC=gateway=debug:gossip.comm.transport=debug:peer=debug:comm.tls=debug:info",
		"CORE_PEER_MSPCONFIGPATH="+n.mspDir, "CORE_PEER_LOCALMSPID="+n.mspID,
		"CORE_PEER_FILESYSTEMPATH="+filepath.Dir(ledgerRoot),
		"CORE_LEDGER_SNAPSHOTS_ROOTDIR="+filepath.Join(root, "snapshots"),
		"CORE_PEER_LISTENADDRESS="+n.address, "CORE_PEER_ADDRESS="+n.address, "CORE_PEER_ADDRESSAUTODETECT=false",
		"CORE_PEER_CHAINCODELISTENADDRESS="+n.chaincode, "CORE_PEER_CHAINCODEADDRESS="+n.chaincode,
		"CORE_PEER_TLS_ENABLED=true", "CORE_PEER_TLS_CLIENTAUTHREQUIRED=true",
		"CORE_PEER_TLS_CERT_FILE="+serverCert, "CORE_PEER_TLS_KEY_FILE="+serverKey,
		"CORE_PEER_TLS_CLIENTCERT_FILE="+clientCert, "CORE_PEER_TLS_CLIENTKEY_FILE="+clientKey,
		"CORE_PEER_TLS_ROOTCERT_FILE="+rootFile, "CORE_PEER_TLS_CLIENTROOTCAS_FILES="+rootFile,
		"CORE_PEER_GOSSIP_USELEADERELECTION=false", "CORE_PEER_GOSSIP_ORGLEADER=true",
		"CORE_PEER_GOSSIP_EXTERNALENDPOINT="+n.gossipAddress, "CORE_PEER_GATEWAY_ENABLED=true",
		"CORE_OPERATIONS_LISTENADDRESS="+n.operations, "CORE_OPERATIONS_TLS_ENABLED=true",
		"CORE_OPERATIONS_TLS_CERT_FILE="+serverCert, "CORE_OPERATIONS_TLS_KEY_FILE="+serverKey,
		"CORE_OPERATIONS_TLS_CLIENTAUTHREQUIRED=true", "CORE_OPERATIONS_TLS_CLIENTROOTCAS_FILES="+rootFile,
	)
	if n.gossipRelay != nil {
		env = append(env, "CORE_PEER_GOSSIP_DIALTIMEOUT=60s")
	}
	env = append(env, n.extraEnv...)
	n.launchEnvironment = append(append([]string(nil), env...), managedEvidenceForNode(t, root, state, ledgerRoot, binary, []string{"node", "start"}, fixture, store, n.node, n.serviceCredentials)...)
	n.launch = func() {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPQ40EManagedOrdererRestart$")
		cmd.Env = n.launchEnvironment
		log, err := os.CreateTemp(root, "peer-*.log")
		require.NoError(t, err)
		cmd.Stdout, cmd.Stderr = log, log
		n.logPath = log.Name()
		require.NoError(t, cmd.Start())
		n.process = cmd.Process
		done := make(chan struct{})
		var result error
		go func() {
			result = cmd.Wait()
			close(done)
		}()
		n.stop = func() {
			t.Helper()
			require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))
			select {
			case <-done:
				require.NoError(t, result)
			case <-time.After(8 * time.Second):
				t.Fatal("managed peer did not stop")
			}
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			<-done
			_ = log.Close()
			if t.Failed() {
				contents, _ := os.ReadFile(log.Name())
				t.Logf("%s peer log:\n%s", n.mspID, contents)
			}
		})
	}
	n.launch()
	require.Eventually(t, func() bool {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", n.address, n.clientTLS)
		if err != nil {
			return false
		}
		defer conn.Close()
		return conn.ConnectionState().CurveID == tls.X25519MLKEM768
	}, 20*time.Second, 150*time.Millisecond, "managed peer did not open strict listener")
	n.join = func(block *cb.Block) {
		t.Helper()
		genesisFile := write("join.block", protoutil.MarshalOrPanic(block))
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		join := exec.CommandContext(ctx, binary, "channel", "join", "-b", genesisFile)
		join.Env = append(env, "CORE_PEER_MSPCONFIGPATH="+n.adminMSPDir)
		output, err := join.CombinedOutput()
		require.NoError(t, err, "%s: %s", n.mspID, output)
	}
	n.join(genesis)
	n.conn, err = grpc.NewClient(n.address, grpc.WithTransportCredentials(credentials.NewTLS(n.clientTLS.Clone())))
	require.NoError(t, err)
	t.Cleanup(func() { _ = n.conn.Close() })
	n.waitForConfig(t, testfixture.ChannelID, uint64(len(transitions)-1))
	verifyPQ43FreshEnrollment(t, genesis, state)
}

func (n *managedOrgPeer) configProposal(t *testing.T, channel string) *pb.SignedProposal {
	t.Helper()
	return managedConfigProposal(t, n.admin, cscc.GetChannelConfig, channel, "")
}

func managedConfigProposal(t *testing.T, signer msp.SigningIdentity, operation, channel, headerChannel string) *pb.SignedProposal {
	t.Helper()
	creator, err := signer.Serialize()
	require.NoError(t, err)
	proposal, _, err := protoutil.CreateChaincodeProposal(cb.HeaderType_ENDORSER_TRANSACTION, headerChannel,
		&pb.ChaincodeInvocationSpec{ChaincodeSpec: &pb.ChaincodeSpec{
			ChaincodeId: &pb.ChaincodeID{Name: "cscc"},
			Input:       &pb.ChaincodeInput{Args: [][]byte{[]byte(operation), []byte(channel)}},
		}}, creator)
	require.NoError(t, err)
	signed, err := protoutil.GetSignedProposal(proposal, signer)
	require.NoError(t, err)
	return signed
}

func verifyManagedMixedACL(t *testing.T, node *managedOrgPeer, denied msp.SigningIdentity, baseline *cb.Block) {
	t.Helper()
	query := func(signer msp.SigningIdentity) *pb.ProposalResponse {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		var remote grpcpeer.Peer
		proposal := managedConfigProposal(t, signer, cscc.GetConfigBlock, mixedBaselineChannel, mixedBaselineChannel)
		response, err := pb.NewEndorserClient(node.conn).ProcessProposal(ctx, proposal, grpc.Peer(&remote))
		require.NoError(t, err)
		verifyManagedRPCTransport(t, "B4-N03 shared-listener config block query", &remote, nil)
		return response
	}
	authorized := query(node.admin)
	require.Equal(t, int32(200), authorized.GetResponse().GetStatus(), authorized.GetResponse().GetMessage())
	block, err := protoutil.UnmarshalBlock(authorized.GetResponse().GetPayload())
	require.NoError(t, err)
	require.True(t, proto.Equal(baseline.GetHeader(), block.GetHeader()))
	refused := query(denied)
	require.Equal(t, int32(500), refused.GetResponse().GetStatus(), refused.GetResponse().GetMessage())
	require.Contains(t, refused.GetResponse().GetMessage(), "access denied for [GetConfigBlock]["+mixedBaselineChannel+"]")
	require.Empty(t, refused.GetResponse().GetPayload())
	require.Nil(t, refused.GetEndorsement())
	t.Logf("B4-N03 endpoint=%s authorized config block query succeeded and the same query from the SecondOrg signer was refused by the channel ACL", node.address)
}

func (n *managedOrgPeer) waitForConfig(t *testing.T, channel string, sequence uint64) {
	t.Helper()
	// Publication of the replayed configuration can retire accepted transports.
	// Wait for the managed peer to serve the last authenticated configuration.
	signed := n.configProposal(t, channel)
	require.Eventually(t, func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		response, err := pb.NewEndorserClient(n.conn).ProcessProposal(ctx, signed)
		if err != nil || response.GetResponse().GetStatus() != 200 {
			return false
		}
		config := &cb.Config{}
		return proto.Unmarshal(response.GetResponse().GetPayload(), config) == nil && config.GetSequence() == sequence
	}, 35*time.Second, 200*time.Millisecond, "%s did not publish the authenticated configuration received from the orderers", n.mspID)
}

func exerciseManagedLifecycleTransaction(t *testing.T, nodes []*managedOrgPeer, fixture testfixture.Fixture, submit func(*cb.Envelope), name, packageID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	makeProposal := func(signer msp.SigningIdentity, method string, args proto.Message) (*pb.Proposal, *pb.SignedProposal, string) {
		t.Helper()
		creator, err := signer.Serialize()
		require.NoError(t, err)
		proposal, txID, err := protoutil.CreateChaincodeProposal(cb.HeaderType_ENDORSER_TRANSACTION, testfixture.ChannelID,
			&pb.ChaincodeInvocationSpec{ChaincodeSpec: &pb.ChaincodeSpec{
				ChaincodeId: &pb.ChaincodeID{Name: "_lifecycle"},
				Input:       &pb.ChaincodeInput{Args: [][]byte{[]byte(method), protoutil.MarshalOrPanic(args)}},
			}}, creator)
		require.NoError(t, err)
		signed, err := protoutil.GetSignedProposal(proposal, signer)
		require.NoError(t, err)
		return proposal, signed, txID
	}
	endorse := func(node *managedOrgPeer, req *pb.SignedProposal) *pb.ProposalResponse {
		t.Helper()
		var transport grpcpeer.Peer
		response, err := pb.NewEndorserClient(node.conn).ProcessProposal(ctx, req, grpc.Peer(&transport))
		require.NoError(t, err, "%s", node.mspID)
		require.Equal(t, int32(200), response.GetResponse().GetStatus(), "%s: %s", node.mspID, response.GetResponse().GetMessage())
		require.NotNil(t, response.GetEndorsement())
		identity := &mb.SerializedIdentity{}
		require.NoError(t, proto.Unmarshal(response.GetEndorsement().GetEndorser(), identity))
		require.Equal(t, node.mspID, identity.GetMspid())
		info, ok := transport.AuthInfo.(credentials.TLSInfo)
		require.True(t, ok)
		require.Equal(t, uint16(tls.VersionTLS13), info.State.Version)
		require.Equal(t, tls.X25519MLKEM768, info.State.CurveID)
		require.False(t, info.State.DidResume)
		require.NotEmpty(t, info.State.VerifiedChains)
		require.NoError(t, pqtransport.CheckIdentity(info.State.VerifiedChains[0][0]))
		t.Logf("endorsement from %s endpoint=%s TLS 1.3 X25519MLKEM768 verified ML-DSA-65", identity.GetMspid(), node.address)
		return response
	}
	source := &lb.ChaincodeSource{Type: &lb.ChaincodeSource_Unavailable_{Unavailable: &lb.ChaincodeSource_Unavailable{}}}
	if packageID != "" {
		source.Type = &lb.ChaincodeSource_LocalPackage{LocalPackage: &lb.ChaincodeSource_Local{PackageId: packageID}}
	}
	for _, node := range nodes {
		proposal, signed, txID := makeProposal(node.admin, "ApproveChaincodeDefinitionForMyOrg", &lb.ApproveChaincodeDefinitionForMyOrgArgs{
			Name: name, Sequence: 1, Version: "1",
			Source: source,
		})
		response := endorse(node, signed)
		tx, err := protoutil.CreateSignedTx(proposal, node.admin, response)
		require.NoError(t, err)
		submit(tx)
		for _, receiver := range nodes {
			verifyManagedTransactionCommitted(t, ctx, receiver, fixture, testfixture.ChannelID, txID)
		}
	}
	_, signed, txID := makeProposal(fixture.Fabric, "CommitChaincodeDefinition", &lb.CommitChaincodeDefinitionArgs{
		Name: name, Sequence: 1, Version: "1",
	})
	for _, node := range nodes {
		endorse(node, signed)
	}
	gateway := gp.NewGatewayClient(nodes[0].conn)
	var endorseTransport grpcpeer.Peer
	response, err := gateway.Endorse(ctx, &gp.EndorseRequest{
		TransactionId: txID, ChannelId: testfixture.ChannelID,
		ProposedTransaction: signed, EndorsingOrganizations: []string{nodes[0].mspID, nodes[1].mspID},
	}, grpc.Peer(&endorseTransport))
	require.NoError(t, err, "Gateway could not route the lifecycle commit to both organizations")
	verifyManagedRPCTransport(t, "Gateway/Endorse "+txID, &endorseTransport, nil)
	tx := response.GetPreparedTransaction()
	require.NotNil(t, tx)
	tx.Signature, err = fixture.Fabric.Sign(tx.GetPayload())
	require.NoError(t, err)
	var submitTransport grpcpeer.Peer
	_, err = gateway.Submit(ctx, &gp.SubmitRequest{
		TransactionId: txID, ChannelId: testfixture.ChannelID, PreparedTransaction: tx,
	}, grpc.Peer(&submitTransport))
	require.NoError(t, err)
	verifyManagedRPCTransport(t, "Gateway/Submit "+txID, &submitTransport, nil)
	for _, node := range nodes {
		verifyManagedTransactionCommitted(t, ctx, node, fixture, testfixture.ChannelID, txID)
	}
}

func verifyManagedTransactionCommitted(t *testing.T, ctx context.Context, node *managedOrgPeer, fixture testfixture.Fixture, channel, txID string) uint64 {
	t.Helper()
	eventCtx, stop := context.WithTimeout(ctx, 25*time.Second)
	defer stop()
	seek, err := protoutil.CreateSignedEnvelopeWithTLSBinding(cb.HeaderType_DELIVER_SEEK_INFO, channel, fixture.Fabric,
		&ab.SeekInfo{
			Start:    &ab.SeekPosition{Type: &ab.SeekPosition_Oldest{Oldest: &ab.SeekOldest{}}},
			Stop:     &ab.SeekPosition{Type: &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: ^uint64(0)}}},
			Behavior: ab.SeekInfo_BLOCK_UNTIL_READY,
		}, 0, 0, node.clientHash[:])
	require.NoError(t, err)
	stream, err := pb.NewDeliverClient(node.conn).DeliverFiltered(eventCtx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(seek))
	for {
		response, err := stream.Recv()
		require.NoError(t, err, "%s never reported %s", node.mspID, txID)
		block := response.GetFilteredBlock()
		require.NotNil(t, block, "%s status %s", node.mspID, response.GetStatus())
		for _, tx := range block.GetFilteredTransactions() {
			if tx.GetTxid() == txID {
				require.Equal(t, pb.TxValidationCode_VALID, tx.GetTxValidationCode(), "%s: %s", node.mspID, txID)
				t.Logf("managed %s peer committed VALID transaction %s in block %d", node.mspID, txID, block.GetNumber())
				return block.GetNumber()
			}
		}
	}
}

func verifyManagedMixedPeer(t *testing.T, node *managedOrgPeer, baseline *cb.Block) {
	t.Helper()
	node.join(baseline)
	node.waitForConfig(t, mixedBaselineChannel, 0)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var remote grpcpeer.Peer
	result, err := pb.NewEndorserClient(node.conn).ProcessProposal(ctx, node.configProposal(t, mixedBaselineChannel), grpc.Peer(&remote))
	require.NoError(t, err)
	require.EqualValues(t, 200, result.GetResponse().GetStatus())
	verifyManagedRPCTransport(t, node.mspID+" authorized baseline-channel config query", &remote, nil)

	// Query the baseline channel using a classical-only client. A baseline
	// channel on this listener must still require the protected TLS floor.
	weakTLS := node.clientTLS.Clone()
	weakTLS.CurvePreferences = []tls.CurveID{tls.X25519}
	conn, err := grpc.NewClient(node.address, grpc.WithTransportCredentials(credentials.NewTLS(weakTLS)))
	require.NoError(t, err)
	defer conn.Close()
	_, err = pb.NewEndorserClient(conn).ProcessProposal(ctx, node.configProposal(t, mixedBaselineChannel))
	require.ErrorContains(t, err, "handshake")
	require.NotErrorIs(t, err, context.DeadlineExceeded)
	t.Logf("%s served the baseline channel on its strict shared listener", node.mspID)
}

func waitManagedBilateralGossip(t *testing.T, peers []*managedOrgPeer, height uint64) {
	t.Helper()
	for i, node := range peers {
		remote := peers[1-i]
		creator, err := node.admin.Serialize()
		require.NoError(t, err)
		payload := protoutil.MarshalOrPanic(&dp.Request{
			Authentication: &dp.AuthInfo{ClientIdentity: creator, ClientTlsCertHash: node.clientHash[:]},
			Queries: []*dp.Query{{
				Channel: testfixture.ChannelID,
				Query:   &dp.Query_PeerQuery{PeerQuery: &dp.PeerMembershipQuery{}},
			}},
		})
		signature, err := node.admin.Sign(payload)
		require.NoError(t, err)
		client := dp.NewDiscoveryClient(node.conn)
		var transport grpcpeer.Peer
		require.Eventually(t, func() bool {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			reply, err := client.Discover(ctx, &dp.SignedRequest{Payload: payload, Signature: signature}, grpc.Peer(&transport))
			if err != nil || len(reply.GetResults()) != 1 {
				return false
			}
			members := reply.GetResults()[0].GetMembers().GetPeersByOrg()[remote.mspID].GetPeers()
			for _, member := range members {
				identity := &mb.SerializedIdentity{}
				state := &gossippb.GossipMessage{}
				if proto.Unmarshal(member.GetIdentity(), identity) == nil && identity.GetMspid() == remote.mspID &&
					proto.Unmarshal(member.GetStateInfo().GetPayload(), state) == nil &&
					state.GetStateInfo().GetProperties().GetLedgerHeight() >= height &&
					len(member.GetMembershipInfo().GetPayload()) != 0 {
					return true
				}
			}
			return false
		}, 30*time.Second, 200*time.Millisecond, "%s did not discover protected gossip membership for %s", node.mspID, remote.mspID)
		info, ok := transport.AuthInfo.(credentials.TLSInfo)
		require.True(t, ok)
		verifyManagedTLSState(t, fmt.Sprintf("%s signed Discovery for %s at height >= %d", node.mspID, remote.mspID, height), &info.State, nil)
		require.Equal(t, node.serverHash, sha256.Sum256(info.State.VerifiedChains[0][0].Raw))
	}
}

type gossipTLSLink struct {
	local, remote, leaf string
	generation          uint64
}

type gossipCacheEvents struct {
	cached, closed, admitted, stale map[gossipTLSLink]bool
	fenced                          bool
}

func readManagedGossipCache(node, remote *managedOrgPeer, offset int) (gossipCacheEvents, int, error) {
	events := gossipCacheEvents{
		cached: make(map[gossipTLSLink]bool), closed: make(map[gossipTLSLink]bool),
		admitted: make(map[gossipTLSLink]bool), stale: make(map[gossipTLSLink]bool),
	}
	log, err := os.ReadFile(node.logPath)
	if err != nil {
		return events, offset, err
	}
	window := string(log[offset:])
	if end := strings.LastIndexByte(window, '\n'); end >= 0 {
		window = window[:end+1]
	} else {
		window = ""
	}
	for line := range strings.SplitSeq(window, "\n") {
		if strings.Contains(line, "Gossip transport fence applied cached=") {
			events.fenced = true
			continue
		}
		_, evidence, ok := strings.Cut(line, "Gossip transport event=")
		if !ok {
			continue
		}
		fields := strings.Fields(evidence)
		if len(fields) != 9 || !strings.HasSuffix(evidence, "verified=ML-DSA-65 version=0x304 group=X25519MLKEM768 resumed=false") {
			continue
		}
		generation, err := strconv.ParseUint(strings.TrimPrefix(fields[4], "generation="), 10, 64)
		if err != nil {
			continue
		}
		link := gossipTLSLink{
			local: strings.TrimPrefix(fields[1], "local="), remote: strings.TrimPrefix(fields[2], "remote="), leaf: strings.TrimPrefix(fields[3], "leaf="),
			generation: generation,
		}
		if (link.local != node.address || link.leaf != hex.EncodeToString(remote.clientHash[:])) &&
			(link.remote != remote.gossipAddress || link.leaf != hex.EncodeToString(remote.serverHash[:])) {
			continue
		}
		switch fields[0] {
		case "cached":
			events.cached[link] = true
			events.admitted[link] = true
		case "stale-dial":
			events.stale[link] = true
		case "closed":
			events.closed[link] = true
			delete(events.cached, link)
		}
	}
	return events, offset + len(window), nil
}

type gossipCacheSnapshot struct {
	active map[gossipTLSLink]bool
	offset int
}

func captureManagedGossipCache(t *testing.T, peers []*managedOrgPeer) []gossipCacheSnapshot {
	t.Helper()
	before := make([]gossipCacheSnapshot, len(peers))
	require.Eventually(t, func() bool {
		for i, node := range peers {
			events, offset, err := readManagedGossipCache(node, peers[1-i], 0)
			if err != nil || len(events.cached) == 0 {
				return false
			}
			before[i] = gossipCacheSnapshot{active: events.cached, offset: offset}
		}
		return true
	}, 10*time.Second, 100*time.Millisecond, "both peers must cache authenticated cross-organization gossip before rotation")
	return before
}

func verifyManagedGossipCacheRetirement(t *testing.T, peers []*managedOrgPeer, before []gossipCacheSnapshot) {
	t.Helper()
	after := make([]gossipCacheEvents, len(peers))
	require.Eventually(t, func() bool {
		for i, node := range peers {
			events, _, err := readManagedGossipCache(node, peers[1-i], before[i].offset)
			if err != nil || !events.fenced || len(events.cached) == 0 {
				return false
			}
			for old := range before[i].active {
				if !events.closed[old] || events.cached[old] {
					return false
				}
				for current := range events.cached {
					if current.generation <= old.generation {
						return false
					}
				}
			}
			after[i] = events
		}
		return true
	}, 20*time.Second, 100*time.Millisecond, "expected both peers to fence gossip, close the old cached links, and cache fresh authenticated links")
	for i, node := range peers {
		t.Logf("%s cached gossip retired old=%+v fresh=%+v with TLS 1.3 X25519MLKEM768 verified ML-DSA-65 resumed=false",
			node.mspID, before[i].active, after[i].cached)
	}
}

func verifyGossipClientTrust(t *testing.T, peers []*managedOrgPeer, previous, replacement *tls.Config) {
	t.Helper()
	ping := func(node *managedOrgPeer, config *tls.Config) error {
		probeTLS := config.Clone()
		// Force presentation of the test leaf even after its issuing CA is
		// removed from the server's acceptable certificate authorities.
		probeTLS.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &probeTLS.Certificates[0], nil
		}
		conn, err := grpc.NewClient(node.address, grpc.WithTransportCredentials(credentials.NewTLS(probeTLS)))
		require.NoError(t, err)
		defer conn.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		_, err = gossippb.NewGossipClient(conn).Ping(ctx, &gossippb.Empty{})
		return err
	}
	for _, node := range peers {
		if replacement == nil {
			require.NoError(t, ping(node, previous), "%s must accept the old CA before revocation", node.mspID)
			continue
		}
		var rejected error
		require.Eventually(t, func() bool {
			rejected = ping(node, previous)
			// A retiring transport can reset the connection before the
			// client receives a TLS alert. Require the certificate error
			// and end the check immediately if the old CA is accepted.
			return rejected == nil || status.Code(rejected) == codes.Unavailable &&
				strings.Contains(rejected.Error(), "certificate")
		}, 10*time.Second, 200*time.Millisecond, "%s did not report certificate rejection: %v", node.mspID, rejected)
		require.ErrorContainsf(t, rejected, "certificate", "%s accepted the revoked CA", node.mspID)
		require.Eventually(t, func() bool { return ping(node, replacement) == nil },
			10*time.Second, 200*time.Millisecond, "%s must accept the replacement CA", node.mspID)
		t.Logf("%s rejected the old gossip client CA and accepted its replacement", node.mspID)
	}
}

func gatewayRemoteTransports(t *testing.T, node *managedOrgPeer, endpoint string) map[string]bool {
	t.Helper()
	log, err := os.ReadFile(node.logPath)
	require.NoError(t, err)
	transports := map[string]bool{}
	for line := range strings.SplitSeq(string(log), "\n") {
		_, evidence, ok := strings.Cut(line, "Gateway endorsement RPC tls endpoint="+endpoint+" ")
		if !ok || !strings.Contains(evidence, "verified=ML-DSA-65 version=0x304 group=X25519MLKEM768 resumed=false") {
			continue
		}
		for field := range strings.FieldsSeq(evidence) {
			if addr, ok := strings.CutPrefix(field, "local="); ok {
				transports[addr] = true
			}
		}
	}
	return transports
}
