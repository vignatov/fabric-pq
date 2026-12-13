//go:build linux

// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	mb "github.com/hyperledger/fabric-protos-go-apiv2/msp"
	pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	lb "github.com/hyperledger/fabric-protos-go-apiv2/peer/lifecycle"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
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

func TestPQ40B3ManagedCCAASAndAdmin(t *testing.T) {
	requireCCAASProcessInputs(t)
	testPQ40B2ManagedThreeOrderers(t, os.Getenv("PQ40E_MANAGED_PEER"), false, false, managedPeerCCAAS, "")
}

func TestPQ40B4ManagedCCAASPublication(t *testing.T) {
	requireCCAASProcessInputs(t)
	testPQ40B2ManagedThreeOrderers(t, os.Getenv("PQ40E_MANAGED_PEER"), false, false, managedPeerCCAASPublication, "")
}

func requireCCAASProcessInputs(t *testing.T) {
	t.Helper()
	for _, name := range []string{"PQ40E_MANAGED_PEER", "PQ40E_MANAGED_ORDERER", "PQ40B3_OSNADMIN", "PQ40B3_CHAINCODE", "PQ40B3_BUILDER"} {
		if os.Getenv(name) == "" && os.Getenv("PQ40B3_REQUIRED") == "" {
			t.Skipf("set %s for the B.3 process acceptance", name)
		}
		require.NotEmpty(t, os.Getenv(name), "required process test input %s", name)
	}
}

func b3Package(t *testing.T, connection []byte) []byte {
	t.Helper()
	archive := func(parts ...[]byte) []byte {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for i := 0; i < len(parts); i += 2 {
			require.NoError(t, tw.WriteHeader(&tar.Header{Name: string(parts[i]), Mode: 0o600, Size: int64(len(parts[i+1]))}))
			_, err := tw.Write(parts[i+1])
			require.NoError(t, err)
		}
		require.NoError(t, tw.Close())
		require.NoError(t, gz.Close())
		return buf.Bytes()
	}
	return archive([]byte("metadata.json"), []byte(`{"type":"ccaas","label":"b3-assets","path":""}`),
		[]byte("code.tar.gz"), archive([]byte("connection.json"), connection))
}

type b3CCAAS struct {
	address, serverDir, peerDir string
	invocationDir               string
}

type b3CCAASSnapshot struct {
	server, client *tlsgen.CertKeyPair
	ca             tlsgen.CA
}

func (c *b3CCAAS) stage(t *testing.T, name, packageID string, additionalPackages ...string) b3CCAASSnapshot {
	t.Helper()
	ca, err := tlsgen.NewMLDSA65CA()
	require.NoError(t, err)
	server, err := ca.NewServerCertKeyPair("127.0.0.1")
	require.NoError(t, err)
	client, err := ca.NewClientCertKeyPair()
	require.NoError(t, err)
	b3StageServer(t, c.serverDir, name, server, ca, client)
	dir := filepath.Join(c.peerDir, name)
	require.NoError(t, os.Mkdir(dir, 0o700))
	b3Write(t, dir, "client-cert.pem", client.Cert)
	b3Write(t, dir, "client-key.pem", client.Key)
	b3Write(t, dir, "server-roots.pem", ca.CertBytes())
	connection := map[string]string{
		"address": c.address, "server_name": "127.0.0.1",
		"server_roots": "server-roots.pem", "server_leaf": b3Leaf(t, server),
		"certificate": "client-cert.pem", "private_key": "client-key.pem",
	}
	connections := map[string]map[string]string{packageID: connection}
	for _, id := range additionalPackages {
		connections[id] = connection
	}
	descriptor, err := json.Marshal(map[string]any{"connections": connections})
	require.NoError(t, err)
	b3Write(t, dir, "peer.json", descriptor)
	return b3CCAASSnapshot{server, client, ca}
}

func (c *b3CCAAS) start(t *testing.T, packageID string) (string, func()) {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "ccaas.log")
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), os.Getenv("PQ40B3_CHAINCODE"))
	cmd.Stdout, cmd.Stderr = file, file
	cmd.Env = append(os.Environ(), pqtls.ProfileEnv+"="+pqtls.ProfileV1,
		"FABRIC_PQ_SERVICE_CREDENTIALS="+c.serverDir,
		"CHAINCODE_ID="+packageID, "CHAINCODE_SERVER_ADDRESS="+c.address,
		"PQ40B4_TEST_INVOCATION_DIR="+c.invocationDir)
	require.NoError(t, cmd.Start())
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	stop := func() {
		_ = cmd.Process.Kill()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("CCAAS process did not exit")
		}
	}
	t.Cleanup(func() {
		stop()
		_ = file.Close()
		if t.Failed() {
			data, _ := os.ReadFile(file.Name())
			t.Logf("CCAAS %s logs:\n%s", c.address, data)
		}
	})
	require.Eventually(t, func() bool {
		conn, err := net.DialTimeout("tcp", c.address, 150*time.Millisecond)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}, 10*time.Second, 50*time.Millisecond, "independent CCAAS server never listened")
	// The TCP poll is liveness. The peer's startup readiness probe authenticates the server.
	return file.Name(), stop
}

func b3WaitLog(t *testing.T, path string, expected ...string) string {
	t.Helper()
	var evidence string
	require.Eventually(t, func() bool {
		data, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			if !slices.ContainsFunc(expected, func(fragment string) bool { return !strings.Contains(line, fragment) }) {
				evidence = line
				return true
			}
		}
		return false
	}, 20*time.Second, 100*time.Millisecond, "missing runtime evidence: %v", expected)
	t.Log(evidence)
	return evidence
}

func exerciseB3CCAAS(t *testing.T, peerBinary string, fixture testfixture.Fixture, peers []*managedOrgPeer,
	genesis *cb.Block, ca tlsgen.CA, transitions [][2]*cb.Config, submit func(*cb.Envelope), port func() string,
	checkPublication func(uint64) *cb.Config, confirmTransaction func(uint64, string, *cb.Envelope),
) func(string) uint64 {
	t.Helper()
	packageBytes := b3Package(t, []byte(`{"tls_required":true,"client_auth_required":false,"dial_timeout":"3s"}`))
	pq45 := os.Getenv("PQ45_VM_ROOT") != ""
	if pq45 {
		var err error
		packageBytes, err = os.ReadFile(os.Getenv("PQ45_CCAAS_PACKAGE"))
		require.NoError(t, err)
	}
	packageID := fmt.Sprintf("b3-assets:%x", sha256.Sum256(packageBytes))
	t.Run("public-package", func(t *testing.T) {
		pq44CheckPublicPackage(t, packageBytes, packageID)
	})
	type bindingCase struct {
		name, id, reason string
		data             []byte
	}
	var bindingCases []bindingCase
	var additionalPackages []string
	if confirmTransaction != nil {
		unprovisioned := b3Package(t, []byte(`{"tls_required":true,"dial_timeout":"4s"}`))
		conflicting := b3Package(t, fmt.Appendf(nil, `{"tls_required":true,"dial_timeout":"3s","address":%q}`, "127.0.0.1:"+port()))
		bindingCases = []bindingCase{
			{
				name:   "b4-unprovisioned",
				id:     fmt.Sprintf("b3-assets:%x", sha256.Sum256(unprovisioned)),
				reason: "managed CCAAS has no provisioned connection for this package",
				data:   unprovisioned,
			},
			{
				name:   "b4-address-conflict",
				id:     fmt.Sprintf("b3-assets:%x", sha256.Sum256(conflicting)),
				reason: "CCAAS metadata conflicts with the provisioned endpoint",
				data:   conflicting,
			},
		}
		additionalPackages = []string{bindingCases[1].id}
	}
	var services []*b3CCAAS
	var identities []b3CCAASSnapshot
	var logs []string
	var stops []func()
	var operationsClients []*tls.Config
	for index, peer := range peers {
		service := &b3CCAAS{address: "127.0.0.1:" + port(), serverDir: b3PrivateDir(t), peerDir: b3PrivateDir(t)}
		if index == 0 && checkPublication != nil {
			service.invocationDir = t.TempDir()
		}
		identity := service.stage(t, "snapshot-original", packageID, additionalPackages...)
		b3Select(t, service.peerDir, "active", "snapshot-original")
		b3Select(t, service.serverDir, "active", "snapshot-original")
		log, stop := service.start(t, packageID)
		services, identities, logs, stops = append(services, service), append(identities, identity), append(logs, log), append(stops, stop)
		peer.serviceCredentials = service.peerDir
		peer.extraEnv = []string{
			"CORE_VM_ENDPOINT=",
			fmt.Sprintf("CORE_CHAINCODE_EXTERNALBUILDERS=[{\"name\":\"b3-ccaas\",\"path\":%q}]", os.Getenv("PQ40B3_BUILDER")),
			"FABRIC_LOGGING_SPEC=extcc=debug:comm.tls=debug:chaincode=debug:info",
		}
		var operationsCA tlsgen.CA
		var operationsIdentity tls.Certificate
		if confirmTransaction == nil {
			var operationsRoot string
			operationsCA, operationsIdentity, operationsRoot = pq44OperationsIdentity(t)
			peer.extraEnv = append(peer.extraEnv, "CORE_OPERATIONS_TLS_CLIENTROOTCAS_FILES="+operationsRoot)
		}
		peer.start(t, peerBinary, fixture, genesis, ca, transitions)
		b3WaitLog(t, peer.logPath, "Authenticated managed CCAAS startup policy checkpoint=")
		operationsClient := peer.clientTLS
		if operationsCA != nil {
			operationsClient = pq44OperationsClient(peer.clientTLS, operationsIdentity)
		}
		operationsClients = append(operationsClients, operationsClient)
		if confirmTransaction == nil {
			t.Run("operations-peer-"+peer.mspID, func(t *testing.T) {
				pq44VerifyOperations(t, peer.operations, peer.logPath,
					operationsClient, operationsCA, &peer.clientTLS.Certificates[0], peer.serverHash)
			})
			t.Run("native-registration-"+peer.mspID, func(t *testing.T) {
				verifyB3NativeRegistrationRejectsCCAAS(t, peer.chaincode, identity.client)
			})
		}
	}
	t.Logf("B3-P01 B3-P02 authenticated peers and independent CCAAS services ready package=%s", packageID)
	proposal := func(signer msp.SigningIdentity, channel, name string, args ...[]byte) (*pb.Proposal, *pb.SignedProposal, string) {
		t.Helper()
		creator, err := signer.Serialize()
		require.NoError(t, err)
		p, id, err := protoutil.CreateChaincodeProposal(cb.HeaderType_ENDORSER_TRANSACTION, channel,
			&pb.ChaincodeInvocationSpec{ChaincodeSpec: &pb.ChaincodeSpec{
				ChaincodeId: &pb.ChaincodeID{Name: name}, Input: &pb.ChaincodeInput{Args: args},
			}}, creator)
		require.NoError(t, err)
		signed, err := protoutil.GetSignedProposal(p, signer)
		require.NoError(t, err)
		return p, signed, id
	}
	send := func(peer *managedOrgPeer, req *pb.SignedProposal) (*pb.ProposalResponse, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		var transport grpcpeer.Peer
		response, err := pb.NewEndorserClient(peer.conn).ProcessProposal(ctx, req, grpc.Peer(&transport))
		if err == nil && confirmTransaction != nil {
			info, ok := transport.AuthInfo.(credentials.TLSInfo)
			require.True(t, ok, "%s proposal transport missing TLS", peer.mspID)
			require.NoError(t, pqtls.CheckConnection(info.State))
			require.NotEmpty(t, info.State.VerifiedChains)
			leaf := info.State.VerifiedChains[0][0]
			require.NoError(t, pqtls.CheckIdentity(leaf))
			require.Equal(t, peer.serverHash, sha256.Sum256(leaf.Raw))
			t.Logf("B4-P01 peer=%s address=%s server_leaf=%x client_leaf=%x version=%#x group=%v resumed=%t",
				peer.mspID, peer.address, peer.serverHash, peer.clientHash, info.State.Version, info.State.CurveID, info.State.DidResume)
		}
		return response, err
	}
	install := func(peer *managedOrgPeer, data []byte) (*pb.ProposalResponse, error) {
		_, req, _ := proposal(peer.admin, "", "_lifecycle", []byte("InstallChaincode"),
			protoutil.MarshalOrPanic(&lb.InstallChaincodeArgs{ChaincodeInstallPackage: data}))
		return send(peer, req)
	}
	for _, tc := range []struct{ name, connection, reason string }{
		{"B3-N01", `{"tls_required":false}`, "requires tls_required=true"},
		{"B3-N08", `{"tls_required":true,"domain":"*.bad"}`, "invalid managed CCAAS metadata hostname"},
		{"B3-N14", `{"tls_required":true,"client_key":"-----BEGIN PRIVATE KEY-----"}`, "must omit private keys"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := install(peers[0], b3Package(t, []byte(tc.connection)))
			require.NoError(t, err)
			require.NotEqual(t, int32(200), res.GetResponse().GetStatus())
			require.Contains(t, res.GetResponse().GetMessage(), tc.reason)
		})
	}
	for _, peer := range peers {
		res, err := install(peer, packageBytes)
		require.NoError(t, err)
		require.Equal(t, int32(200), res.GetResponse().GetStatus(), "%s", res.GetResponse().GetMessage())
		result := &lb.InstallChaincodeResult{}
		require.NoError(t, proto.Unmarshal(res.GetResponse().GetPayload(), result))
		require.Equal(t, packageID, result.GetPackageId())
	}
	if pq45 {
		pq45Record(t, "package-install", map[string]string{peers[0].mspID: packageID, peers[1].mspID: packageID})
		for _, peer := range peers {
			block := pq45PeerBlock(t, peer, fixture, 0)
			require.Equal(t, protoutil.BlockHeaderHash(genesis.GetHeader()), protoutil.BlockHeaderHash(block.GetHeader()))
		}
	}
	const name = "b3-assets"
	waitManagedBilateralGossip(t, peers, 3)
	exerciseManagedLifecycleTransaction(t, peers, fixture, submit, name, packageID)
	sockets := make([]string, len(peers))
	invoke := func(key string) uint64 {
		p, req, txID := proposal(fixture.Fabric, testfixture.ChannelID, name, []byte("InitAsset"), []byte(key), []byte("strict-ccaas"))
		var endorsements []*pb.ProposalResponse
		for i, peer := range peers {
			res, err := send(peer, req)
			require.NoError(t, err)
			require.Equal(t, int32(200), res.GetResponse().GetStatus(), "%s: %s", peer.mspID, res.GetResponse().GetMessage())
			require.NotNil(t, res.GetEndorsement())
			endorser := &mb.SerializedIdentity{}
			require.NoError(t, proto.Unmarshal(res.GetEndorsement().GetEndorser(), endorser))
			require.Equal(t, peer.mspID, endorser.GetMspid())
			sockets[i] = pq44CCAASInvocation(t, peer, services[i], logs[i], identities[i], packageID, txID)
			endorsements = append(endorsements, res)
		}
		tx, err := protoutil.CreateSignedTx(p, fixture.Fabric, endorsements...)
		require.NoError(t, err)
		submit(tx)
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		var block uint64
		for i, peer := range peers {
			committed := verifyManagedTransactionCommitted(t, ctx, peer, fixture, testfixture.ChannelID, txID)
			if i > 0 {
				require.Equal(t, block, committed, "peers committed %s in different blocks", txID)
			}
			block = committed
		}
		if confirmTransaction != nil {
			confirmTransaction(block, txID, tx)
		}
		if pq45 {
			hashes := make(map[string]string)
			for _, peer := range peers {
				delivered := pq45PeerBlock(t, peer, fixture, block)
				pq45RequireServingBlock(t, delivered, tx)
				hashes[peer.mspID] = hex.EncodeToString(protoutil.BlockHeaderHash(delivered.GetHeader()))
			}
			require.Equal(t, hashes[peers[0].mspID], hashes[peers[1].mspID])
			pq45Record(t, key, map[string]any{"txid": txID, "block": block, "peer_hashes": hashes})
		}
		t.Logf("B3-P03 B3-P04 B3-P05 strict CCAAS transaction tx=%s block=%d", txID, block)
		return block
	}
	invoke("b3-initial-ccaas")
	for i, service := range services {
		b3WaitLog(t, logs[i], fmt.Sprintf("client_leaf=%s version=0x304 group=X25519MLKEM768 resumed=false", b3Leaf(t, identities[i].client)))
		b3WaitLog(t, peers[i].logPath, fmt.Sprintf("Verified managed CCAAS connection package=%s address=%s server_leaf=%s client_leaf=%s", packageID, service.address, b3Leaf(t, identities[i].server), b3Leaf(t, identities[i].client)))
		b3WaitLog(t, peers[i].logPath, "Verified client-side TLS peer remote="+service.address,
			"leaf="+b3Leaf(t, identities[i].server), "version=0x304 group=X25519MLKEM768 resumed=false")
		if confirmTransaction != nil {
			t.Logf("B4-P01 CCAAS peer=%s package=%s address=%s server_leaf=%s client_leaf=%s version=0x304 group=X25519MLKEM768 resumed=false",
				peers[i].mspID, packageID, service.address, b3Leaf(t, identities[i].server), b3Leaf(t, identities[i].client))
		}
	}
	if pq45 {
		pq45ReloadPeers(t, peers, ca, fixture)
		invoke("pq45-peer-reload")
	}
	first := services[0]
	next := first.stage(t, "snapshot-next", packageID, additionalPackages...)
	b3Select(t, first.peerDir, "staged", "snapshot-next")
	require.NoError(t, peers[0].process.Signal(syscall.SIGHUP))
	b3WaitLog(t, peers[0].logPath, "Fenced managed CCAAS transports for staged snapshot snapshot-next")
	b3WaitLog(t, logs[0], "CCAAS Disconnect package="+packageID+" local="+first.address+" remote="+sockets[0])
	stops[0]()
	b3Select(t, first.serverDir, "active", "snapshot-next")
	nextLog, stopNext := first.start(t, packageID)
	b3Select(t, first.peerDir, "active", "snapshot-next")
	b3Select(t, first.peerDir, "ready", "snapshot-next")
	b3WaitLog(t, peers[0].logPath, "Published managed CCAAS snapshot snapshot-next")
	require.NoError(t, os.Remove(filepath.Join(first.peerDir, "staged")))
	require.NoError(t, os.Remove(filepath.Join(first.peerDir, "ready")))
	logs[0], identities[0] = nextLog, next
	rotatedBlock := invoke("b3-rotated-ccaas")
	b3WaitLog(t, nextLog, fmt.Sprintf("client_leaf=%s version=0x304 group=X25519MLKEM768 resumed=false", b3Leaf(t, next.client)))
	t.Logf("B3-P08 B3-R02 retired old CCAAS connection and endorsed with replacement leaf=%s", b3Leaf(t, next.server))

	// Select an authorized replacement while the independent service keeps
	// its previous leaf. The fresh handshake must reject that live endpoint.
	third := first.stage(t, "snapshot-third", packageID, additionalPackages...)
	var checkDeliverRetired func()
	var checkInvocationRetired func()
	if checkPublication != nil {
		checkDeliverRetired = holdManagedPeerDeliver(t, peers[0], fixture, testfixture.ChannelID)
		_, request, txID := proposal(fixture.Fabric, testfixture.ChannelID, name,
			[]byte("InitAsset"), []byte("b4-retired-invocation"), []byte("uncommitted"))
		checkInvocationRetired = holdB4Invocation(t, peers[0], first.invocationDir, request, txID)
	}
	b3Select(t, first.peerDir, "staged", "snapshot-third")
	require.NoError(t, peers[0].process.Signal(syscall.SIGHUP))
	b3WaitLog(t, peers[0].logPath, "Fenced managed CCAAS transports for staged snapshot snapshot-third")
	b3WaitLog(t, nextLog, "CCAAS Disconnect package="+packageID+" local="+first.address+" remote="+sockets[0])
	if checkInvocationRetired != nil {
		checkInvocationRetired()
	}
	assertAdmissionClosed := func() {
		t.Helper()
		peer := peers[0]
		// The shared strict listener retires accepted sockets before refusing
		// fresh handshakes. A successful TCP dial distinguishes the fence
		// from an unavailable port, while operations proves the peer is live.
		b3VerifyOperations(t, peer.operations, operationsClients[0])
		conn, err := net.DialTimeout("tcp", peer.address, time.Second)
		require.NoError(t, err, "the fenced listener must still be reachable")
		defer conn.Close()
		config := peer.clientTLS.Clone()
		config.ServerName = "127.0.0.1"
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		err = tls.Client(conn, config).HandshakeContext(ctx)
		require.True(t, errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET),
			"expected the reachable listener to close the fenced connection before TLS completed: %v", err)
	}
	var recoveredConfig *cb.Config
	if checkPublication != nil {
		checkDeliverRetired()
		recoveredConfig = checkPublication(rotatedBlock + 1)
		assertAdmissionClosed()
		t.Logf("B4-N02 channel config sequence=%d committed while the peer refused protected work during CCAAS handoff", recoveredConfig.GetSequence())
	}
	b3Select(t, first.peerDir, "active", "snapshot-third")
	b3Select(t, first.peerDir, "ready", "snapshot-third")
	b3WaitLog(t, peers[0].logPath, "Client TLS handshake failed", first.address, "unknown authority")
	b3WaitLog(t, peers[0].logPath, "Managed CCAAS credential handoff failed")
	if recoveredConfig != nil {
		assertAdmissionClosed()
	}
	peers[0].stop()

	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	restart := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPQ40EManagedOrdererRestart$")
	restart.Env = peers[0].launchEnvironment
	requireManagedStartupRejected(t, restart, "GOFIPS140=off", "service credential handoff requires supervised recovery")
	invalid := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPQ40EManagedOrdererRestart$")
	invalid.Env = peers[0].launchEnvironment
	requireManagedStartupRejected(t, invalid, "PQ40E_MANIFEST="+filepath.Join(first.peerDir, "missing"), "read enrollment manifest")

	stopNext()
	b3Select(t, first.serverDir, "active", "snapshot-third")
	thirdLog, _ := first.start(t, packageID)
	require.NoError(t, os.Remove(filepath.Join(first.peerDir, "staged")))
	require.NoError(t, os.Remove(filepath.Join(first.peerDir, "ready")))
	peers[0].launch()
	b3WaitLog(t, peers[0].logPath, "Authenticated managed CCAAS startup policy checkpoint=")
	if recoveredConfig != nil {
		requireMixedServingConfig(t, peers[0], testfixture.ChannelID, recoveredConfig)
	} else {
		peers[0].waitForConfig(t, testfixture.ChannelID, uint64(len(transitions)-1))
	}
	// The ledger must retain the asset endorsed before the interrupted handoff.
	_, query, _ := proposal(fixture.Fabric, testfixture.ChannelID, name, []byte("Get"), []byte("b3-rotated-ccaas"))
	response, err := send(peers[0], query)
	require.NoError(t, err)
	require.Equal(t, int32(200), response.GetResponse().GetStatus(), "%s", response.GetResponse().GetMessage())
	require.Equal(t, "strict-ccaas", string(response.GetResponse().GetPayload()))
	logs[0], identities[0] = thirdLog, third
	invoke("b3-recovered-ccaas")
	b3WaitLog(t, thirdLog, fmt.Sprintf("client_leaf=%s version=0x304 group=X25519MLKEM768 resumed=false", b3Leaf(t, third.client)))
	if checkPublication != nil {
		_, query, _ := proposal(fixture.Fabric, testfixture.ChannelID, name, []byte("Get"), []byte("b4-retired-invocation"))
		missing, err := send(peers[0], query)
		require.NoError(t, err)
		require.Equal(t, int32(500), missing.GetResponse().GetStatus())
		require.Contains(t, missing.GetResponse().GetMessage(), "asset does not exist")
	}
	t.Log("B3-P10 B3-N12 B3-N19 B3-R01 B3-R05 B3-R06 B3-R08 rejected stale CCAAS trust, refused interrupted startup, recovered the previous ledger and committed again")
	for _, tc := range bindingCases {
		for _, member := range peers {
			installed, err := install(member, tc.data)
			require.NoError(t, err)
			require.Equal(t, int32(200), installed.GetResponse().GetStatus(), "%s", installed.GetResponse().GetMessage())
			result := &lb.InstallChaincodeResult{}
			require.NoError(t, proto.Unmarshal(installed.GetResponse().GetPayload(), result))
			require.Equal(t, tc.id, result.GetPackageId())
		}
		exerciseManagedLifecycleTransaction(t, peers, fixture, submit, tc.name, tc.id)
		t.Run(tc.name, func(t *testing.T) {
			_, query, txID := proposal(fixture.Fabric, testfixture.ChannelID, tc.name, []byte("Get"), []byte("b3-recovered-ccaas"))
			refused, err := send(peers[0], query)
			require.NoError(t, err)
			require.Equal(t, int32(500), refused.GetResponse().GetStatus(), "%s", refused.GetResponse().GetMessage())
			require.Contains(t, refused.GetResponse().GetMessage(), tc.reason)
			require.Nil(t, refused.GetEndorsement())
			t.Logf("B4-N06 lifecycle package=%s chaincode=%s invocation=%s peer=%s refused before dialing: %s",
				tc.id, tc.name, txID, peers[0].mspID, tc.reason)
		})
	}
	if checkPublication != nil {
		peers[0].stop()
		pq44VerifyCCAASStartup(t, peers[0], first, packageID, "snapshot-third", third)
		peers[0].launch()
		b3WaitLog(t, peers[0].logPath, "Authenticated managed CCAAS startup policy checkpoint=")
		t.Logf("PQ44 CCAAS startup control endpoint=%s accepted restored snapshot=snapshot-third", first.address)
	}
	return invoke
}

func holdB4Invocation(t *testing.T, peer *managedOrgPeer, dir string, request *pb.SignedProposal, txID string) func() {
	t.Helper()
	type outcome struct {
		response *pb.ProposalResponse
		err      error
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	t.Cleanup(cancel)
	result := make(chan outcome, 1)
	go func() {
		response, err := pb.NewEndorserClient(peer.conn).ProcessProposal(ctx, request)
		result <- outcome{response, err}
	}()
	waitMarker := func(marker string) {
		t.Helper()
		require.Eventually(t, func() bool {
			data, err := os.ReadFile(filepath.Join(dir, marker))
			return err == nil && string(data) == txID
		}, 8*time.Second, 20*time.Millisecond, "CCAAS invocation did not reach %s", marker)
	}
	waitMarker("entered")
	select {
	case <-result:
		t.Fatal("held CCAAS invocation returned before retirement")
	default:
	}
	return func() {
		t.Helper()
		select {
		case got := <-result:
			if got.err != nil {
				require.Equal(t, codes.Unavailable, status.Code(got.err), "expected retirement of the protected RPC: %v", got.err)
				require.Nil(t, got.response)
			} else {
				require.Equal(t, int32(503), got.response.GetResponse().GetStatus())
				require.Equal(t, "protected channel generation closed", got.response.GetResponse().GetMessage())
				require.Nil(t, got.response.GetEndorsement())
			}
		case <-time.After(8 * time.Second):
			t.Fatal("protected invocation stayed active after retirement")
		}
		b3Write(t, dir, "release", []byte(txID))
		waitMarker("returning")
		t.Logf("B4-N05 managed application invocation %s was rejected before the old CCAAS service returned success", txID)
	}
}

func verifyB3NativeRegistrationRejectsCCAAS(t *testing.T, address string, pair *tlsgen.CertKeyPair) {
	t.Helper()
	cert := mustManagedKeyPair(t, pair)
	config := &tls.Config{
		// This negative probe exercises the peer's client trust boundary. The
		// independently generated native registration CA is private to Fabric.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, NextProtos: []string{"h2"},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil },
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", address, config)
	if conn != nil {
		defer conn.Close()
	}
	if err == nil {
		require.Equal(t, tls.X25519MLKEM768, conn.ConnectionState().CurveID)
		require.NoError(t, pqtls.CheckIdentity(conn.ConnectionState().PeerCertificates[0]))
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
		_, err = conn.Read(make([]byte, 1))
	}
	require.ErrorContains(t, err, "remote error: tls:")
	t.Logf("B3-P12 native registration address=%s rejected the provisioned CCAAS client", address)
}
