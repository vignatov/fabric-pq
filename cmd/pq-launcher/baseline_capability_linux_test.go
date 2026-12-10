// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/hyperledger/fabric-lib-go/common/metrics/disabled"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	commongenesis "github.com/hyperledger/fabric/common/genesis"
	"github.com/hyperledger/fabric/common/ledger/blockledger/fileledger"
	"github.com/hyperledger/fabric/core/config/configtest"
	"github.com/hyperledger/fabric/core/ledger"
	"github.com/hyperledger/fabric/core/ledger/ledgermgmt"
	"github.com/hyperledger/fabric/core/ledger/ledgermgmt/ledgermgmttest"
	corepeer "github.com/hyperledger/fabric/core/peer"
	"github.com/hyperledger/fabric/core/scc/cscc"
	"github.com/hyperledger/fabric/core/scc/qscc"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/enrollment"
	"github.com/hyperledger/fabric/orderer/common/channelparticipation"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	grpcpeer "google.golang.org/grpc/peer"
	"google.golang.org/protobuf/proto"
)

const (
	r13BaselineChannel = "r13-baseline"
	r13Rejection       = "PQ transport capability requires authenticated managed channel protection"
)

func TestPQ40B2BaselineListenerRejectsCapabilityChannels(t *testing.T) {
	t.Run("peer", func(t *testing.T) {
		binary := os.Getenv("PQ40E_MANAGED_PEER")
		if binary == "" {
			t.Skip("set PQ40E_MANAGED_PEER to the built peer")
		}
		testBaselinePeerCapabilityAdmission(t, binary, false)
	})
	t.Run("peer-classical-tls", func(t *testing.T) {
		binary := os.Getenv("PQ40E_MANAGED_PEER")
		if binary == "" {
			t.Skip("set PQ40E_MANAGED_PEER to the built peer")
		}
		testBaselinePeerCapabilityAdmission(t, binary, true)
	})
	t.Run("orderer", func(t *testing.T) {
		binary := os.Getenv("PQ40E_MANAGED_ORDERER")
		if binary == "" {
			t.Skip("set PQ40E_MANAGED_ORDERER to the built orderer")
		}
		testBaselineOrdererCapabilityAdmission(t, binary)
	})
}

func baselineProcessEnvironment(t *testing.T) []string {
	t.Helper()
	env, err := (enrollment.Evidence{}).Environment(os.Environ(), false)
	require.NoError(t, err)
	return append(env, "FABRIC_CFG_PATH="+configtest.GetDevConfigDir())
}

func startBaselineCapabilityProcess(t *testing.T, root, binary string, env []string, args ...string) (string, func()) {
	t.Helper()
	log, err := os.CreateTemp(root, "baseline-*.log")
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), binary, args...)
	cmd.Env = env
	cmd.Stdout, cmd.Stderr = log, log
	require.NoError(t, cmd.Start())
	done := make(chan struct{})
	var result error
	go func() {
		result = cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-done
		_ = log.Close()
		if t.Failed() {
			out, _ := os.ReadFile(log.Name())
			t.Logf("baseline process log:\n%s", out)
		}
	})
	return log.Name(), func() {
		t.Helper()
		require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))
		select {
		case <-done:
			require.NoError(t, result)
		case <-time.After(8 * time.Second):
			t.Fatal("baseline process did not stop")
		}
	}
}

func testBaselinePeerCapabilityAdmission(t *testing.T, binary string, classicalTLS bool) {
	t.Helper()
	root := t.TempDir()
	address := "127.0.0.1:" + unusedPort(t)
	snapshots := filepath.Join(root, "snapshots")
	operations := "127.0.0.1:" + unusedPort(t)
	env := append(baselineProcessEnvironment(t),
		"CORE_PEER_MSPCONFIGPATH="+configtest.GetDevMspDir(), "CORE_PEER_LOCALMSPID=SampleOrg",
		"CORE_PEER_FILESYSTEMPATH="+root, "CORE_LEDGER_SNAPSHOTS_ROOTDIR="+snapshots,
		"CORE_PEER_ADDRESS="+address, "CORE_PEER_LISTENADDRESS="+address, "CORE_PEER_ADDRESSAUTODETECT=false",
		"CORE_PEER_CHAINCODELISTENADDRESS=127.0.0.1:"+unusedPort(t),
		"CORE_PEER_TLS_ENABLED=false", "CORE_PEER_TLS_CLIENTAUTHREQUIRED=false",
		"CORE_PEER_GOSSIP_USELEADERELECTION=false", "CORE_PEER_GOSSIP_ORGLEADER=false",
		"CORE_OPERATIONS_LISTENADDRESS="+operations, "CORE_OPERATIONS_TLS_ENABLED=false",
	)
	transport := insecure.NewCredentials()
	var operationsTLS *tls.Config
	if classicalTLS {
		ca, err := tlsgen.NewCA()
		require.NoError(t, err)
		server, err := ca.NewServerCertKeyPair("127.0.0.1")
		require.NoError(t, err)
		certFile, keyFile, rootFile := filepath.Join(root, "tls.crt"), filepath.Join(root, "tls.key"), filepath.Join(root, "ca.crt")
		require.NoError(t, os.WriteFile(certFile, server.Cert, 0o600))
		require.NoError(t, os.WriteFile(keyFile, server.Key, 0o600))
		require.NoError(t, os.WriteFile(rootFile, ca.CertBytes(), 0o600))
		env = append(env, "CORE_PEER_TLS_ENABLED=true",
			"CORE_PEER_TLS_CERT_FILE="+certFile, "CORE_PEER_TLS_KEY_FILE="+keyFile,
			"CORE_PEER_TLS_ROOTCERT_FILE="+rootFile,
			"CORE_OPERATIONS_TLS_ENABLED=true", "CORE_OPERATIONS_TLS_CERT_FILE="+certFile,
			"CORE_OPERATIONS_TLS_KEY_FILE="+keyFile)
		roots := x509.NewCertPool()
		require.True(t, roots.AppendCertsFromPEM(ca.CertBytes()))
		operationsTLS = &tls.Config{
			RootCAs: roots, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.X25519},
		}
		transport = credentials.NewTLS(operationsTLS.Clone())
	}
	fixture := testfixture.New(t)
	capability := testfixture.TransportGenesis(t)
	baseline := commongenesis.NewFactoryImpl(managedBaselineConfig(t, testfixture.Config(t, capability)).GetChannelGroup()).Block(r13BaselineChannel)
	creator, err := fixture.Fabric.Serialize()
	require.NoError(t, err)

	query := func(conn *grpc.ClientConn, namespace, headerChannel string, args ...[]byte) (*pb.Response, error) {
		t.Helper()
		proposal, _, err := protoutil.CreateChaincodeProposal(cb.HeaderType_ENDORSER_TRANSACTION, headerChannel,
			&pb.ChaincodeInvocationSpec{ChaincodeSpec: &pb.ChaincodeSpec{
				ChaincodeId: &pb.ChaincodeID{Name: namespace}, Input: &pb.ChaincodeInput{Args: args},
			}}, creator)
		require.NoError(t, err)
		signed, err := protoutil.GetSignedProposal(proposal, fixture.Fabric)
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		var remote grpcpeer.Peer
		response, err := pb.NewEndorserClient(conn).ProcessProposal(ctx, signed, grpc.Peer(&remote))
		if classicalTLS && err == nil {
			info, ok := remote.AuthInfo.(credentials.TLSInfo)
			require.True(t, ok)
			require.Equal(t, uint16(tls.VersionTLS12), info.State.Version)
			require.NotEmpty(t, info.State.VerifiedChains)
			require.Equal(t, x509.ECDSA, info.State.VerifiedChains[0][0].PublicKeyAlgorithm)
		}
		return response.GetResponse(), err
	}
	connect := func() *grpc.ClientConn {
		t.Helper()
		conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(transport))
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	assertChannels := func(conn *grpc.ClientConn) {
		t.Helper()
		response, err := query(conn, "cscc", "", []byte(cscc.GetChannels))
		require.NoError(t, err)
		require.EqualValues(t, 200, response.GetStatus(), response.GetMessage())
		channels := &pb.ChannelQueryResponse{}
		require.NoError(t, proto.Unmarshal(response.GetPayload(), channels))
		require.Len(t, channels.GetChannels(), 1)
		require.Equal(t, r13BaselineChannel, channels.GetChannels()[0].GetChannelId())
		response, err = query(conn, "qscc", r13BaselineChannel, []byte(qscc.GetChainInfo), []byte(r13BaselineChannel))
		require.NoError(t, err)
		require.EqualValues(t, 200, response.GetStatus(), response.GetMessage())
		info := &cb.BlockchainInfo{}
		require.NoError(t, proto.Unmarshal(response.GetPayload(), info))
		require.EqualValues(t, 1, info.GetHeight())
		response, err = query(conn, "qscc", testfixture.ChannelID, []byte(qscc.GetChainInfo), []byte(testfixture.ChannelID))
		require.NoError(t, err)
		require.GreaterOrEqual(t, response.GetStatus(), int32(400), "capability channel query served on the baseline listener")
		require.Empty(t, response.GetPayload())
	}

	_, stop := startBaselineCapabilityProcess(t, root, binary, env, "node", "start")
	conn := connect()
	require.Eventually(t, func() bool {
		response, err := query(conn, "cscc", "", []byte(cscc.GetChannels))
		return err == nil && response.GetStatus() == 200
	}, 15*time.Second, 100*time.Millisecond)
	if classicalTLS {
		t.Run("operations-version", func(t *testing.T) {
			pq44VerifyBaselineOperations(t, operations, operationsTLS)
		})
	}
	response, err := query(conn, "cscc", "", []byte(cscc.JoinChain), protoutil.MarshalOrPanic(baseline))
	require.NoError(t, err)
	require.EqualValues(t, 200, response.GetStatus(), response.GetMessage())
	assertChannels(conn)
	response, err = query(conn, "cscc", "", []byte(cscc.JoinChain), protoutil.MarshalOrPanic(capability))
	require.NoError(t, err)
	require.GreaterOrEqual(t, response.GetStatus(), int32(400))
	require.Contains(t, response.GetMessage(), r13Rejection)
	assertChannels(conn)
	t.Logf("peer served the baseline control and refused capability activation, classical TLS=%t", classicalTLS)
	stop()
	require.NoError(t, conn.Close())

	initializer := ledgermgmttest.NewInitializer(filepath.Join(root, "ledgersData"))
	initializer.Config.StateDatabase = ledger.GoLevelDB
	initializer.Config.SnapshotsConfig.RootDir = snapshots
	initializer.CustomTxProcessors = map[cb.HeaderType]ledger.CustomTxProcessor{cb.HeaderType_CONFIG: &corepeer.ConfigTxProcessor{}}
	mgr := ledgermgmt.NewLedgerMgr(initializer)
	_, err = mgr.CreateLedger(testfixture.ChannelID, capability)
	mgr.Close()
	require.NoError(t, err, "rejected activation must not have created a ledger; seed one for the startup case")

	logPath, stop := startBaselineCapabilityProcess(t, root, binary, env, "node", "start")
	conn = connect()
	require.Eventually(t, func() bool {
		response, err := query(conn, "cscc", "", []byte(cscc.GetChannels))
		return err == nil && response.GetStatus() == 200
	}, 15*time.Second, 100*time.Millisecond)
	log, err := os.ReadFile(logPath)
	require.NoError(t, err)
	require.Contains(t, string(log), "Failed to load chain "+testfixture.ChannelID+"("+r13Rejection+")")
	assertChannels(conn)
	t.Log("plaintext peer restart skipped the stored capability ledger and served only the baseline control")
	stop()
}

func testBaselineOrdererCapabilityAdmission(t *testing.T, binary string) {
	t.Helper()
	root := t.TempDir()
	mainPort, adminPort, opsPort := unusedPort(t), unusedPort(t), unusedPort(t)
	address := "127.0.0.1:" + mainPort
	ca, err := tlsgen.NewCA()
	require.NoError(t, err)
	server, err := ca.NewServerCertKeyPair("127.0.0.1")
	require.NoError(t, err)
	write := func(name string, payload []byte) string {
		t.Helper()
		path := filepath.Join(root, name)
		require.NoError(t, os.WriteFile(path, payload, 0o600))
		return path
	}
	certFile, keyFile, caFile := write("tls.crt", server.Cert), write("tls.key", server.Key), write("ca.crt", ca.CertBytes())
	ledgerDir := filepath.Join(root, "ledger")
	env := append(baselineProcessEnvironment(t),
		"ORDERER_GENERAL_BOOTSTRAPMETHOD=none", "ORDERER_GENERAL_LOCALMSPDIR="+configtest.GetDevMspDir(),
		"ORDERER_GENERAL_LISTENADDRESS=127.0.0.1", "ORDERER_GENERAL_LISTENPORT="+mainPort,
		"ORDERER_FILELEDGER_LOCATION="+ledgerDir,
		"ORDERER_GENERAL_TLS_ENABLED=true", "ORDERER_GENERAL_TLS_CLIENTAUTHREQUIRED=false",
		"ORDERER_GENERAL_TLS_CERTIFICATE="+certFile, "ORDERER_GENERAL_TLS_PRIVATEKEY="+keyFile,
		"ORDERER_GENERAL_TLS_ROOTCAS="+caFile, "ORDERER_GENERAL_CLUSTER_ROOTCAS="+caFile,
		"ORDERER_ADMIN_LISTENADDRESS=127.0.0.1:"+adminPort, "ORDERER_ADMIN_TLS_ENABLED=false",
		"ORDERER_OPERATIONS_LISTENADDRESS=127.0.0.1:"+opsPort, "ORDERER_OPERATIONS_TLS_ENABLED=true",
		"ORDERER_OPERATIONS_TLS_CERTIFICATE="+certFile, "ORDERER_OPERATIONS_TLS_PRIVATEKEY="+keyFile,
		"ORDERER_CHANNELPARTICIPATION_ENABLED=true",
		"ORDERER_CONSENSUS_WALDIR="+filepath.Join(root, "wal"), "ORDERER_CONSENSUS_SNAPDIR="+filepath.Join(root, "snap"),
	)
	fixture := testfixture.New(t)
	capability := managedGenesis(t, fixture, ca.CertBytes(), server.Cert, mainPort, true)
	baseline := commongenesis.NewFactoryImpl(managedBaselineConfig(t, testfixture.Config(t, capability)).GetChannelGroup()).Block(r13BaselineChannel)
	_, stop := startBaselineCapabilityProcess(t, root, binary, env, "start")
	client := &http.Client{Timeout: 2 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	admin := "http://127.0.0.1:" + adminPort + channelparticipation.URLBaseV1Channels
	require.Eventually(t, func() bool {
		response, err := client.Get(admin)
		if err != nil {
			return false
		}
		defer response.Body.Close()
		return response.StatusCode == http.StatusOK
	}, 15*time.Second, 100*time.Millisecond)
	join := func(block *cb.Block) (int, string) {
		t.Helper()
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		part, err := form.CreateFormFile(channelparticipation.FormDataConfigBlockKey, "genesis.pb")
		require.NoError(t, err)
		_, err = part.Write(protoutil.MarshalOrPanic(block))
		require.NoError(t, err)
		require.NoError(t, form.Close())
		response, err := client.Post(admin, form.FormDataContentType(), &body)
		require.NoError(t, err)
		defer response.Body.Close()
		output, err := io.ReadAll(response.Body)
		require.NoError(t, err)
		return response.StatusCode, string(output)
	}
	code, body := join(baseline)
	require.Equal(t, http.StatusCreated, code, "%s", body)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(ca.CertBytes()))
	tlsConfig := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	t.Run("operations-version", func(t *testing.T) {
		pq44VerifyBaselineOperations(t, "127.0.0.1:"+opsPort, tlsConfig)
	})
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	orderer := ab.NewAtomicBroadcastClient(conn)
	seek := func(ctx context.Context, channel string) (*ab.DeliverResponse, *grpcpeer.Peer, error) {
		envelope, err := protoutil.CreateSignedEnvelopeWithTLSBinding(cb.HeaderType_DELIVER_SEEK_INFO, channel, fixture.Fabric,
			&ab.SeekInfo{
				Start:    &ab.SeekPosition{Type: &ab.SeekPosition_Oldest{Oldest: &ab.SeekOldest{}}},
				Stop:     &ab.SeekPosition{Type: &ab.SeekPosition_Oldest{Oldest: &ab.SeekOldest{}}},
				Behavior: ab.SeekInfo_BLOCK_UNTIL_READY,
			}, 0, 0, nil)
		if err != nil {
			return nil, nil, err
		}
		stream, err := orderer.Deliver(ctx)
		if err != nil {
			return nil, nil, err
		}
		if err := stream.Send(envelope); err != nil {
			return nil, nil, err
		}
		response, err := stream.Recv()
		transport, _ := grpcpeer.FromContext(stream.Context())
		return response, transport, err
	}
	assertBaseline := func() {
		t.Helper()
		require.Eventually(t, func() bool {
			ctx, cancel := context.WithTimeout(t.Context(), 900*time.Millisecond)
			defer cancel()
			res, transport, err := seek(ctx, r13BaselineChannel)
			if err != nil || transport == nil || !proto.Equal(baseline.GetHeader(), res.GetBlock().GetHeader()) {
				return false
			}
			info, ok := transport.AuthInfo.(credentials.TLSInfo)
			return ok && info.State.Version == tls.VersionTLS12
		}, 15*time.Second, 100*time.Millisecond, "baseline must deliver genesis over TLS 1.2")
	}
	assertBaseline()
	code, body = join(capability)
	require.Equal(t, http.StatusBadRequest, code, "%s", body)
	require.Contains(t, body, r13Rejection)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	result, _, err := seek(ctx, testfixture.ChannelID)
	cancel()
	require.NoError(t, err)
	require.Nil(t, result.GetBlock())
	require.Equal(t, cb.Status_NOT_FOUND, result.GetStatus())
	assertBaseline()
	t.Log("TLS 1.2 orderer served the baseline control and refused capability activation and delivery")
	stop()
	require.NoError(t, conn.Close())

	factory, err := fileledger.New(ledgerDir, ledger.GoLevelDB, &disabled.Provider{})
	require.NoError(t, err)
	for _, id := range factory.ChannelIDs() {
		require.NotEqual(t, testfixture.ChannelID, id, "rejected activation left a capability ledger")
	}
	channel, err := factory.GetOrCreate(testfixture.ChannelID)
	require.NoError(t, err)
	require.NoError(t, channel.Append(capability))
	factory.Close()
	ctx, cancel = context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "start")
	cmd.Env = env
	output, err := cmd.CombinedOutput()
	require.Error(t, err)
	require.NoError(t, ctx.Err(), "a timeout does not establish rejection")
	require.Contains(t, string(output), r13Rejection)
	require.NotContains(t, string(output), "Beginning to serve requests")
	t.Log("orderer with the same baseline TLS listener settings refused startup before serving the stored capability channel")
}
