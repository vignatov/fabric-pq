/*
SPDX-License-Identifier: Apache-2.0
*/

package node

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
	"github.com/hyperledger/fabric-chaincode-go/v2/shim"
	pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/hyperledger/fabric/core/chaincode"
	"github.com/hyperledger/fabric/core/chaincode/accesscontrol"
	"github.com/hyperledger/fabric/core/container/dockercontroller"
	"github.com/hyperledger/fabric/core/peer"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/credentials"
	grpcpeer "google.golang.org/grpc/peer"
)

func TestPQ40B2NativeChaincodeRegistrationTransport(t *testing.T) {
	if os.Getenv("PQ40B2_CHAINCODE_TEST_CHILD") == "1" {
		// The endpoint ends the stream after accepting REGISTER. No transaction is invoked.
		require.ErrorContains(t, shim.Start(nil), "received EOF, ending chaincode stream")
		return
	}
	defer viper.Reset()
	signer, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	document, err := json.Marshal(pqtransport.Document{
		Network: "network", Node: "peer", Version: 1, Profile: pqtransport.ProfileV1,
	})
	require.NoError(t, err)
	signature, err := signer.Sign(rand.Reader, document, nil)
	require.NoError(t, err)
	policy, err := pqtransport.Authenticate(document, signature, signer.Public().(*mldsa.PublicKey),
		&pqtransport.Checkpoint{Version: 1, Digest: sha256.Sum256(document)}, "network", "peer")
	require.NoError(t, err)

	ca, err := tlsgen.NewMLDSA65CA()
	require.NoError(t, err)
	peerPair, err := ca.NewServerCertKeyPair("127.0.0.1")
	require.NoError(t, err)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, data, 0o600))
		return path
	}
	viper.Set("peer.tls.enabled", true)
	viper.Set("peer.tls.key.file", write("peer.key", peerPair.Key))
	viper.Set("peer.tls.cert.file", write("peer.crt", peerPair.Cert))
	config := &peer.Config{ChaincodeAddress: "127.0.0.1:7052", ChaincodeListenAddress: "127.0.0.1:0"}
	server, _, err := createChaincodeServer(config, ca, "127.0.0.1", policy)
	require.NoError(t, err)
	defer server.Stop()

	const name = "native-registration"
	auth := accesscontrol.NewAuthenticator(ca)
	launcher := &chaincode.RuntimeLauncher{TransportPolicy: policy, CertGenerator: auth, CACert: ca.CertBytes(), PeerAddress: server.Address()}
	connection, err := launcher.ChaincodeClientInfo(name)
	require.NoError(t, err)
	dockerEnv := (&dockercontroller.DockerVM{}).GetEnv(name, connection.TLSConfig)
	require.Contains(t, dockerEnv, pqtls.ProfileEnv+"="+pqtls.ProfileV1)
	shimCertificate, err := tls.X509KeyPair(connection.TLSConfig.ClientCert, connection.TLSConfig.ClientKey)
	require.NoError(t, err)
	accepted := make(chan *grpcpeer.Peer, 1)
	pb.RegisterChaincodeSupportServer(server.Server(), auth.Wrap(&observedChaincodeRegistration{accepted: accepted}))
	go server.Start()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPQ40B2NativeChaincodeRegistrationTransport$", "-peer.address="+server.Address())
	cmd.Env = append(os.Environ(), dockerEnv...)
	cmd.Env = append(cmd.Env, "PQ40B2_CHAINCODE_TEST_CHILD=1",
		"CORE_PEER_TLS_ROOTCERT_FILE="+write("ca.crt", connection.TLSConfig.RootCert),
		"CORE_TLS_CLIENT_CERT_FILE="+write("shim.crt", connection.TLSConfig.ClientCert),
		"CORE_TLS_CLIENT_KEY_FILE="+write("shim.key", connection.TLSConfig.ClientKey))
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", output)
	select {
	case remote := <-accepted:
		require.NotNil(t, remote)
		info, ok := remote.AuthInfo.(credentials.TLSInfo)
		require.True(t, ok)
		require.Equal(t, uint16(tls.VersionTLS13), info.State.Version)
		require.Equal(t, tls.X25519MLKEM768, info.State.CurveID)
		require.False(t, info.State.DidResume)
		require.NotEmpty(t, info.State.VerifiedChains)
		leaf := info.State.VerifiedChains[0][0]
		require.Equal(t, shimCertificate.Certificate[0], leaf.Raw)
		require.NoError(t, pqtransport.CheckIdentity(leaf))
		t.Logf("native shim Register local=%s remote=%s leaf=%x verified=ML-DSA-65 version=0x304 group=X25519MLKEM768 resumed=false",
			remote.LocalAddr, remote.Addr, sha256.Sum256(leaf.Raw))
	default:
		t.Fatal("native shim exited without an authenticated Register")
	}
}

type observedChaincodeRegistration struct {
	accepted chan<- *grpcpeer.Peer
}

func (s *observedChaincodeRegistration) Register(stream pb.ChaincodeSupport_RegisterServer) error {
	if _, err := stream.Recv(); err != nil {
		return err
	}
	remote, _ := grpcpeer.FromContext(stream.Context())
	s.accepted <- remote
	return stream.Send(&pb.ChaincodeMessage{Type: pb.ChaincodeMessage_REGISTERED})
}
