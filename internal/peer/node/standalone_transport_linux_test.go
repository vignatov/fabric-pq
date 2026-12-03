// SPDX-License-Identifier: Apache-2.0

package node

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	dp "github.com/hyperledger/fabric-protos-go-apiv2/discovery"
	mb "github.com/hyperledger/fabric-protos-go-apiv2/msp"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/hyperledger/fabric/core/config/configtest"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	grpcpeer "google.golang.org/grpc/peer"
)

func TestPQ40B2StandaloneClientTransport(t *testing.T) {
	t.Parallel()
	peerBinary, discoverBinary := os.Getenv("PQ40E_MANAGED_PEER"), os.Getenv("PQ40B2_MANAGED_DISCOVER")
	if peerBinary == "" || discoverBinary == "" {
		t.Skip("set PQ40E_MANAGED_PEER and PQ40B2_MANAGED_DISCOVER to the built binaries")
	}
	hybridCA, err := tlsgen.NewMLDSA65CA()
	require.NoError(t, err)
	classicalCA, err := tlsgen.NewCA()
	require.NoError(t, err)
	foreignCA, err := tlsgen.NewMLDSA65CA()
	require.NoError(t, err)
	serverKey := func(ca tlsgen.CA, host string) tls.Certificate {
		pair, err := ca.NewServerCertKeyPair(host)
		require.NoError(t, err)
		certificate, err := tls.X509KeyPair(pair.Cert, pair.Key)
		require.NoError(t, err)
		return certificate
	}
	strictServer := serverKey(hybridCA, "127.0.0.1")
	rootBlock, _ := pem.Decode(hybridCA.CertBytes())
	require.NotNil(t, rootBlock)
	root, err := x509.ParseCertificate(rootBlock.Bytes)
	require.NoError(t, err)
	require.NotNil(t, strictServer.Leaf)
	invalidServer := func(serial int64, expired bool, usage x509.ExtKeyUsage) tls.Certificate {
		template := *strictServer.Leaf
		template.SerialNumber = big.NewInt(serial)
		template.ExtKeyUsage = []x509.ExtKeyUsage{usage}
		if expired {
			template.NotBefore, template.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
		}
		der, err := x509.CreateCertificate(rand.Reader, &template, root, strictServer.Leaf.PublicKey, hybridCA.Signer())
		require.NoError(t, err)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: strictServer.PrivateKey}
	}
	classicalServer := serverKey(classicalCA, "127.0.0.1")
	foreignServer := serverKey(foreignCA, "127.0.0.1")
	wrongHostServer := serverKey(hybridCA, "different.example")
	clientPair, err := hybridCA.NewClientCertKeyPair()
	require.NoError(t, err)
	classicalClient, err := classicalCA.NewClientCertKeyPair()
	require.NoError(t, err)
	roots := x509.NewCertPool()
	rootPEM := slices.Concat(hybridCA.CertBytes(), classicalCA.CertBytes())
	require.True(t, roots.AppendCertsFromPEM(rootPEM))
	files := t.TempDir()
	write := func(file string, content []byte) string {
		path := filepath.Join(files, file)
		require.NoError(t, os.WriteFile(path, content, 0o600))
		return path
	}
	caFile := write("ca.crt", rootPEM)
	certFile, keyFile := write("client.crt", clientPair.Cert), write("client.key", clientPair.Key)
	classicalCertFile, classicalKeyFile := write("classical.crt", classicalClient.Cert), write("classical.key", classicalClient.Key)
	msp := configtest.GetDevMspDir()
	for _, tc := range []struct {
		name            string
		server          tls.Certificate
		curve           tls.CurveID
		version         uint16
		profile         string
		profileSet      bool
		noTLS           bool
		noRoots         bool
		classicalClient bool
		wantOK          bool
		wantError       string
	}{
		{name: "strict", server: strictServer, profile: pqtls.ProfileV1, wantOK: true},
		{name: "baseline-tls", server: classicalServer, curve: tls.X25519, wantOK: true},
		{name: "baseline-plaintext", noTLS: true, wantOK: true},
		{name: "baseline-tls12", server: classicalServer, curve: tls.X25519, version: tls.VersionTLS12, wantOK: true},
		{name: "tls12", server: classicalServer, curve: tls.X25519, version: tls.VersionTLS12, profile: pqtls.ProfileV1},
		{name: "classical-key-exchange", server: strictServer, curve: tls.X25519, profile: pqtls.ProfileV1},
		{name: "trusted-classical-server-leaf", server: classicalServer, profile: pqtls.ProfileV1},
		{name: "classical-client-leaf", server: strictServer, classicalClient: true, profile: pqtls.ProfileV1},
		{name: "unknown-root", server: foreignServer, profile: pqtls.ProfileV1},
		{name: "wrong-host", server: wrongHostServer, profile: pqtls.ProfileV1},
		{name: "expired-server-leaf", server: invalidServer(10, true, x509.ExtKeyUsageServerAuth), profile: pqtls.ProfileV1, wantError: "expired"},
		{name: "wrong-server-key-usage", server: invalidServer(11, false, x509.ExtKeyUsageClientAuth), profile: pqtls.ProfileV1, wantError: "incompatible key usage"},
		{name: "missing-roots", server: strictServer, noRoots: true, profile: pqtls.ProfileV1},
		{name: "plaintext", noTLS: true, profile: pqtls.ProfileV1},
		{name: "unknown-profile", server: strictServer, profile: "unknown"},
		{name: "empty-profile", server: strictServer, profileSet: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var rpcs atomic.Int64
			transports := make(chan tls.ConnectionState, 8)
			record := func(ctx context.Context) {
				rpcs.Add(1)
				if p, ok := grpcpeer.FromContext(ctx); ok {
					if info, ok := p.AuthInfo.(credentials.TLSInfo); ok {
						transports <- info.State
					}
				}
			}
			opts := []grpc.ServerOption{
				grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
					record(ctx)
					return next(ctx, req)
				}),
				grpc.StreamInterceptor(func(srv any, stream grpc.ServerStream, _ *grpc.StreamServerInfo, next grpc.StreamHandler) error {
					record(stream.Context())
					return next(srv, stream)
				}),
			}
			if !tc.noTLS {
				version, curve := tc.version, tc.curve
				if version == 0 {
					version = tls.VersionTLS13
				}
				if curve == 0 {
					curve = tls.X25519MLKEM768
				}
				cfg := &tls.Config{
					Certificates: []tls.Certificate{tc.server}, CurvePreferences: []tls.CurveID{curve},
					MinVersion: version, MaxVersion: version, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
				}
				if version == tls.VersionTLS12 {
					// Keep the test focused on the independently enforced version floor.
					cfg.ClientAuth = tls.NoClientCert
				}
				opts = append(opts, grpc.Creds(credentials.NewTLS(cfg)))
			}
			server := grpc.NewServer(opts...)
			service := &standaloneTransportEndpoint{}
			pb.RegisterEndorserServer(server, service)
			dp.RegisterDiscoveryServer(server, service)
			ab.RegisterAtomicBroadcastServer(server, service)
			pb.RegisterChaincodeSupportServer(server, &observedChaincodeRegistration{accepted: make(chan *grpcpeer.Peer, 1)})
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer server.Stop()
			go server.Serve(listener)
			address := listener.Addr().String()
			root, cert, key := caFile, certFile, keyFile
			if tc.noRoots {
				root = ""
			}
			if tc.classicalClient {
				cert, key = classicalCertFile, classicalKeyFile
			}
			peerEnv := []string{
				"FABRIC_CFG_PATH=" + configtest.GetDevConfigDir(), "CORE_PEER_MSPCONFIGPATH=" + msp, "CORE_PEER_LOCALMSPID=SampleOrg",
				"CORE_PEER_ADDRESS=" + address, "CORE_PEER_TLS_ROOTCERT_FILE=" + root,
				"CORE_PEER_TLS_CLIENTCERT_FILE=" + cert, "CORE_PEER_TLS_CLIENTKEY_FILE=" + key,
			}
			ordererArgs := []string{"-o", address, "-c", "activation-proof", "--connTimeout", "400ms"}
			discoverArgs := []string{
				"--MSP=SampleOrg", "--userCert=" + filepath.Join(msp, "signcerts", "peer.pem"),
				"--userKey=" + filepath.Join(msp, "keystore", "key.pem"),
			}
			shimEnv := []string{
				"PQ40B2_CHAINCODE_TEST_CHILD=1", "CORE_CHAINCODE_ID_NAME=native-registration",
				"CORE_PEER_TLS_ROOTCERT_FILE=" + root, "CORE_TLS_CLIENT_CERT_FILE=" + cert, "CORE_TLS_CLIENT_KEY_FILE=" + key,
			}
			if tc.noTLS {
				peerEnv = append(peerEnv, "CORE_PEER_TLS_ENABLED=false", "CORE_PEER_TLS_CLIENTAUTHREQUIRED=false")
				shimEnv = append(shimEnv, "CORE_PEER_TLS_ENABLED=false")
			} else {
				peerEnv = append(peerEnv, "CORE_PEER_TLS_ENABLED=true", "CORE_PEER_TLS_CLIENTAUTHREQUIRED=true", "CORE_PEER_CLIENT_CONNTIMEOUT=400ms")
				shimEnv = append(shimEnv, "CORE_PEER_TLS_ENABLED=true")
				ordererArgs = append(ordererArgs, "--tls", "--clientauth", "--certfile", cert, "--keyfile", key)
				if root != "" {
					ordererArgs = append(ordererArgs, "--cafile", root)
					discoverArgs = append(discoverArgs, "--peerTLSCA="+root, "--tlsCert="+cert, "--tlsKey="+key)
				}
			}
			for _, client := range []struct {
				name, binary string
				args, env    []string
			}{
				{"peer", peerBinary, []string{"channel", "list"}, peerEnv},
				{"orderer", peerBinary, append([]string{"channel", "fetch", "0", filepath.Join(t.TempDir(), "test.block")}, ordererArgs...), peerEnv},
				{"discover", discoverBinary, append(discoverArgs, "config", "--server="+address, "--channel=activation-proof"), nil},
				{"shim", os.Args[0], []string{"-test.run=^TestPQ40B2NativeChaincodeRegistrationTransport$", "-peer.address=" + address}, shimEnv},
			} {
				t.Run(client.name, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
					defer cancel()
					cmd := exec.CommandContext(ctx, client.binary, client.args...)
					cmd.Env = os.Environ()
					cmd.Env = slices.DeleteFunc(cmd.Env, func(entry string) bool { return strings.HasPrefix(entry, pqtls.ProfileEnv+"=") })
					cmd.Env = append(cmd.Env, client.env...)
					if tc.profileSet || tc.profile != "" {
						cmd.Env = append(cmd.Env, pqtls.ProfileEnv+"="+tc.profile)
					}
					before := rpcs.Load()
					output, err := cmd.CombinedOutput()
					require.NoError(t, ctx.Err(), "%s", output)
					if !tc.wantOK {
						require.Errorf(t, err, "%s", output)
						if tc.wantError != "" {
							require.Contains(t, string(output), tc.wantError)
						}
						require.Equal(t, before, rpcs.Load(), "rejected connection reached an application RPC")
						return
					}
					require.NoError(t, err, "%s", output)
					require.Equal(t, before+1, rpcs.Load())
					if !tc.noTLS {
						select {
						case observed := <-transports:
							if tc.version != tls.VersionTLS12 {
								require.NotEmpty(t, observed.VerifiedChains)
							}
							if tc.profile == pqtls.ProfileV1 {
								require.NoError(t, pqtls.CheckConnection(observed))
								require.NoError(t, pqtls.CheckIdentity(observed.VerifiedChains[0][0]))
							}
							t.Logf("accepted RPC version=%#x group=%v resumed=%t", observed.Version, observed.CurveID, observed.DidResume)
						default:
							t.Fatal("no authenticated transport for the accepted RPC")
						}
					}
				})
			}
		})
	}
}

type standaloneTransportEndpoint struct {
	pb.UnimplementedEndorserServer
	dp.UnimplementedDiscoveryServer
	ab.UnimplementedAtomicBroadcastServer
}

func (*standaloneTransportEndpoint) ProcessProposal(context.Context, *pb.SignedProposal) (*pb.ProposalResponse, error) {
	payload := protoutil.MarshalOrPanic(&pb.ChannelQueryResponse{Channels: []*pb.ChannelInfo{{ChannelId: "activation-proof"}}})
	return &pb.ProposalResponse{Response: &pb.Response{Status: 200, Payload: payload}}, nil
}

func (*standaloneTransportEndpoint) Discover(context.Context, *dp.SignedRequest) (*dp.Response, error) {
	return &dp.Response{Results: []*dp.QueryResult{{Result: &dp.QueryResult_ConfigResult{
		ConfigResult: &dp.ConfigResult{Msps: map[string]*mb.FabricMSPConfig{"SampleOrg": {Name: "SampleOrg"}}},
	}}}}, nil
}

func (*standaloneTransportEndpoint) Deliver(stream ab.AtomicBroadcast_DeliverServer) error {
	if _, err := stream.Recv(); err != nil {
		return err
	}
	if err := stream.Send(&ab.DeliverResponse{Type: &ab.DeliverResponse_Block{Block: protoutil.NewBlock(0, nil)}}); err != nil {
		return err
	}
	return stream.Send(&ab.DeliverResponse{Type: &ab.DeliverResponse_Status{Status: cb.Status_SUCCESS}})
}
