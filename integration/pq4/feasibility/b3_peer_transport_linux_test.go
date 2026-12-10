// SPDX-License-Identifier: Apache-2.0

package feasibility

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"github.com/hyperledger/fabric/core/chaincode/extcc"
	"github.com/hyperledger/fabric/core/container/ccintf"
	"github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/servicecred"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

type ccaasDialCounter struct {
	net.Listener
	accepted atomic.Int32
}

func (l *ccaasDialCounter) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return conn, err
}

func TestPQ40B3ManagedCCAASClient(t *testing.T) {
	ca := newAuthority(t)
	other := newAuthority(t)
	trusted := ca.leaf(t, x509.ExtKeyUsageServerAuth, false)
	peer := ca.leaf(t, x509.ExtKeyUsageClientAuth, false)
	peerCert, peerKey := pemPair(t, peer)
	policy := authenticatedCommPolicy(t)
	const id = "b3-component:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	setup := func(t *testing.T, address, name string, cert tls.Certificate, roots authority) (*servicecred.Directory, map[string]string) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "private")
		require.NoError(t, os.Mkdir(path, 0o700))
		dir, err := servicecred.Open(path)
		require.NoError(t, err)
		t.Cleanup(func() { _ = dir.Close() })
		require.NoError(t, os.WriteFile(filepath.Join(path, "peer.pem"), peerCert, 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(path, "peer-key.pem"), peerKey, 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(path, "server-ca.pem"),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: roots.cert.Raw}), 0o600))
		return dir, map[string]string{
			"address": address, "server_name": name, "server_leaf": fmt.Sprintf("%x", sha256.Sum256(cert.Certificate[0])),
			"server_roots": "server-ca.pem", "certificate": "peer.pem", "private_key": "peer-key.pem", "path": path,
		}
	}
	write := func(t *testing.T, values map[string]string) {
		t.Helper()
		path := values["path"]
		delete(values, "path")
		data, err := json.Marshal(map[string]any{"connections": map[string]any{id: values}})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(path, "peer.json"), data, 0o600))
	}
	for _, tc := range []struct{ name, field, reason string }{
		{"B3-N02", "server_roots", "load CCAAS server roots"},
		{"B3-N03", "certificate", "load CCAAS client identity"},
		{"B3-N13", "private_key", "load service private key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, descriptor := setup(t, "127.0.0.1:9999", "127.0.0.1", trusted, ca)
			descriptor[tc.field] = "absent"
			write(t, descriptor)
			_, err := extcc.LoadSnapshot(dir)
			require.ErrorContains(t, err, tc.reason)
		})
	}
	for _, tc := range []struct {
		name, reason string
		leaf         tls.Certificate
		roots        authority
		plain        bool
	}{
		{"strict control", "", trusted, ca, false},
		{"B3-N04 classical server", "not ML-DSA-65", ca.classicalLeaf(t, x509.ExtKeyUsageServerAuth), ca, false},
		{"B3-N09 unknown CA", "unknown authority", trusted, other, false},
		{"B3-N09 expired", "certificate has expired", ca.leaf(t, x509.ExtKeyUsageServerAuth, true), ca, false},
		{"B3-N10 invalid usage", "incompatible key usage", ca.leaf(t, x509.ExtKeyUsageClientAuth, false), ca, false},
		{"B3-N11 plaintext", "first record does not look like a TLS handshake", trusted, ca, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			var opts []grpc.ServerOption
			if !tc.plain {
				serverTLS, _ := configs(ca, tc.leaf, peer, true)
				opts = append(opts, grpc.Creds(credentials.NewTLS(serverTLS)))
			}
			server := grpc.NewServer(opts...)
			registration := &plaintextRegistrationServer{authInfo: make(chan credentials.AuthInfo, 1)}
			pb.RegisterChaincodeServer(server, registration)
			counted := &ccaasDialCounter{Listener: listener}
			go func() { _ = server.Serve(counted) }()
			t.Cleanup(server.Stop)
			dir, descriptor := setup(t, listener.Addr().String(), "127.0.0.1", tc.leaf, tc.roots)
			write(t, descriptor)
			snapshot, err := extcc.LoadSnapshot(dir)
			require.NoError(t, err)
			runtime := &extcc.ExternalChaincodeRuntime{TransportPolicy: policy, Managed: extcc.NewManagedTransports(snapshot)}
			built := &ccintf.ChaincodeServerInfo{Managed: true, ClientConfig: comm.ClientConfig{
				DialTimeout: time.Second, SecOpts: comm.SecureOptions{UseTLS: true, RequireClientCert: true},
			}}
			handler := registrationHandler{chaincodeID: "pq4-feasibility"}
			if tc.reason == "" {
				wrongPackage := strings.Replace(id, "b3-component:", "b4-unprovisioned:", 1)
				require.ErrorContains(t, runtime.Stream(wrongPackage, built, handler), "no provisioned connection for this package")
				conflict := *built
				conflict.ClientConfig.SecOpts.ServerNameOverride = "different.example"
				require.ErrorContains(t, runtime.Stream(id, &conflict, handler), "metadata conflicts with the provisioned endpoint")
				require.Empty(t, registration.authInfo)
				require.Zero(t, counted.accepted.Load(), "runtime package checks must precede dialing")
			}
			err = runtime.Stream(id, built, handler)
			if tc.reason == "" {
				require.NoError(t, err)
				require.Positive(t, counted.accepted.Load())
				info := (<-registration.authInfo).(credentials.TLSInfo)
				assertStrictState(t, info.State, true)
				return
			}
			require.ErrorContains(t, err, tc.reason)
			require.NotContains(t, strings.ToLower(err.Error()), "connection refused")
			require.Empty(t, registration.authInfo)
		})
	}
}
