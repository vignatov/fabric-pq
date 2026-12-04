// SPDX-License-Identifier: Apache-2.0

package feasibility

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
	pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"github.com/hyperledger/fabric/internal/osnadmin"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func TestPQ40B3IndependentCCAASServer(t *testing.T) {
	if os.Getenv("FABRIC_PQ4_SHIM_FEASIBILITY_HELPER") == "1" {
		runChaincodeServerHelper(t)
		return
	}
	ca := newAuthority(t)
	other := newAuthority(t)
	server := ca.leaf(t, x509.ExtKeyUsageServerAuth, false)
	client := ca.leaf(t, x509.ExtKeyUsageClientAuth, false)
	cert, key := pemPair(t, server)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	require.NoError(t, listener.Close())
	cmd := exec.Command(os.Args[0], "-test.run=^TestPQ40B3IndependentCCAASServer$")
	cmd.Env = append(os.Environ(), "FABRIC_PQ4_SHIM_FEASIBILITY_HELPER=1", pqtls.ProfileEnv+"="+pqtls.ProfileV1)
	input, err := cmd.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		require.NoError(t, input.Close())
		require.NoError(t, cmd.Wait())
	})
	require.NoError(t, json.NewEncoder(input).Encode(chaincodeServerInput{
		Address: address, Cert: cert, Key: key,
		CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}),
	}))
	require.Eventually(t, func() bool {
		conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}, 5*time.Second, 25*time.Millisecond)
	_, trusted := configs(ca, server, client, true)
	connect := func(config *tls.Config) (*pb.ChaincodeMessage, error) {
		conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(config)))
		require.NoError(t, err)
		defer conn.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		stream, err := pb.NewChaincodeClient(conn).Connect(ctx)
		if err != nil {
			return nil, err
		}
		return stream.Recv()
	}
	msg, err := connect(trusted)
	require.NoError(t, err)
	require.Equal(t, pb.ChaincodeMessage_REGISTER, msg.GetType())
	for _, tc := range []struct {
		name, reason string
		change       func(*tls.Config)
	}{
		{"B3-N03 missing mTLS peer", "certificate", func(c *tls.Config) { c.Certificates = nil }},
		{"B3-N05 classical peer from trusted CA", "bad certificate", func(c *tls.Config) {
			c.Certificates = []tls.Certificate{ca.classicalLeaf(t, x509.ExtKeyUsageClientAuth)}
		}},
		{"B3-N06 TLS12", "protocol version", func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 }},
		{"B3-N07 classical group", "handshake failure", func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }},
		{"B3-N08 hostname", "certificate", func(c *tls.Config) { c.ServerName = "other.example" }},
		{"B3-N09 untrusted roots", "unknown authority", func(c *tls.Config) { c.RootCAs = other.pool }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := trusted.Clone()
			tc.change(config)
			config.NextProtos = []string{"h2"}
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", address, config)
			if conn != nil {
				defer conn.Close()
			}
			if err == nil {
				require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
				_, err = conn.Read(make([]byte, 1))
			}
			require.ErrorContains(t, err, tc.reason)
			if netErr, ok := errors.AsType[net.Error](err); ok {
				require.False(t, netErr.Timeout())
			}
		})
	}
	msg, err = connect(trusted)
	require.NoError(t, err)
	require.Equal(t, pb.ChaincodeMessage_REGISTER, msg.GetType())
}

func TestPQ40B3OsnadminClientTransport(t *testing.T) {
	t.Setenv(pqtls.ProfileEnv, pqtls.ProfileV1)
	ca := newAuthority(t)
	client := ca.leaf(t, x509.ExtKeyUsageClientAuth, false)
	server := ca.leaf(t, x509.ExtKeyUsageServerAuth, false)
	base, _ := configs(ca, server, client, true)
	start := func(c *tls.Config, f http.HandlerFunc) *httptest.Server {
		ts := httptest.NewUnstartedServer(f)
		ts.TLS = c
		ts.StartTLS()
		t.Cleanup(ts.Close)
		return ts
	}
	verified := make(chan tls.ConnectionState, 1)
	good := start(base, func(w http.ResponseWriter, r *http.Request) {
		verified <- *r.TLS
		w.WriteHeader(http.StatusOK)
	})
	response, err := osnadmin.ListAllChannels(good.URL, ca.pool, client)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode)
	require.NoError(t, response.Body.Close())
	assertStrictState(t, *response.TLS, true)
	assertStrictState(t, <-verified, true)

	classical := base.Clone()
	classical.Certificates = []tls.Certificate{ca.classicalLeaf(t, x509.ExtKeyUsageServerAuth)}
	weak := start(classical, func(http.ResponseWriter, *http.Request) { t.Error("strict client dispatched to a classical server") })
	redirect := start(base, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+good.Listener.Addr().String(), http.StatusFound)
	})
	for _, tc := range []struct {
		reason  string
		request func() (*http.Response, error)
	}{
		{"trust anchors", func() (*http.Response, error) { return osnadmin.ListAllChannels(good.URL, nil, client) }},
		{"missing TLS endpoint certificate", func() (*http.Response, error) {
			return osnadmin.ListAllChannels(good.URL, ca.pool, tls.Certificate{})
		}},
		{"not ML-DSA-65", func() (*http.Response, error) {
			return osnadmin.ListAllChannels(good.URL, ca.pool, ca.classicalLeaf(t, x509.ExtKeyUsageClientAuth))
		}},
		{"requires a valid HTTPS host and port", func() (*http.Response, error) {
			return osnadmin.ListAllChannels("http://"+good.Listener.Addr().String(), ca.pool, client)
		}},
		{"rejects TLS handshake time shifts", func() (*http.Response, error) {
			return osnadmin.Fetch(good.URL, "example", "newest", ca.pool, client, time.Second)
		}},
		{"not ML-DSA-65", func() (*http.Response, error) {
			return osnadmin.ListAllChannels(weak.URL, ca.pool, client)
		}},
		{"refuses redirects", func() (*http.Response, error) {
			return osnadmin.ListAllChannels(redirect.URL, ca.pool, client)
		}},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			resp, err := tc.request()
			if resp != nil {
				require.NoError(t, resp.Body.Close())
			}
			require.ErrorContains(t, err, tc.reason)
		})
	}
}
