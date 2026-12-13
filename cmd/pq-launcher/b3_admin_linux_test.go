//go:build linux

// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

type b3AdminSnapshot struct {
	ca                       tlsgen.CA
	server, client, unlisted *tlsgen.CertKeyPair
	dir                      string
}

type b3AdminCredentials struct {
	dir           string
	current, next *b3AdminSnapshot
}

func b3Write(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

func b3Select(t *testing.T, root, marker, slot string) {
	t.Helper()
	source := b3Write(t, root, marker+"-new", []byte(slot+"\n"))
	require.NoError(t, os.Rename(source, filepath.Join(root, marker)))
}

func b3PrivateDir(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secrets")
	require.NoError(t, os.Mkdir(path, 0o700))
	return path
}

func b3StageServer(t *testing.T, root, name string, pair *tlsgen.CertKeyPair, clientCA tlsgen.CA, client *tlsgen.CertKeyPair) string {
	t.Helper()
	dir := filepath.Join(root, name)
	require.NoError(t, os.Mkdir(dir, 0o700))
	b3Write(t, dir, "server-cert.pem", pair.Cert)
	b3Write(t, dir, "server-key.pem", pair.Key)
	b3Write(t, dir, "client-roots.pem", clientCA.CertBytes())
	metadata, err := json.Marshal(map[string]any{
		"certificate": "server-cert.pem", "private_key": "server-key.pem",
		"client_roots": "client-roots.pem", "server_name": "127.0.0.1",
		"client_leaves": []string{b3Leaf(t, client)},
	})
	require.NoError(t, err)
	b3Write(t, dir, "server.json", metadata)
	return dir
}

func b3Leaf(t *testing.T, pair *tlsgen.CertKeyPair) string {
	t.Helper()
	cert := mustManagedKeyPair(t, pair)
	return fmt.Sprintf("%x", sha256.Sum256(cert.Certificate[0]))
}

func newB3AdminCredentials(t *testing.T) *b3AdminCredentials {
	t.Helper()
	return newB3AdminCredentialsIn(t, b3PrivateDir(t))
}

func newB3AdminCredentialsIn(t *testing.T, root string) *b3AdminCredentials {
	t.Helper()
	stage := func(name string) *b3AdminSnapshot {
		ca, err := tlsgen.NewMLDSA65CA()
		require.NoError(t, err)
		server, err := ca.NewServerCertKeyPair("127.0.0.1")
		require.NoError(t, err)
		client, err := ca.NewClientCertKeyPair()
		require.NoError(t, err)
		unlisted, err := ca.NewClientCertKeyPair()
		require.NoError(t, err)
		dir := b3StageServer(t, root, name, server, ca, client)
		b3Write(t, dir, "server-roots.pem", ca.CertBytes())
		b3Write(t, dir, "client-cert.pem", client.Cert)
		b3Write(t, dir, "client-key.pem", client.Key)
		return &b3AdminSnapshot{ca: ca, server: server, client: client, unlisted: unlisted, dir: dir}
	}
	initial, next := stage("snapshot-original"), stage("snapshot-next")
	b3Select(t, root, "active", "snapshot-original")
	return &b3AdminCredentials{root, initial, next}
}

func (c *b3AdminCredentials) activate(t *testing.T) {
	t.Helper()
	b3Select(t, c.dir, "active", "snapshot-next")
	c.current = c.next
}

func (c *b3AdminSnapshot) clientTLS(t *testing.T) *tls.Config {
	t.Helper()
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(c.ca.CertBytes()))
	return &tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{mustManagedKeyPair(t, c.client)},
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
}

func (c *b3AdminSnapshot) checkCLI(t *testing.T, address string) {
	t.Helper()
	output, err := c.runCLI(t, address, true)
	require.NoError(t, err, "%s", output)
	require.Contains(t, string(output), "Status: 200")
	require.Contains(t, string(output), testfixture.ChannelID)
	require.Contains(t, string(output), "active")
	evidence := fmt.Sprintf("Verified admin HTTPS server address=%s server_leaf=%s client_leaf=%s version=0x304 group=X25519MLKEM768 resumed=false",
		address, b3Leaf(t, c.server), b3Leaf(t, c.client))
	require.Contains(t, string(output), evidence)
	t.Logf("B3-P06 B3-P07 osnadmin list %s", evidence)
}

func (c *b3AdminSnapshot) checkListenerEvidence(t *testing.T, log, address string) {
	t.Helper()
	b3WaitLog(t, log, "Authenticated managed admin startup policy address="+address,
		"profile="+pqtls.ProfileV1, "server_leaf="+b3Leaf(t, c.server))
	b3WaitLog(t, log, "Verified admin HTTPS client server_leaf="+b3Leaf(t, c.server),
		"client_leaf="+b3Leaf(t, c.client), "version=0x304 group=X25519MLKEM768 resumed=false")
}

func b3VerifyOperations(t *testing.T, address string, config *tls.Config) {
	t.Helper()
	verifyManagedOperations(t, address, config)
	require.Len(t, config.Certificates, 1)
	require.NoError(t, pqtls.CheckCertificate(&config.Certificates[0]))
	t.Logf("B3-P12 protected operations address=%s client_leaf=%x", address, sha256.Sum256(config.Certificates[0].Certificate[0]))
}

func (c *b3AdminSnapshot) checkClassicalRejected(t *testing.T, address string) {
	t.Helper()
	output, err := c.runCLI(t, address, false)
	require.Error(t, err)
	require.Contains(t, string(output), "remote error: tls: handshake failure")
	t.Logf("B3-N15 orderer admin refused native osnadmin with classical-only exchange address=%s", address)
}

func (c *b3AdminSnapshot) runCLI(t *testing.T, address string, strict bool) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Getenv("PQ40B3_OSNADMIN"), "channel", "list", "-o", address,
		"--channelID", testfixture.ChannelID,
		"--ca-file", filepath.Join(c.dir, "server-roots.pem"),
		"--client-cert", filepath.Join(c.dir, "client-cert.pem"),
		"--client-key", filepath.Join(c.dir, "client-key.pem"))
	cmd.Env = slices.DeleteFunc(os.Environ(), func(value string) bool {
		return strings.HasPrefix(value, pqtls.ProfileEnv+"=")
	})
	if strict {
		cmd.Env = append(cmd.Env, pqtls.ProfileEnv+"="+pqtls.ProfileV1, "FABRIC_LOGGING_SPEC=osnadmin.tls=debug:info")
	} else {
		cmd.Env = append(cmd.Env, "GODEBUG=tlsmlkem=0")
	}
	return cmd.CombinedOutput()
}

func (c *b3AdminSnapshot) checkUnlisted(t *testing.T, address, log string) {
	t.Helper()
	config := c.clientTLS(t)
	pair := mustManagedKeyPair(t, c.unlisted)
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	require.NoError(t, err)
	require.NoError(t, pqtls.CheckIdentity(leaf))
	roots := x509.NewCertPool()
	clientRoots, err := os.ReadFile(filepath.Join(c.dir, "client-roots.pem"))
	require.NoError(t, err)
	require.True(t, roots.AppendCertsFromPEM(clientRoots))
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	require.NoError(t, err)
	config.Certificates = nil
	config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &pair, nil }
	checkAdminTLSRejected(t, address, config, "remote error: tls: bad certificate")
	b3WaitLog(t, log, "Refused admin HTTPS client server_leaf="+b3Leaf(t, c.server),
		"client_leaf="+b3Leaf(t, c.unlisted), "reason=service client certificate is not authorized")
	t.Logf("PQ44 admin address=%s client_leaf=%s verified=ML-DSA-65 chain=trusted usage=clientAuth tls=refused-by-allowlist", address, b3Leaf(t, c.unlisted))
}

func (c *b3AdminSnapshot) checkRejected(t *testing.T, address string, pair *tlsgen.CertKeyPair) {
	t.Helper()
	config := c.clientTLS(t)
	config.Certificates = []tls.Certificate{mustManagedKeyPair(t, pair)}
	err := checkAdminTLSRejected(t, address, config, "remote error: tls:")
	t.Logf("B3-N17 admin rejected client_leaf=%s address=%s error=%v", b3Leaf(t, pair), address, err)
}

func (c *b3AdminSnapshot) checkMissingAndClassicalClientRejected(t *testing.T, address string) {
	t.Helper()
	config := c.clientTLS(t)
	config.Certificates = nil
	checkAdminTLSRejected(t, address, config, "remote error: tls: certificate required")
	t.Logf("B4-N07 admin refused a missing client certificate address=%s", address)

	classical := newManagedClassicalClientCertificate(t, c.ca)
	config = c.clientTLS(t)
	config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &classical, nil
	}
	checkAdminTLSRejected(t, address, config, "remote error: tls:")
	t.Logf("B4-N07 admin refused a classical client leaf address=%s client_leaf=%x", address, sha256.Sum256(classical.Certificate[0]))
}

func checkAdminTLSRejected(t *testing.T, address string, config *tls.Config, expected string) error {
	t.Helper()
	transport := &http.Transport{TLSClientConfig: config, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	reply, err := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Get("https://" + address + "/participation/v1/channels")
	if reply != nil {
		reply.Body.Close()
	}
	require.Nil(t, reply, "admin returned an HTTP response to an unauthenticated client")
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), expected)
	return err
}

func (c *b3AdminSnapshot) holdConnection(t *testing.T, address string) *tls.Conn {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", address, c.clientTLS(t))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = fmt.Fprintf(conn, "GET /participation/v1/channels HTTP/1.1\r\nHost: %s\r\n\r\n", address)
	require.NoError(t, err)
	reply, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, reply.StatusCode)
	_, err = io.Copy(io.Discard, reply.Body)
	require.NoError(t, err)
	require.NoError(t, reply.Body.Close())
	state := conn.ConnectionState()
	server := mustManagedKeyPair(t, c.server)
	verifyManagedTLSState(t, "B3 admin held connection "+address, &state, server.Certificate[0])
	require.NoError(t, conn.SetDeadline(time.Time{}))
	return conn
}

// b3Broadcast tolerates explicit refusal while the surviving quorum elects a
// leader. A failed transport after sending is ambiguous and fails the test.
func b3Broadcast(t *testing.T, address, retired string, config *tls.Config, tx *cb.Envelope) {
	t.Helper()
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(config.Clone())))
	require.NoError(t, err)
	defer conn.Close()
	deadline, stop := context.WithTimeout(t.Context(), 15*time.Second)
	defer stop()
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	attempt := func() *ab.BroadcastResponse {
		ctx, cancel := context.WithTimeout(deadline, 3*time.Second)
		defer cancel()
		stream, err := ab.NewAtomicBroadcastClient(conn).Broadcast(ctx)
		require.NoError(t, err)
		require.NoError(t, stream.Send(tx))
		result, err := stream.Recv()
		require.NoError(t, err)
		return result
	}
	for {
		result := attempt()
		info := result.GetInfo()
		status := result.GetStatus()
		noLeader := status == cb.Status_SERVICE_UNAVAILABLE && strings.Contains(info, "no Raft leader")
		retiredLeader := status == cb.Status_SERVICE_UNAVAILABLE && retired != "" &&
			strings.Contains(info, "dial tcp "+retired+": connect: connection refused")
		closedAdmission := status == cb.Status_BAD_REQUEST && retired != "" && info == "protected channel admission is closed"
		if !noLeader && !retiredLeader && !closedAdmission {
			require.Equal(t, cb.Status_SUCCESS, status, info)
			return
		}
		t.Logf("retrying during Raft leader election: %s", info)
		select {
		case <-deadline.Done():
			t.Fatalf("surviving quorum did not resume admission: %s", info)
		case <-ticker.C:
		}
	}
}

func b3WaitRaftLeader(t *testing.T, logs map[int]string) int {
	t.Helper()
	var elected int
	require.Eventually(t, func() bool {
		agreed := 0
		readyID := 0
		for id, path := range logs {
			leader, accepting := b3RaftLeadership(path)
			if leader == 0 || (agreed != 0 && agreed != leader) {
				return false
			}
			agreed = leader
			if id == leader && accepting {
				readyID = id
			}
		}
		if readyID == 0 {
			return false
		}
		elected = readyID
		return true
	}, 20*time.Second, 100*time.Millisecond, "surviving members did not observe a ready Raft leader")
	t.Logf("Raft quorum reports ready leader %d", elected)
	return elected
}

func b3RaftLeadership(log string) (int, bool) {
	data, err := os.ReadFile(log)
	if err != nil {
		return 0, false
	}
	const changed = "Raft leader changed: "
	suffix := string(data)
	start := strings.LastIndex(suffix, changed)
	if start < 0 {
		return 0, false
	}
	line, after, _ := strings.Cut(suffix[start:], "\n")
	_, number, _ := strings.Cut(line, " -> ")
	fields := strings.Fields(number)
	if len(fields) == 0 {
		return 0, false
	}
	leader, err := strconv.Atoi(fields[0])
	if err != nil {
		return 0, false
	}
	return leader, strings.Contains(after, "Start accepting requests as Raft leader")
}
