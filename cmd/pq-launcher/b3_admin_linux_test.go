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
	"strings"
	"testing"
	"time"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/stretchr/testify/require"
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
	require.NoError(t, os.WriteFile(path, data, 0600))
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
	require.NoError(t, os.Mkdir(path, 0700))
	return path
}

func b3StageServer(t *testing.T, root, name string, pair *tlsgen.CertKeyPair, clientCA tlsgen.CA, client *tlsgen.CertKeyPair) string {
	t.Helper()
	dir := filepath.Join(root, name)
	require.NoError(t, os.Mkdir(dir, 0700))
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
	root := b3PrivateDir(t)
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
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Getenv("PQ40B3_OSNADMIN"), "channel", "list", "-o", address,
		"--channelID", testfixture.ChannelID,
		"--ca-file", filepath.Join(c.dir, "server-roots.pem"),
		"--client-cert", filepath.Join(c.dir, "client-cert.pem"),
		"--client-key", filepath.Join(c.dir, "client-key.pem"))
	cmd.Env = append(os.Environ(), pqtls.ProfileEnv+"="+pqtls.ProfileV1, "FABRIC_LOGGING_SPEC=osnadmin.tls=debug:info")
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", output)
	require.Contains(t, string(output), "Status: 200")
	require.Contains(t, string(output), testfixture.ChannelID)
	require.Contains(t, string(output), "active")
	t.Logf("B3-P06 B3-P07 osnadmin list address=%s server_leaf=%s client_leaf=%s", address, b3Leaf(t, c.server), b3Leaf(t, c.client))
}

func (c *b3AdminSnapshot) checkClassicalRejected(t *testing.T, address string) {
	t.Helper()
	config := c.clientTLS(t)
	config.CurvePreferences = []tls.CurveID{tls.X25519}
	transport := &http.Transport{TLSClientConfig: config, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	reply, err := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Get("https://" + address + "/participation/v1/channels")
	if reply != nil {
		reply.Body.Close()
	}
	require.ErrorContains(t, err, "remote error: tls: handshake failure")
	t.Logf("B3-N15 orderer admin refused classical-only exchange address=%s", address)
}

func (c *b3AdminSnapshot) checkRejected(t *testing.T, address string, pair *tlsgen.CertKeyPair) {
	t.Helper()
	config := c.clientTLS(t)
	config.Certificates = []tls.Certificate{mustManagedKeyPair(t, pair)}
	transport := &http.Transport{TLSClientConfig: config, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	reply, err := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Get("https://" + address + "/participation/v1/channels")
	if reply != nil {
		reply.Body.Close()
	}
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "remote error: tls:")
	t.Logf("B3-N17 admin rejected client_leaf=%s address=%s error=%v", b3Leaf(t, pair), address, err)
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
