// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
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

	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/stretchr/testify/require"
)

func pq44CheckPublicPackage(t *testing.T, data []byte, packageID string) {
	t.Helper()
	readArchive := func(data []byte) map[string][]byte {
		t.Helper()
		gzipReader, err := gzip.NewReader(bytes.NewReader(data))
		require.NoError(t, err)
		defer gzipReader.Close()
		archive := tar.NewReader(gzipReader)
		files := map[string][]byte{}
		for {
			header, err := archive.Next()
			if errors.Is(err, io.EOF) {
				return files
			}
			require.NoError(t, err)
			require.Equal(t, byte(tar.TypeReg), header.Typeflag)
			require.NotContains(t, files, header.Name)
			files[header.Name], err = io.ReadAll(archive)
			require.NoError(t, err)
			require.False(t, bytes.Contains(files[header.Name], []byte("PRIVATE KEY-----")), "%s contains private key material", header.Name)
		}
	}
	outer := readArchive(data)
	require.Len(t, outer, 2)
	require.JSONEq(t, "{\"type\":\"ccaas\",\"label\":\"b3-assets\",\"path\":\"\"}", string(outer["metadata.json"]))
	inner := readArchive(outer["code.tar.gz"])
	require.Len(t, inner, 1)
	require.JSONEq(t, "{\"tls_required\":true,\"client_auth_required\":false,\"dial_timeout\":\"3s\"}", string(inner["connection.json"]))
	t.Logf("PQ44 public fixture package=%s entries=metadata.json,code.tar.gz/connection.json", packageID)
}

func pq44CCAASInvocation(t *testing.T, peer *managedOrgPeer, service *b3CCAAS, log string, identity b3CCAASSnapshot, packageID, txID string) string {
	t.Helper()
	const strict = "version=0x304 group=X25519MLKEM768 resumed=false"
	prefix := fmt.Sprintf("Shim completed transaction tls channel=%s txid=%s package=%s local=", testfixture.ChannelID, txID, packageID)
	suffix := fmt.Sprintf(" remote=%s leaf=%s %s", service.address, b3Leaf(t, identity.server), strict)
	line := b3WaitLog(t, peer.logPath, prefix, suffix)
	_, fields, ok := strings.Cut(line, prefix)
	require.True(t, ok)
	local, _, ok := strings.Cut(fields, suffix)
	require.True(t, ok)
	_, _, err := net.SplitHostPort(local)
	require.NoError(t, err)
	b3WaitLog(t, log, fmt.Sprintf("CCAAS Connect package=%s local=%s remote=%s client_leaf=%s %s",
		packageID, service.address, local, b3Leaf(t, identity.client), strict))
	t.Logf("PQ44 CCAAS tx=%s org=%s package=%s peer=%s service=%s server_leaf=%s client_leaf=%s %s",
		txID, peer.mspID, packageID, local, service.address, b3Leaf(t, identity.server), b3Leaf(t, identity.client), strict)
	return local
}

func pq44VerifyCCAASStartup(t *testing.T, peer *managedOrgPeer, service *b3CCAAS, packageID, slot string, identity b3CCAASSnapshot) {
	t.Helper()
	dir := filepath.Join(service.peerDir, slot)
	replacement, err := identity.ca.NewClientCertKeyPair()
	require.NoError(t, err)
	b3Write(t, dir, "different-key.pem", replacement.Key)
	path := filepath.Join(dir, "peer.json")
	original, err := os.ReadFile(path)
	require.NoError(t, err)
	for _, tc := range []struct {
		name, field, value, reason string
		probe                      bool
	}{
		{"snapshot-missing-key", "private_key", "missing-key.pem", "load service private key", false},
		{"snapshot-mismatched-key", "private_key", "different-key.pem", "invalid service certificate or private key", false},
		{"startup-hostname", "server_name", "127.0.0.2", "certificate is valid for 127.0.0.1, not 127.0.0.2", true},
		{"startup-leaf-pin", "server_leaf", strings.Repeat("a", 64), "unexpected verified CCAAS server certificate", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var descriptor struct {
				Connections map[string]map[string]string
			}
			require.NoError(t, json.Unmarshal(original, &descriptor))
			descriptor.Connections[packageID][tc.field] = tc.value
			modified, err := json.Marshal(map[string]any{"connections": descriptor.Connections})
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, modified, 0o600))
			t.Cleanup(func() { require.NoError(t, os.WriteFile(path, original, 0o600)) })

			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPQ40EManagedOrdererRestart$")
			cmd.Env = peer.launchEnvironment
			out, err := cmd.CombinedOutput()
			require.Error(t, err)
			require.NoError(t, ctx.Err())
			require.Contains(t, string(out), "managed CCAAS startup:")
			require.Contains(t, string(out), tc.reason)
			require.NotContains(t, string(out), "Authenticated managed CCAAS startup policy")
			if tc.probe {
				require.Contains(t, string(out), "strict CCAAS readiness for "+packageID)
			} else {
				require.NotContains(t, string(out), "strict CCAAS readiness")
			}
			t.Logf("PQ44 CCAAS startup case=%s endpoint=%s reason=%q", tc.name, service.address, tc.reason)
		})
	}
}

func pq44OperationsIdentity(t *testing.T) (tlsgen.CA, tls.Certificate, string) {
	t.Helper()
	ca, err := tlsgen.NewMLDSA65CA()
	require.NoError(t, err)
	pair, err := ca.NewClientCertKeyPair()
	require.NoError(t, err)
	return ca, mustManagedKeyPair(t, pair), b3Write(t, t.TempDir(), "operations-ca.pem", ca.CertBytes())
}

func pq44OperationsClient(base *tls.Config, identity tls.Certificate) *tls.Config {
	config := base.Clone()
	config.Certificates = []tls.Certificate{identity}
	return config
}

// Use one connection per request so the TLS alert and the native listener's
// diagnostic can be matched by the client's socket address.
func pq44VerifyOperations(t *testing.T, address, log string, config *tls.Config, ca tlsgen.CA, foreign *tls.Certificate, serverHash [sha256.Size]byte) {
	t.Helper()
	classical := newManagedClassicalClientCertificate(t, ca)
	type versionReply struct {
		status int
		tls    tls.ConnectionState
	}
	probe := func(t *testing.T, cfg *tls.Config, getVersion bool) (*versionReply, string, error) {
		t.Helper()
		raw, err := net.DialTimeout("tcp", address, 3*time.Second)
		require.NoError(t, err)
		defer raw.Close()
		local := raw.LocalAddr().String()
		require.NoError(t, raw.SetDeadline(time.Now().Add(3*time.Second)))
		conn := tls.Client(raw, cfg)
		if err := conn.HandshakeContext(t.Context()); err != nil {
			return nil, local, err
		}
		if !getVersion {
			// A TLS 1.3 client can finish locally before the server processes
			// the client certificate. Read its alert before writing HTTP data.
			_, err := conn.Read(make([]byte, 1))
			return nil, local, err
		}
		_, err = fmt.Fprintf(conn, "GET /version HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", address)
		if err != nil {
			return nil, local, err
		}
		response, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			return nil, local, err
		}
		defer response.Body.Close()
		_, err = io.Copy(io.Discard, response.Body)
		require.NoError(t, err)
		return &versionReply{status: response.StatusCode, tls: conn.ConnectionState()}, local, nil
	}
	serverName, _, err := net.SplitHostPort(address)
	require.NoError(t, err)
	config = config.Clone()
	config.ServerName = serverName

	t.Run("verified-version", func(t *testing.T) {
		response, _, err := probe(t, config, true)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, response.status)
		verifyManagedTLSState(t, "PQ44 operations GET "+address+"/version", &response.tls, nil)
		require.Equal(t, serverHash, sha256.Sum256(response.tls.VerifiedChains[0][0].Raw))
		t.Logf("PQ44 operations GET %s/version status=200 client_leaf=%x", address, sha256.Sum256(config.Certificates[0].Certificate[0]))
	})

	for _, tc := range []struct {
		name, alert, reason string
		leaf                *tls.Certificate
	}{
		{"tls12", "protocol version", "client offered only unsupported versions: [303]", nil},
		{"classical-group", "handshake failure", "no key exchanges supported by both client and server", nil},
		{"missing-client", "certificate required", "client didn't provide a certificate", nil},
		{"classical-leaf", "bad certificate", "not ML-DSA-65", &classical},
		{"untrusted-client-root", "unknown certificate authority", "certificate signed by unknown authority", foreign},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Clone()
			var presented bool
			switch tc.name {
			case "tls12":
				cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
			case "classical-group":
				cfg.CurvePreferences = []tls.CurveID{tls.X25519}
			case "missing-client":
				cfg.Certificates = nil
			default:
				cfg.Certificates = nil
				cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					presented = true
					return tc.leaf, nil
				}
			}
			response, local, err := probe(t, cfg, false)
			require.Nil(t, response)
			require.ErrorContains(t, err, "remote error: tls: "+tc.alert)
			b3WaitLog(t, log, "TLS handshake error from "+local+":", tc.reason)
			if tc.leaf != nil {
				require.True(t, presented, "TLS did not request the intended client certificate")
				t.Logf("PQ44 operations endpoint=%s client=%s client_leaf=%x case=%s reason=%q",
					address, local, sha256.Sum256(tc.leaf.Certificate[0]), tc.name, tc.reason)
			} else {
				t.Logf("PQ44 operations endpoint=%s client=%s case=%s reason=%q", address, local, tc.name, tc.reason)
			}
		})
	}
}

func pq44VerifyBaselineOperations(t *testing.T, address string, config *tls.Config) {
	t.Helper()
	transport := &http.Transport{TLSClientConfig: config.Clone(), DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	response, err := client.Get("https://" + address + "/version")
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
	require.Equal(t, uint16(tls.VersionTLS12), response.TLS.Version)
	require.NotEmpty(t, response.TLS.VerifiedChains)
	t.Logf("PQ44 baseline operations address=%s status=200 version=0x303", address)
}
