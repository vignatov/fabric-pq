//go:build linux

// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/rollout"
)

func TestRevokedClientProbeRequiresRemoteTLSRefusal(t *testing.T) {
	ca, err := tlsgen.NewMLDSA65CA()
	if err != nil {
		t.Fatal(err)
	}
	server, err := ca.NewServerCertKeyPair("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	authorized, err := ca.NewClientCertKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := ca.NewClientCertKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	revokedTLS, err := tls.X509KeyPair(revoked.Cert, revoked.Key)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	roots := filepath.Join(root, "roots.pem")
	certificate := filepath.Join(root, "revoked.pem")
	key := filepath.Join(root, "revoked-key.pem")
	writeFile := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(roots, ca.CertBytes())
	writeFile(certificate, revoked.Cert)
	writeFile(key, revoked.Key)
	revokedLeaf := fmt.Sprintf("%x", sha256.Sum256(revokedTLS.Certificate[0]))
	allowedLeaf := sha256.Sum256(mustTLSCert(t, authorized).Certificate[0])
	revokedDigest := sha256.Sum256(revokedTLS.Certificate[0])
	if allowedLeaf == revokedDigest {
		t.Fatal("fixture generated identical administration client leaves")
	}
	member := &rollout.Member{
		AdminServerName: "127.0.0.1",
		CurrentClient: rollout.AdminAccess{
			CA: roots, Certificate: certificate, PrivateKey: key, ClientLeaf: revokedLeaf,
		},
		Replacement: rollout.SnapshotPlan{
			ServerLeaf:        fmt.Sprintf("%x", sha256.Sum256(mustTLSCert(t, server).Certificate[0])),
			ReplacementClient: rollout.AdminAccess{CA: roots},
		},
	}
	verifier := &nativeVerifier{}

	member.AdminAddress = startStrictAdminProbeServer(t, ca.CertBytes(), server, map[[sha256.Size]byte]bool{allowedLeaf: true})
	if err := verifier.rejectRevokedClient(t.Context(), member); err != nil {
		t.Fatalf("valid revoked client was not remotely refused: %v", err)
	}

	writeFile(certificate, []byte("invalid certificate"))
	err = verifier.rejectRevokedClient(t.Context(), member)
	if err == nil || !strings.Contains(err.Error(), "parse revoked") {
		t.Fatalf("local revoked-client corruption was not rejected: %v", err)
	}

	writeFile(certificate, revoked.Cert)
	member.AdminAddress = startStrictAdminProbeServer(t, ca.CertBytes(), server, map[[sha256.Size]byte]bool{
		allowedLeaf:                              true,
		sha256.Sum256(revokedTLS.Certificate[0]): true,
	})
	err = verifier.rejectRevokedClient(t.Context(), member)
	if err == nil || !strings.Contains(err.Error(), "accepted the revoked") {
		t.Fatalf("server acceptance of revoked client was not rejected: %v", err)
	}
}

func startStrictAdminProbeServer(t *testing.T, caPEM []byte, server *tlsgen.CertKeyPair, allowed map[[sha256.Size]byte]bool) string {
	t.Helper()
	pair := mustTLSCert(t, server)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("append client roots")
	}
	base := &tls.Config{
		Certificates: []tls.Certificate{pair},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    roots,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
				return errors.New("missing client chain")
			}
			if !allowed[sha256.Sum256(state.VerifiedChains[0][0].Raw)] {
				return errors.New("client is not authorized")
			}
			return nil
		},
	}
	config, err := pqtls.ServerConfig(base)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	httpServer := &http.Server{
		Handler: http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			writer.WriteHeader(http.StatusOK)
		}),
	}
	t.Cleanup(func() { _ = httpServer.Close() })
	go func() { _ = httpServer.Serve(tls.NewListener(adminProbeListener{listener}, config)) }()
	return listener.Addr().String()
}

type adminProbeListener struct {
	*net.TCPListener
}

func (l adminProbeListener) Accept() (net.Conn, error) {
	conn, err := l.AcceptTCP()
	if err != nil {
		return nil, err
	}
	return adminProbeConn{conn}, nil
}

type adminProbeConn struct {
	*net.TCPConn
}

func (c adminProbeConn) Close() error {
	// Let the client read the TLS alert even if its first HTTP write is in
	// flight. An immediate close with unread data can reset the loopback TCP connection.
	if c.CloseWrite() == nil && c.SetReadDeadline(time.Now().Add(time.Second)) == nil {
		_, _ = io.Copy(io.Discard, c.TCPConn)
	}
	return c.TCPConn.Close()
}

func mustTLSCert(t *testing.T, pair *tlsgen.CertKeyPair) tls.Certificate {
	t.Helper()
	certificate, err := tls.X509KeyPair(pair.Cert, pair.Key)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}
