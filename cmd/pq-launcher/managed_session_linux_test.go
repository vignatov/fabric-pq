// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

func verifyManagedListenerDisablesTickets(t *testing.T, endpoint string, clientTLS *tls.Config) {
	t.Helper()
	client := clientTLS.Clone()
	client.NextProtos = []string{"h2"}
	client.ServerName = "127.0.0.1"
	client.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	for attempt := range 2 {
		func() {
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}, "tcp", endpoint, client)
			require.NoError(t, err)
			defer conn.Close()
			require.NoError(t, conn.SetDeadline(time.Now().Add(4*time.Second)))
			_, err = io.WriteString(conn, http2.ClientPreface)
			require.NoError(t, err)
			framer := http2.NewFramer(conn, conn)
			require.NoError(t, framer.WriteSettings())
			frame, err := framer.ReadFrame()
			require.NoError(t, err)
			require.IsType(t, &http2.SettingsFrame{}, frame)
			state := conn.ConnectionState()
			verifyManagedTLSState(t, "session-ticket probe "+endpoint, &state, nil)
			_, cached := client.ClientSessionCache.Get(client.ServerName)
			require.False(t, cached, "attempt %d stored a session ticket from %s", attempt+1, endpoint)
		}()
	}
	t.Logf("managed listener %s issued no session tickets on two connections", endpoint)
}

func verifyManagedPeerTLSNegatives(t *testing.T, endpoint string, clientTLS *tls.Config, ca tlsgen.CA) {
	t.Helper()
	classical := newManagedClassicalClientCertificate(t, ca)
	for _, probe := range []struct {
		name, cause string
		configure   func(*tls.Config)
	}{
		{"TLS 1.2", "protocol version", func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 }},
		{"X25519 only", "handshake", func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }},
		{"missing client leaf", "certificate", func(c *tls.Config) { c.Certificates = nil }},
		{"trusted classical client leaf", "certificate", func(c *tls.Config) { c.Certificates = []tls.Certificate{classical} }},
	} {
		client := clientTLS.Clone()
		client.NextProtos = []string{"h2"}
		probe.configure(client)
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}, "tcp", endpoint, client)
		if err == nil {
			require.NoError(t, conn.SetDeadline(time.Now().Add(4*time.Second)))
			_, err = io.WriteString(conn, http2.ClientPreface)
			if err == nil {
				_, err = http2.NewFramer(conn, conn).ReadFrame()
			}
			_ = conn.Close()
		}
		require.Errorf(t, err, "managed peer accepted %s", probe.name)
		require.Contains(t, strings.ToLower(err.Error()), probe.cause)
		t.Logf("managed peer listener refused %s: %v", probe.name, err)
	}
}

func newManagedClassicalClientCertificate(t *testing.T, ca tlsgen.CA) tls.Certificate {
	t.Helper()
	classicalKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootBlock, _ := pem.Decode(ca.CertBytes())
	require.NotNil(t, rootBlock)
	rootCert, err := x509.ParseCertificate(rootBlock.Bytes)
	require.NoError(t, err)
	classicalDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "classical-client"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, rootCert, classicalKey.Public(), ca.Signer())
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{classicalDER}, PrivateKey: classicalKey}
}
