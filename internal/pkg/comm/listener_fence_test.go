/*
SPDX-License-Identifier: Apache-2.0
*/

package comm

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/stretchr/testify/require"
)

func TestJoinRootPublicationRetiresOnlyIfTrustCanChangeExistingConnections(t *testing.T) {
	options, _ := strictServerFixture(t)
	first, err := tlsgen.NewMLDSA65CA()
	require.NoError(t, err)
	second, err := tlsgen.NewMLDSA65CA()
	require.NoError(t, err)
	options.RequireClientCert = true
	options.ClientRootCAs = [][]byte{first.CertBytes()}
	server, err := NewGRPCServer("127.0.0.1:0", ServerConfig{SecOpts: options})
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Listener().Close() })

	retired := 0
	retire := func() error {
		retired++
		return nil
	}
	publish, err := server.PrepareJoinClientRootCAs([][]byte{second.CertBytes(), first.CertBytes()}, retire)
	require.NoError(t, err)
	require.NoError(t, publish())
	require.Zero(t, retired, "adding trust must preserve existing connections")

	publish, err = server.PrepareJoinClientRootCAs([][]byte{second.CertBytes()}, retire)
	require.NoError(t, err)
	require.NoError(t, publish())
	require.Equal(t, 1, retired, "removing trust must retire existing connections")

	// The check must use installed trust, including updates after preparation.
	publish, err = server.PrepareJoinClientRootCAs([][]byte{second.CertBytes()}, retire)
	require.NoError(t, err)
	require.NoError(t, server.SetClientRootCAs([][]byte{first.CertBytes()}))
	require.NoError(t, publish())
	require.Equal(t, 2, retired)
}

func TestStrictListenerFencesAndRetiresConnections(t *testing.T) {
	options, _ := strictServerFixture(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server, err := NewGRPCServerFromListener(listener, ServerConfig{SecOpts: options})
	require.NoError(t, err)
	defer listener.Close()
	accepted := make(chan net.Conn, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := server.Listener().Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})

	client, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer client.Close()
	var serverConn net.Conn
	select {
	case serverConn = <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("listener did not accept initial connection")
	}
	defer serverConn.Close()

	release, err := server.FenceAndRetireConnections()
	require.NoError(t, err)
	assertClosed := func(conn net.Conn) {
		t.Helper()
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
		_, err := conn.Read(make([]byte, 1))
		require.Error(t, err)
		var netErr net.Error
		require.False(t, errors.As(err, &netErr) && netErr.Timeout(), "connection timed out instead of closing")
	}
	assertClosed(client)
	blocked, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer blocked.Close()
	assertClosed(blocked)
	select {
	case conn := <-accepted:
		_ = conn.Close()
		t.Fatal("listener admitted a connection during the fence")
	default:
	}
	release()
	fresh, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer fresh.Close()
	select {
	case conn := <-accepted:
		require.NoError(t, conn.Close())
	case <-time.After(5 * time.Second):
		t.Fatal("listener did not admit connection after release")
	}
}
