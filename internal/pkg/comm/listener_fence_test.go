/*
SPDX-License-Identifier: Apache-2.0
*/

package comm

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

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
