/*
SPDX-License-Identifier: Apache-2.0
*/

package comm

import (
	"context"
	"errors"
	"net"
	"sync"

	"google.golang.org/grpc/peer"
)

type revocableListener struct {
	net.Listener
	mu         sync.Mutex
	fenced     bool
	generation uint64
	conns      map[*revocableConn]struct{}
}

type revocableAddr struct {
	net.Addr
	abort      func()
	generation uint64
}

type revocableConn struct {
	net.Conn
	remote    *revocableAddr
	listener  *revocableListener
	closeOnce sync.Once
	closeErr  error
}

func (l *revocableListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		l.mu.Lock()
		if l.fenced {
			l.mu.Unlock()
			_ = conn.Close()
			continue
		}
		wrapped := &revocableConn{Conn: conn, listener: l}
		wrapped.remote = &revocableAddr{Addr: conn.RemoteAddr(), generation: l.generation, abort: sync.OnceFunc(func() {
			// Drop pending writes and interrupt blocked gRPC sends.
			if tcp, ok := conn.(*net.TCPConn); ok {
				_ = tcp.SetLinger(0)
			}
			_ = wrapped.Close()
		})}
		if l.conns == nil {
			l.conns = make(map[*revocableConn]struct{})
		}
		l.conns[wrapped] = struct{}{}
		l.mu.Unlock()
		return wrapped, nil
	}
}

func (c *revocableConn) RemoteAddr() net.Addr { return c.remote }

func (c *revocableConn) Close() error {
	c.closeOnce.Do(func() {
		c.listener.mu.Lock()
		delete(c.listener.conns, c)
		c.listener.mu.Unlock()
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}

// FenceAndRetire closes accepted connections and rejects new accepts until
// release. The protected activation owner must close admission first and
// publish validated trust before release.
func (l *revocableListener) FenceAndRetire() (func(), error) {
	l.mu.Lock()
	if l.fenced {
		l.mu.Unlock()
		return nil, errors.New("strict listener is already fenced")
	}
	l.fenced = true
	l.generation++
	connections := make([]*revocableConn, 0, len(l.conns))
	for conn := range l.conns {
		connections = append(connections, conn)
	}
	l.mu.Unlock()
	for _, conn := range connections {
		conn.remote.abort()
	}
	return sync.OnceFunc(func() {
		l.mu.Lock()
		l.fenced = false
		l.mu.Unlock()
	}), nil
}

// ServerTransportGeneration returns the generation captured when a managed
// listener accepted this RPC's connection.
func ServerTransportGeneration(ctx context.Context) (uint64, bool) {
	remote, ok := peer.FromContext(ctx)
	if !ok {
		return 0, false
	}
	address, ok := remote.Addr.(*revocableAddr)
	if !ok {
		return 0, false
	}
	return address.generation, true
}

// AbortProtectedConnection interrupts writes on a revocable server connection.
func AbortProtectedConnection(ctx context.Context) {
	if p, ok := peer.FromContext(ctx); ok {
		if address, ok := p.Addr.(*revocableAddr); ok {
			address.abort()
		}
	}
}

// RetainProtectedStream transfers a lease to a streaming gRPC call on a
// strict listener. Revocation aborts the underlying transport, including any
// writes blocked by HTTP/2 flow control. Multiplexed calls on that connection
// must reconnect. If this returns false, the caller still owns the lease.
func RetainProtectedStream(ctx, generation context.Context, release func()) bool {
	p, ok := peer.FromContext(ctx)
	if !ok || generation == nil || release == nil {
		return false
	}
	address, ok := p.Addr.(*revocableAddr)
	if !ok {
		return false
	}
	aborted := make(chan struct{})
	stop := context.AfterFunc(generation, func() {
		defer close(aborted)
		address.abort()
	})
	if retainUntilRPCEnd(ctx, false, func() {
		if !stop() {
			<-aborted
		}
		release()
	}) {
		return true
	}
	stop()
	return false
}
