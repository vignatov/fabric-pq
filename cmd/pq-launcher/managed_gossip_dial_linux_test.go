// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/tls"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/stretchr/testify/require"
)

// managedGossipRelay controls only loopback gossip traffic. It forwards raw
// TCP and leaves transport credentials and gossip authentication to the peers.
type managedGossipRelay struct {
	listener net.Listener
	target   string
	mu       sync.Mutex
	clients  map[net.Conn]struct{}
	resume   chan struct{}
	waiting  int
	stopped  bool
}

func newManagedGossipRelay(t *testing.T, address, target string) *managedGossipRelay {
	t.Helper()
	listener, err := net.Listen("tcp", address)
	require.NoError(t, err)
	r := &managedGossipRelay{listener: listener, target: target, clients: make(map[net.Conn]struct{})}
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			go r.forward(client)
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		r.mu.Lock()
		defer r.mu.Unlock()
		r.stopped = true
		if r.resume != nil {
			close(r.resume)
		}
		for client := range r.clients {
			_ = client.Close()
		}
	})
	return r
}

func (r *managedGossipRelay) forward(client net.Conn) {
	defer client.Close()
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return
	}
	r.clients[client] = struct{}{}
	resume := r.resume
	if resume != nil {
		r.waiting++
	}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.clients, client)
		r.mu.Unlock()
	}()
	if resume != nil {
		<-resume
		r.mu.Lock()
		r.waiting--
		stopped := r.stopped
		r.mu.Unlock()
		if stopped {
			return
		}
	}
	server, err := net.DialTimeout("tcp", r.target, time.Second)
	if err != nil {
		return
	}
	defer server.Close()
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(server, client)
		_ = server.Close()
		close(done)
	}()
	_, _ = io.Copy(client, server)
	_ = client.Close()
	<-done
}

func (r *managedGossipRelay) pause() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.resume = make(chan struct{})
	for client := range r.clients {
		_ = client.Close()
	}
}

func (r *managedGossipRelay) release() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.resume != nil {
		close(r.resume)
		r.resume = nil
	}
}

func (r *managedGossipRelay) hasHeldDial() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.waiting > 0
}

func exerciseManagedGossipDialRevocation(t *testing.T, peers []*managedOrgPeer, previous, replacement *tls.Config, rotate func()) {
	t.Helper()
	waitManagedBilateralGossip(t, peers, 3)
	verifyGossipClientTrust(t, peers, previous, nil)
	before := captureManagedGossipCache(t, peers)
	for _, peer := range peers {
		peer.gossipRelay.pause()
		defer peer.gossipRelay.release()
	}

	var source int
	require.Eventually(t, func() bool {
		for i, peer := range peers {
			target := peers[1-i]
			log, err := os.ReadFile(peer.logPath)
			if err == nil && target.gossipRelay.hasHeldDial() &&
				strings.Contains(string(log[before[i].offset:]), "Gossip cache dial started endpoint="+target.gossipAddress+" generation=") {
				source = i
				return true
			}
		}
		return false
	}, 20*time.Second, 100*time.Millisecond, "no native outbound gossip dial reached the paused relay")
	sender, receiver := peers[source], peers[1-source]
	t.Logf("held native outbound gossip dial from %s to %s at %s", sender.mspID, receiver.mspID, receiver.gossipAddress)

	rotate()
	for _, peer := range peers {
		peer.waitForConfig(t, testfixture.ChannelID, 3)
	}
	verifyGossipClientTrust(t, peers, previous, replacement)
	require.True(t, receiver.gossipRelay.hasHeldDial(), "held relayed dial disappeared before authenticated publication")

	receiver.gossipRelay.release()
	var stale gossipTLSLink
	require.Eventually(t, func() bool {
		events, _, err := readManagedGossipCache(sender, receiver, before[source].offset)
		if err != nil || !events.fenced {
			return false
		}
		for link := range events.stale {
			if link.remote == receiver.gossipAddress && events.closed[link] && !events.admitted[link] {
				stale = link
				return true
			}
		}
		return false
	}, 20*time.Second, 100*time.Millisecond, "held dial never completed and was rejected as stale")
	t.Logf("%s discarded the authenticated stale dial local=%s remote=%s leaf=%s without caching it",
		sender.mspID, stale.local, stale.remote, stale.leaf)

	// Keep the reverse relay paused until the original dialer has cached an
	// authenticated connection to the same destination under the new trust.
	var fresh gossipTLSLink
	require.Eventually(t, func() bool {
		events, _, err := readManagedGossipCache(sender, receiver, before[source].offset)
		if err != nil {
			return false
		}
		for link := range events.cached {
			if link.remote == stale.remote && link.local != stale.local && link.leaf == stale.leaf {
				fresh = link
				return true
			}
		}
		return false
	}, 25*time.Second, 100*time.Millisecond, "no fresh authenticated outbound connection to the same gossip endpoint")
	sender.gossipRelay.release()
	waitManagedBilateralGossip(t, peers, 4)
	t.Logf("%s cached a fresh outbound gossip dial local=%s remote=%s leaf=%s TLS 1.3 X25519MLKEM768 verified ML-DSA-65 resumed=false",
		sender.mspID, fresh.local, fresh.remote, fresh.leaf)
}
