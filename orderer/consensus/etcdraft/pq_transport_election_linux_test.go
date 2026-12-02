// SPDX-License-Identifier: Apache-2.0

package etcdraft

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"code.cloudfoundry.org/clock"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-lib-go/common/metrics/disabled"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	raftprotos "github.com/hyperledger/fabric-protos-go-apiv2/orderer/etcdraft"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/orderer/common/cluster"
	"github.com/hyperledger/fabric/orderer/consensus/mocks"
	"github.com/hyperledger/fabric/orderer/mocks/common/blockcutter"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"go.etcd.io/raft/v3"
)

type fencedElectionSupport struct {
	*mocks.FakeConsenterSupport
	channel *activation.Channel
}

func (s fencedElectionSupport) OrdererActivation() *activation.Channel { return s.channel }

type fencedElectionRPC struct {
	consensus        func(uint64, *orderer.ConsensusRequest) error
	baselineAttempts atomic.Int32
	forward          func(context.Context, *activation.Gate, context.Context, uint64, *orderer.SubmitRequest, func(error)) error
}

func (r *fencedElectionRPC) SendConsensus(dest uint64, req *orderer.ConsensusRequest) error {
	return r.consensus(dest, req)
}

func (r *fencedElectionRPC) SendSubmit(uint64, *orderer.SubmitRequest, func(error)) error {
	r.baselineAttempts.Add(1)
	return errors.New("unexpected baseline forwarding")
}

type fencedElectionConfigurator struct{}

func (fencedElectionConfigurator) Configure(string, []cluster.RemoteNode) {}

func (r *fencedElectionRPC) SendSubmitWithGeneration(ctx context.Context, gate *activation.Gate, generation context.Context, dest uint64, req *orderer.SubmitRequest, report func(error)) error {
	return r.forward(ctx, gate, generation, dest, req, report)
}

func TestPQ40B2RaftElectionWhileTransportFenced(t *testing.T) {
	const timeout = 10 * time.Second
	const poll = 10 * time.Millisecond

	fixture := testfixture.New(t)
	genesis := testfixture.TransportGenesis(t)
	config := testfixture.Config(t, genesis)
	ids := []uint64{1, 2, 3}
	ca, err := tlsgen.NewMLDSA65CA()
	require.NoError(t, err)
	consenters := make(map[uint64]*raftprotos.Consenter, len(ids))
	var members []*raftprotos.Consenter
	for _, id := range ids {
		leaf, err := ca.NewServerCertKeyPair("127.0.0.1")
		require.NoError(t, err)
		consenters[id] = &raftprotos.Consenter{Host: "127.0.0.1", Port: uint32(7050 + id), ServerTlsCert: leaf.Cert, ClientTlsCert: leaf.Cert}
		members = append(members, consenters[id])
	}

	metadata := &raftprotos.ConfigMetadata{
		Consenters: members,
		Options:    &raftprotos.Options{TickInterval: "25ms", ElectionTick: 20, HeartbeatTick: 2, MaxInflightBlocks: 16},
	}
	config.GetChannelGroup().GetGroups()[channelconfig.OrdererGroupKey].GetValues()[channelconfig.ConsensusTypeKey].Value =
		protoutil.MarshalOrPanic(&orderer.ConsensusType{Type: "etcdraft", Metadata: protoutil.MarshalOrPanic(metadata)})
	genesis.Data.Data[0] = protoutil.MarshalOrPanic(fixture.Envelope(t, &cb.ConfigEnvelope{Config: config}))
	genesis.Header.DataHash = protoutil.ComputeBlockDataHash(genesis.GetData())
	anchorName := fmt.Sprintf("genesis-%x", sha256.Sum256([]byte(testfixture.ChannelID)))
	anchor := fmt.Appendf(nil, "\"%x\"", protoutil.BlockHeaderHash(genesis.GetHeader()))

	type replica struct {
		chain      *Chain
		rpc        *fencedElectionRPC
		inbox      chan func()
		firstBlock atomic.Pointer[cb.Block]
		height     atomic.Uint64
	}
	replicas := make(map[uint64]*replica, len(ids))
	for _, id := range ids {
		replicas[id] = &replica{inbox: make(chan func(), 256)}
	}
	for _, id := range ids {
		member := replicas[id]
		member.height.Store(1)
		dir := t.TempDir()
		store, err := activation.OpenStore(dir, nil)
		require.NoError(t, err)
		nodeID := fmt.Sprintf("orderer%d", id)
		fixture.ProvisionForNode(t, store, config, nodeID)
		require.NoError(t, os.WriteFile(filepath.Join(dir, anchorName), anchor, 0o600))
		block := func(number uint64) *cb.Block {
			switch number {
			case 0:
				return genesis
			case 1:
				return member.firstBlock.Load()
			default:
				return nil
			}
		}
		controller := fixture.Channel(store, activation.Ledger{
			LatestConfig: func() (*cb.Block, error) { return genesis, nil },
			Block:        func(number uint64) (*cb.Block, error) { return block(number), nil },
			Height:       func() (uint64, error) { return member.height.Load(), nil },
			Sync:         func() error { return nil },
		})
		fake := &mocks.FakeConsenterSupport{}
		fake.ChannelIDReturns(controller.ID)
		fake.HeightCalls(member.height.Load)
		fake.BlockCalls(block)
		fake.WriteBlockCalls(func(b *cb.Block, _ []byte) {
			member.firstBlock.CompareAndSwap(nil, b)
			member.height.Add(1)
		})
		controller.Node = nodeID
		bundle, err := channelconfig.NewBundle(controller.ID, config, fixture.Crypto)
		require.NoError(t, err)
		settings, ok := bundle.OrdererConfig()
		require.True(t, ok)
		fake.SharedConfigReturns(settings)
		cutter := blockcutter.NewReceiver()
		cutter.SetCutNext(true)
		close(cutter.Block)
		fake.BlockCutterReturns(cutter)

		member.rpc = &fencedElectionRPC{consensus: func(dest uint64, req *orderer.ConsensusRequest) error {
			target := replicas[dest]
			select {
			case target.inbox <- func() { _ = target.chain.Consensus(req, id) }:
				return nil
			case <-target.chain.doneC:
				return ErrChainHalting
			}
		}}
		member.chain, err = NewChain(fencedElectionSupport{fake, &controller}, Options{
			RaftID: id, Clock: clock.NewClock(), MemoryStorage: raft.NewMemoryStorage(),
			TickInterval: 25 * time.Millisecond, ElectionTick: 20, HeartbeatTick: 2,
			EvictionSuspicion: DefaultEvictionSuspicion, Cert: consenters[id].GetServerTlsCert(),
			MaxSizePerMsg: 1024 * 1024, MaxInflightBlocks: 16, RPCTimeout: timeout,
			BlockMetadata: &raftprotos.BlockMetadata{ConsenterIds: ids, NextConsenterId: 4}, Consenters: consenters,
			WALDir: filepath.Join(dir, "wal"), SnapDir: filepath.Join(dir, "snapshot"),
			Metrics: NewMetrics(&disabled.Provider{}), Logger: flogging.MustGetLogger("pq40b2.raft.fence"),
		}, fencedElectionConfigurator{}, member.rpc, fixture.Crypto, nil, func() {}, nil)
		require.NoError(t, err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	var receivers sync.WaitGroup
	defer func() { cancel(); receivers.Wait() }()
	for _, member := range replicas {
		member.chain.Start()
		defer member.chain.Halt()
		receivers.Go(func() {
			for {
				select {
				case message := <-member.inbox:
					message()
				case <-ctx.Done():
					return
				}
			}
		})
	}

	for _, member := range replicas {
		select {
		case <-member.chain.startC:
		case <-member.chain.doneC:
			t.Fatal("protected chain stopped during startup")
		case <-time.After(timeout):
			t.Fatal("protected chain did not start")
		}
	}

	var originalLeader, originalTerm uint64
	require.Eventually(t, func() bool {
		status := replicas[1].chain.Node.Status()
		if status.Lead == raft.None {
			return false
		}
		for _, member := range replicas {
			if member.chain.lastKnownLeader.Load() != status.Lead || !member.chain.activation.Ready() {
				return false
			}
		}
		originalLeader, originalTerm = status.Lead, status.GetTerm()
		return true
	}, timeout, poll, "initial protected quorum did not open")
	replacementID := originalLeader%3 + 1
	follower := replicas[replacementID%3+1]
	_, oldGeneration, release, ok := follower.chain.activation.Gate.Acquire()
	require.True(t, ok)
	release()

	oldForwardStarted := make(chan uint64, 1)
	forwarded := make(chan uint64, 1)
	var forwardAttempts atomic.Int32
	follower.rpc.forward = func(ctx context.Context, gate *activation.Gate, generation context.Context, dest uint64, req *orderer.SubmitRequest, report func(error)) error {
		forwardAttempts.Add(1)
		_, _, release, ok := gate.AcquireMatching(generation)
		if !ok {
			return errors.New("transport received a stale generation")
		}
		defer release()
		if generation == oldGeneration {
			oldForwardStarted <- dest
			<-ctx.Done()
			return ctx.Err()
		}
		forwarded <- dest
		report(replicas[dest].chain.Submit(req, follower.chain.raftID))
		return nil
	}
	request := func(data string) *orderer.SubmitRequest {
		return &orderer.SubmitRequest{Channel: follower.chain.channelID, Payload: &cb.Envelope{
			Payload: protoutil.MarshalOrPanic(&cb.Payload{
				Header: &cb.Header{ChannelHeader: protoutil.MarshalOrPanic(&cb.ChannelHeader{
					Type: int32(cb.HeaderType_ENDORSER_TRANSACTION), ChannelId: follower.chain.channelID,
				})},
				Data: []byte(data),
			}),
		}}
	}
	interrupted := request("interrupted before election")
	result := make(chan error, 1)
	go func() { result <- follower.chain.submitWithGeneration(interrupted, oldGeneration) }()
	select {
	case dest := <-oldForwardStarted:
		require.Equal(t, originalLeader, dest)
	case <-time.After(timeout):
		t.Fatal("forwarding to the original leader never started")
	}

	var releaseFences []func()
	for _, id := range ids {
		unfence, err := replicas[id].chain.activation.Store.FenceTransportAdmission()
		require.NoError(t, err)
		releaseFences = append(releaseFences, unfence)
		defer unfence()
	}
	select {
	case err := <-result:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(timeout):
		t.Fatal("fence did not cancel forwarding")
	}

	// Native Raft leadership transfer sends TimeoutNow and requires a real vote.
	// Keep all admission fences held until every replica sees the newer term.
	transferCtx, cancelTransfer := context.WithTimeout(t.Context(), timeout)
	defer cancelTransfer()
	replicas[originalLeader].chain.Node.TransferLeadership(transferCtx, originalLeader, replacementID)
	require.Eventually(t, func() bool {
		for _, member := range replicas {
			status := member.chain.Node.Status()
			if status.GetTerm() <= originalTerm || status.Lead != replacementID || member.chain.lastKnownLeader.Load() != replacementID {
				return false
			}
		}
		return replicas[replacementID].chain.Node.Status().RaftState == raft.StateLeader
	}, timeout, poll, "the new leader was not elected while the fences were held")
	t.Logf("elected Raft leader %d in term %d with fences held (previous leader %d in term %d)",
		replacementID, replicas[replacementID].chain.Node.Status().GetTerm(), originalLeader, originalTerm)
	for _, member := range replicas {
		require.False(t, member.chain.activation.Ready())
		require.ErrorContains(t, member.chain.Submit(request("fresh submission while fenced"), 0), "admission is closed")
		require.Equal(t, uint64(1), member.height.Load())
	}
	require.ErrorContains(t, follower.chain.submitWithGeneration(interrupted, oldGeneration), "admission is closed or stale")
	require.EqualValues(t, 1, forwardAttempts.Load())

	for _, unfence := range releaseFences {
		unfence()
	}
	require.Eventually(t, func() bool {
		for _, member := range replicas {
			if !member.chain.activation.Ready() {
				return false
			}
		}
		return true
	}, timeout, poll, "the new quorum did not reopen protected admission")
	require.ErrorContains(t, follower.chain.submitWithGeneration(interrupted, oldGeneration), "admission is closed or stale")
	require.EqualValues(t, 1, forwardAttempts.Load(), "stale request reached the transport after recovery")

	fresh := request("fresh submission after recovery")
	require.NoError(t, follower.chain.Submit(fresh, 0))
	select {
	case dest := <-forwarded:
		require.Equal(t, replacementID, dest)
	case <-time.After(timeout):
		t.Fatal("fresh submission did not reach the transport")
	}
	for _, member := range replicas {
		require.Eventually(t, func() bool { return member.height.Load() == 2 }, timeout, poll)
		b := member.firstBlock.Load()
		require.Equal(t, protoutil.BlockHeaderHash(genesis.GetHeader()), b.GetHeader().GetPreviousHash())
		require.Equal(t, [][]byte{protoutil.MarshalOrPanic(fresh.GetPayload())}, b.GetData().GetData())
		require.Zero(t, member.rpc.baselineAttempts.Load(), "protected submit used baseline forwarding")
	}
	require.EqualValues(t, 2, forwardAttempts.Load(), "only the original attempt and the fresh submission should reach transport")
}
