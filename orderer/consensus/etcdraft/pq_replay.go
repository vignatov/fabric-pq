// SPDX-License-Identifier: Apache-2.0

package etcdraft

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"

	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/orderer/etcdraft"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/orderer/common/types"
	"github.com/hyperledger/fabric/protoutil"
	"go.etcd.io/raft/v3"
	"go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"
)

type replayProgress struct {
	commit         uint64
	read           uint64
	last           uint64
	transportEpoch uint64
}

type replayBarrier struct {
	term           uint64
	leader         uint64
	commit         uint64
	index          uint64
	requestID      []byte
	ticks          int
	transportEpoch uint64
}

// invalidate discards a quorum observation obtained before an applied
// configuration or snapshot. It does not retire connections or alter Raft
// membership; normal ReadIndex processing establishes a new barrier.
func (b *replayBarrier) invalidate() {
	b.index, b.requestID, b.ticks = 0, nil, 0
}

func (b *replayBarrier) changeEpoch(status raft.Status, channel *activation.Channel) {
	epoch := channel.TransportEpoch()
	leadershipChanged := b.term != status.GetTerm() || b.leader != status.Lead
	if !leadershipChanged && b.transportEpoch == epoch {
		return
	}
	b.term, b.leader = status.GetTerm(), status.Lead
	b.transportEpoch = epoch
	b.index, b.requestID, b.ticks = 0, nil, 0
	if leadershipChanged {
		channel.Suspend()
	}
}

func (b *replayBarrier) request(node raft.Node, status raft.Status, channel *activation.Channel) {
	b.changeEpoch(status, channel)
	if b.leader == raft.None || b.index != 0 {
		return
	}
	if b.requestID != nil && b.ticks < 5 {
		b.ticks++
		return
	}
	b.ticks = 0
	b.requestID = make([]byte, 32)
	_, _ = rand.Read(b.requestID)
	_ = node.ReadIndex(context.Background(), b.requestID)
}

func (b *replayBarrier) observe(ready raft.Ready, status raft.Status, channel *activation.Channel) {
	b.changeEpoch(status, channel)
	for _, state := range ready.ReadStates {
		if len(b.requestID) != 0 && bytes.Equal(state.RequestCtx, b.requestID) {
			b.index = state.Index
			b.requestID = nil
		}
	}
}

func containsConfiguration(entries []*raftpb.Entry) bool {
	for _, entry := range entries {
		if entry.GetType() != raftpb.EntryNormal {
			return true
		}
		if len(entry.GetData()) == 0 {
			continue
		}
		block, err := protoutil.UnmarshalBlock(entry.GetData())
		if err != nil || protoutil.IsConfigBlock(block) {
			return true
		}
	}
	return false
}

func (c *Chain) reconcileReplay(progress *replayProgress, proposalGeneration context.Context) error {
	if err := c.publishAppliedComm(); err != nil {
		return err
	}
	if c.activation.Ready() {
		return nil
	}
	// A canceled transport generation can discard a locally queued config
	// before Raft appends it. Only reconciled quorum progress can retire that
	// speculative flag. Committed membership changes still have to apply.
	retiredProposal := proposalGeneration != nil && proposalGeneration.Err() != nil
	// Wait for retained entries to commit or be replaced. A fresh join may
	// temporarily have a ledger index ahead of its local Raft storage.
	if progress.read == 0 || progress.commit < progress.read ||
		c.appliedIndex != progress.commit || progress.last != progress.commit ||
		progress.commit < c.snapshotPending ||
		c.confChangeInProgress != nil || (c.configInflight && !retiredProposal) ||
		!sameVoters(c.confState.GetVoters(), c.opts.BlockMetadata.GetConsenterIds()) {
		return nil
	}
	c.snapshotPending = 0
	if syncer, ok := c.support.(interface{ WaitForBlockCommit() uint64 }); ok {
		syncer.WaitForBlockCommit()
	}
	if err := c.activation.Ledger.Sync(); err != nil {
		return err
	}
	if err := c.activation.CompleteOrdererReplayAtTransportEpoch(progress.transportEpoch); err != nil {
		if errors.Is(err, activation.ErrTransportRecoveryPending) {
			return nil
		}
		return err
	}
	if retiredProposal {
		c.configInflight = false
	}
	c.statusReportMutex.Lock()
	c.status = types.StatusActive
	c.statusReportMutex.Unlock()
	return nil
}

func (c *Chain) configureAppliedComm() error {
	if c.activation == nil {
		return c.configureComm()
	}
	c.commsPending = true
	return nil
}

func (c *Chain) publishAppliedComm() error {
	if !c.commsPending {
		return nil
	}
	if err := c.configureComm(); err != nil {
		return err
	}
	c.commsPending = false
	return nil
}

func sameVoters(first, second []uint64) bool {
	first, second = slices.Clone(first), slices.Clone(second)
	slices.Sort(first)
	slices.Sort(second)
	return slices.Equal(first, second)
}

// ValidateConfigForActivation checks deterministic Raft configuration
// constraints. Proposal-time quorum and certificate-freshness checks remain
// with the native configuration proposal path.
func ValidateConfigForActivation(conf channelconfig.Orderer) error {
	if conf.ConsensusType() != "etcdraft" {
		return errors.New("protected orderer activation requires etcdraft")
	}
	metadata := &etcdraft.ConfigMetadata{}
	if err := proto.Unmarshal(conf.ConsensusMetadata(), metadata); err != nil {
		return err
	}
	opts, err := createX509VerifyOptions(conf)
	if err != nil {
		return err
	}
	return VerifyConfigMetadata(metadata, opts)
}

func (c *Chain) failProtected(cause error) {
	c.failProtectedAndNotify(cause, nil)
}

// failProtectedAndNotify records the failure and closes admission before
// notifying the caller, but notifies before stopping the Raft node.
func (c *Chain) failProtectedAndNotify(cause error, notify func()) {
	notified := false
	c.protectedStopOnce.Do(func() {
		c.activation.Suspend()
		if !errors.Is(cause, activation.ErrNativeRecovery) {
			cause = c.activation.QuarantineOrderer(cause)
		}
		c.logger.Errorf("Protected channel stopped: %s", cause)
		c.statusReportMutex.Lock()
		c.status = types.StatusFailed
		c.statusReportMutex.Unlock()
		if notify != nil {
			notify()
			notified = true
		}
		close(c.protectedStop)
	})
	if notify != nil && !notified {
		notify()
	}
}

func (c *Chain) verifyReplayedBlock(block *common.Block, index uint64) error {
	committed := c.support.Block(block.GetHeader().GetNumber())
	if !proto.Equal(committed.GetHeader(), block.GetHeader()) || !proto.Equal(committed.GetData(), block.GetData()) {
		return fmt.Errorf("Raft entry at index %d conflicts with the durable Fabric block", index)
	}
	metadata, err := blockRaftMetadata(committed)
	if err != nil {
		return err
	}
	if metadata.GetRaftIndex() != index {
		return fmt.Errorf("Raft entry at index %d conflicts with durable block Raft index %d", index, metadata.GetRaftIndex())
	}
	return nil
}

func blockRaftMetadata(block *common.Block) (*etcdraft.BlockMetadata, error) {
	value, err := protoutil.GetConsenterMetadataFromBlock(block)
	if err != nil {
		return nil, err
	}
	metadata := &etcdraft.BlockMetadata{}
	return metadata, proto.Unmarshal(value.GetValue(), metadata)
}

// signedBlockRaftMetadata reads only the metadata covered by Fabric block
// signatures. The caller establishes trust in those signatures or the local ledger.
func signedBlockRaftMetadata(block *common.Block) (*etcdraft.BlockMetadata, error) {
	metadata, err := protoutil.GetMetadataFromBlock(block, common.BlockMetadataIndex_SIGNATURES)
	if err != nil {
		return nil, err
	}
	if len(metadata.GetValue()) == 0 || len(metadata.GetSignatures()) == 0 {
		return nil, errors.New("missing signed Raft block metadata")
	}
	return blockRaftMetadata(block)
}

func (c *Chain) checkOrderedMembership(block *common.Block) error {
	metadata, _, err := ConsensusMetadataFromConfigBlock(block)
	if err != nil {
		return err
	}
	if metadata == nil {
		return nil
	}
	_, err = ComputeMembershipChanges(c.opts.BlockMetadata, c.opts.Consenters, metadata.GetConsenters())
	return err
}

func (c *Chain) validateProtectedConfChange(change *raftpb.ConfChange, index uint64) error {
	ids := c.opts.BlockMetadata.GetConsenterIds()
	// Replayed membership entries can predate the current ledger config.
	// Use the membership recorded at the last Fabric block before this Raft
	// entry. The local ledger contains the already authorized block history.
	if index <= c.opts.BlockMetadata.GetRaftIndex() {
		ids = nil
		for number := c.support.Height(); number > 0; number-- {
			block := c.support.Block(number - 1)
			if number == 1 {
				envelope, err := ConfigEnvelopeFromBlock(block)
				if err != nil {
					return err
				}
				bundle, err := channelconfig.NewBundleFromEnvelope(envelope, c.CryptoProvider)
				if err != nil {
					return err
				}
				config, ok := bundle.OrdererConfig()
				if !ok {
					return errors.New("protected genesis has no orderer configuration")
				}
				genesis := &etcdraft.ConfigMetadata{}
				if err := proto.Unmarshal(config.ConsensusMetadata(), genesis); err != nil {
					return err
				}
				metadata, err := ReadBlockMetadata(nil, genesis)
				if err != nil {
					return err
				}
				ids = metadata.GetConsenterIds()
				break
			}
			metadata, err := signedBlockRaftMetadata(block)
			if err != nil {
				return err
			}
			if metadata.GetRaftIndex() == 0 || len(metadata.GetConsenterIds()) == 0 {
				return fmt.Errorf("missing membership evidence at Fabric block %d", number-1)
			}
			if metadata.GetRaftIndex() == index {
				return fmt.Errorf("Raft membership entry at index %d conflicts with durable Fabric block %d", index, number-1)
			}
			if metadata.GetRaftIndex() < index {
				ids = metadata.GetConsenterIds()
				break
			}
		}
	}
	if len(ids) == 0 || change.GetNodeId() == 0 {
		return errors.New("missing protected Raft membership evidence")
	}
	wanted := slices.Contains(ids, change.GetNodeId())
	switch change.GetType() {
	case raftpb.ConfChangeAddNode:
		if wanted {
			return nil
		}
	case raftpb.ConfChangeRemoveNode:
		if !wanted {
			return nil
		}
	}
	return fmt.Errorf("Raft membership change conflicts with authorized config: %s", change)
}
