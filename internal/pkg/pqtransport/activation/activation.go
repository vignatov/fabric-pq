/*
SPDX-License-Identifier: Apache-2.0
*/

package activation

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"sync"

	"github.com/hyperledger/fabric-lib-go/bccsp"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/hyperledger/fabric/protoutil"
	"google.golang.org/protobuf/proto"
)

type blockIdentity struct {
	Number uint64
	Header string
}

// Ledger is the local, Fabric-recovered view. LatestConfig must use the
// durable block store and, on a peer, cross-check recovered world state.
type Ledger struct {
	LatestConfig func() (*cb.Block, error)
	Block        func(uint64) (*cb.Block, error)
	Height       func() (uint64, error)
	Sync         func() error
}

// Authorization carries the independently signed operator transition and
// replacement node policy.
type Authorization struct {
	Transition          []byte
	TransitionSignature []byte
	Policy              []byte
	PolicySignature     []byte
}

// Channel connects the proof to one channel's native ledger and publication
// boundary. An orderer must complete native replay before recovering readiness.
type Channel struct {
	BootstrapError error
	Store          *Store
	Gate           *Gate
	Ledger         Ledger
	Network        string
	Node           string
	ID             string
	Signer         *mldsa.PublicKey
	Crypto         bccsp.BCCSP
	Validate       func(channelconfig.Resources) error
	Publish        func(*channelconfig.Bundle) error
	// PreReplayTransport is limited to authenticated orderer recovery. It runs
	// under the store lock and must not re-enter activation, open admission or
	// publish ordinary channel resources.
	PreReplayTransport func(*channelconfig.Bundle) error
	// StartOrdererRecoveryTransport may start a nonblocking admission barrier
	// for an authenticated live recovery. Its returned handoff must enqueue
	// work after the store lock is released; nil means use PreReplayTransport.
	StartOrdererRecoveryTransport func(*channelconfig.Bundle) (func() error, error)
	// StartOrdererTransport closes shared admission without waiting, after the
	// ordered transition has been authorized but before its commit. Its
	// completion must only enqueue work and runs after the store lock is
	// released and the checkpoint is durable. On failure it retains its fence.
	StartOrdererTransport func(*channelconfig.Bundle) (func() error, error)
	// StartPeerTransport begins a nonblocking shared admission barrier after
	// authorization and before commit. Its handoff runs after the checkpoint
	// is durable and the activation store lock is released.
	StartPeerTransport func(*channelconfig.Bundle) (func() error, error)
	// StartPeerRecoveryTransport closes shared admission after recovery has
	// authenticated and reconciled the committed checkpoint. Its handoff runs
	// after the store lock is released, with this channel still closed.
	StartPeerRecoveryTransport func(*channelconfig.Bundle) (func() error, error)
	// PeerNonblockingAdmission is enabled only when the peer state provider
	// retains a generation lease through validation and commit.
	PeerNonblockingAdmission bool
	LegacyGenesis            *LegacyGenesis
	GenesisClassification    *GenesisClassification
	publication              func(*channelconfig.Bundle) (func(), error)
}

// InstallPublisher binds a publication callback before channel recovery. The
// store lock serializes installation with recovery and configuration changes.
func (c *Channel) InstallPublisher(publish func(*channelconfig.Bundle) error) error {
	if c == nil || c.Store == nil || c.Gate == nil || publish == nil {
		return errors.New("protected publication requires a store, gate and callback")
	}
	if c.BootstrapError != nil {
		return c.BootstrapError
	}
	c.Store.mu.Lock()
	defer c.Store.mu.Unlock()
	if c.Gate.isOpen() || c.Publish != nil || c.publication != nil {
		return errors.New("protected publication must be installed before admission opens")
	}
	if other := c.Store.gates[c.ID]; other != nil && other != c.Gate && other.isOpen() {
		return errors.New("another protected generation is serving this channel")
	}
	c.Publish = publish
	return nil
}

// InstallPublisherWithBarrier holds the returned barrier until the generation
// is opened or publication fails. The callback must return a release function
// on success and retain no barrier on error.
func (c *Channel) InstallPublisherWithBarrier(publish func(*channelconfig.Bundle) (func(), error)) error {
	if c == nil || c.Store == nil || c.Gate == nil || publish == nil {
		return errors.New("protected publication requires a store, gate and callback")
	}
	if c.BootstrapError != nil {
		return c.BootstrapError
	}
	c.Store.mu.Lock()
	defer c.Store.mu.Unlock()
	if c.Gate.isOpen() || c.Publish != nil || c.publication != nil {
		return errors.New("protected publication must be installed before admission opens")
	}
	if other := c.Store.gates[c.ID]; other != nil && other != c.Gate && other.isOpen() {
		return errors.New("another protected generation is serving this channel")
	}
	c.publication = publish
	return nil
}

func (c *Channel) publishBundle(bundle *channelconfig.Bundle) (func(), error) {
	endPublication, err := c.Store.beginPublication()
	if err != nil {
		return nil, err
	}
	if c.publication != nil {
		release, err := c.publication(bundle)
		if err != nil {
			endPublication()
			return nil, err
		}
		if release == nil {
			endPublication()
			return nil, errors.New("protected publication returned no barrier release")
		}
		return sync.OnceFunc(func() { release(); endPublication() }), nil
	}
	if c.Publish != nil {
		if err := c.Publish(bundle); err != nil {
			endPublication()
			return nil, err
		}
	}
	return endPublication, nil
}

type configuration struct {
	identity blockIdentity
	envelope *cb.ConfigEnvelope
	bundle   *channelconfig.Bundle
	binding  pqtransport.ChannelBinding
}

func (c *Channel) config(block *cb.Block) (configuration, error) {
	var result configuration
	if block.GetHeader() == nil || len(block.GetData().GetData()) != 1 ||
		!bytes.Equal(protoutil.ComputeBlockDataHash(block.GetData()), block.GetHeader().GetDataHash()) {
		return result, errors.New("invalid configuration block data or header")
	}
	envelope, err := protoutil.ExtractEnvelope(block, 0)
	if err != nil {
		return result, err
	}
	config := &cb.ConfigEnvelope{}
	header, err := protoutil.UnmarshalEnvelopeOfType(envelope, cb.HeaderType_CONFIG, config)
	if err != nil {
		return result, err
	}
	if header.GetChannelId() != c.ID || config.GetConfig() == nil {
		return result, errors.New("configuration block conflicts with channel identity")
	}
	bundle, err := channelconfig.NewBundle(c.ID, config.GetConfig(), c.Crypto)
	if err != nil {
		return result, err
	}
	encoded, err := (proto.MarshalOptions{Deterministic: true}).Marshal(config.GetConfig())
	if err != nil {
		return result, err
	}
	return configuration{
		identity: blockIdentity{Number: block.GetHeader().GetNumber(), Header: hex.EncodeToString(protoutil.BlockHeaderHash(block.GetHeader()))},
		envelope: config,
		bundle:   bundle,
		binding:  pqtransport.ChannelBinding{Sequence: config.GetConfig().GetSequence(), Digest: digest(encoded)},
	}, nil
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (c *Channel) authenticate(saved checkpoint) (*pqtransport.Policy, error) {
	return pqtransport.Authenticate(saved.Policy.Payload, saved.Policy.Signature, c.Signer, &saved.Checkpoint, c.Network, c.Node)
}

func (c *Channel) verifyFabric(previous, next configuration) error {
	if err := previous.bundle.ConfigtxValidator().Validate(next.envelope); err != nil {
		return fmt.Errorf("Fabric config authorization: %w", err)
	}
	if err := previous.bundle.ValidateNew(next.bundle); err != nil {
		return err
	}
	if c.Validate != nil {
		return c.Validate(next.bundle)
	}
	return nil
}

func (c *Channel) verifyOperator(previous, next configuration, record journal) error {
	policy, err := c.authenticate(record.Previous)
	if err != nil {
		return err
	}
	if err := c.match(policy, previous); err != nil {
		return err
	}
	approved, err := pqtransport.VerifyOperatorTransition(policy, record.Operation.Payload, record.Operation.Signature,
		record.Next.Policy.Payload, record.Next.Policy.Signature, c.Signer, next.envelope.GetConfig())
	if err != nil {
		return fmt.Errorf("operator authorization: %w", err)
	}
	verified, err := approved.Checkpoint()
	if err != nil {
		return err
	}
	if verified != record.Next.Checkpoint {
		return errors.New("verified policy conflicts with proposed checkpoint")
	}
	return c.match(approved, next)
}

func (c *Channel) verifyGenesisClassification(genesis configuration) error {
	transportRequired := channelconfig.PQTransportRequired(genesis.bundle)
	if c.LegacyGenesis == nil {
		if !transportRequired {
			return errors.New("fresh protected genesis requires PactwayPQTransportV1")
		}
		return nil
	}
	legacy := c.LegacyGenesis
	if transportRequired {
		return errors.New("legacy protected genesis conflicts with PactwayPQTransportV1")
	}
	if legacy.Network != c.Network || legacy.Node != c.Node ||
		legacy.Channel != c.ID || legacy.Class != LegacyGenesisClass {
		return errors.New("legacy genesis classification conflicts with protected channel identity")
	}
	if legacy.GenesisHash != genesis.identity.Header {
		return errors.New("legacy genesis classification conflicts with authentic genesis")
	}
	return nil
}

func (c *Channel) match(policy *pqtransport.Policy, current configuration) error {
	binding, found := policy.Channel(c.ID)
	if !found || binding != current.binding {
		return errors.New("committed configuration conflicts with protected checkpoint")
	}
	return nil
}

// VerifyCapabilityBinding preserves legacy protected channels while requiring
// a new transport declaration to be present at genesis for its entire life.
// The caller authenticates the genesis and target through the existing policy
// and provenance mechanisms.
func (c *Channel) VerifyCapabilityBinding(genesis, target *cb.Block) error {
	initial, err := c.config(genesis)
	if err != nil {
		return err
	}
	current, err := c.config(target)
	if err != nil {
		return err
	}
	if initial.identity.Number != 0 || initial.binding.Sequence != 0 {
		return errors.New("transport capability requires an authentic genesis configuration")
	}
	if err := c.verifyGenesisClassification(initial); err != nil {
		return err
	}
	if channelconfig.PQTransportRequired(initial.bundle) != channelconfig.PQTransportRequired(current.bundle) {
		return errors.New("transport capability conflicts with genesis")
	}
	return nil
}

func (c *Channel) latest() (configuration, error) {
	block, err := c.Ledger.LatestConfig()
	if err != nil {
		return configuration{}, err
	}
	return c.config(block)
}

func (c *Channel) quarantineName() string {
	return "quarantine-" + digest([]byte(c.ID))
}

func (c *Channel) quarantine(cause error) error {
	if c.PeerNonblockingAdmission {
		c.Gate.stop()
	} else {
		c.Gate.close()
	}
	err := c.Store.write(c.quarantineName(), cause.Error())
	return errors.Join(fmt.Errorf("channel %s quarantined: %w", c.ID, cause), err)
}

const nodeQuarantine = "quarantine-node"

func (c *Channel) quarantineNode(cause error) error {
	if c.PeerNonblockingAdmission {
		for _, gate := range c.Store.gates {
			gate.stop()
		}
	} else {
		c.Store.closeGates()
	}
	err := c.Store.write(nodeQuarantine, cause.Error())
	return errors.Join(fmt.Errorf("node quarantined: %w", cause), err)
}

func (c *Channel) checkQuarantine() error {
	for _, name := range []string{nodeQuarantine, c.quarantineName()} {
		reason, err := readRecord[string](c.Store.dir, name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		return fmt.Errorf("channel %s quarantined: %s", c.ID, reason)
	}
	return nil
}

func (s *Store) readJournal() (journal, error) {
	record, err := readRecord[journal](s.dir, "journal")
	if errors.Is(err, os.ErrNotExist) {
		return journal{}, nil
	}
	if err != nil {
		return journal{}, err
	}
	switch record.Phase {
	case prepared, commitPending, active, aborted:
		if record.Channel != "" && record.Block.Header != "" && record.Base.Header != "" {
			return record, nil
		}
	}
	return journal{}, errors.New("invalid activation journal")
}

// Apply processes a concrete ordered configuration block. Native commit may
// leave an ambiguous durable outcome on error, so the gate stays closed until
// recovery. A Fabric-invalid candidate cannot enter the native commit path.
func (c *Channel) Apply(block *cb.Block, auth Authorization, commit func() error) error {
	return c.apply(block, auth, commit, false, false)
}

// ApplyPeerConfig consumes the independently staged approval under the same
// store lock as checkpoint validation and preparation. Missing approval for a
// Fabric-valid ordered configuration quarantines the protected channel.
func (c *Channel) ApplyPeerConfig(block *cb.Block, commit func() error) error {
	return c.apply(block, Authorization{}, commit, false, true)
}

func (c *Channel) apply(block *cb.Block, auth Authorization, commit func() error, orderer, stagedPeer bool) (err error) {
	var handoff func() error
	defer func() {
		if err == nil && handoff != nil {
			if handoffErr := handoff(); handoffErr != nil {
				err = errors.Join(ErrNativeRecovery, fmt.Errorf("handoff committed transport: %w", handoffErr))
			}
		}
	}()
	s := c.Store
	s.mu.Lock()
	defer s.mu.Unlock()
	closeAdmission := func() {
		if stagedPeer && (c.PeerNonblockingAdmission || s.transportBarriers.Load() != 0) {
			// The shared worker owns lease drainage. Waiting here would hold
			// the store lock and can deadlock a lease that needs the handoff.
			c.Gate.stop()
			return
		}
		c.Gate.close()
	}
	defer func() {
		// Validation may already have advanced a peer's private candidate.
		// No failure may leave the serving gate open until recovery resets it.
		if stagedPeer && err != nil {
			closeAdmission()
		}
	}()
	if err := c.checkQuarantine(); err != nil {
		closeAdmission()
		return err
	}
	if s.gates[c.ID] != c.Gate {
		return errors.New("channel must establish native readiness before applying a configuration")
	}
	if !orderer && !c.Gate.isOpen() {
		if stagedPeer && s.transportBarriers.Load() != 0 {
			return ErrTransportRecoveryPending
		}
		return errors.New("channel must establish native readiness before applying a configuration")
	}
	previous, err := c.latest()
	if err != nil {
		return c.quarantine(err)
	}
	next, err := c.config(block)
	if err != nil {
		return err
	}
	// Reject an invalid or replayed Fabric update before looking for local
	// authorization. An ordered, Fabric-valid update with missing local
	// authorization instead requires persistent quarantine.
	if err := c.verifyFabric(previous, next); err != nil {
		return err
	}
	current, err := readRecord[checkpoint](s.dir, "checkpoint")
	if err != nil {
		return c.quarantineNode(err)
	}
	if _, err := c.authenticate(current); err != nil {
		return c.quarantineNode(err)
	}
	pending, err := s.readJournal()
	if err != nil {
		return c.quarantineNode(err)
	}
	if !orderer && (pending.Phase == prepared || pending.Phase == commitPending) {
		if pending.Channel == c.ID {
			closeAdmission()
		}
		return errors.New("an activation transition already requires recovery")
	}
	height, err := c.Ledger.Height()
	if err != nil || height == 0 {
		return c.quarantine(errors.Join(errors.New("cannot establish the ledger tip"), err))
	}
	tip, err := c.Ledger.Block(height - 1)
	if err != nil || tip.GetHeader() == nil {
		return c.quarantine(errors.Join(errors.New("cannot read the ledger tip"), err))
	}
	if current.Version+1 == 0 || next.identity.Number != height ||
		!bytes.Equal(block.GetHeader().GetPreviousHash(), protoutil.BlockHeaderHash(tip.GetHeader())) {
		return c.quarantine(errors.New("invalid checkpoint version or configuration block order"))
	}
	if stagedPeer {
		auth, err = c.stagedAuthorization(current.Version + 1)
		if err != nil {
			return c.quarantine(fmt.Errorf("load operator approval: %w", err))
		}
	}
	record := c.record(previous, next, current, auth)
	if orderer {
		switch {
		case (pending.Phase == prepared || pending.Phase == commitPending) &&
			pending.Channel == c.ID && pending.Base == previous.identity &&
			pending.Block == next.identity && pending.Previous.Checkpoint == current.Checkpoint:
			record = pending
		case pending.Phase == commitPending ||
			(pending.Phase == prepared && (pending.Channel != c.ID || next.identity.Number < pending.Block.Number)):
			return c.quarantine(errors.New("ordered block conflicts with unfinished checkpoint transition"))
		default:
			auth, err = c.stagedAuthorization(current.Version + 1)
			if err != nil {
				return c.quarantine(fmt.Errorf("load operator approval: %w", err))
			}
			record = c.record(previous, next, current, auth)
		}
	}
	if err := c.verifyOperator(previous, next, record); err != nil {
		return c.quarantine(err)
	}
	if orderer && c.StartOrdererTransport != nil {
		handoff, err = c.StartOrdererTransport(next.bundle)
		if err != nil {
			return errors.Join(ErrNativeRecovery, fmt.Errorf("start orderer transport handoff: %w", err))
		}
		if handoff == nil {
			return errors.Join(ErrNativeRecovery, errors.New("orderer transport handoff is missing"))
		}
	}
	if stagedPeer && c.StartPeerTransport != nil {
		handoff, err = c.StartPeerTransport(next.bundle)
		if err != nil {
			return errors.Join(ErrNativeRecovery, fmt.Errorf("start peer transport handoff: %w", err))
		}
		if handoff == nil {
			return errors.Join(ErrNativeRecovery, errors.New("peer transport handoff is missing"))
		}
	}
	s.probe("before-prepare")
	if err := s.write("journal", record); err != nil {
		closeAdmission()
		return err
	}
	closeAdmission()
	record.Phase = commitPending
	if err := s.write("journal", record); err != nil {
		return err
	}
	s.probe("before-ledger-commit")
	if err := commit(); err != nil {
		if orderer {
			return errors.Join(ErrNativeRecovery, err)
		}
		return fmt.Errorf("native commit outcome requires recovery: %w", err)
	}
	s.probe("after-ledger-commit")
	committed, err := c.latest()
	if err != nil || committed.identity != record.Block {
		return c.quarantine(errors.Join(errors.New("native commit does not match prepared block"), err))
	}
	if err := c.finish(record, committed, current, !orderer && handoff == nil); err != nil {
		if orderer {
			return errors.Join(ErrNativeRecovery, err)
		}
		return err
	}
	return nil
}

func (c *Channel) finish(record journal, committed configuration, current checkpoint, publish bool) error {
	s := c.Store
	if err := c.Ledger.Sync(); err != nil {
		return err
	}
	s.probe("ledger-durable")
	switch current.Checkpoint {
	case record.Previous.Checkpoint:
		if !publish {
			record.Next.Blocks = make(map[string]blockIdentity, len(current.Blocks)+1)
			maps.Copy(record.Next.Blocks, current.Blocks)
			record.Next.Blocks[c.ID] = record.Block
		}
		if err := s.write("checkpoint", record.Next); err != nil {
			return err
		}
	case record.Next.Checkpoint:
	default:
		return c.quarantine(errors.New("checkpoint conflicts with prepared transition"))
	}
	s.probe("before-publication")
	if publish {
		release, err := c.publishBundle(committed.bundle)
		if err != nil {
			return fmt.Errorf("publish configuration: %w", err)
		}
		defer release()
	}
	s.probe("after-publication")
	record.Phase = active
	if err := s.write("journal", record); err != nil {
		return err
	}
	if publish {
		if !c.Gate.publish(committed.bundle) {
			return errors.Join(errors.New("protected transport admission is fenced"), ErrTransportRecoveryPending)
		}
	}
	s.probe("active")
	return nil
}

// Recover reconciles the reopened ledger, checkpoint and write-ahead record
// before installing an active generation. replaySettled describes native
// orderer application readiness, including any pending committed Raft entry.
func (c *Channel) Recover(replaySettled bool) error {
	return c.recover(replaySettled, false, false)
}

// RecoverPeer requires the protected peer publication boundary to be
// installed before recovery can reopen channel admission.
func (c *Channel) RecoverPeer() error {
	return c.recover(true, false, true)
}

func (c *Channel) recover(replaySettled, orderer, requirePublisher bool) error {
	return c.recoverAtTransportEpoch(replaySettled, orderer, requirePublisher, nil, nil, false)
}

// ErrTransportRecoveryPending is retryable: a shared transport fence has
// invalidated the quorum read, so the Raft owner must obtain another one.
var ErrTransportRecoveryPending = errors.New("protected transport requires a fresh quorum read")

func (c *Channel) recoverAtTransportEpoch(replaySettled, orderer, requirePublisher bool, epoch *uint64, preReplay func(*channelconfig.Bundle) error, requireClosed bool) (resultErr error) {
	peerTransportStage := !orderer && !replaySettled && requireClosed && preReplay != nil
	var recoveryHandoff func() error
	defer func() {
		if resultErr == nil && recoveryHandoff != nil {
			if err := recoveryHandoff(); err != nil {
				resultErr = fmt.Errorf("handoff authenticated pre-replay transport: %w", err)
			}
		}
	}()
	if c.BootstrapError != nil {
		return c.BootstrapError
	}
	s := c.Store
	s.mu.Lock()
	defer s.mu.Unlock()
	if epoch != nil && (s.transportFenced || s.transportBarriers.Load() != 0 || s.transportEpoch.Load() != *epoch) {
		return ErrTransportRecoveryPending
	}
	if requireClosed && (c.Gate.isOpen() || (s.gates[c.ID] != nil && s.gates[c.ID] != c.Gate)) {
		return errors.New("transport staging requires closed channel admission")
	}
	if old := s.gates[c.ID]; old != nil && old != c.Gate {
		old.close()
		s.transportGates.Delete(old)
	}
	s.gates[c.ID] = c.Gate
	s.registerGate(c.Gate)
	c.Gate.close()
	if replaySettled && (s.transportFenced || s.transportBarriers.Load() != 0) {
		return errors.New("protected transport admission is fenced")
	}
	if requirePublisher && c.Publish == nil && c.publication == nil {
		return errors.New("protected peer publisher is not installed")
	}
	if err := c.checkQuarantine(); err != nil {
		return err
	}
	if !replaySettled && !orderer && !peerTransportStage {
		return errors.New("native replay must settle before activation")
	}
	current, err := readRecord[checkpoint](s.dir, "checkpoint")
	if err != nil {
		return c.quarantineNode(err)
	}
	policy, err := c.authenticate(current)
	if err != nil {
		return c.quarantineNode(err)
	}
	committed, err := c.latest()
	if err != nil {
		return c.quarantine(err)
	}
	if c.Ledger.Block == nil {
		return c.quarantine(errors.New("protected genesis is unavailable"))
	}
	genesis, err := c.Ledger.Block(0)
	if err != nil {
		return c.quarantine(err)
	}
	initial, err := c.config(genesis)
	if err != nil {
		return c.quarantine(err)
	}
	if err := c.verifyGenesisClassification(initial); err != nil {
		return c.quarantine(err)
	}
	if initial.identity.Number != 0 || initial.binding.Sequence != 0 ||
		channelconfig.PQTransportRequired(initial.bundle) != channelconfig.PQTransportRequired(committed.bundle) {
		return c.quarantine(errors.New("transport capability conflicts with genesis"))
	}
	record, err := s.readJournal()
	if err != nil {
		return c.quarantineNode(err)
	}
	if peerTransportStage && (record.Phase == prepared || record.Phase == commitPending) {
		return errors.New("peer transport staging requires reconciled activation recovery")
	}
	if record.Channel == c.ID && (record.Phase == prepared || record.Phase == commitPending || record.Phase == active) {
		switch {
		case committed.identity == record.Block && record.Phase != prepared:
			base, err := c.Ledger.Block(record.Base.Number)
			if err != nil {
				return c.quarantine(err)
			}
			previous, err := c.config(base)
			if err != nil || previous.identity != record.Base {
				return c.quarantine(errors.Join(errors.New("prepared base block conflicts with ledger"), err))
			}
			if err := c.verifyFabric(previous, committed); err != nil {
				return c.quarantine(err)
			}
			if err := c.verifyOperator(previous, committed, record); err != nil {
				return c.quarantine(err)
			}
			switch record.Phase {
			case active:
				if current.Checkpoint != record.Next.Checkpoint {
					return c.quarantine(errors.New("active journal conflicts with checkpoint"))
				}
			case commitPending:
				if current.Checkpoint != record.Previous.Checkpoint &&
					current.Checkpoint != record.Next.Checkpoint {
					return c.quarantine(errors.New("checkpoint conflicts with commit-pending transition"))
				}
			}
			if current.Checkpoint == record.Next.Checkpoint {
				if err := c.match(policy, committed); err != nil {
					return c.quarantine(err)
				}
				if orderer && committed.identity.Number != 0 &&
					current.Blocks[c.ID] != committed.identity {
					return c.quarantine(errors.New("committed block identity conflicts with protected checkpoint"))
				}
			}
			if c.GenesisClassification != nil {
				if _, err := s.lockGenesisClassification(*c.GenesisClassification); err != nil {
					return c.quarantine(err)
				}
			}
			if record.Phase != active {
				publishPeer := !orderer && c.StartPeerRecoveryTransport == nil
				if err := c.finish(record, committed, current, publishPeer); err != nil {
					return err
				}
				if publishPeer {
					return nil
				}
				current, err = readRecord[checkpoint](s.dir, "checkpoint")
				if err != nil {
					return c.quarantineNode(err)
				}
				policy, err = c.authenticate(current)
				if err != nil {
					return c.quarantineNode(err)
				}
			}
			if current.Checkpoint != record.Next.Checkpoint {
				return c.quarantine(errors.New("active journal conflicts with checkpoint"))
			}
		case committed.identity == record.Base && record.Phase != active && current.Checkpoint == record.Previous.Checkpoint:
			height, err := c.Ledger.Height()
			if err != nil || (height > record.Block.Number && record.Phase == commitPending) {
				return c.quarantine(errors.Join(errors.New("prepared block position conflicts with ledger"), err))
			}
			if replaySettled {
				record.Phase = aborted
				if err := s.write("journal", record); err != nil {
					return err
				}
			}
		default:
			return c.quarantine(errors.New("committed configuration conflicts with activation journal"))
		}
	}
	if err := c.match(policy, committed); err != nil {
		return c.quarantine(err)
	}
	if orderer && committed.identity.Number != 0 {
		expected := current.Blocks[c.ID]
		if expected != committed.identity {
			return c.quarantine(errors.New("committed block identity conflicts with protected checkpoint"))
		}
	}
	if c.Validate != nil {
		if err := c.Validate(committed.bundle); err != nil {
			return c.quarantine(err)
		}
	}
	if c.GenesisClassification != nil {
		if _, err := s.lockGenesisClassification(*c.GenesisClassification); err != nil {
			return c.quarantine(err)
		}
	}
	if replaySettled && !orderer && c.StartPeerRecoveryTransport != nil {
		recoveryHandoff, err = c.StartPeerRecoveryTransport(committed.bundle)
		if err != nil {
			return fmt.Errorf("start authenticated peer recovery transport: %w", err)
		}
		if recoveryHandoff == nil {
			return errors.New("peer recovery transport handoff is missing")
		}
		return nil
	}
	if !replaySettled {
		standardPreReplay := preReplay == nil
		if orderer && standardPreReplay && c.StartOrdererRecoveryTransport != nil {
			recoveryHandoff, err = c.StartOrdererRecoveryTransport(committed.bundle)
			if err != nil {
				return fmt.Errorf("start authenticated pre-replay transport: %w", err)
			}
			if recoveryHandoff != nil {
				return nil
			}
		}
		if preReplay == nil {
			preReplay = c.PreReplayTransport
		}
		if (orderer || peerTransportStage) && preReplay != nil {
			var endPublication func()
			if standardPreReplay {
				endPublication, err = s.beginPublication()
				if err != nil {
					return err
				}
				defer endPublication()
			}
			if err := preReplay(committed.bundle); err != nil {
				return fmt.Errorf("publish pre-replay transport: %w", err)
			}
		}
		return nil
	}
	return c.publishRecovered(committed.bundle)
}

// publishRecovered is called with the store lock held after recovery checks.
func (c *Channel) publishRecovered(bundle *channelconfig.Bundle) error {
	if c.Store.transportFenced || c.Store.transportBarriers.Load() != 0 {
		return errors.Join(errors.New("protected transport admission is fenced"), ErrTransportRecoveryPending)
	}
	release, err := c.publishBundle(bundle)
	if err != nil {
		return err
	}
	defer release()
	if !c.Gate.publish(bundle) {
		return errors.Join(errors.New("protected transport admission is fenced"), ErrTransportRecoveryPending)
	}
	return nil
}
