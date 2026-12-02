// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"bytes"
	"errors"
	"fmt"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric/common/channelconfig"
	fabricerrors "github.com/hyperledger/fabric/common/errors"
	"github.com/hyperledger/fabric/core/committer"
	"github.com/hyperledger/fabric/core/ledger"
	"github.com/hyperledger/fabric/protoutil"
	"google.golang.org/protobuf/proto"
)

// managedBaselineLifecycle separates validation from serving publication for
// baseline channels sharing a protected peer's transports.
type managedBaselineLifecycle struct {
	peer       *Peer
	worker     *peerTransportWorker
	ledger     ledger.PeerLedger
	serving    *Channel
	validation *Channel
	callbacks  []channelconfig.BundleActor
	committer  committer.Committer
}

func (p *Peer) newManagedBaselineLifecycle(worker *peerTransportWorker, l ledger.PeerLedger, initial *channelconfig.Bundle, native committer.Committer, actors ...channelconfig.BundleActor) (*managedBaselineLifecycle, error) {
	if p == nil || worker == nil || l == nil || initial == nil || native == nil {
		return nil, errors.New("managed baseline lifecycle requires peer, worker, ledger, bundle and committer")
	}
	serving := &Channel{ledger: l, cryptoProvider: p.CryptoProvider}
	validation := &Channel{ledger: l, cryptoProvider: p.CryptoProvider, resources: initial}
	validation.bundleSource = channelconfig.NewBundleSource(initial, validation.bundleUpdate)
	lifecycle := &managedBaselineLifecycle{
		peer: p, worker: worker, ledger: l, serving: serving, validation: validation,
		callbacks: append([]channelconfig.BundleActor{serving.bundleUpdate}, actors...),
	}
	lifecycle.committer = &managedBaselineCommitter{Committer: native, lifecycle: lifecycle}
	return lifecycle, nil
}

// prepare stages trust privately and publishes serving resources only after a
// fresh ledger recheck. Private validation may already contain a later block;
// it must not be rolled back by an earlier asynchronous publication.
func (l *managedBaselineLifecycle) prepare(bundle *channelconfig.Bundle, expected *cb.Config, recheck func() error) func(func() error) (func() error, error) {
	return func(retireListener func() error) (func() error, error) {
		if expected == nil || !proto.Equal(expected, bundle.ConfigtxValidator().ConfigProto()) {
			return nil, errors.New("managed baseline bundle changed before preparation")
		}
		publishRoots, err := l.peer.prepareBaselineTransport(bundle, recheck, retireListener)
		if err != nil {
			return nil, err
		}
		return func() error {
			if !proto.Equal(expected, bundle.ConfigtxValidator().ConfigProto()) {
				return errors.New("managed baseline bundle changed before publication")
			}
			if err := validateHybridLocalSigner(bundle); err != nil {
				return fmt.Errorf("managed baseline signing identity is incompatible: %w", err)
			}
			return publishRoots()
		}, nil
	}
}

// publishServing runs outside the activation-store lock while admission and
// transports remain fenced. It must not roll back private validation state.
func (l *managedBaselineLifecycle) publishServing(bundle *channelconfig.Bundle, expected *cb.Config) func() error {
	return func() error {
		if expected == nil || !proto.Equal(expected, bundle.ConfigtxValidator().ConfigProto()) {
			return errors.New("managed baseline bundle changed before serving publication")
		}
		if l.serving.bundleSource == nil {
			l.serving.bundleSource = channelconfig.NewBundleSource(bundle, l.callbacks...)
		} else {
			l.serving.bundleSource.Update(bundle)
		}
		return nil
	}
}

// recover publishes the initial committed baseline bundle before channel
// services can observe it, under the same shared fence as protected peers.
func (l *managedBaselineLifecycle) recover(initial *channelconfig.Bundle, freshJoin bool) error {
	block, err := ConfigBlockFromLedger(l.ledger)
	if err != nil {
		return err
	}
	recheck, err := baselineTransportRecheck(l.ledger, block, initial)
	if err != nil {
		return err
	}
	if err := recheck(); err != nil {
		return err
	}
	expected := proto.CloneOf(initial.ConfigtxValidator().ConfigProto())
	handoff, err := l.worker.startBaseline(initial.ConfigtxValidator().ChannelID(), initial, l.prepare(initial, expected, recheck), l.publishServing(initial, expected), true, freshJoin)
	if err != nil {
		return err
	}
	return handoff()
}

type managedBaselineCommitter struct {
	committer.Committer
	lifecycle *managedBaselineLifecycle
}

func (c *managedBaselineCommitter) CommitLegacy(data *ledger.BlockAndPvtData, opts *ledger.CommitOptions) (resultErr error) {
	if c == nil || c.Committer == nil || c.lifecycle == nil || data == nil || data.Block == nil || data.Block.GetHeader() == nil {
		return errors.New("managed baseline commit requires a lifecycle and block")
	}
	if !protoutil.IsConfigBlock(data.Block) {
		return c.Committer.CommitLegacy(data, opts)
	}
	started := false
	defer func() {
		if resultErr != nil {
			if started {
				c.lifecycle.worker.poison(resultErr)
			}
			resultErr = fmt.Errorf("%w: %w", fabricerrors.ErrProtectedChannelRecovery, resultErr)
		}
	}()
	l := c.lifecycle
	bundle, ok := l.validation.Resources().(*channelconfig.Bundle)
	if !ok || bundle == nil {
		return errors.New("managed baseline validation bundle is missing")
	}
	expected := proto.CloneOf(bundle.ConfigtxValidator().ConfigProto())
	headerHash := protoutil.BlockHeaderHash(data.Block.GetHeader())
	var recheck func() error
	prepare := func(retireListener func() error) (func() error, error) {
		if recheck == nil {
			return nil, errors.New("managed baseline ledger recheck is missing")
		}
		return l.prepare(bundle, expected, recheck)(retireListener)
	}
	// Baseline validation may otherwise process the next block with the old
	// serving MSP after this config is durable. Its commit path holds no
	// protected admission lease, so it can wait for fenced publication.
	handoff, err := l.worker.startBaseline(bundle.ConfigtxValidator().ChannelID(), bundle, prepare, l.publishServing(bundle, expected), true, false)
	if err != nil {
		return err
	}
	started = true
	if err := c.Committer.CommitLegacy(data, opts); err != nil {
		return fmt.Errorf("managed baseline commit requires recovery: %w", err)
	}
	committed, err := ConfigBlockFromLedger(l.ledger)
	if err != nil {
		return err
	}
	if committed.GetHeader() == nil || !bytes.Equal(headerHash, protoutil.BlockHeaderHash(committed.GetHeader())) || !proto.Equal(expected, bundle.ConfigtxValidator().ConfigProto()) {
		return errors.New("managed baseline committed block or candidate changed")
	}
	recheck, err = baselineTransportRecheck(l.ledger, committed, bundle)
	if err != nil {
		return err
	}
	if err := recheck(); err != nil {
		return err
	}
	return handoff()
}
