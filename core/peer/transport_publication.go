// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"errors"
	"sync"

	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"google.golang.org/protobuf/proto"
)

// prepareProtectedTransport keeps candidate resources private until the
// coordinator has fenced transports and reauthenticated the committed bundle.
func (p *Peer) prepareProtectedTransport(c *activation.Channel, bundle *channelconfig.Bundle) (func() error, func(*channelconfig.Bundle) (func(), error), error) {
	retire, publish, after, err := p.prepareProtectedTransportDeferred(c, bundle, nil)
	if err != nil {
		return nil, nil, err
	}
	return retire, func(authenticated *channelconfig.Bundle) (func(), error) {
		release, err := publish(authenticated)
		if err != nil {
			return nil, err
		}
		if err := after(authenticated); err != nil {
			release()
			return nil, err
		}
		return release, nil
	}, nil
}

// prepareProtectedTransportDeferred separates root installation from
// resource callbacks so the latter can run outside the activation lock.
func (p *Peer) prepareProtectedTransportDeferred(c *activation.Channel, bundle *channelconfig.Bundle, retireListener func() error) (func() error, func(*channelconfig.Bundle) (func(), error), func(*channelconfig.Bundle) error, error) {
	if p == nil || c == nil || bundle == nil || bundle.ConfigtxValidator().ChannelID() != c.ID {
		return nil, nil, nil, errors.New("peer transport preparation requires the channel's authenticated bundle")
	}
	config := proto.Clone(bundle.ConfigtxValidator().ConfigProto())
	var roots *comm.TrustedRootsSnapshot
	if p.ServerConfig.SecOpts.UseTLS {
		var err error
		roots, err = comm.PrepareTrustedRootsForChain(bundle)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	p.protectedStagesLock.RLock()
	stages := make([]ProtectedConfigPublication, 0, len(p.protectedConfigStages))
	for _, stage := range p.protectedConfigStages {
		candidate, err := stage(bundle)
		if err != nil {
			p.protectedStagesLock.RUnlock()
			return nil, nil, nil, err
		}
		if candidate.Publish == nil {
			p.protectedStagesLock.RUnlock()
			return nil, nil, nil, errors.New("protected resource stage returned no publisher")
		}
		stages = append(stages, candidate)
	}
	p.protectedStagesLock.RUnlock()
	retire := func() error {
		for _, stage := range stages {
			if stage.Retire != nil {
				if err := stage.Retire(); err != nil {
					return err
				}
			}
		}
		return nil
	}
	publish := func(authenticated *channelconfig.Bundle) (func(), error) {
		if authenticated == nil || authenticated.ConfigtxValidator().ChannelID() != c.ID || !proto.Equal(config, authenticated.ConfigtxValidator().ConfigProto()) {
			return nil, errors.New("peer transport bundle changed after preparation")
		}
		p.protectedStagesLock.RLock()
		if len(stages) != len(p.protectedConfigStages) {
			p.protectedStagesLock.RUnlock()
			return nil, errors.New("peer transport consumers changed after preparation")
		}
		p.tlsRootsLock.Lock()
		defer p.tlsRootsLock.Unlock()
		if roots != nil {
			publishRoots, err := p.prepareTrustedRootsPublicationLocked(roots, retireListener)
			if err != nil {
				p.protectedStagesLock.RUnlock()
				return nil, err
			}
			if err := publishRoots(); err != nil {
				p.protectedStagesLock.RUnlock()
				return nil, err
			}
		}
		return sync.OnceFunc(p.protectedStagesLock.RUnlock), nil
	}
	after := func(authenticated *channelconfig.Bundle) error {
		if authenticated == nil || authenticated.ConfigtxValidator().ChannelID() != c.ID || !proto.Equal(config, authenticated.ConfigtxValidator().ConfigProto()) {
			return errors.New("peer transport bundle changed before resource publication")
		}
		for _, stage := range stages {
			stage.Publish()
		}
		return nil
	}
	return retire, publish, after, nil
}

// withProtectedGroup excludes registration without retaining a mutex across
// serving callbacks, which may synchronously re-enter peer subsystems.
func (p *Peer) withProtectedGroup(publish func() error) error {
	p.protectedRegistrationMu.Lock()
	if p.protectedGroupActive {
		p.protectedRegistrationMu.Unlock()
		return errors.New("protected transport publication is already active")
	}
	p.protectedGroupActive = true
	p.protectedRegistrationMu.Unlock()
	err := publish()
	if err == nil || errors.Is(err, activation.ErrTransportRecoveryPending) {
		p.protectedRegistrationMu.Lock()
		p.protectedGroupActive = false
		p.protectedRegistrationMu.Unlock()
	}
	return err
}

// coordinateProtectedTransportWithCallbacks keeps serving callbacks outside
// the activation-store lock while retaining the shared transport fences.
func (p *Peer) coordinateProtectedTransportWithCallbacks(
	store *activation.Store,
	barrier *activation.TransportAdmissionBarrier,
	candidates []*activation.PeerTransportCandidate,
	prepare activation.PeerTransportPreparation,
	after func(*activation.Channel, *channelconfig.Bundle) error,
	listenerFence activation.TransportFence,
) error {
	if p == nil || p.server == nil || p.GossipService == nil || store == nil {
		return errors.New("peer transport publication requires a listener, gossip service and activation store")
	}
	fences := []activation.TransportFence{listenerFence, p.GossipService.FenceTransport}
	if p.ManagedChaincodeFence != nil {
		fences = append(fences, p.ManagedChaincodeFence)
	}
	return p.withProtectedGroup(func() error {
		return store.CoordinatePeerTransportGroupWithCallbacksAfterBarrier(barrier, candidates, prepare, after, fences...)
	})
}

func (p *Peer) coordinateBaselineTransportWithCallbacks(
	barrier *activation.TransportAdmissionBarrier,
	candidates []*activation.PeerTransportCandidate,
	prepare activation.PeerTransportPreparation,
	baseline func() (func() error, error),
	after func(*activation.Channel, *channelconfig.Bundle) error,
	afterBaseline func() error,
	listenerFence activation.TransportFence,
	extraFences ...activation.TransportFence,
) error {
	if p == nil || p.server == nil || p.GossipService == nil || p.ProtectedRegistry == nil {
		return errors.New("peer baseline transport publication requires a listener, gossip service and authenticated registry")
	}
	return p.withProtectedGroup(func() error {
		fences := []activation.TransportFence{listenerFence, p.GossipService.FenceTransport}
		if p.ManagedChaincodeFence != nil {
			fences = append(fences, p.ManagedChaincodeFence)
		}
		fences = append(fences, extraFences...)
		return p.ProtectedRegistry.CoordinatePeerBaselineTransportWithCallbacksAfterBarrier(
			barrier, candidates, prepare, baseline, after, afterBaseline, fences...,
		)
	})
}
