// SPDX-License-Identifier: Apache-2.0

package activation

import (
	"errors"
	"fmt"
	"slices"

	"github.com/hyperledger/fabric/common/channelconfig"
)

// PeerTransportPreparation privately prepares one authenticated peer channel.
// Retire runs outside the activation-store lock after shared fencing. Publish
// installs trust and serving resources only after reauthentication, returning a
// release that keeps resource registration stable until reopening.
type PeerTransportPreparation func(*Channel, *channelconfig.Bundle) (retire func() error, publish func(*channelconfig.Bundle) (func(), error), err error)

// CoordinatePeerTransportGroupAfterBarrier publishes every registered peer's
// authenticated resources under one shared fence. It opens gates only after
// every publisher succeeds and the checkpoint and ledgers are rechecked.
// The caller must drain the pre-commit barrier before staging candidates.
// Failure retains the barrier and acquired fences; an overlapping barrier
// leaves gates closed and returns ErrTransportRecoveryPending for retry.
// Fence releases must be nonblocking, perform no network I/O, and must not
// re-enter the activation store; they run while gate publication is reserved.
func (s *Store) CoordinatePeerTransportGroupAfterBarrier(
	barrier *TransportAdmissionBarrier, candidates []*PeerTransportCandidate,
	prepare PeerTransportPreparation, fences ...TransportFence,
) error {
	return s.coordinatePeerTransportGroup(barrier, candidates, prepare, nil, nil, nil, fences...)
}

// CoordinatePeerTransportGroupWithCallbacksAfterBarrier runs serving
// callbacks outside the activation-store lock while admission and transports
// remain fenced. Every checkpoint and ledger is rechecked before reopening.
func (s *Store) CoordinatePeerTransportGroupWithCallbacksAfterBarrier(
	barrier *TransportAdmissionBarrier, candidates []*PeerTransportCandidate,
	prepare PeerTransportPreparation, after func(*Channel, *channelconfig.Bundle) error, fences ...TransportFence,
) error {
	if after == nil {
		return errors.New("peer serving callback is required")
	}
	return s.coordinatePeerTransportGroup(barrier, candidates, prepare, nil, after, nil, fences...)
}

// CoordinatePeerBaselineTransportAfterBarrier includes one committed baseline
// channel in the same fenced publication as all protected peer channels. The
// baseline preparation must remain private; its publisher must recheck the
// committed ledger and must not re-enter the activation store.
func (s *Store) CoordinatePeerBaselineTransportAfterBarrier(
	barrier *TransportAdmissionBarrier, candidates []*PeerTransportCandidate,
	prepare PeerTransportPreparation, baseline func() (func() error, error), fences ...TransportFence,
) error {
	if baseline == nil {
		return errors.New("peer baseline transport preparation is required")
	}
	return s.coordinatePeerTransportGroup(barrier, candidates, prepare, baseline, nil, nil, fences...)
}

// CoordinatePeerBaselineTransportWithCallbacksAfterBarrier runs baseline and
// protected serving callbacks outside the store lock, with fences still held.
func (s *Store) CoordinatePeerBaselineTransportWithCallbacksAfterBarrier(
	barrier *TransportAdmissionBarrier, candidates []*PeerTransportCandidate,
	prepare PeerTransportPreparation, baseline func() (func() error, error),
	after func(*Channel, *channelconfig.Bundle) error, afterBaseline func() error, fences ...TransportFence,
) error {
	if baseline == nil || after == nil || afterBaseline == nil {
		return errors.New("peer baseline transport requires preparation and serving callbacks")
	}
	return s.coordinatePeerTransportGroup(barrier, candidates, prepare, baseline, after, afterBaseline, fences...)
}

func (s *Store) coordinatePeerTransportGroup(
	barrier *TransportAdmissionBarrier, candidates []*PeerTransportCandidate,
	prepare PeerTransportPreparation, baseline func() (func() error, error), after func(*Channel, *channelconfig.Bundle) error, afterBaseline func() error, fences ...TransportFence,
) error {
	if s == nil || barrier == nil || barrier.store != s || (len(candidates) > 0 && prepare == nil) || (len(candidates) == 0 && baseline == nil) || len(fences) == 0 {
		return errors.New("peer transport group requires an admission barrier, candidates, preparation and fences")
	}
	seen := make(map[string]struct{}, len(candidates))
	for _, candidate := range candidates {
		if candidate == nil || !candidate.peer || candidate.channel == nil || candidate.channel.Store != s || candidate.used.Load() {
			return errors.New("peer transport group contains an invalid candidate")
		}
		if _, exists := seen[candidate.channel.ID]; exists {
			return errors.New("peer transport group contains duplicate channels")
		}
		seen[candidate.channel.ID] = struct{}{}
	}
	if !barrier.state.CompareAndSwap(0, 1) {
		return errors.New("an unclaimed admission barrier from this store is required")
	}
	barrier.Drain()
	if err := s.acquireTransportCoordination(); err != nil {
		return err
	}
	var publicationReleases []func()
	var retirements []func() error
	var authenticatedBundles []*channelconfig.Bundle
	var publishBaseline func() error
	if baseline != nil {
		var err error
		publishBaseline, err = baseline()
		if err != nil {
			s.finishTransportCoordination(true)
			return err
		}
		if publishBaseline == nil {
			s.finishTransportCoordination(true)
			return errors.New("peer baseline transport preparation returned no publisher")
		}
	}
	prepared, err := func() (func() error, error) {
		publishers := make([]func(*channelconfig.Bundle) (func(), error), 0, len(candidates))
		for _, candidate := range candidates {
			retire, publisher, err := prepare(candidate.channel, candidate.Bundle())
			if err != nil {
				return nil, err
			}
			if publisher == nil {
				return nil, errors.New("peer transport preparation returned no publisher")
			}
			publishers = append(publishers, publisher)
			if retire != nil {
				retirements = append(retirements, retire)
			}
		}
		return func() error {
			for i, candidate := range candidates {
				if err := candidate.Publish(func(bundle *channelconfig.Bundle) error {
					release, err := publishers[i](bundle)
					if err != nil {
						return err
					}
					if release == nil {
						return errors.New("peer publication returned no registration release")
					}
					publicationReleases = append(publicationReleases, release)
					authenticatedBundles = append(authenticatedBundles, bundle)
					return nil
				}); err != nil {
					return err
				}
			}
			return nil
		}, nil
	}()
	if err != nil {
		s.finishTransportCoordination(true)
		return err
	}
	releaseAdmission, err := s.FenceTransportAdmission()
	if err != nil {
		s.finishTransportCoordination(true)
		return err
	}
	transportReleases := make([]func(), 0, len(fences))
	for _, fence := range fences {
		if fence == nil {
			s.finishTransportCoordination(true)
			return errors.New("peer transport fence is missing")
		}
		release, err := fence()
		if err != nil {
			s.finishTransportCoordination(true)
			return err
		}
		if release == nil {
			s.finishTransportCoordination(true)
			return errors.New("peer transport fence returned no release")
		}
		transportReleases = append(transportReleases, release)
	}
	for _, retire := range retirements {
		if err := retire(); err != nil {
			s.finishTransportCoordination(true)
			return fmt.Errorf("retire peer resources: %w", err)
		}
	}
	if publishBaseline != nil {
		s.mu.Lock()
		err := publishBaseline()
		s.mu.Unlock()
		if err != nil {
			s.finishTransportCoordination(true)
			return fmt.Errorf("publish peer baseline transport: %w", err)
		}
	}
	if err := prepared(); err != nil {
		s.finishTransportCoordination(true)
		return err
	}
	if afterBaseline != nil {
		if err := afterBaseline(); err != nil {
			s.finishTransportCoordination(true)
			return fmt.Errorf("publish baseline serving resources: %w", err)
		}
	}
	if after != nil {
		for i, candidate := range candidates {
			if err := after(candidate.channel, authenticatedBundles[i]); err != nil {
				s.finishTransportCoordination(true)
				return fmt.Errorf("publish peer serving resources: %w", err)
			}
		}
	}
	// The original barrier remains held. Release only the coordinator's
	// nested admission barrier; transports remain fenced during rechecks.
	releaseAdmission()
	err = s.openPeerTransportGroup(barrier, candidates, transportReleases)
	if err != nil && !errors.Is(err, ErrTransportRecoveryPending) {
		s.finishTransportCoordination(true)
		return err
	}
	s.finishTransportCoordination(false)
	for _, release := range slices.Backward(publicationReleases) {
		release()
	}
	return err
}

// openPeerTransportGroup holds the publication lock while releasing the last
// barrier and opening the gates. A concurrent barrier cannot enter between
// the rechecks and gate publication. No network operation occurs here.
func (s *Store) openPeerTransportGroup(barrier *TransportAdmissionBarrier, candidates []*PeerTransportCandidate, transportReleases []func()) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.publicationMu.Lock()
	defer s.publicationMu.Unlock()
	if s.transportFenced {
		return errors.New("peer transport fence remained active during reopening")
	}
	if s.transportBarriers.Load() != 1 {
		for _, release := range slices.Backward(transportReleases) {
			release()
		}
		if barrier.state.CompareAndSwap(1, 2) {
			barrier.release()
		}
		return ErrTransportRecoveryPending
	}
	if len(s.gates) != len(candidates) {
		return errors.New("peer transport group does not cover every registered gate")
	}
	current, err := readRecord[checkpoint](s.dir, "checkpoint")
	if err != nil {
		return err
	}
	record, err := s.readJournal()
	if err != nil {
		return err
	}
	if record.Phase == prepared || record.Phase == commitPending {
		return errors.New("peer transport reopening requires reconciled activation recovery")
	}
	bundles := make([]*channelconfig.Bundle, 0, len(candidates))
	for _, candidate := range candidates {
		c := candidate.channel
		if s.gates[c.ID] != c.Gate || current.Checkpoint != candidate.checkpoint || !candidate.used.Load() {
			return errors.New("peer transport group changed before reopening")
		}
		if err := c.checkQuarantine(); err != nil {
			return err
		}
		policy, err := c.authenticate(current)
		if err != nil {
			return err
		}
		committed, err := c.latest()
		if err != nil {
			return fmt.Errorf("read peer committed configuration before reopening: %w", err)
		}
		if committed.identity != candidate.block {
			return errors.New("peer committed configuration changed before reopening")
		}
		if err := c.match(policy, committed); err != nil {
			return err
		}
		if c.Validate != nil {
			if err := c.Validate(committed.bundle); err != nil {
				return err
			}
		}
		bundles = append(bundles, committed.bundle)
	}
	if !barrier.state.CompareAndSwap(1, 2) {
		return errors.New("peer transport admission barrier ownership changed")
	}
	// Fence releases must be nonblocking and must not perform network I/O.
	// They run after every recheck and before admission opens, while a new
	// publication barrier is excluded by publicationMu.
	for _, release := range slices.Backward(transportReleases) {
		release()
	}
	barrier.release()
	for i, candidate := range candidates {
		if !candidate.channel.Gate.publish(bundles[i]) {
			panic("peer transport gate publication failed under the publication lock")
		}
	}
	return nil
}
