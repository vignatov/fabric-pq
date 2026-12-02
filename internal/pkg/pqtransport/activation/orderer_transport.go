// SPDX-License-Identifier: Apache-2.0

package activation

import (
	"errors"
	"fmt"
	"slices"
	"sync/atomic"

	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
)

// TransportFence prevents acquisition and retires connections until release.
// A failed fence may have partially changed transport state.
type TransportFence func() (release func(), err error)

// Coordinate prepares private transport state, fences all protected
// admission, then fences and retires each supplied shared transport before
// reauthenticating and publishing the candidate. The caller must supply every
// affected transport, including shared listeners and outbound pools. A failed
// fence or publication leaves all acquired fences and the coordination slot
// held; explicit recovery is required. prepare must not expose its result.
// No activation-store lock is held while preparing or retiring connections.
// The caller must not hold a protected lease or block the Raft apply loop
// while admission leases are being drained.
func (candidate *TransportCandidate) Coordinate(
	prepare func(*channelconfig.Bundle) (func(*channelconfig.Bundle) error, error),
	fences ...TransportFence,
) error {
	if candidate == nil || candidate.channel == nil || prepare == nil || len(fences) == 0 {
		return errors.New("authenticated transport candidate, preparation and transport fences are required")
	}
	if candidate.used.Load() {
		return errors.New("transport candidate has already been consumed")
	}
	return candidate.channel.Store.coordinateTransport(false, candidate.preparePublication(prepare), fences...)
}

// CoordinateAfterBarrier transfers a pre-commit barrier to the protected
// worker. The candidate remains bound to its authenticated ledger and
// checkpoint; concurrent updates are reauthenticated before publication.
func (candidate *TransportCandidate) CoordinateAfterBarrier(
	barrier *TransportAdmissionBarrier,
	prepare func(*channelconfig.Bundle) (func(*channelconfig.Bundle) error, error),
	fences ...TransportFence,
) error {
	if candidate == nil || candidate.channel == nil || prepare == nil || len(fences) == 0 {
		return errors.New("authenticated transport candidate, preparation and transport fences are required")
	}
	s := candidate.channel.Store
	if barrier == nil || barrier.store != s || !barrier.state.CompareAndSwap(0, 1) {
		return errors.New("an unclaimed admission barrier from this store is required")
	}
	barrier.Drain()
	if err := s.coordinateTransport(true, candidate.preparePublication(prepare), fences...); err != nil {
		return err
	}
	if barrier.state.CompareAndSwap(1, 2) {
		barrier.release()
	}
	return nil
}

func (candidate *TransportCandidate) preparePublication(prepare func(*channelconfig.Bundle) (func(*channelconfig.Bundle) error, error)) func() (func() error, error) {
	return func() (func() error, error) {
		if candidate.used.Load() {
			return nil, errors.New("transport candidate has already been consumed")
		}
		prepared, err := prepare(candidate.Bundle())
		if err != nil {
			return nil, err
		}
		if prepared == nil {
			return nil, errors.New("transport preparation returned no publisher")
		}
		return func() error { return candidate.Publish(prepared) }, nil
	}
}

// CoordinateBaselineTransport shares serialization and fencing with protected
// orderer publication. prepare must privately stage a committed baseline
// configuration. Its returned publisher must recheck the committed block
// identity immediately before changing trust. The caller supplies all shared
// transport fences and must not invoke this on a Raft apply or serving lease.
func (s *Store) CoordinateBaselineTransport(prepare func() (func() error, error), fences ...TransportFence) error {
	return s.coordinateTransport(false, prepare, fences...)
}

// CoordinateBaselineTransportAfterBarrier transfers an already-started
// admission barrier to the post-commit worker. Failure retains that barrier;
// success releases it only after trust is published and transports retired.
func (s *Store) CoordinateBaselineTransportAfterBarrier(barrier *TransportAdmissionBarrier, prepare func() (func() error, error), fences ...TransportFence) error {
	if barrier == nil || barrier.store != s || !barrier.state.CompareAndSwap(0, 1) {
		return errors.New("an unclaimed admission barrier from this store is required")
	}
	barrier.Drain()
	if err := s.coordinateTransport(true, prepare, fences...); err != nil {
		return err
	}
	if barrier.state.CompareAndSwap(1, 2) {
		barrier.release()
	}
	return nil
}

func (s *Store) coordinateTransport(barrierOwned bool, prepare func() (func() error, error), fences ...TransportFence) error {
	if s == nil || prepare == nil || len(fences) == 0 {
		return errors.New("transport preparation and transport fences are required")
	}
	if err := s.acquireTransportCoordination(); err != nil {
		return err
	}
	prepared, err := prepare()
	if err != nil {
		s.finishTransportCoordination(barrierOwned)
		return fmt.Errorf("prepare transport: %w", err)
	}
	if prepared == nil {
		s.finishTransportCoordination(barrierOwned)
		return errors.New("transport preparation returned no publisher")
	}
	releaseAdmission, err := s.FenceTransportAdmission()
	if err != nil {
		s.finishTransportCoordination(true)
		return fmt.Errorf("fence transport admission: %w", err)
	}
	releases := make([]func(), 0, len(fences))
	for _, fence := range fences {
		if fence == nil {
			s.finishTransportCoordination(true)
			return errors.New("transport fence is missing")
		}
		release, err := fence()
		if err != nil {
			s.finishTransportCoordination(true)
			return fmt.Errorf("fence shared transport: %w", err)
		}
		if release == nil {
			s.finishTransportCoordination(true)
			return errors.New("transport fence returned no release")
		}
		releases = append(releases, release)
	}
	if err := prepared(); err != nil {
		s.finishTransportCoordination(true)
		return err
	}
	for _, release := range slices.Backward(releases) {
		release()
	}
	releaseAdmission()
	s.finishTransportCoordination(false)
	return nil
}

// Wait outside the bookkeeping mutex so retirement and publication never
// hold a process-wide lock. A failed fenced transition wakes every waiter,
// which must leave its own admission barrier in place for recovery.
func (s *Store) acquireTransportCoordination() error {
	for {
		s.transportCoordMu.Lock()
		if s.transportCoordFailed {
			s.transportCoordMu.Unlock()
			return errors.New("transport coordination requires recovery")
		}
		if !s.transportCoordActive {
			s.transportCoordActive = true
			s.transportCoordDone = make(chan struct{})
			s.transportCoordMu.Unlock()
			return nil
		}
		done := s.transportCoordDone
		s.transportCoordMu.Unlock()
		<-done
	}
}

func (s *Store) finishTransportCoordination(failed bool) {
	s.transportCoordMu.Lock()
	s.transportCoordFailed = failed
	s.transportCoordActive = false
	close(s.transportCoordDone)
	s.transportCoordMu.Unlock()
}

// TransportCandidate identifies an authenticated, committed configuration.
// It is process-local and Publish reauthenticates the checkpoint and ledger.
type TransportCandidate struct {
	channel    *Channel
	peer       bool
	checkpoint pqtransport.Checkpoint
	block      blockIdentity
	bundle     *channelconfig.Bundle
	used       atomic.Bool
}

// The aliases retain role-specific names for callers.
type (
	OrdererTransportCandidate = TransportCandidate
	PeerTransportCandidate    = TransportCandidate
)

// StagePeerTransport authenticates a reconciled peer checkpoint and ledger
// while admission is closed. The caller must drain canceled leases first and
// must not hold a protected lease. It never publishes resources or opens the gate.
func (c *Channel) StagePeerTransport() (*PeerTransportCandidate, error) {
	var candidate *PeerTransportCandidate
	err := c.recoverAtTransportEpoch(false, false, true, nil, func(bundle *channelconfig.Bundle) error {
		if c.Store.transportFenced {
			return errors.New("cannot stage transport while admission is fenced")
		}
		current, err := readRecord[checkpoint](c.Store.dir, "checkpoint")
		if err != nil {
			return err
		}
		committed, err := c.latest()
		if err != nil {
			return err
		}
		candidate = &PeerTransportCandidate{channel: c, peer: true, checkpoint: current.Checkpoint, block: committed.identity, bundle: bundle}
		return nil
	}, true)
	return candidate, err
}

// StageOrdererTransport authenticates the committed configuration while its
// channel admission is already closed. The bundle is for private preparation
// only; it must not be made visible to serving traffic.
func (c *Channel) StageOrdererTransport() (*OrdererTransportCandidate, error) {
	var candidate *OrdererTransportCandidate
	err := c.recoverAtTransportEpoch(false, true, false, nil, func(bundle *channelconfig.Bundle) error {
		if c.Store.transportFenced {
			return errors.New("cannot stage transport while admission is fenced")
		}
		current, err := readRecord[checkpoint](c.Store.dir, "checkpoint")
		if err != nil {
			return err
		}
		committed, err := c.latest()
		if err != nil {
			return err
		}
		candidate = &OrdererTransportCandidate{channel: c, checkpoint: current.Checkpoint, block: committed.identity, bundle: bundle}
		return nil
	}, true)
	return candidate, err
}

// Bundle returns the validated bundle for private transport preparation.
func (candidate *TransportCandidate) Bundle() *channelconfig.Bundle {
	return candidate.bundle
}

// Publish reauthenticates the candidate under the activation store lock and
// checks that shared admission remains fenced. The caller must already have
// retired and fenced the relevant connections. publish must not re-enter the
// activation subsystem or publish ordinary channel resources. On error the
// caller must retain its fences until the transition is reconciled.
func (candidate *TransportCandidate) Publish(publish func(*channelconfig.Bundle) error) error {
	if candidate == nil || candidate.channel == nil || publish == nil {
		return errors.New("authenticated transport candidate and publisher are required")
	}
	if !candidate.used.CompareAndSwap(false, true) {
		return errors.New("transport candidate has already been consumed")
	}
	c := candidate.channel
	return c.recoverAtTransportEpoch(false, !candidate.peer, candidate.peer, nil, func(bundle *channelconfig.Bundle) error {
		if !c.Store.transportFenced {
			return errors.New("transport publication requires fenced admission")
		}
		current, err := readRecord[checkpoint](c.Store.dir, "checkpoint")
		if err != nil {
			return err
		}
		committed, err := c.latest()
		if err != nil {
			return err
		}
		if current.Checkpoint != candidate.checkpoint || committed.identity != candidate.block {
			return errors.New("authenticated transport candidate became stale")
		}
		return publish(bundle)
	}, true)
}
