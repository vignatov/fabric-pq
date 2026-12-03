// SPDX-License-Identifier: Apache-2.0

package server

import (
	"errors"
	"sync"
	"sync/atomic"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/enrollment"
	"github.com/hyperledger/fabric/orderer/common/cluster"
	"google.golang.org/protobuf/proto"
)

// newManagedOrdererTransportWorker binds one worker to the actual transports
// shared by managed orderer channels. It must be installed only once both
// baseline and protected publication use the same coordination boundary.
func newManagedOrdererTransportWorker(registry *enrollment.Registry, mgr *caManager, dialer *cluster.PredicateDialer,
	localRoots [][]byte, listeners []*comm.GRPCServer, raft *cluster.Comm, bft *cluster.AuthCommMgr,
	onError func(string, error),
) (*baselineTransportWorker, error) {
	if registry == nil || mgr == nil || dialer == nil || raft == nil || bft == nil || len(listeners) == 0 {
		return nil, errors.New("managed orderer transport worker requires registry, trust manager, dialer, listeners and both cluster communicators")
	}
	fences := make([]activation.TransportFence, 0, len(listeners)+2)
	servers := make([]*comm.GRPCServer, 0, len(listeners))
	seen := make(map[*comm.GRPCServer]struct{}, len(listeners))
	for _, listener := range listeners {
		if listener == nil {
			return nil, errors.New("managed orderer transport listener is missing")
		}
		if _, ok := seen[listener]; ok {
			continue
		}
		seen[listener] = struct{}{}
		servers = append(servers, listener)
		fences = append(fences, listener.FenceAndRetireConnections)
	}
	fences = append(fences, raft.FenceAndRetireConnections, bft.FenceAndRetireConnections)
	roots := copyTrustRoots(localRoots)
	worker, err := newBaselineTransportWorker(registry.BeginTransportAdmission, registry.CoordinateBaselineTransportAfterBarrier,
		func(bundle *channelconfig.Bundle) (func() error, error) {
			candidate, err := mgr.prepareManagedTrust(bundle, dialer, roots, servers)
			if err != nil {
				return nil, err
			}
			return candidate.publish, nil
		}, onError, fences...)
	if err != nil {
		return nil, err
	}
	worker.tryUnchanged = func(bundle *channelconfig.Bundle) (func(), bool, error) {
		return mgr.reserveUnchangedManagedTrust(bundle, registry.TransportPolicy(), dialer, roots, servers)
	}
	return worker, nil
}

// baselineTransportWorker keeps the ledger/apply path independent of lease
// drainage and connection shutdown. Queue operations never wait for the worker.
// The registry remains the authority for all admission barriers.
type baselineTransportWorker struct {
	begin        func() (*activation.TransportAdmissionBarrier, error)
	coordinate   func(*activation.TransportAdmissionBarrier, func() (func() error, error), ...activation.TransportFence) error
	prepare      func(*channelconfig.Bundle) (func() error, error)
	tryUnchanged func(*channelconfig.Bundle) (func(), bool, error)
	fences       []activation.TransportFence
	onError      func(string, error)

	mu    sync.Mutex
	queue []baselineTransportJob
	wake  chan struct{}
}

type baselineTransportJob struct {
	channel   string
	barrier   *activation.TransportAdmissionBarrier
	bundle    *channelconfig.Bundle
	recheck   func() error
	protected *activation.Channel
}

func newBaselineTransportWorker(
	begin func() (*activation.TransportAdmissionBarrier, error),
	coordinate func(*activation.TransportAdmissionBarrier, func() (func() error, error), ...activation.TransportFence) error,
	prepare func(*channelconfig.Bundle) (func() error, error),
	onError func(string, error), fences ...activation.TransportFence,
) (*baselineTransportWorker, error) {
	if begin == nil || coordinate == nil || prepare == nil || onError == nil || len(fences) == 0 {
		return nil, errors.New("baseline transport worker requires admission, publication and transport fences")
	}
	for _, fence := range fences {
		if fence == nil {
			return nil, errors.New("baseline transport worker has a missing transport fence")
		}
	}
	w := &baselineTransportWorker{
		begin: begin, coordinate: coordinate, prepare: prepare,
		onError: onError, fences: append([]activation.TransportFence(nil), fences...), wake: make(chan struct{}, 1),
	}
	go w.run()
	return w, nil
}

// startProtected is called only after the activation owner has authenticated
// the ordered transition. The worker stages it again from the durable ledger
// and checkpoint after the apply path returns.
func (w *baselineTransportWorker) startProtected(channel *activation.Channel, candidate *channelconfig.Bundle) (func() error, error) {
	if channel == nil || channel.ID == "" || candidate == nil {
		return nil, errors.New("protected transport channel is missing")
	}
	if w.tryUnchanged != nil {
		release, unchanged, err := w.tryUnchanged(candidate)
		if err == nil && unchanged && release != nil {
			var used atomic.Bool
			return func() error {
				if !used.CompareAndSwap(false, true) {
					return errors.New("protected transport handoff is already consumed")
				}
				release()
				return nil
			}, nil
		}
	}
	barrier, err := w.begin()
	if err != nil {
		return nil, err
	}
	if barrier == nil {
		return nil, errors.New("protected transport admission barrier is missing")
	}
	var used atomic.Bool
	return func() error {
		if !used.CompareAndSwap(false, true) {
			return errors.New("protected transport handoff is already consumed")
		}
		w.enqueue(baselineTransportJob{channel: channel.ID, barrier: barrier, protected: channel})
		return nil
	}, nil
}

func (w *baselineTransportWorker) enqueue(job baselineTransportJob) {
	w.mu.Lock()
	w.queue = append(w.queue, job)
	w.mu.Unlock()
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// start is installed as the registrar's pre-commit callback. The returned
// closure is called only after the registrar has checked the committed block.
// The optional abort releases an unchanged-trust reservation if completion
// is skipped. A changing or uncertain transition retains its admission barrier
// until the worker completes authenticated publication or recovery takes over.
func (w *baselineTransportWorker) start(channel string, candidate *channelconfig.Bundle) (func(*cb.Block, *channelconfig.Bundle, func() error) error, func(), error) {
	if channel == "" {
		return nil, nil, errors.New("baseline transport channel is missing")
	}
	if candidate == nil {
		return nil, nil, errors.New("baseline transport candidate is missing")
	}
	if w.tryUnchanged != nil {
		release, unchanged, err := w.tryUnchanged(candidate)
		if err == nil && unchanged && release != nil {
			if candidate.ConfigtxValidator() == nil || candidate.ConfigtxValidator().ConfigProto() == nil {
				release()
				return nil, nil, errors.New("baseline transport candidate configuration is missing")
			}
			expected := proto.Clone(candidate.ConfigtxValidator().ConfigProto()).(*cb.Config)
			var used atomic.Bool
			abort := func() {
				if used.CompareAndSwap(false, true) {
					release()
				}
			}
			return func(block *cb.Block, bundle *channelconfig.Bundle, recheck func() error) error {
				if !used.CompareAndSwap(false, true) {
					return errors.New("baseline transport handoff is already consumed")
				}
				defer release()
				if block.GetHeader() == nil || bundle == nil || bundle.ConfigtxValidator() == nil || recheck == nil ||
					!proto.Equal(expected, bundle.ConfigtxValidator().ConfigProto()) {
					return errors.New("committed baseline transport candidate changed")
				}
				if err := recheck(); err != nil {
					return err
				}
				return nil
			}, abort, nil
		}
	}
	barrier, err := w.begin()
	if err != nil {
		return nil, nil, err
	}
	if barrier == nil {
		return nil, nil, errors.New("baseline transport admission barrier is missing")
	}
	var used atomic.Bool
	return func(block *cb.Block, bundle *channelconfig.Bundle, recheck func() error) error {
		if !used.CompareAndSwap(false, true) {
			return errors.New("baseline transport handoff is already consumed")
		}
		if block.GetHeader() == nil || bundle == nil || recheck == nil {
			// The pre-commit fence may cover a committed trust change.
			// Recovery must rebuild trust before admission can resume.
			return errors.New("committed baseline transport handoff is incomplete")
		}
		w.enqueue(baselineTransportJob{channel: channel, barrier: barrier, bundle: bundle, recheck: recheck})
		return nil
	}, nil, nil
}

func (w *baselineTransportWorker) run() {
	failed := false
	for range w.wake {
		for {
			w.mu.Lock()
			if len(w.queue) == 0 {
				w.mu.Unlock()
				break
			}
			job := w.queue[0]
			w.queue[0] = baselineTransportJob{}
			w.queue = w.queue[1:]
			w.mu.Unlock()
			if failed {
				w.onError(job.channel, errors.New("shared transport worker requires recovery"))
				continue
			}
			var err error
			if job.protected != nil {
				// Stage acquires the activation store lock, so drain all leases
				// before entering it rather than waiting under that lock.
				job.barrier.Drain()
				var candidate *activation.OrdererTransportCandidate
				candidate, err = job.protected.StageOrdererTransport()
				if err == nil {
					err = candidate.CoordinateAfterBarrier(job.barrier, func(bundle *channelconfig.Bundle) (func(*channelconfig.Bundle) error, error) {
						publish, err := w.prepare(bundle)
						if err != nil {
							return nil, err
						}
						if publish == nil {
							return nil, errors.New("protected transport preparation returned no publisher")
						}
						return func(*channelconfig.Bundle) error { return publish() }, nil
					}, w.fences...)
				}
			} else {
				err = w.coordinate(job.barrier, func() (func() error, error) {
					publish, err := w.prepare(job.bundle)
					if err != nil {
						return nil, err
					}
					if publish == nil {
						return nil, errors.New("baseline transport preparation returned no publisher")
					}
					return func() error {
						if err := job.recheck(); err != nil {
							return err
						}
						return publish()
					}, nil
				}, w.fences...)
			}
			if err != nil {
				failed = true
				w.onError(job.channel, err)
			}
		}
	}
}
