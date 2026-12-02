// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"google.golang.org/protobuf/proto"
)

// peerTransportJob transfers a pre-commit barrier to the publication worker.
// A baseline publisher must recheck the committed ledger before changing trust.
type peerTransportJob struct {
	channel       string
	barrier       *activation.TransportAdmissionBarrier
	baseline      func(func() error) (func() error, error)
	baselineAfter func() error
	expected      *cb.Config
	freshJoin     bool
	localTLS      bool
	extraFences   []activation.TransportFence
	done          chan error
}

// peerTransportWorker serializes baseline, protected and recovery handoffs.
// On an uncertain failure it retains all pending barriers and refuses new jobs.
type peerTransportWorker struct {
	begin   func() (*activation.TransportAdmissionBarrier, error)
	perform func(peerTransportJob) error
	onError func(string, error)

	mu      sync.Mutex
	queue   []peerTransportJob
	pending []chan error
	failed  error
	wake    chan struct{}
}

// newManagedPeerTransportWorker binds the queue to the authenticated registry
// and peer transports. snapshot must keep its lifecycle set stable until the
// callback returns; this includes any channel being recovered at startup.
func (p *Peer) newManagedPeerTransportWorker(snapshot func(func([]*protectedLifecycle) error) error) (*peerTransportWorker, error) {
	if p == nil || p.ProtectedRegistry == nil || p.server == nil || p.GossipService == nil || snapshot == nil {
		return nil, errors.New("managed peer transport worker requires registry, listener, gossip and lifecycle snapshot")
	}
	return newPeerTransportWorker(p.ProtectedRegistry.BeginTransportAdmission, func(job peerTransportJob) error {
		return snapshot(func(lifecycles []*protectedLifecycle) error {
			return p.publishPeerTransport(job, lifecycles)
		})
	}, func(channel string, err error) {
		if errors.Is(err, activation.ErrTransportRecoveryPending) {
			peerLogger.Warningf("[channel %s] peer transport publication deferred: %s", channel, err)
			return
		}
		if snapshotErr := snapshot(func(lifecycles []*protectedLifecycle) error {
			for _, lifecycle := range lifecycles {
				if lifecycle != nil && lifecycle.serving != nil && lifecycle.serving.activation != nil {
					p.GossipService.RequireProtectedRecovery(lifecycle.serving.activation.ID)
				}
			}
			return nil
		}); snapshotErr != nil {
			peerLogger.Errorf("cannot mark protected gossip recovery after transport failure: %s", snapshotErr)
			p.mutex.RLock()
			var channels []string
			for id, current := range p.channels {
				if current != nil && current.activation != nil {
					channels = append(channels, id)
				}
			}
			p.mutex.RUnlock()
			for _, id := range channels {
				p.GossipService.RequireProtectedRecovery(id)
			}
		}
		peerLogger.Errorf("[channel %s] peer transport publication requires recovery: %s", channel, err)
	})
}

func newPeerTransportWorker(
	begin func() (*activation.TransportAdmissionBarrier, error),
	perform func(peerTransportJob) error,
	onError func(string, error),
) (*peerTransportWorker, error) {
	if begin == nil || perform == nil || onError == nil {
		return nil, errors.New("peer transport worker requires admission, publication and error handlers")
	}
	w := &peerTransportWorker{begin: begin, perform: perform, onError: onError, wake: make(chan struct{}, 1)}
	go w.run()
	return w, nil
}

// poison closes all registered protected admission and prevents further jobs
// after a channel-creation failure has made the lifecycle set uncertain.
func (w *peerTransportWorker) poison(cause error) {
	if w == nil || cause == nil {
		return
	}
	w.mu.Lock()
	if w.failed != nil {
		w.mu.Unlock()
		return
	}
	barrier, err := w.begin()
	if err != nil {
		w.mu.Unlock()
		panic(fmt.Errorf("cannot close protected admission after peer creation failure: %w", err))
	}
	if barrier == nil {
		w.mu.Unlock()
		panic("cannot close protected admission after peer creation failure: missing barrier")
	}
	// The barrier is deliberately retained; only process recovery may reopen.
	w.failed = cause
	pending := w.pending
	w.pending = nil
	w.mu.Unlock()
	for _, done := range pending {
		done <- cause
	}
	w.onError("", cause)
}

func (w *peerTransportWorker) check() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failed != nil {
		return fmt.Errorf("peer transport worker requires recovery: %w", w.failed)
	}
	return nil
}

// start is called before a commit while the authenticated candidate is known.
// The returned single-use handoff must be called only after durable commit and
// release of the activation lock. wait is reserved for startup recovery,
// which cannot expose a channel before its serving resources are installed.
func (w *peerTransportWorker) start(channel string, candidate *channelconfig.Bundle, baseline func(func() error) (func() error, error), wait bool) (func() error, error) {
	return w.startJob(channel, candidate, baseline, nil, wait, false)
}

func (w *peerTransportWorker) startBaseline(channel string, candidate *channelconfig.Bundle, baseline func(func() error) (func() error, error), after func() error, wait, freshJoin bool) (func() error, error) {
	if baseline == nil || after == nil {
		return nil, errors.New("baseline transport handoff requires trust and serving callbacks")
	}
	return w.startJob(channel, candidate, baseline, after, wait, freshJoin)
}

func (w *peerTransportWorker) startJob(channel string, candidate *channelconfig.Bundle, baseline func(func() error) (func() error, error), after func() error, wait, freshJoin bool) (func() error, error) {
	if channel == "" || candidate == nil || candidate.ConfigtxValidator() == nil || candidate.ConfigtxValidator().ConfigProto() == nil || candidate.ConfigtxValidator().ChannelID() != channel {
		return nil, errors.New("peer transport handoff requires its channel's candidate")
	}
	job := peerTransportJob{channel: channel, baseline: baseline, baselineAfter: after, expected: proto.CloneOf(candidate.ConfigtxValidator().ConfigProto()), freshJoin: freshJoin}
	return w.reserve(job, wait)
}

func (w *peerTransportWorker) reserve(job peerTransportJob, wait bool) (func() error, error) {
	w.mu.Lock()
	if w.failed != nil {
		err := w.failed
		w.mu.Unlock()
		return nil, fmt.Errorf("peer transport worker requires recovery: %w", err)
	}
	barrier, err := w.begin()
	w.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if barrier == nil {
		return nil, errors.New("peer transport admission barrier is missing")
	}
	job.barrier = barrier
	peerLogger.Debugf("Peer transport publication reserved channel=%s sequence=%d", job.channel, job.expected.GetSequence())
	if wait {
		job.done = make(chan error, 1)
	}
	var used atomic.Bool
	return func() error {
		if !used.CompareAndSwap(false, true) {
			return errors.New("peer transport handoff is already consumed")
		}
		w.mu.Lock()
		if w.failed != nil {
			err := w.failed
			w.mu.Unlock()
			return fmt.Errorf("peer transport worker requires recovery: %w", err)
		}
		w.queue = append(w.queue, job)
		w.mu.Unlock()
		select {
		case w.wake <- struct{}{}:
		default:
		}
		if job.done != nil {
			return <-job.done
		}
		return nil
	}, nil
}

func (w *peerTransportWorker) run() {
	for range w.wake {
		for {
			w.mu.Lock()
			if len(w.queue) == 0 {
				w.mu.Unlock()
				break
			}
			job := w.queue[0]
			w.queue[0] = peerTransportJob{}
			w.queue = w.queue[1:]
			failed := w.failed
			w.mu.Unlock()
			var err error
			if failed != nil {
				err = fmt.Errorf("peer transport worker requires recovery: %w", failed)
			} else {
				peerLogger.Debugf("Peer transport publication started channel=%s sequence=%d", job.channel, job.expected.GetSequence())
				job.barrier.Drain()
				err = w.perform(job)
				peerLogger.Debugf("Peer transport publication finished channel=%s sequence=%d", job.channel, job.expected.GetSequence())
			}
			w.mu.Lock()
			if w.failed != nil && (err == nil || errors.Is(err, activation.ErrTransportRecoveryPending)) {
				err = fmt.Errorf("peer transport worker requires recovery: %w", w.failed)
			}
			if err != nil && !errors.Is(err, activation.ErrTransportRecoveryPending) && w.failed == nil {
				w.failed = err
			}
			if errors.Is(err, activation.ErrTransportRecoveryPending) && w.failed == nil {
				if job.done != nil {
					w.pending = append(w.pending, job.done)
				}
				w.mu.Unlock()
				continue
			}
			pending := w.pending
			w.pending = nil
			w.mu.Unlock()
			for _, done := range pending {
				done <- err
			}
			if err != nil {
				w.onError(job.channel, err)
			}
			if job.done != nil {
				job.done <- err
			}
		}
	}
}

// publishPeerTransport stages a stable snapshot of all protected lifecycles,
// then transfers the barrier to the appropriate shared coordinator. The
// caller must keep the lifecycle set stable through completion; a missing or
// newly registered gate is rejected by the activation store before reopening.
func (p *Peer) publishPeerTransport(job peerTransportJob, lifecycles []*protectedLifecycle) error {
	if p == nil || job.barrier == nil || (job.channel == "" && !job.localTLS) {
		return errors.New("peer transport publication requires its admission barrier and channel")
	}
	byChannel := make(map[string]*protectedLifecycle, len(lifecycles))
	candidates := make([]*activation.PeerTransportCandidate, 0, len(lifecycles))
	var store *activation.Store
	for _, lifecycle := range lifecycles {
		if lifecycle == nil || lifecycle.serving == nil || lifecycle.serving.activation == nil || lifecycle.validation == nil || lifecycle.validation.bundleSource == nil {
			return errors.New("peer transport publication has an incomplete lifecycle")
		}
		controller := lifecycle.serving.activation
		if controller.Store == nil || (store != nil && controller.Store != store) {
			return errors.New("peer transport lifecycles do not share an activation store")
		}
		if _, exists := byChannel[controller.ID]; exists {
			return errors.New("peer transport publication has duplicate lifecycles")
		}
		store = controller.Store
		byChannel[controller.ID] = lifecycle
		candidate, err := controller.StagePeerTransport()
		if err != nil {
			return fmt.Errorf("stage peer transport for %s: %w", controller.ID, err)
		}
		if job.baseline == nil && controller.ID == job.channel && (job.expected == nil || !proto.Equal(job.expected, candidate.Bundle().ConfigtxValidator().ConfigProto())) {
			return errors.New("protected peer committed configuration changed after handoff")
		}
		candidates = append(candidates, candidate)
	}
	if job.baseline == nil && byChannel[job.channel] == nil {
		return errors.New("protected peer handoff has no matching lifecycle")
	}
	listenerFence := p.server.FenceAndRetireConnections
	var retireListener func() error
	if job.freshJoin {
		// The join is itself using this listener. Test for trust removal
		// during authenticated root installation, before changing roots.
		var release func()
		listenerFence = func() (func(), error) {
			return func() {
				if release != nil {
					release()
				}
			}, nil
		}
		retireListener = func() error {
			if release != nil {
				return nil
			}
			var err error
			release, err = p.server.FenceAndRetireConnections()
			return err
		}
	}
	afterResources := make(map[string]func(*channelconfig.Bundle) error, len(lifecycles))
	prepare := func(c *activation.Channel, bundle *channelconfig.Bundle) (func() error, func(*channelconfig.Bundle) (func(), error), error) {
		lifecycle := byChannel[c.ID]
		if lifecycle == nil {
			return nil, nil, errors.New("peer transport lifecycle changed before preparation")
		}
		retire, publish, after, err := p.prepareProtectedTransportDeferred(c, bundle, retireListener)
		if err != nil {
			return nil, nil, err
		}
		afterResources[c.ID] = after
		return retire, publish, nil
	}
	after := func(c *activation.Channel, bundle *channelconfig.Bundle) error {
		lifecycle := byChannel[c.ID]
		if lifecycle == nil || lifecycle.serving.activation != c {
			return errors.New("peer transport lifecycle changed before serving publication")
		}
		if afterResources[c.ID] == nil {
			return errors.New("peer transport resource callback is missing")
		}
		if err := afterResources[c.ID](bundle); err != nil {
			return err
		}
		lifecycle.publishBundle(bundle)
		return nil
	}
	if job.baseline != nil {
		return p.coordinateBaselineTransportWithCallbacks(job.barrier, candidates, prepare, func() (func() error, error) {
			return job.baseline(retireListener)
		}, after, job.baselineAfter, listenerFence, job.extraFences...)
	}
	return p.coordinateProtectedTransportWithCallbacks(store, job.barrier, candidates, prepare, after, listenerFence)
}
