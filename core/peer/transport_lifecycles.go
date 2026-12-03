// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"errors"
	"sort"
	"sync"
)

// peerTransportLifecycles reserves the complete set of registered protected
// channels for a shared publication. A channel remains registered while the
// process owns its activation gate; removing one requires coordinated gate
// retirement and cannot be inferred from channel-creation failure.
type peerTransportLifecycles struct {
	mu         sync.Mutex
	channels   map[string]*protectedLifecycle
	publishing bool
}

func (s *peerTransportLifecycles) register(lifecycle *protectedLifecycle) error {
	if s == nil || lifecycle == nil || lifecycle.serving == nil || lifecycle.serving.activation == nil || lifecycle.serving.activation.ID == "" {
		return errors.New("protected lifecycle registration requires an activated channel")
	}
	id := lifecycle.serving.activation.ID
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.publishing {
		return errors.New("protected lifecycle registration is unavailable during transport publication")
	}
	if s.channels == nil {
		s.channels = make(map[string]*protectedLifecycle)
	}
	if _, exists := s.channels[id]; exists {
		return errors.New("protected lifecycle is already registered")
	}
	s.channels[id] = lifecycle
	return nil
}

// withSnapshot prevents channel registration from crossing a publication
// without retaining a lock across callbacks that can re-enter peer subsystems.
func (s *peerTransportLifecycles) withSnapshot(publish func([]*protectedLifecycle) error) error {
	if s == nil || publish == nil {
		return errors.New("protected lifecycle snapshot requires a publisher")
	}
	s.mu.Lock()
	if s.publishing {
		s.mu.Unlock()
		return errors.New("protected lifecycle snapshot is already active")
	}
	s.publishing = true
	ids := make([]string, 0, len(s.channels))
	for id := range s.channels {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	lifecycles := make([]*protectedLifecycle, 0, len(ids))
	for _, id := range ids {
		lifecycles = append(lifecycles, s.channels[id])
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.publishing = false
		s.mu.Unlock()
	}()
	return publish(lifecycles)
}
