/*
SPDX-License-Identifier: Apache-2.0
*/

// Package activation authenticates and durably reconciles local channel activation.
package activation

import (
	"bytes"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
)

type signedDocument struct {
	Payload   []byte
	Signature []byte
}

const (
	GenesisClassificationVersion = "fabric-pq/genesis-classification/v1"
	LegacyGenesisClass           = "LEGACY_PROTECTED"
)

type LegacyGenesis struct {
	Class             string `json:"class"`
	Network           string `json:"network"`
	Node              string `json:"node"`
	Channel           string `json:"channel"`
	GenesisHash       string `json:"genesis_hash"`
	CheckpointVersion uint64 `json:"checkpoint_version"`
	CheckpointDigest  string `json:"checkpoint_digest"`
	CutoverID         string `json:"cutover_id"`
	RosterVersion     uint64 `json:"roster_version"`
}

type GenesisClassification struct {
	FormatVersion   string                   `json:"format_version"`
	Network         string                   `json:"network"`
	Node            string                   `json:"node"`
	AuthorityDigest string                   `json:"authority_digest,omitempty"`
	CutoverID       string                   `json:"cutover_id,omitempty"`
	RosterVersion   uint64                   `json:"roster_version,omitempty"`
	RosterDigest    string                   `json:"roster_digest,omitempty"`
	Channels        map[string]LegacyGenesis `json:"channels,omitempty"`
}

// AuthenticateRegistry reads the active checkpoint and validates its policy
// before returning channel membership. It does not reconcile the ledger or
// open admission; each channel must still complete its normal recovery.
func (s *Store) AuthenticateRegistry(signer *mldsa.PublicKey, network, node string) (*pqtransport.Policy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	current, err := readRecord[checkpoint](s.dir, "checkpoint")
	if err != nil {
		return nil, fmt.Errorf("read protected checkpoint: %w", err)
	}
	policy, err := pqtransport.Authenticate(current.Policy.Payload, current.Policy.Signature, signer, &current.Checkpoint, network, node)
	if err != nil {
		return nil, fmt.Errorf("authenticate protected checkpoint: %w", err)
	}
	channels, err := policy.Channels()
	if err != nil {
		return nil, err
	}
	for id := range current.Blocks {
		if _, ok := channels[id]; !ok {
			return nil, fmt.Errorf("checkpoint contains unbound channel %q", id)
		}
	}
	journal, err := s.readJournal()
	if err != nil {
		return nil, fmt.Errorf("read activation journal: %w", err)
	}
	if journal.Channel != "" {
		if _, ok := channels[journal.Channel]; !ok {
			return nil, errors.New("activation journal contains an unbound channel")
		}
	}
	if _, err := readRecord[string](s.dir, nodeQuarantine); err == nil {
		return nil, errors.New("protected node is quarantined")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read node quarantine: %w", err)
	}
	// Durable channel records use hashed names. Reject any record that no
	// longer corresponds to an authenticated binding, including quarantines.
	known := make(map[string]bool, len(channels))
	for id := range channels {
		known[digest([]byte(id))] = true
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		name := entry.Name()
		var hash string
		switch {
		case name == "genesis-classification":
			continue
		case strings.HasPrefix(name, "genesis-"):
			hash = strings.TrimSuffix(strings.TrimPrefix(name, "genesis-"), ".block")
		case strings.HasPrefix(name, "join-orderer-"):
			hash = strings.TrimPrefix(name, "join-orderer-")
		case strings.HasPrefix(name, "join-peer-"):
			record := strings.TrimPrefix(name, "join-peer-")
			switch {
			case strings.HasSuffix(record, ".block"):
				hash = strings.TrimSuffix(record, ".block")
			case strings.HasSuffix(record, ".export"):
				hash = strings.TrimSuffix(record, ".export")
			default:
				hash = record
			}
		case strings.HasPrefix(name, "quarantine-") && name != nodeQuarantine:
			hash = strings.TrimPrefix(name, "quarantine-")
		case strings.HasPrefix(name, "approval-"):
			hash, _, _ = strings.Cut(strings.TrimPrefix(name, "approval-"), "-")
		default:
			continue
		}
		if !known[hash] {
			return nil, fmt.Errorf("protected state %q has no authenticated channel binding", name)
		}
	}
	return policy, nil
}

// LockGenesisClassification installs the authenticated one-time cutover
// classification or verifies that a later restart presents the same frozen
// cohort. At first legacy-roster installation, every entry must match the
// current independently authenticated checkpoint.
func (s *Store) LockGenesisClassification(candidate GenesisClassification) (GenesisClassification, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lockGenesisClassification(candidate)
}

// CheckGenesisClassification rejects a changed durable cutover during registry
// startup, while deferring first installation until authentic genesis is
// available.
func (s *Store) CheckGenesisClassification(candidate GenesisClassification) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := validateGenesisClassification(candidate); err != nil {
		return err
	}
	existing, err := readRecord[GenesisClassification](s.dir, "genesis-classification")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read genesis classification: %w", err)
	}
	return compareGenesisClassification(existing, candidate)
}

func validateGenesisClassification(candidate GenesisClassification) error {
	if candidate.FormatVersion != GenesisClassificationVersion ||
		candidate.Network == "" || candidate.Node == "" || candidate.Channels == nil {
		return errors.New("invalid genesis classification")
	}
	hasRoster := candidate.RosterDigest != ""
	if hasRoster != (candidate.CutoverID != "" && candidate.RosterVersion != 0 &&
		candidate.AuthorityDigest != "" && len(candidate.Channels) != 0) {
		return errors.New("legacy classification is incomplete")
	}
	if !hasRoster &&
		(candidate.CutoverID != "" || candidate.RosterVersion != 0 || len(candidate.Channels) != 0) {
		return errors.New("fresh-only classification contains legacy state")
	}
	return nil
}

func compareGenesisClassification(existing, candidate GenesisClassification) error {
	left, err := json.Marshal(existing)
	if err != nil {
		return err
	}
	right, err := json.Marshal(candidate)
	if err != nil {
		return err
	}
	if !bytes.Equal(left, right) {
		return errors.New("genesis classification conflicts with durable cutover")
	}
	return nil
}

func (s *Store) lockGenesisClassification(candidate GenesisClassification) (GenesisClassification, error) {
	if err := validateGenesisClassification(candidate); err != nil {
		return GenesisClassification{}, err
	}

	existing, err := readRecord[GenesisClassification](s.dir, "genesis-classification")
	if err == nil {
		if err := compareGenesisClassification(existing, candidate); err != nil {
			return GenesisClassification{}, err
		}
		return existing, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return GenesisClassification{}, fmt.Errorf("read genesis classification: %w", err)
	}
	current, err := readRecord[checkpoint](s.dir, "checkpoint")
	if err != nil {
		return GenesisClassification{}, fmt.Errorf("read migration checkpoint: %w", err)
	}
	checkpointDigest := hex.EncodeToString(current.Digest[:])
	for channel, legacy := range candidate.Channels {
		if legacy.Class != LegacyGenesisClass || legacy.Network != candidate.Network ||
			legacy.Node != candidate.Node || legacy.Channel != channel ||
			legacy.CutoverID != candidate.CutoverID || legacy.RosterVersion != candidate.RosterVersion {
			return GenesisClassification{}, errors.New("legacy classification entry conflicts with cutover")
		}
		if legacy.GenesisHash == "" || legacy.CheckpointVersion != current.Version ||
			legacy.CheckpointDigest != checkpointDigest {
			return GenesisClassification{}, errors.New("legacy classification conflicts with authenticated migration checkpoint")
		}
	}
	if err := s.write("genesis-classification", candidate); err != nil {
		return GenesisClassification{}, err
	}
	return candidate, nil
}

type checkpoint struct {
	pqtransport.Checkpoint
	Policy signedDocument
	Blocks map[string]blockIdentity `json:",omitempty"`
}

type phase string

const (
	prepared      phase = "PREPARED"
	commitPending phase = "COMMIT_PENDING"
	active        phase = "ACTIVE"
	aborted       phase = "ABORTED"
)

type journal struct {
	Phase     phase
	Channel   string
	Base      blockIdentity
	Block     blockIdentity
	Previous  checkpoint
	Next      checkpoint
	Operation signedDocument
}

// Store serializes a node's checkpoint transitions. Each protected directory
// has one owning process and one Store instance in the proof.
type Store struct {
	dir                  string
	mu                   sync.Mutex
	hit                  func(string)
	gates                map[string]*Gate
	transportFenced      bool
	transportEpoch       atomic.Uint64
	transportCoordMu     sync.Mutex
	transportCoordActive bool
	transportCoordFailed bool
	transportCoordDone   chan struct{}
	transportBarriers    atomic.Int64
	transportGates       sync.Map // *Gate -> struct{}
	publicationMu        sync.Mutex
	publications         int
	publicationIdle      chan struct{}
}

// OpenStore opens operator-provisioned state. The optional probe is used for
// test interruption at individual persistence and publication boundaries.
func OpenStore(dir string, probe func(string)) (*Store, error) {
	if err := SyncDirectory(dir); err != nil {
		return nil, err
	}
	return &Store{dir: dir, hit: probe, gates: make(map[string]*Gate)}, nil
}

// Provision installs the initial operator-provided checkpoint in an empty
// store. Recover authenticates its policy against the independent trust anchor.
func (s *Store) Provision(initial pqtransport.Checkpoint, payload, signature []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := readRecord[checkpoint](s.dir, "checkpoint")
	if err == nil {
		return errors.New("checkpoint already exists")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read existing checkpoint: %w", err)
	}
	return s.write("checkpoint", checkpoint{Checkpoint: initial, Policy: signedDocument{payload, signature}})
}

func (s *Store) probe(boundary string) {
	if s.hit != nil {
		s.hit(boundary)
	}
}

func (s *Store) closeGates() {
	var draining []*generation
	for _, gate := range s.gates {
		if current := gate.stop(); current != nil {
			draining = append(draining, current)
		}
	}
	for _, current := range draining {
		current.work.Wait()
	}
}

// TransportAdmissionBarrier closes admission without waiting for leases. It
// is process-local synchronization and does not authorize trust publication.
type TransportAdmissionBarrier struct {
	store           *Store
	draining        []*generation
	publicationIdle <-chan struct{}
	drained         atomic.Bool
	state           atomic.Uint32 // 0 owned by caller, 1 claimed by worker, 2 released
}

// BeginTransportAdmission closes admission and cancels existing generations
// without acquiring the store lock or waiting for protected leases. Multiple
// overlapping callers each own a barrier; all must finish before recovery may
// publish a new generation. A failed transition must retain its barrier.
func (s *Store) BeginTransportAdmission() *TransportAdmissionBarrier {
	s.publicationMu.Lock()
	s.transportBarriers.Add(1)
	s.transportEpoch.Add(1)
	barrier := &TransportAdmissionBarrier{store: s}
	if s.publications != 0 {
		barrier.publicationIdle = s.publicationIdle
	}
	s.publicationMu.Unlock()
	s.transportGates.Range(func(key, _ any) bool {
		if current := key.(*Gate).stop(); current != nil {
			barrier.draining = append(barrier.draining, current)
		}
		return true
	})
	return barrier
}

// Drain waits for leases canceled by this barrier. It must not run on a Raft
// apply path or while holding a protected lease.
func (b *TransportAdmissionBarrier) Drain() {
	if b.publicationIdle != nil {
		<-b.publicationIdle
	}
	for _, current := range b.draining {
		current.work.Wait()
	}
	b.drained.Store(true)
}

// beginPublication registers a callback without holding the lock while it
// runs. A barrier atomically rejects later callbacks and captures the channel
// closed when all callbacks that started earlier have returned.
func (s *Store) beginPublication() (func(), error) {
	s.publicationMu.Lock()
	defer s.publicationMu.Unlock()
	if s.transportBarriers.Load() != 0 {
		return nil, errors.Join(errors.New("protected transport admission is fenced"), ErrTransportRecoveryPending)
	}
	if s.publications == 0 {
		s.publicationIdle = make(chan struct{})
	}
	s.publications++
	return sync.OnceFunc(func() {
		s.publicationMu.Lock()
		s.publications--
		if s.publications == 0 {
			close(s.publicationIdle)
		}
		s.publicationMu.Unlock()
	}), nil
}

// Release permits normal authenticated recovery after transport publication;
// it does not reopen admission or establish Raft readiness. It has no effect
// before Drain completes or after ownership has transferred to a worker.
func (b *TransportAdmissionBarrier) Release() {
	if !b.drained.Load() || !b.state.CompareAndSwap(0, 2) {
		return
	}
	b.release()
}

func (b *TransportAdmissionBarrier) release() {
	b.store.transportEpoch.Add(1)
	b.store.transportBarriers.Add(-1)
}

// registerGate is called with the store lock held before a gate may publish.
func (s *Store) registerGate(gate *Gate) {
	gate.bindTransportBarriers(&s.transportBarriers)
	s.transportGates.Store(gate, struct{}{})
}

// FenceTransportAdmission closes every registered protected generation and
// prevents recovery from publishing another one. It cancels all generations
// before waiting for leases, without holding the store mutex while draining.
// The caller must not hold a serving lease and must retain the fence after any
// uncertain transport transition. Release only permits normal recovery; it
// does not itself reopen a channel or establish Raft readiness.
func (s *Store) FenceTransportAdmission() (func(), error) {
	s.mu.Lock()
	if s.transportFenced {
		s.mu.Unlock()
		return nil, errors.New("protected transport admission is already fenced")
	}
	s.transportFenced = true
	for _, gate := range s.gates {
		s.registerGate(gate)
	}
	barrier := s.BeginTransportAdmission()
	s.mu.Unlock()
	barrier.Drain()
	return sync.OnceFunc(func() {
		s.mu.Lock()
		barrier.Release()
		s.transportFenced = false
		s.mu.Unlock()
	}), nil
}

func readRecord[T any](dir, name string) (T, error) {
	var record T
	payload, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return record, err
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return record, fmt.Errorf("decode %s: %w", name, err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return record, fmt.Errorf("unexpected trailing data in %s", name)
	}
	return record, nil
}

func (s *Store) write(name string, value any) error {
	payload, err := json.Marshal(value)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(s.dir, ".activation-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(payload)
	err = errors.Join(writeErr, file.Sync(), file.Close())
	if err != nil {
		return err
	}
	s.probe(name + ":file-synced")
	if err := os.Rename(file.Name(), filepath.Join(s.dir, name)); err != nil {
		return err
	}
	s.probe(name + ":renamed")
	if err := SyncDirectory(s.dir); err != nil {
		return err
	}
	s.probe(name + ":durable")
	return nil
}

// SyncDirectory flushes directory entries on the proof's local Linux store.
func SyncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
