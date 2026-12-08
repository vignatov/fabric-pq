// SPDX-License-Identifier: Apache-2.0

package activation

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/hyperledger/fabric-lib-go/bccsp/sw"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric/common/channelconfig"
	configtxtest "github.com/hyperledger/fabric/common/configtx/test"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func peerGroupFixture(t *testing.T) (*Store, []*PeerTransportCandidate, *TransportAdmissionBarrier) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	crypto, err := sw.NewDefaultSecurityLevelWithKeystore(sw.NewDummyKeyStore())
	require.NoError(t, err)
	store := &Store{dir: t.TempDir(), gates: make(map[string]*Gate)}
	channels := make([]*Channel, 0, 2)
	bindings := make(map[string]pqtransport.ChannelBinding)
	for _, id := range []string{"peer-one", "peer-two"} {
		genesis, err := configtxtest.MakeGenesisBlock(id)
		require.NoError(t, err)
		envelope, err := protoutil.ExtractEnvelope(genesis, 0)
		require.NoError(t, err)
		config := &cb.ConfigEnvelope{}
		_, err = protoutil.UnmarshalEnvelopeOfType(envelope, cb.HeaderType_CONFIG, config)
		require.NoError(t, err)
		encoded, err := (proto.MarshalOptions{Deterministic: true}).Marshal(config.GetConfig())
		require.NoError(t, err)
		digest := sha256.Sum256(encoded)
		bindings[id] = pqtransport.ChannelBinding{Sequence: config.GetConfig().GetSequence(), Digest: hex.EncodeToString(digest[:])}
		channels = append(channels, &Channel{
			Store: store, Gate: &Gate{}, Network: "network", Node: "node", ID: id,
			LegacyGenesis: &LegacyGenesis{
				Class: LegacyGenesisClass, Network: "network", Node: "node", Channel: id,
				GenesisHash: hex.EncodeToString(protoutil.BlockHeaderHash(genesis.GetHeader())),
			},
			Signer: key.Public().(*mldsa.PublicKey), Crypto: crypto, Publish: func(*channelconfig.Bundle) error { return nil },
			Ledger: Ledger{LatestConfig: func() (*cb.Block, error) { return genesis, nil }, Block: func(uint64) (*cb.Block, error) { return genesis, nil }, Height: func() (uint64, error) { return 1, nil }},
		})
	}
	document, err := json.Marshal(pqtransport.Document{Network: "network", Node: "node", Version: 1, Profile: pqtransport.ProfileV1, Channels: bindings})
	require.NoError(t, err)
	signature, err := key.Sign(rand.Reader, document, nil)
	require.NoError(t, err)
	saved := checkpoint{Version: 1, Digest: sha256.Sum256(document), Policy: signedDocument{Payload: document, Signature: signature}}
	encoded, err := json.Marshal(saved)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(store.dir, "checkpoint"), encoded, 0o600))
	var candidates []*PeerTransportCandidate
	for _, channel := range channels {
		candidate, err := channel.StagePeerTransport()
		require.NoError(t, err)
		candidates = append(candidates, candidate)
		require.True(t, channel.Gate.publish(candidate.Bundle()))
	}
	barrier := store.BeginTransportAdmission()
	barrier.Drain()
	return store, candidates, barrier
}

func TestPeerTransportGroupReopensOnlyAfterEveryPublication(t *testing.T) {
	store, candidates, barrier := peerGroupFixture(t)
	var events []string
	prepare := func(c *Channel, _ *channelconfig.Bundle) (func() error, func(*channelconfig.Bundle) (func(), error), error) {
		events = append(events, "prepare "+c.ID)
		return func() error {
				require.True(t, store.mu.TryLock(), "retirement must not hold the activation-store lock")
				store.mu.Unlock()
				events = append(events, "retire "+c.ID)
				return nil
			}, func(*channelconfig.Bundle) (func(), error) {
				for _, candidate := range candidates {
					require.False(t, candidate.channel.Ready())
				}
				events = append(events, "publish "+c.ID)
				return func() { events = append(events, "release "+c.ID) }, nil
			}, nil
	}
	fence := func() (func(), error) {
		events = append(events, "fence")
		return func() {
			for _, candidate := range candidates {
				require.False(t, candidate.channel.Ready())
			}
			events = append(events, "unfence")
		}, nil
	}
	require.NoError(t, store.CoordinatePeerTransportGroupAfterBarrier(barrier, candidates, prepare, fence))
	require.Equal(t, []string{"prepare peer-one", "prepare peer-two", "fence", "retire peer-one", "retire peer-two", "publish peer-one", "publish peer-two", "unfence", "release peer-two", "release peer-one"}, events)
	for _, candidate := range candidates {
		require.True(t, candidate.channel.Ready())
	}
}

func TestPeerRecoveryTransportHandoffKeepsAdmissionClosed(t *testing.T) {
	store, candidates, initialBarrier := peerGroupFixture(t)
	initialBarrier.Release()
	channel := candidates[0].channel
	channel.Publish = func(*channelconfig.Bundle) error {
		t.Fatal("ordinary publication ran before the transport handoff")
		return nil
	}
	var barrier *TransportAdmissionBarrier
	started, handedOff := false, false
	channel.StartPeerRecoveryTransport = func(bundle *channelconfig.Bundle) (func() error, error) {
		started = true
		require.Equal(t, channel.ID, bundle.ConfigtxValidator().ChannelID())
		require.False(t, channel.Ready())
		require.False(t, store.mu.TryLock(), "barrier must start while recovery owns the store lock")
		barrier = store.BeginTransportAdmission()
		return func() error {
			handedOff = true
			require.True(t, store.mu.TryLock(), "handoff must run after recovery releases the store lock")
			store.mu.Unlock()
			_, err := channel.StagePeerTransport()
			return err
		}, nil
	}
	require.NoError(t, channel.RecoverPeer())
	require.True(t, started)
	require.True(t, handedOff)
	require.False(t, channel.Ready())
	require.False(t, candidates[1].channel.Ready())
	barrier.Drain()
	barrier.Release()
}

func TestPeerRecoveryTransportMissingHandoffKeepsAdmissionClosed(t *testing.T) {
	_, candidates, initialBarrier := peerGroupFixture(t)
	initialBarrier.Release()
	channel := candidates[0].channel
	channel.StartPeerRecoveryTransport = func(*channelconfig.Bundle) (func() error, error) { return nil, nil }
	require.ErrorContains(t, channel.RecoverPeer(), "handoff is missing")
	require.False(t, channel.Ready())
}

func TestPeerRecoveryTransportHandoffFailureKeepsAdmissionClosed(t *testing.T) {
	store, candidates, initialBarrier := peerGroupFixture(t)
	initialBarrier.Release()
	channel := candidates[0].channel
	var barrier *TransportAdmissionBarrier
	channel.StartPeerRecoveryTransport = func(*channelconfig.Bundle) (func() error, error) {
		barrier = store.BeginTransportAdmission()
		return func() error { return errors.New("injected recovery handoff failure") }, nil
	}
	require.ErrorContains(t, channel.RecoverPeer(), "injected recovery handoff failure")
	require.False(t, channel.Ready())
	require.False(t, candidates[1].channel.Ready())
	require.NotNil(t, barrier)
	barrier.Drain()
	barrier.Release()
}

func TestPeerTransportGroupFailureRetainsFences(t *testing.T) {
	store, candidates, barrier := peerGroupFixture(t)
	released := false
	err := store.CoordinatePeerTransportGroupAfterBarrier(barrier, candidates,
		func(c *Channel, _ *channelconfig.Bundle) (func() error, func(*channelconfig.Bundle) (func(), error), error) {
			return nil, func(*channelconfig.Bundle) (func(), error) {
				if c.ID == "peer-two" {
					return nil, errors.New("injected publication failure")
				}
				return func() { released = true }, nil
			}, nil
		}, func() (func(), error) { return func() { released = true }, nil })
	require.ErrorContains(t, err, "injected publication failure")
	require.False(t, released)
	require.True(t, store.transportFenced)
	for _, candidate := range candidates {
		require.False(t, candidate.channel.Ready())
	}
}

func TestPeerTransportGroupRetirementFailureRetainsFences(t *testing.T) {
	store, candidates, barrier := peerGroupFixture(t)
	released, published := false, false
	err := store.CoordinatePeerTransportGroupAfterBarrier(barrier, candidates,
		func(*Channel, *channelconfig.Bundle) (func() error, func(*channelconfig.Bundle) (func(), error), error) {
			return func() error { return errors.New("injected retirement failure") },
				func(*channelconfig.Bundle) (func(), error) { published = true; return func() {}, nil }, nil
		}, func() (func(), error) { return func() { released = true }, nil })
	require.ErrorContains(t, err, "injected retirement failure")
	require.False(t, released)
	require.False(t, published)
	require.True(t, store.transportFenced)
	for _, candidate := range candidates {
		require.False(t, candidate.channel.Ready())
	}
}

func TestPeerBaselineTransportPublishesWithProtectedGroup(t *testing.T) {
	store, candidates, barrier := peerGroupFixture(t)
	var events []string
	prepare := func(c *Channel, _ *channelconfig.Bundle) (func() error, func(*channelconfig.Bundle) (func(), error), error) {
		return func() error { events = append(events, "retire "+c.ID); return nil },
			func(*channelconfig.Bundle) (func(), error) {
				events = append(events, "publish "+c.ID)
				return func() {}, nil
			}, nil
	}
	baseline := func() (func() error, error) {
		events = append(events, "prepare baseline")
		return func() error {
			require.True(t, store.transportFenced)
			require.False(t, store.mu.TryLock(), "baseline recheck and publication must reserve the store")
			events = append(events, "publish baseline")
			return nil
		}, nil
	}
	fence := func() (func(), error) {
		events = append(events, "fence")
		return func() { events = append(events, "unfence") }, nil
	}
	require.NoError(t, store.CoordinatePeerBaselineTransportAfterBarrier(barrier, candidates, prepare, baseline, fence))
	require.Equal(t, []string{"prepare baseline", "fence", "retire peer-one", "retire peer-two", "publish baseline", "publish peer-one", "publish peer-two", "unfence"}, events)
	for _, candidate := range candidates {
		require.True(t, candidate.channel.Ready())
	}
}

func TestPeerBaselineTransportFailureKeepsProtectedGatesClosed(t *testing.T) {
	store, candidates, barrier := peerGroupFixture(t)
	released, protectedPublished := false, false
	err := store.CoordinatePeerBaselineTransportAfterBarrier(barrier, candidates,
		func(*Channel, *channelconfig.Bundle) (func() error, func(*channelconfig.Bundle) (func(), error), error) {
			return nil, func(*channelconfig.Bundle) (func(), error) { protectedPublished = true; return func() {}, nil }, nil
		}, func() (func() error, error) {
			return func() error { return errors.New("baseline ledger changed") }, nil
		}, func() (func(), error) { return func() { released = true }, nil })
	require.ErrorContains(t, err, "baseline ledger changed")
	require.False(t, released)
	require.False(t, protectedPublished)
	for _, candidate := range candidates {
		require.False(t, candidate.channel.Ready())
	}
}

func TestPeerBaselineTransportBeforeAnyProtectedChannel(t *testing.T) {
	store, candidates, barrier := peerGroupFixture(t)
	store.mu.Lock()
	for _, candidate := range candidates {
		delete(store.gates, candidate.channel.ID)
		store.transportGates.Delete(candidate.channel.Gate)
	}
	store.mu.Unlock()
	published, released := false, false
	err := store.CoordinatePeerBaselineTransportAfterBarrier(barrier, nil, nil,
		func() (func() error, error) { return func() error { published = true; return nil }, nil },
		func() (func(), error) { return func() { released = true }, nil })
	require.NoError(t, err)
	require.True(t, published)
	require.True(t, released)
}

func TestPeerBaselineServingCallbacksRunOutsideStoreLock(t *testing.T) {
	store, candidates, barrier := peerGroupFixture(t)
	var events []string
	prepare := func(c *Channel, _ *channelconfig.Bundle) (func() error, func(*channelconfig.Bundle) (func(), error), error) {
		return nil, func(*channelconfig.Bundle) (func(), error) {
			events = append(events, "trust "+c.ID)
			return func() {}, nil
		}, nil
	}
	checkUnlocked := func() {
		require.True(t, store.mu.TryLock(), "serving callback must run outside the activation-store lock")
		store.mu.Unlock()
		require.True(t, store.transportFenced)
		for _, candidate := range candidates {
			require.False(t, candidate.channel.Ready())
		}
	}
	err := store.CoordinatePeerBaselineTransportWithCallbacksAfterBarrier(barrier, candidates, prepare,
		func() (func() error, error) {
			return func() error { events = append(events, "baseline trust"); return nil }, nil
		},
		func(c *Channel, _ *channelconfig.Bundle) error {
			checkUnlocked()
			events = append(events, "serving "+c.ID)
			return nil
		},
		func() error { checkUnlocked(); events = append(events, "baseline serving"); return nil },
		func() (func(), error) { return func() {}, nil })
	require.NoError(t, err)
	require.Equal(t, []string{"baseline trust", "trust peer-one", "trust peer-two", "baseline serving", "serving peer-one", "serving peer-two"}, events)
}

func TestPeerServingCallbackFailureKeepsAdmissionClosed(t *testing.T) {
	store, candidates, barrier := peerGroupFixture(t)
	released := false
	err := store.CoordinatePeerTransportGroupWithCallbacksAfterBarrier(barrier, candidates,
		func(*Channel, *channelconfig.Bundle) (func() error, func(*channelconfig.Bundle) (func(), error), error) {
			return nil, func(*channelconfig.Bundle) (func(), error) { return func() {}, nil }, nil
		}, func(*Channel, *channelconfig.Bundle) error { return errors.New("serving callback failed") },
		func() (func(), error) { return func() { released = true }, nil })
	require.ErrorContains(t, err, "serving callback failed")
	require.False(t, released)
	for _, candidate := range candidates {
		require.False(t, candidate.channel.Ready())
	}
}

func TestPeerTransportGroupRequiresEveryRegisteredChannel(t *testing.T) {
	store, candidates, barrier := peerGroupFixture(t)
	released := false
	err := store.CoordinatePeerTransportGroupAfterBarrier(barrier, candidates[:1],
		func(*Channel, *channelconfig.Bundle) (func() error, func(*channelconfig.Bundle) (func(), error), error) {
			return nil, func(*channelconfig.Bundle) (func(), error) { return func() {}, nil }, nil
		}, func() (func(), error) { return func() { released = true }, nil })
	require.ErrorContains(t, err, "does not cover every registered gate")
	require.False(t, released)
	for _, candidate := range candidates {
		require.False(t, candidate.channel.Ready())
	}
}

func TestPeerTransportGroupOverlapKeepsAdmissionClosed(t *testing.T) {
	store, candidates, barrier := peerGroupFixture(t)
	var overlap *TransportAdmissionBarrier
	err := store.CoordinatePeerTransportGroupAfterBarrier(barrier, candidates,
		func(c *Channel, _ *channelconfig.Bundle) (func() error, func(*channelconfig.Bundle) (func(), error), error) {
			return nil, func(*channelconfig.Bundle) (func(), error) {
				if c.ID == "peer-two" {
					overlap = store.BeginTransportAdmission()
				}
				return func() {}, nil
			}, nil
		}, func() (func(), error) { return func() {}, nil })
	require.ErrorIs(t, err, ErrTransportRecoveryPending)
	require.NotNil(t, overlap)
	for _, candidate := range candidates {
		require.False(t, candidate.channel.Ready())
	}
	overlap.Drain()
	overlap.Release()
}
