/*
SPDX-License-Identifier: Apache-2.0
*/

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

func TestOrdererPreReplayTransportRequiresAuthenticatedRecovery(t *testing.T) {
	const channelID = "prereplay-test"
	genesis, err := configtxtest.MakeGenesisBlock(channelID)
	require.NoError(t, err)
	envelope, err := protoutil.ExtractEnvelope(genesis, 0)
	require.NoError(t, err)
	config := &cb.ConfigEnvelope{}
	_, err = protoutil.UnmarshalEnvelopeOfType(envelope, cb.HeaderType_CONFIG, config)
	require.NoError(t, err)
	configBytes, err := (proto.MarshalOptions{Deterministic: true}).Marshal(config.GetConfig())
	require.NoError(t, err)
	configHash := sha256.Sum256(configBytes)
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	document, err := json.Marshal(pqtransport.Document{
		Network: "network", Node: "node", Version: 1, Profile: pqtransport.ProfileV1,
		Channels: map[string]pqtransport.ChannelBinding{channelID: {
			Sequence: config.GetConfig().GetSequence(), Digest: hex.EncodeToString(configHash[:]),
		}},
	})
	require.NoError(t, err)
	signature, err := key.Sign(rand.Reader, document, nil)
	require.NoError(t, err)
	store := &Store{dir: t.TempDir(), gates: make(map[string]*Gate)}
	saved := checkpoint{
		Version: 1, Digest: sha256.Sum256(document),
		Policy: signedDocument{Payload: document, Signature: signature},
	}
	encoded, err := json.Marshal(saved)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(store.dir, "checkpoint"), encoded, 0o600))
	crypto, err := sw.NewDefaultSecurityLevelWithKeystore(sw.NewDummyKeyStore())
	require.NoError(t, err)
	gate := &Gate{}
	public, ok := key.Public().(*mldsa.PublicKey)
	require.True(t, ok)
	channel := &Channel{
		Store: store, Gate: gate, Network: "network", Node: "node", ID: channelID,
		LegacyGenesis: &LegacyGenesis{
			Class: LegacyGenesisClass, Network: "network", Node: "node", Channel: channelID,
			GenesisHash: hex.EncodeToString(protoutil.BlockHeaderHash(genesis.GetHeader())),
		},
		Signer: public, Crypto: crypto,
		Ledger: Ledger{
			LatestConfig: func() (*cb.Block, error) { return genesis, nil },
			Block:        func(uint64) (*cb.Block, error) { return genesis, nil },
			Height:       func() (uint64, error) { return 1, nil },
		},
	}
	var preReplay, ordinary int
	channel.PreReplayTransport = func(bundle *channelconfig.Bundle) error {
		preReplay++
		require.Equal(t, channelID, bundle.ConfigtxValidator().ChannelID())
		require.False(t, channel.Ready())
		return nil
	}
	channel.Publish = func(*channelconfig.Bundle) error { ordinary++; return nil }
	startupBarrier := store.BeginTransportAdmission()
	err = channel.RecoverOrdererLedger()
	require.ErrorIs(t, err, ErrTransportRecoveryPending, "a concurrent startup baseline barrier must block pre-replay publication")
	require.Zero(t, preReplay)
	require.False(t, channel.Ready())
	startupBarrier.Drain()
	startupBarrier.Release()
	require.NoError(t, channel.RecoverOrdererLedger())
	require.Equal(t, 1, preReplay)
	require.Zero(t, ordinary)
	require.False(t, channel.Ready())
	var liveBarrier *TransportAdmissionBarrier
	handedOff := false
	channel.StartOrdererRecoveryTransport = func(*channelconfig.Bundle) (func() error, error) {
		liveBarrier = store.BeginTransportAdmission()
		return func() error {
			require.True(t, store.mu.TryLock(), "live recovery must hand off outside the activation lock")
			store.mu.Unlock()
			handedOff = true
			return nil
		}, nil
	}
	require.NoError(t, channel.RecoverOrdererLedger())
	require.True(t, handedOff)
	require.Equal(t, 1, preReplay, "live handoff must not publish transport inside recovery")
	require.False(t, channel.Ready())
	require.NotNil(t, liveBarrier)
	liveBarrier.Drain()
	liveCandidate, err := channel.StageOrdererTransport()
	require.NoError(t, err)
	require.NoError(t, liveCandidate.CoordinateAfterBarrier(liveBarrier, func(*channelconfig.Bundle) (func(*channelconfig.Bundle) error, error) {
		return func(*channelconfig.Bundle) error { return nil }, nil
	}, func() (func(), error) { return func() {}, nil }))
	channel.StartOrdererRecoveryTransport = nil
	var racedBarrier *TransportAdmissionBarrier
	channel.Publish = func(*channelconfig.Bundle) error {
		racedBarrier = store.BeginTransportAdmission()
		return nil
	}
	err = channel.CompleteOrdererReplayAtTransportEpoch(channel.TransportEpoch())
	require.ErrorIs(t, err, ErrTransportRecoveryPending, "a barrier racing replay publication must remain retryable")
	require.False(t, channel.Ready())
	require.NotNil(t, racedBarrier)
	racedBarrier.Drain()
	racedBarrier.Release()
	channel.Publish = func(*channelconfig.Bundle) error { ordinary++; return nil }

	gate.publish(nil)
	_, err = channel.StageOrdererTransport()
	require.ErrorContains(t, err, "requires closed channel admission")
	require.True(t, channel.Ready())
	gate.close()
	candidate, err := channel.StageOrdererTransport()
	require.NoError(t, err)
	require.Equal(t, channelID, candidate.Bundle().ConfigtxValidator().ChannelID())
	require.Equal(t, 1, preReplay, "staging must not publish")
	called := 0
	publish := func(*channelconfig.Bundle) error { called++; return nil }
	require.ErrorContains(t, candidate.Publish(publish), "requires fenced admission")
	require.Zero(t, called)
	candidate, err = channel.StageOrdererTransport()
	require.NoError(t, err)
	releaseFence, err := store.FenceTransportAdmission()
	require.NoError(t, err)
	require.NoError(t, candidate.Publish(publish))
	require.Equal(t, 1, called)
	require.ErrorContains(t, candidate.Publish(publish), "already been consumed")
	releaseFence()
	require.False(t, channel.Ready())

	// A protected config apply can transfer a barrier to a worker after the
	// durable checkpoint, without reopening the old serving generation.
	barrier := store.BeginTransportAdmission()
	candidate, err = channel.StageOrdererTransport()
	require.NoError(t, err)
	protectedPublished, protectedRetired := false, false
	err = candidate.CoordinateAfterBarrier(barrier, func(*channelconfig.Bundle) (func(*channelconfig.Bundle) error, error) {
		return func(*channelconfig.Bundle) error {
			require.True(t, protectedRetired)
			require.True(t, store.transportFenced)
			protectedPublished = true
			return nil
		}, nil
	}, func() (func(), error) {
		protectedRetired = true
		return func() {}, nil
	})
	require.NoError(t, err)
	require.True(t, protectedPublished)
	require.Equal(t, int64(0), store.transportBarriers.Load())
	require.False(t, channel.Ready())
	require.ErrorContains(t, candidate.CoordinateAfterBarrier(barrier, func(*channelconfig.Bundle) (func(*channelconfig.Bundle) error, error) {
		return nil, nil
	}, func() (func(), error) { return func() {}, nil }), "unclaimed admission barrier")

	candidate, err = channel.StageOrdererTransport()
	require.NoError(t, err)
	var phases []string
	prepare := func(*channelconfig.Bundle) (func(*channelconfig.Bundle) error, error) {
		phases = append(phases, "prepare")
		return func(*channelconfig.Bundle) error {
			require.True(t, store.transportFenced)
			phases = append(phases, "publish")
			return nil
		}, nil
	}
	fence := func(name string) TransportFence {
		return func() (func(), error) {
			require.True(t, store.transportFenced)
			phases = append(phases, "fence "+name)
			return func() { phases = append(phases, "release "+name) }, nil
		}
	}
	require.NoError(t, candidate.Coordinate(prepare, fence("listener"), fence("cluster")))
	require.Equal(t, []string{"prepare", "fence listener", "fence cluster", "publish", "release cluster", "release listener"}, phases)
	require.False(t, store.transportFenced)
	require.False(t, channel.Ready(), "coordination must not bypass replay readiness")

	candidate, err = channel.StageOrdererTransport()
	require.NoError(t, err)
	entered, resume := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- candidate.Coordinate(func(*channelconfig.Bundle) (func(*channelconfig.Bundle) error, error) {
			return func(*channelconfig.Bundle) error { return nil }, nil
		}, func() (func(), error) {
			close(entered)
			<-resume
			return func() {}, nil
		})
	}()
	<-entered
	concurrentResult, baselineResult := make(chan error, 1), make(chan error, 1)
	go func() { concurrentResult <- candidate.Coordinate(prepare, fence("listener")) }()
	go func() {
		baselineResult <- store.CoordinateBaselineTransport(func() (func() error, error) {
			return func() error { return nil }, nil
		}, func() (func(), error) { return func() {}, nil })
	}()
	close(resume)
	require.NoError(t, <-result)
	require.ErrorContains(t, <-concurrentResult, "already been consumed")
	require.NoError(t, <-baselineResult)

	candidate, err = channel.StageOrdererTransport()
	require.NoError(t, err)
	entered, resume = make(chan struct{}), make(chan struct{})
	result = make(chan error, 1)
	go func() {
		result <- store.CoordinateBaselineTransport(func() (func() error, error) {
			return func() error { return nil }, nil
		}, func() (func(), error) {
			close(entered)
			<-resume
			return func() {}, nil
		})
	}()
	<-entered
	protectedResult := make(chan error, 1)
	go func() { protectedResult <- candidate.Coordinate(prepare, fence("listener")) }()
	close(resume)
	require.NoError(t, <-result)
	require.NoError(t, <-protectedResult)

	candidate, err = channel.StageOrdererTransport()
	require.NoError(t, err)
	var changed pqtransport.Document
	require.NoError(t, json.Unmarshal(document, &changed))
	changed.Version++
	changedDocument, err := json.Marshal(changed)
	require.NoError(t, err)
	changedSignature, err := key.Sign(rand.Reader, changedDocument, nil)
	require.NoError(t, err)
	changedCheckpoint := checkpoint{
		Version: changed.Version, Digest: sha256.Sum256(changedDocument),
		Policy: signedDocument{Payload: changedDocument, Signature: changedSignature},
	}
	changedBytes, err := json.Marshal(changedCheckpoint)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(store.dir, "checkpoint"), changedBytes, 0o600))
	releaseFence, err = store.FenceTransportAdmission()
	require.NoError(t, err)
	require.ErrorContains(t, candidate.Publish(publish), "candidate became stale")
	require.Equal(t, 1, called, "stale authenticated candidate must not reach the publisher")
	require.NoError(t, os.WriteFile(filepath.Join(store.dir, "checkpoint"), encoded, 0o600))
	releaseFence()

	channel.PreReplayTransport = func(*channelconfig.Bundle) error { return errors.New("transport unavailable") }
	require.ErrorContains(t, channel.RecoverOrdererLedger(), "publish pre-replay transport: transport unavailable")
	require.False(t, channel.Ready())
	require.Zero(t, ordinary)

	// A partially completed transition must not release earlier fences.
	candidate, err = channel.StageOrdererTransport()
	require.NoError(t, err)
	var released bool
	err = candidate.Coordinate(prepare,
		func() (func(), error) { return func() { released = true }, nil },
		func() (func(), error) { return nil, errors.New("retirement failed") })
	require.ErrorContains(t, err, "retirement failed")
	require.False(t, released)
	require.True(t, store.transportFenced)
	require.ErrorContains(t, candidate.Coordinate(prepare, fence("listener")), "requires recovery")
	require.False(t, channel.Ready())

	saved.Digest[0] ^= 1
	encoded, err = json.Marshal(saved)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(store.dir, "checkpoint"), encoded, 0o600))
	channel.PreReplayTransport = func(*channelconfig.Bundle) error { preReplay++; return nil }
	unauthenticatedStarts := 0
	channel.StartOrdererRecoveryTransport = func(*channelconfig.Bundle) (func() error, error) {
		unauthenticatedStarts++
		return func() error { return nil }, nil
	}
	require.Error(t, channel.RecoverOrdererLedger())
	require.Equal(t, 1, preReplay, "unauthenticated checkpoint reached transport publication")
	require.Zero(t, unauthenticatedStarts, "unauthenticated checkpoint reached the live transport handoff")
	require.False(t, channel.Ready())
}
