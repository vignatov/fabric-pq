// SPDX-License-Identifier: Apache-2.0

package testfixture

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
)

func TestPQ40B1GenesisBinding(t *testing.T) {
	fixture := New(t)
	controller := fixture.Channel(nil, activation.Ledger{})
	legacy := Genesis(t)
	protected := TransportGenesis(t)
	controller.LegacyGenesis = &activation.LegacyGenesis{
		Class: activation.LegacyGenesisClass, Network: Network, Node: Node,
		Channel: ChannelID, GenesisHash: hex.EncodeToString(protoutil.BlockHeaderHash(legacy.GetHeader())),
	}
	require.NoError(t, controller.VerifyCapabilityBinding(legacy, legacy))
	require.ErrorContains(t, controller.VerifyCapabilityBinding(protected, protected), "legacy protected genesis conflicts")
	controller.LegacyGenesis = nil
	require.NoError(t, controller.VerifyCapabilityBinding(protected, protected))
	require.ErrorContains(t, controller.VerifyCapabilityBinding(legacy, legacy), "fresh protected genesis requires")
	require.ErrorContains(t, controller.VerifyCapabilityBinding(legacy, protected), "fresh protected genesis requires")
	require.ErrorContains(t, controller.VerifyCapabilityBinding(protected, legacy), "conflicts with genesis")
}

func TestPQ40B1AuthenticatedFreshGenesis(t *testing.T) {
	fixture := New(t)
	genesis := TransportGenesis(t)
	dir := t.TempDir()
	store, err := activation.OpenStore(dir, nil)
	require.NoError(t, err)
	fixture.Provision(t, store, Config(t, genesis))
	id := sha256.Sum256([]byte(ChannelID))
	anchor, err := json.Marshal(hex.EncodeToString(protoutil.BlockHeaderHash(genesis.GetHeader())))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("genesis-%x", id)), anchor, 0o600))
	controller := fixture.Channel(store, activation.Ledger{})
	require.NoError(t, controller.AuthorizeGenesis(genesis))
	require.Error(t, controller.AuthorizeGenesis(Genesis(t)))
}

func TestPQ42F01BootstrapValidationFailureDoesNotLockClassification(t *testing.T) {
	fixture := New(t)
	genesis := TransportGenesis(t)
	dir := t.TempDir()
	store, err := activation.OpenStore(dir, nil)
	require.NoError(t, err)
	fixture.Provision(t, store, Config(t, Genesis(t)))
	id := sha256.Sum256([]byte(ChannelID))
	anchor, err := json.Marshal(hex.EncodeToString(protoutil.BlockHeaderHash(genesis.GetHeader())))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("genesis-%x", id)), anchor, 0o600))
	controller := fixture.Channel(store, activation.Ledger{})
	classification := activation.GenesisClassification{
		FormatVersion: activation.GenesisClassificationVersion,
		Network:       Network,
		Node:          Node,
		Channels:      map[string]activation.LegacyGenesis{},
	}
	controller.GenesisClassification = &classification

	require.ErrorContains(t, controller.AuthorizeGenesis(genesis), "committed configuration conflicts with protected checkpoint")
	classificationPath := filepath.Join(dir, "genesis-classification")
	_, err = os.Stat(classificationPath)
	require.ErrorIs(t, err, os.ErrNotExist)

	require.NoError(t, os.Remove(filepath.Join(dir, "checkpoint")))
	fixture.Provision(t, store, Config(t, genesis))
	require.NoError(t, controller.AuthorizeGenesis(genesis))
	locked, err := os.ReadFile(classificationPath)
	require.NoError(t, err)
	require.NoError(t, controller.AuthorizeGenesis(genesis))
	again, err := os.ReadFile(classificationPath)
	require.NoError(t, err)
	require.Equal(t, locked, again)
}

func TestPQ42F01RecoveryPolicyFailureDoesNotLockClassification(t *testing.T) {
	fixture := New(t)
	genesis := TransportGenesis(t)
	dir := t.TempDir()
	store, err := activation.OpenStore(dir, nil)
	require.NoError(t, err)
	fixture.Provision(t, store, Config(t, Genesis(t)))
	controller := fixture.Channel(store, activation.Ledger{
		Block:        func(uint64) (*cb.Block, error) { return genesis, nil },
		LatestConfig: func() (*cb.Block, error) { return genesis, nil },
	})
	classification := activation.GenesisClassification{
		FormatVersion: activation.GenesisClassificationVersion,
		Network:       Network,
		Node:          Node,
		Channels:      map[string]activation.LegacyGenesis{},
	}
	controller.GenesisClassification = &classification

	require.ErrorContains(t, controller.Recover(true), "committed configuration conflicts with protected checkpoint")
	_, err = os.Stat(filepath.Join(dir, "genesis-classification"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

type journalRecoveryFixture struct {
	t                 *testing.T
	fixture           Fixture
	state             string
	store             *activation.Store
	controller        activation.Channel
	genesis           *cb.Block
	target            *cb.Block
	current           *cb.Block
	initialCheckpoint []byte
	probe             func(string)
}

func newJournalRecoveryFixture(t *testing.T) *journalRecoveryFixture {
	t.Helper()
	f := &journalRecoveryFixture{
		t: t, fixture: New(t), state: t.TempDir(), genesis: TransportGenesis(t),
	}
	base := Config(t, f.genesis)
	update := f.fixture.Update(t, base)
	f.target = f.fixture.SignedBlock(t, f.genesis, f.fixture.Envelope(t, update), 1)
	var err error
	f.store, err = activation.OpenStore(f.state, func(boundary string) {
		if f.probe != nil {
			f.probe(boundary)
		}
	})
	require.NoError(t, err)
	f.fixture.Provision(t, f.store, base)
	f.initialCheckpoint, err = os.ReadFile(filepath.Join(f.state, "checkpoint"))
	require.NoError(t, err)
	f.current = f.genesis
	f.controller = f.fixture.Channel(f.store, activation.Ledger{
		LatestConfig: func() (*cb.Block, error) { return f.current, nil },
		Block: func(number uint64) (*cb.Block, error) {
			switch number {
			case 0:
				return f.genesis, nil
			case 1:
				return f.target, nil
			default:
				return nil, errors.New("unknown test block")
			}
		},
		Height: func() (uint64, error) {
			if f.current.GetHeader().GetNumber() == 0 {
				return 1, nil
			}
			return 2, nil
		},
		Sync: func() error { return nil },
	})
	classification := activation.GenesisClassification{
		FormatVersion: activation.GenesisClassificationVersion,
		Network:       Network,
		Node:          Node,
		Channels:      map[string]activation.LegacyGenesis{},
	}
	f.controller.GenesisClassification = &classification
	require.NoError(t, f.controller.Recover(true))
	require.NoError(t, os.Remove(f.classificationPath()))
	return f
}

func (f *journalRecoveryFixture) classificationPath() string {
	return filepath.Join(f.state, "genesis-classification")
}

func (f *journalRecoveryFixture) applyTransition(commitPending bool) {
	f.t.Helper()
	commitFailure := errors.New("simulated native commit failure")
	auth := f.fixture.Authorize(f.t, 1, Config(f.t, f.genesis), Config(f.t, f.target))
	err := f.controller.Apply(f.target, auth, func() error {
		f.current = f.target
		if commitPending {
			return commitFailure
		}
		return nil
	})
	if commitPending {
		require.ErrorIs(f.t, err, commitFailure)
	} else {
		require.NoError(f.t, err)
	}
}

func (f *journalRecoveryFixture) setCheckpoint(data []byte) {
	f.t.Helper()
	require.NoError(f.t, os.WriteFile(filepath.Join(f.state, "checkpoint"), data, 0o600))
}

func (f *journalRecoveryFixture) setJournalNextCheckpoint() {
	f.t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.state, "journal"))
	require.NoError(f.t, err)
	var record struct {
		Next json.RawMessage
	}
	require.NoError(f.t, json.Unmarshal(raw, &record))
	require.NotEmpty(f.t, record.Next)
	f.setCheckpoint(record.Next)
}

func (f *journalRecoveryFixture) setConflictingCheckpoint() {
	f.t.Helper()
	require.NoError(f.t, os.Remove(filepath.Join(f.state, "checkpoint")))
	policy, signature := f.fixture.sign(f.t, document(f.t, 3, Config(f.t, f.target)))
	require.NoError(f.t, f.store.Provision(
		pqtransport.Checkpoint{Version: 3, Digest: sha256.Sum256(policy)},
		policy,
		signature,
	))
}

func TestPQ42F01JournalCheckpointConflictDoesNotLockClassification(t *testing.T) {
	for _, test := range []struct {
		name  string
		phase func(*journalRecoveryFixture)
	}{
		{
			name: "active",
			phase: func(f *journalRecoveryFixture) {
				f.applyTransition(false)
				f.setCheckpoint(f.initialCheckpoint)
			},
		},
		{
			name: "commit pending",
			phase: func(f *journalRecoveryFixture) {
				f.applyTransition(true)
				f.setConflictingCheckpoint()
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newJournalRecoveryFixture(t)
			test.phase(f)
			published := 0
			f.controller.Publish = func(*channelconfig.Bundle) error {
				published++
				return nil
			}

			require.ErrorContains(t, f.controller.Recover(true), "checkpoint")
			_, err := os.Stat(f.classificationPath())
			require.ErrorIs(t, err, os.ErrNotExist)
			require.False(t, f.controller.Ready())
			require.Zero(t, published)
		})
	}
}

func TestPQ42F01CommitPendingRecoveryLocksAfterCheckpointValidation(t *testing.T) {
	for _, checkpointPosition := range []string{"previous", "next"} {
		t.Run(checkpointPosition, func(t *testing.T) {
			f := newJournalRecoveryFixture(t)
			f.applyTransition(true)
			if checkpointPosition == "next" {
				f.setJournalNextCheckpoint()
			}
			var classificationAtPublication []byte
			published := 0
			lockedBeforeCheckpointCompletion := false
			f.probe = func(boundary string) {
				if boundary != "ledger-durable" {
					return
				}
				locked, err := os.ReadFile(f.classificationPath())
				require.NoError(t, err, "classification must be durable before checkpoint completion")
				classificationAtPublication = append([]byte(nil), locked...)
				lockedBeforeCheckpointCompletion = true
			}
			f.controller.Publish = func(*channelconfig.Bundle) error {
				locked, err := os.ReadFile(f.classificationPath())
				require.NoError(t, err, "classification must be durable before publication")
				if classificationAtPublication == nil {
					classificationAtPublication = append([]byte(nil), locked...)
				} else {
					require.Equal(t, classificationAtPublication, locked)
				}
				published++
				return nil
			}

			require.NoError(t, f.controller.Recover(true))
			require.True(t, lockedBeforeCheckpointCompletion)
			require.Equal(t, 1, published)
			locked, err := os.ReadFile(f.classificationPath())
			require.NoError(t, err)
			require.Equal(t, classificationAtPublication, locked)

			require.NoError(t, f.controller.Recover(true))
			require.Equal(t, 2, published)
			again, err := os.ReadFile(f.classificationPath())
			require.NoError(t, err)
			require.Equal(t, locked, again)
		})
	}
}

func TestPQ42F01AuthorizedUpdatePreservesClassification(t *testing.T) {
	fixture := New(t)
	for _, test := range []struct {
		name    string
		genesis *cb.Block
		legacy  bool
	}{
		{name: "fresh protected", genesis: TransportGenesis(t)},
		{name: "approved legacy", genesis: Genesis(t), legacy: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			base := Config(t, test.genesis)
			update := fixture.Update(t, base)
			target := fixture.SignedBlock(t, test.genesis, fixture.Envelope(t, update), 1)
			controller := fixture.Channel(nil, activation.Ledger{})
			if test.legacy {
				MarkLegacyGenesis(&controller, test.genesis)
			}
			require.NoError(t, controller.VerifyCapabilityBinding(test.genesis, target))
		})
	}
}

func TestPQ40B1RecoveryQuarantinesRemovedCapability(t *testing.T) {
	fixture := New(t)
	genesis := TransportGenesis(t)
	committed := Genesis(t)
	store, err := activation.OpenStore(t.TempDir(), nil)
	require.NoError(t, err)
	fixture.Provision(t, store, Config(t, committed))
	controller := fixture.Channel(store, activation.Ledger{
		Block:        func(uint64) (*cb.Block, error) { return genesis, nil },
		LatestConfig: func() (*cb.Block, error) { return committed, nil },
	})
	require.ErrorContains(t, controller.Recover(true), "transport capability conflicts with genesis")
	require.False(t, controller.Ready())
	require.ErrorContains(t, controller.Recover(true), "quarantined")
}
