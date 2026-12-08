// SPDX-License-Identifier: Apache-2.0

package testfixture

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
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
