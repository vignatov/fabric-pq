//go:build linux

/*
SPDX-License-Identifier: Apache-2.0
*/

package multichannel

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/hyperledger/fabric-lib-go/common/metrics/disabled"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/hyperledger/fabric/core/config/configtest"
	"github.com/hyperledger/fabric/internal/configtxgen/encoder"
	"github.com/hyperledger/fabric/internal/configtxgen/genesisconfig"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/enrollment"
	"github.com/hyperledger/fabric/orderer/common/localconfig"
	"github.com/hyperledger/fabric/orderer/common/types"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestManagedOrdererStagesTransportBeforeReplayAtStartup(t *testing.T) {
	fixture := testfixture.New(t)
	profile := genesisconfig.Load(genesisconfig.SampleDevModeEtcdRaftProfile, configtest.GetDevConfigDir())
	profile.Consortiums = nil
	profile.Consortium = ""
	ca, err := tlsgen.NewCA()
	require.NoError(t, err)
	mspDir := filepath.Join(t.TempDir(), "msp")
	require.NoError(t, os.CopyFS(mspDir, os.DirFS(profile.Orderer.Organizations[0].MSPDir)))
	require.NoError(t, os.WriteFile(filepath.Join(mspDir, "tlscacerts", "raft-root.pem"), ca.CertBytes(), 0o644))
	for _, org := range profile.Orderer.Organizations {
		org.MSPDir = mspDir
	}
	for _, org := range profile.Application.Organizations {
		org.MSPDir = mspDir
	}
	generateCertificates(t, profile, ca, t.TempDir())
	bootstrapper, err := encoder.NewBootstrapper(profile)
	require.NoError(t, err)
	genesis := bootstrapper.GenesisBlockForChannel(testfixture.ChannelID)
	state := t.TempDir()
	store, err := activation.OpenStore(state, nil)
	require.NoError(t, err)
	fixture.Provision(t, store, testfixture.Config(t, genesis))
	signer := fixture.Channel(store, activation.Ledger{}).Signer.Bytes()
	anchor := filepath.Join(state, "policy-key")
	require.NoError(t, os.WriteFile(anchor, signer, 0o600))
	ledgerDir := t.TempDir()
	registry, err := enrollment.OpenProtectedRegistry(&enrollment.Manifest{
		Mode: enrollment.Protected, Network: testfixture.Network, Node: testfixture.Node,
		Profile: pqtransport.ProfileV1, StateDir: state, LedgerDir: ledgerDir,
		PolicySigner: anchor, PolicySignerDigest: fmt.Sprintf("%x", sha256.Sum256(signer)),
	})
	require.NoError(t, err)
	factory := newFactory(ledgerDir)
	t.Cleanup(factory.Close)
	var transport, ordinary int
	r := NewManagedRegistrar(localconfig.TopLevel{FileLedger: localconfig.FileLedger{Location: ledgerDir}},
		factory, fixture.Fabric, &disabled.Provider{}, fixture.Crypto, nil, registry,
		func(*channelconfig.Bundle) error { transport++; return nil },
		func(*channelconfig.Bundle) { ordinary++ })
	r.protectedConfigStarting = func(*activation.Channel, *channelconfig.Bundle) (func() error, error) {
		return func() error { return nil }, nil
	}
	envelope, err := protoutil.ExtractEnvelope(genesis, 0)
	require.NoError(t, err)
	resources, err := r.newLedgerResources(envelope)
	require.NoError(t, err)
	require.NoError(t, resources.Append(genesis))
	controller := r.activationFor(resources)
	r.initializing.Store(true)
	require.NoError(t, controller.RecoverOrdererLedger())
	require.NoError(t, controller.RecoverOrdererLedger())
	require.Equal(t, 2, transport, "each authenticated startup recovery must publish its transport")
	require.Zero(t, ordinary)
	require.False(t, controller.Ready())
	r.initializing.Store(false)
	require.NoError(t, controller.RecoverOrdererLedger())
	require.Equal(t, 2, transport, "startup-only publication must not run for live recovery")
	require.False(t, controller.Ready())
	require.NoError(t, controller.CompleteOrdererReplay())
	require.Equal(t, 2, transport, "ordinary publication must not republish coordinated trust")
	require.Equal(t, 1, ordinary)
}

func TestBaselineCommitObserverInstalledBeforeInitialization(t *testing.T) {
	observer := func(*cb.Block, *channelconfig.Bundle) {}
	r := &Registrar{protected: protectedChannels{managed: &enrollment.Registry{}}}
	require.NoError(t, r.SetBaselineConfigCommitObserver(observer))
	require.ErrorContains(t, r.SetBaselineConfigCommitObserver(observer), "already installed")
	r.initialized.Store(true)
	require.ErrorContains(t, r.SetBaselineConfigCommitObserver(observer), "uninitialized managed registrar")
	require.Error(t, (&Registrar{}).SetBaselineConfigCommitObserver(observer))
}

func TestBaselineInitialCommitHandoffRequiresLedgerBlock(t *testing.T) {
	fixture := testfixture.New(t)
	genesis := testfixture.Genesis(t)
	factory := newFactory(t.TempDir())
	t.Cleanup(factory.Close)
	calls := 0
	r := &Registrar{
		ledgerFactory: factory, bccsp: fixture.Crypto, signer: fixture.Fabric,
		baselineConfigCommitted: func(block *cb.Block, bundle *channelconfig.Bundle) {
			calls++
			require.True(t, proto.Equal(genesis.GetHeader(), block.GetHeader()))
			require.Equal(t, testfixture.ChannelID, bundle.ConfigtxValidator().ChannelID())
		},
	}
	envelope, err := protoutil.ExtractEnvelope(genesis, 0)
	require.NoError(t, err)
	resources, err := r.newLedgerResources(envelope)
	require.NoError(t, err)
	require.NoError(t, r.notifyBaselineLatestConfig(resources))
	require.Zero(t, calls, "an uncommitted initial bundle must not be handed off")
	require.NoError(t, resources.Append(genesis))
	require.NoError(t, r.notifyBaselineLatestConfig(resources))
	require.Equal(t, 1, calls)
	conflicting := proto.Clone(genesis).(*cb.Block)
	conflicting.Header.DataHash = []byte("different")
	require.ErrorContains(t, r.notifyBaselineConfigCommit(resources, conflicting), "conflicts with committed block")
	require.Equal(t, 1, calls)
}

func TestBaselineHandoffTransfersOnlyCommittedBlock(t *testing.T) {
	fixture := testfixture.New(t)
	genesis := testfixture.Genesis(t)
	factory := newFactory(t.TempDir())
	t.Cleanup(factory.Close)
	starts, completions, aborts := 0, 0, 0
	var recheck func() error
	r := &Registrar{
		ledgerFactory: factory, bccsp: fixture.Crypto, signer: fixture.Fabric,
		baselineConfigStarting: func(channel string, _ *channelconfig.Bundle) (func(*cb.Block, *channelconfig.Bundle, func() error) error, func(), error) {
			starts++
			require.Equal(t, testfixture.ChannelID, channel)
			return func(block *cb.Block, bundle *channelconfig.Bundle, verify func() error) error {
				completions++
				require.Equal(t, testfixture.ChannelID, bundle.ConfigtxValidator().ChannelID())
				recheck = verify
				return nil
			}, func() { aborts++ }, nil
		},
	}
	envelope, err := protoutil.ExtractEnvelope(genesis, 0)
	require.NoError(t, err)
	resources, err := r.newLedgerResources(envelope)
	require.NoError(t, err)
	finish, _, err := r.beginBaselineConfig(resources, genesis)
	require.NoError(t, err)
	require.Error(t, finish(), "an uncommitted block cannot be handed to the worker")
	require.Zero(t, completions)
	require.Equal(t, 1, aborts, "failed ledger check must release comparison reservations")
	require.NoError(t, resources.Append(genesis))
	finish, _, err = r.beginBaselineConfig(resources, genesis)
	require.NoError(t, err)
	require.NoError(t, finish())
	require.Equal(t, 2, starts)
	require.Equal(t, 1, completions)
	require.NoError(t, recheck())
	genesis.Header.DataHash = []byte("changed after handoff")
	require.NoError(t, recheck(), "recheck must retain the committed block identity")
}

func TestBaselineStartupUsesCommittedTrustBeforeLiveHandoff(t *testing.T) {
	fixture := testfixture.New(t)
	genesis := testfixture.Genesis(t)
	factory := newFactory(t.TempDir())
	t.Cleanup(factory.Close)
	startup, live := 0, 0
	r := &Registrar{
		ledgerFactory: factory, bccsp: fixture.Crypto, signer: fixture.Fabric,
		baselineStartupPublish: func(bundle *channelconfig.Bundle) error {
			startup++
			require.Equal(t, testfixture.ChannelID, bundle.ConfigtxValidator().ChannelID())
			return nil
		},
		baselineConfigStarting: func(string, *channelconfig.Bundle) (func(*cb.Block, *channelconfig.Bundle, func() error) error, func(), error) {
			live++
			return func(*cb.Block, *channelconfig.Bundle, func() error) error { return nil }, nil, nil
		},
	}
	r.initializing.Store(true)
	envelope, err := protoutil.ExtractEnvelope(genesis, 0)
	require.NoError(t, err)
	resources, err := r.newLedgerResources(envelope)
	require.NoError(t, err)
	require.NoError(t, r.notifyBaselineLatestConfig(resources))
	require.Zero(t, startup, "an uncommitted join block must not affect startup trust")
	require.NoError(t, resources.Append(genesis))
	require.NoError(t, r.notifyBaselineLatestConfig(resources))
	require.Equal(t, 1, startup)
	require.Zero(t, live, "startup must not leave an asynchronous admission barrier")
	r.initializing.Store(false)
	require.NoError(t, r.notifyBaselineLatestConfig(resources))
	require.Equal(t, 1, live)
}

func TestPQ40EParticipationRejectsClosedProtectedOperations(t *testing.T) {
	const channel = testfixture.ChannelID
	controller := &activation.Channel{Gate: &activation.Gate{}}
	r := &Registrar{
		protected: protectedChannels{channels: map[string]*activation.Channel{channel: controller}},
		chains:    map[string]*ChainSupport{channel: {activation: controller}},
	}
	_, err := r.UpdateChannel(channel, &cb.Envelope{})
	require.ErrorIs(t, err, types.ErrProtectedAdmissionClosed)
	_, err = r.FetchBlock(channel, "config")
	require.ErrorIs(t, err, types.ErrProtectedOperationUnavailable)
	require.ErrorIs(t, r.RemoveChannel(channel), types.ErrProtectedOperationUnavailable)
	_, err = r.UpdateChannel("baseline-unjoined", &cb.Envelope{})
	require.ErrorIs(t, err, types.ErrChannelNotExist)
}

func TestPQ40EOrdererCallbacksWaitForAuthorization(t *testing.T) {
	fixture := testfixture.New(t)
	genesis := testfixture.Genesis(t)
	base := testfixture.Config(t, genesis)
	state := t.TempDir()
	store, err := activation.OpenStore(state, nil)
	require.NoError(t, err)
	fixture.Provision(t, store, base)
	controller := fixture.Channel(store, activation.Ledger{})
	anchor := filepath.Join(state, "policy-key")
	require.NoError(t, os.WriteFile(anchor, controller.Signer.Bytes(), 0o600))
	ledgerDir := t.TempDir()
	factory := newFactory(ledgerDir)
	t.Cleanup(factory.Close)
	var published []uint64
	r := NewRegistrar(localconfig.TopLevel{
		General: localconfig.General{PQActivation: localconfig.PQActivation{
			StateDir: state, TrustAnchor: anchor, Network: testfixture.Network, Node: testfixture.Node,
		}},
		FileLedger: localconfig.FileLedger{Location: ledgerDir},
	}, factory, fixture.Fabric, &disabled.Provider{}, fixture.Crypto, nil, func(bundle *channelconfig.Bundle) {
		published = append(published, bundle.ConfigtxValidator().Sequence())
	})
	envelope, err := protoutil.ExtractEnvelope(genesis, 0)
	require.NoError(t, err)
	resources, err := r.newLedgerResources(envelope)
	require.NoError(t, err)
	require.Empty(t, published, "candidate bundle must not invoke shared callbacks")
	require.NoError(t, resources.Append(genesis))
	channel := r.activationFor(resources)
	channel.Validate = checkResources
	require.NoError(t, channel.Recover(true))
	require.Equal(t, []uint64{0}, published)
	writer, _ := activationWriter(t, fixture, resources.ReadWriter, genesis)
	update := fixture.Update(t, base)
	block := writer.CreateNextBlock([]*cb.Envelope{fixture.Envelope(t, update)})
	err = channel.Apply(block, activation.Authorization{}, func() error {
		t.Fatal("unauthorized update reached the ledger")
		return nil
	})
	require.Error(t, err)
	require.Equal(t, []uint64{0}, published, "unauthorized candidate reached shared callbacks")
}
