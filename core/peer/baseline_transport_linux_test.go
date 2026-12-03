//go:build linux

// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"errors"
	"sync"
	"testing"
	"time"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"github.com/hyperledger/fabric/common/channelconfig"
	fabricerrors "github.com/hyperledger/fabric/common/errors"
	"github.com/hyperledger/fabric/common/semaphore"
	"github.com/hyperledger/fabric/core/committer"
	validatorv20 "github.com/hyperledger/fabric/core/committer/txvalidator/v20"
	"github.com/hyperledger/fabric/core/ledger"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	mspmgmt "github.com/hyperledger/fabric/msp/mgmt"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type failedBaselineCommitter struct{ committer.Committer }

func (failedBaselineCommitter) CommitLegacy(*ledger.BlockAndPvtData, *ledger.CommitOptions) error {
	return errors.New("injected native commit failure")
}

func TestManagedBaselineCommitFailureDoesNotHandoff(t *testing.T) {
	store := &activation.Store{}
	started, performed := false, make(chan struct{}, 1)
	worker, err := newPeerTransportWorker(func() (*activation.TransportAdmissionBarrier, error) {
		started = true
		return store.BeginTransportAdmission(), nil
	}, func(peerTransportJob) error {
		performed <- struct{}{}
		return nil
	}, func(string, error) {})
	require.NoError(t, err)
	bundle := workerBundle(t)
	lifecycle := &managedBaselineLifecycle{worker: worker, validation: &Channel{resources: bundle}}
	guarded := &managedBaselineCommitter{Committer: failedBaselineCommitter{}, lifecycle: lifecycle}
	err = guarded.CommitLegacy(&ledger.BlockAndPvtData{Block: testfixture.Genesis(t)}, &ledger.CommitOptions{})
	require.ErrorContains(t, err, "injected native commit failure")
	require.ErrorIs(t, err, fabricerrors.ErrProtectedChannelRecovery)
	require.True(t, started, "admission barrier must start before native commit")
	require.Empty(t, performed, "uncertain commit must not enqueue publication")
	require.ErrorContains(t, worker.check(), "injected native commit failure")
}

func TestBaselineTransportRechecksCommittedLedgerAndWorldState(t *testing.T) {
	fixture := testfixture.New(t)
	genesis := testfixture.Genesis(t)
	manager, err := constructLedgerMgrWithTestDefaults(t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { manager.Close() })
	lgr, err := manager.CreateLedger(testfixture.ChannelID, genesis)
	require.NoError(t, err)
	block, err := ConfigBlockFromLedger(lgr)
	require.NoError(t, err)
	config, err := RetrievePersistedChannelConfig(lgr)
	require.NoError(t, err)
	bundle, err := channelconfig.NewBundle(testfixture.ChannelID, config, fixture.Crypto)
	require.NoError(t, err)
	recheck, err := baselineTransportRecheck(lgr, block, bundle)
	require.NoError(t, err)
	require.NoError(t, recheck())
	block.Header.Number++
	require.NoError(t, recheck(), "the bound block must be copied")
	changed := proto.CloneOf(config)
	changed.Sequence++
	changedBundle, err := channelconfig.NewBundle(testfixture.ChannelID, changed, fixture.Crypto)
	require.NoError(t, err)
	block, err = ConfigBlockFromLedger(lgr)
	require.NoError(t, err)
	_, err = baselineTransportRecheck(lgr, block, changedBundle)
	require.ErrorContains(t, err, "bundle conflicts")
	otherChannel, err := channelconfig.NewBundle("another-channel", config, fixture.Crypto)
	require.NoError(t, err)
	_, err = baselineTransportRecheck(lgr, block, otherChannel)
	require.ErrorContains(t, err, "bundle conflicts")
}

func TestManagedBaselineValidationDoesNotPublishServingResources(t *testing.T) {
	fixture := testfixture.New(t)
	genesis := testfixture.Genesis(t)
	manager, err := constructLedgerMgrWithTestDefaults(t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { manager.Close() })
	lgr, err := manager.CreateLedger(testfixture.ChannelID, genesis)
	require.NoError(t, err)
	config, err := RetrievePersistedChannelConfig(lgr)
	require.NoError(t, err)
	initial, err := channelconfig.NewBundle(testfixture.ChannelID, config, fixture.Crypto)
	require.NoError(t, err)
	store := &activation.Store{}
	publicationStarted := make(chan struct{})
	publicationContinue := make(chan struct{})
	continuePublication := sync.OnceFunc(func() { close(publicationContinue) })
	defer continuePublication()
	worker, err := newPeerTransportWorker(func() (*activation.TransportAdmissionBarrier, error) {
		return store.BeginTransportAdmission(), nil
	}, func(job peerTransportJob) error {
		publish, err := job.baseline(nil)
		if err != nil {
			return err
		}
		if err := publish(); err != nil {
			return err
		}
		if job.expected.GetSequence() == 1 {
			close(publicationStarted)
			<-publicationContinue
		}
		if err := job.baselineAfter(); err != nil {
			return err
		}
		job.barrier.Release()
		return nil
	}, func(_ string, err error) { t.Errorf("baseline worker failed: %s", err) })
	require.NoError(t, err)
	peer := &Peer{CryptoProvider: fixture.Crypto}
	published := make(chan uint64, 2)
	lifecycle, err := peer.newManagedBaselineLifecycle(worker, lgr, initial, committer.NewLedgerCommitter(lgr, nil), func(bundle *channelconfig.Bundle) {
		mspmgmt.XXXSetMSPManager(testfixture.ChannelID, bundle.MSPManager())
		published <- bundle.ConfigtxValidator().Sequence()
	})
	require.NoError(t, err)
	require.Nil(t, lifecycle.serving.Resources())
	require.Empty(t, published)
	require.NoError(t, lifecycle.recover(initial, false))
	require.Equal(t, uint64(0), <-published)
	update := fixture.Update(t, config)
	block := protoutil.NewBlock(1, protoutil.BlockHeaderHash(genesis.GetHeader()))
	block.Data.Data = [][]byte{protoutil.MarshalOrPanic(fixture.Envelope(t, update))}
	block.Header.DataHash = protoutil.ComputeBlockDataHash(block.GetData())
	block.Metadata.Metadata[cb.BlockMetadataIndex_LAST_CONFIG] = protoutil.MarshalOrPanic(&cb.Metadata{Value: protoutil.MarshalOrPanic(&cb.LastConfig{Index: 1})})
	validator := &validatorv20.TxValidator{
		ChannelID: testfixture.ChannelID, Semaphore: semaphore.New(1), ChannelResources: lifecycle.validation,
		LedgerResources: lgr, CryptoProvider: fixture.Crypto,
	}
	require.NoError(t, validator.Validate(block))
	require.Equal(t, byte(pb.TxValidationCode_VALID), block.GetMetadata().GetMetadata()[cb.BlockMetadataIndex_TRANSACTIONS_FILTER][0])
	require.Equal(t, uint64(1), lifecycle.validation.Sequence())
	require.Equal(t, uint64(0), lifecycle.serving.Sequence())
	require.Empty(t, published, "validation must not publish serving callbacks")
	committed := make(chan error, 1)
	go func() {
		committed <- lifecycle.committer.CommitLegacy(&ledger.BlockAndPvtData{Block: block}, &ledger.CommitOptions{})
	}()
	select {
	case <-publicationStarted:
	case <-time.After(10 * time.Second):
		t.Fatal("baseline publication did not start")
	}
	select {
	case err := <-committed:
		t.Fatalf("baseline commit returned before serving publication: %v", err)
	default:
	}
	require.Equal(t, uint64(0), lifecycle.serving.Sequence())
	continuePublication()
	require.NoError(t, <-committed)
	select {
	case sequence := <-published:
		require.Equal(t, uint64(1), sequence)
	case <-time.After(10 * time.Second):
		t.Fatal("committed baseline configuration was not published")
	}
	require.Equal(t, uint64(1), lifecycle.serving.Sequence())
}

func TestPrepareBaselineTransportRechecksBeforePublication(t *testing.T) {
	bundle := workerBundle(t)
	p := &Peer{}
	called := false
	publish, err := p.prepareBaselineTransport(bundle, func() error {
		called = true
		return errors.New("injected stale ledger")
	}, nil)
	require.NoError(t, err)
	require.False(t, called, "preparation must not publish or recheck")
	require.ErrorContains(t, publish(), "injected stale ledger")
	require.True(t, called)
}
