//go:build linux

/*
SPDX-License-Identifier: Apache-2.0
*/

package peer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	fabricerrors "github.com/hyperledger/fabric/common/errors"
	"github.com/hyperledger/fabric/common/semaphore"
	"github.com/hyperledger/fabric/core/committer"
	validatorv20 "github.com/hyperledger/fabric/core/committer/txvalidator/v20"
	"github.com/hyperledger/fabric/core/ledger"
	"github.com/hyperledger/fabric/core/ledger/kvledger"
	"github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/enrollment"
	mspmgmt "github.com/hyperledger/fabric/msp/mgmt"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestPQ40ECreateChannelRecoversProtectedResources(t *testing.T) {
	fixture := testfixture.New(t)
	genesis := testfixture.Genesis(t)
	root := t.TempDir()
	state := t.TempDir()
	store, err := activation.OpenStore(state, nil)
	require.NoError(t, err)
	fixture.Provision(t, store, testfixture.Config(t, genesis))
	controller := fixture.Channel(store, activation.Ledger{})
	key := controller.Signer.Bytes()
	keyFile := filepath.Join(state, "policy-key")
	require.NoError(t, os.WriteFile(keyFile, key, 0o600))
	channelDigest := sha256.Sum256([]byte(testfixture.ChannelID))
	anchor, err := json.Marshal(hex.EncodeToString(protoutil.BlockHeaderHash(genesis.GetHeader())))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(state, "genesis-"+hex.EncodeToString(channelDigest[:])), anchor, 0o600))

	keyDigest := sha256.Sum256(key)
	registry, err := enrollment.OpenProtectedRegistry(&enrollment.Manifest{
		Mode: enrollment.Protected, Network: testfixture.Network, Node: testfixture.Node,
		Profile: pqtransport.ProfileV1, PolicySigner: keyFile, PolicySignerDigest: hex.EncodeToString(keyDigest[:]),
		StateDir: state, LedgerDir: filepath.Join(root, "ledgersData"),
	})
	require.NoError(t, err)
	p, cleanup := newTestPeer(t, root)
	t.Cleanup(cleanup)
	t.Cleanup(p.GossipService.Stop)
	p.ProtectedRegistry = registry
	ca, err := tlsgen.NewMLDSA65CA()
	require.NoError(t, err)
	pair, err := ca.NewServerCertKeyPair("127.0.0.1")
	require.NoError(t, err)
	p.ServerConfig = comm.ServerConfig{SecOpts: comm.SecureOptions{
		UseTLS: true, Certificate: pair.Cert, Key: pair.Key, TransportPolicy: registry.TransportPolicy(),
	}}
	p.CredentialSupport = comm.NewCredentialSupport()
	server, err := comm.NewGRPCServer("127.0.0.1:0", p.ServerConfig)
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Listener().Close() })
	p.Initialize(nil, server, nil, nil, nil, nil, 1)
	require.NotNil(t, p.transportWorker)

	badGenesis := proto.CloneOf(genesis)
	badGenesis.Header.DataHash = nil
	require.ErrorContains(t, p.CreateChannel(testfixture.ChannelID, badGenesis, nil, nil, nil), "authorize protected genesis")
	ids, err := p.LedgerMgr.GetLedgerIDs()
	require.NoError(t, err)
	require.Empty(t, ids)

	published := false
	coordinating := false
	retiredUnderFences := false
	require.NoError(t, p.AddProtectedConfigStage(func(bundle *channelconfig.Bundle) (ProtectedConfigPublication, error) {
		require.Equal(t, testfixture.ChannelID, bundle.ConfigtxValidator().ChannelID())
		return ProtectedConfigPublication{
			Retire: func() error {
				if coordinating {
					_, err := p.server.FenceAndRetireConnections()
					require.ErrorContains(t, err, "already fenced")
					_, err = p.GossipService.FenceTransport()
					require.ErrorContains(t, err, "unavailable for fencing")
					retiredUnderFences = true
				}
				return nil
			},
			Publish: func() {
				if !coordinating {
					require.Nil(t, p.Channel(testfixture.ChannelID))
				} else {
					_, err := p.Channel(testfixture.ChannelID).activation.StagePeerTransport()
					require.ErrorContains(t, err, "cannot stage transport while admission is fenced")
				}
				published = true
			},
		}, nil
	}))
	require.NoError(t, p.CreateChannel(testfixture.ChannelID, genesis, nil, nil, nil))
	require.True(t, published)
	channel := p.Channel(testfixture.ChannelID)
	require.NotNil(t, channel)
	require.NotNil(t, channel.activation)
	_, generation, release, ok := channel.AcquireEndorsement()
	require.True(t, ok)
	release()
	require.NotNil(t, generation.Done())

	// Exercise the installed protected commit handoff, including the durable
	// checkpoint and shared live-fence worker rather than a test publisher.
	base, err := RetrievePersistedChannelConfig(channel.Ledger())
	require.NoError(t, err)
	update := fixture.Update(t, base)
	authorization, err := json.Marshal(fixture.Authorize(t, 1, base, update.GetConfig()))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(state, fmt.Sprintf("approval-%x-2", channelDigest)), authorization, 0o600))
	block := protoutil.NewBlock(1, protoutil.BlockHeaderHash(genesis.GetHeader()))
	block.Data.Data = [][]byte{protoutil.MarshalOrPanic(fixture.Envelope(t, update))}
	block.Header.DataHash = protoutil.ComputeBlockDataHash(block.GetData())
	block.Metadata.Metadata[cb.BlockMetadataIndex_LAST_CONFIG] = protoutil.MarshalOrPanic(&cb.Metadata{Value: protoutil.MarshalOrPanic(&cb.LastConfig{Index: 1})})
	lifecycle := p.transportLifecycles.channels[testfixture.ChannelID]
	require.NotNil(t, lifecycle)
	managedLifecycle := lifecycle
	validator := &validatorv20.TxValidator{
		ChannelID: testfixture.ChannelID, Semaphore: semaphore.New(1), ChannelResources: lifecycle.validation,
		LedgerResources: channel.Ledger(), CryptoProvider: fixture.Crypto,
	}
	require.NoError(t, validator.Validate(block))
	require.Equal(t, byte(pb.TxValidationCode_VALID), block.GetMetadata().GetMetadata()[cb.BlockMetadataIndex_TRANSACTIONS_FILTER][0])
	coordinating = true
	_, heldGeneration, heldRelease, admitted := channel.AcquireEndorsement()
	require.True(t, admitted)
	heldRelease = sync.OnceFunc(heldRelease)
	defer heldRelease()
	commitResult := make(chan error, 1)
	go func() {
		commitResult <- lifecycle.committer.CommitLegacy(&ledger.BlockAndPvtData{Block: block}, &ledger.CommitOptions{})
	}()
	select {
	case err := <-commitResult:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("protected config commit waited for an outstanding admission lease")
	}
	require.Error(t, heldGeneration.Err())
	require.False(t, channel.activation.Ready())
	ordinary, err := protoutil.CreateSignedEnvelope(cb.HeaderType_MESSAGE, testfixture.ChannelID, fixture.Fabric, &cb.Config{}, 0, 0)
	require.NoError(t, err)
	pendingBlock := protoutil.NewBlock(2, protoutil.BlockHeaderHash(block.GetHeader()))
	pendingBlock.Data.Data = [][]byte{protoutil.MarshalOrPanic(ordinary)}
	pendingBlock.Header.DataHash = protoutil.ComputeBlockDataHash(pendingBlock.GetData())
	err = lifecycle.committer.CommitLegacy(&ledger.BlockAndPvtData{Block: pendingBlock}, &ledger.CommitOptions{})
	require.ErrorIs(t, err, fabricerrors.ErrProtectedAdmissionPending)
	heldRelease()
	require.Eventually(t, func() bool { return channel.activation.Ready() && channel.Sequence() == 1 }, 10*time.Second, 20*time.Millisecond)
	require.True(t, retiredUnderFences)

	barrier := channel.activation.Store.BeginTransportAdmission()
	barrier.Drain()
	committed, ok := channel.Resources().(*channelconfig.Bundle)
	require.True(t, ok)
	validation := &Channel{}
	validation.bundleSource = channelconfig.NewBundleSource(committed, validation.bundleUpdate)
	lifecycle = &protectedLifecycle{serving: channel, validation: validation}
	stale := proto.CloneOf(committed.ConfigtxValidator().ConfigProto())
	stale.Sequence++
	err = p.publishPeerTransport(peerTransportJob{channel: testfixture.ChannelID, barrier: barrier, expected: stale}, []*protectedLifecycle{lifecycle})
	require.ErrorContains(t, err, "committed configuration changed after handoff")
	require.False(t, channel.activation.Ready())
	barrier.Release()
	worker, err := newPeerTransportWorker(func() (*activation.TransportAdmissionBarrier, error) {
		return channel.activation.Store.BeginTransportAdmission(), nil
	}, func(job peerTransportJob) error {
		return p.publishPeerTransport(job, []*protectedLifecycle{lifecycle})
	}, func(_ string, err error) { t.Errorf("peer transport worker failed: %s", err) })
	require.NoError(t, err)
	handoff, err := worker.start(testfixture.ChannelID, committed, nil, true)
	require.NoError(t, err)
	require.NoError(t, handoff())
	require.True(t, retiredUnderFences)
	require.True(t, channel.activation.Ready())

	// An uncertain native commit must poison the shared worker and notify
	// protected gossip, while leaving the durable configuration unchanged.
	current, err := RetrievePersistedChannelConfig(channel.Ledger())
	require.NoError(t, err)
	next := fixture.Update(t, current)
	approval, err := json.Marshal(fixture.Authorize(t, 2, current, next.GetConfig()))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(state, fmt.Sprintf("approval-%x-3", channelDigest)), approval, 0o600))
	nextBlock := protoutil.NewBlock(2, protoutil.BlockHeaderHash(block.GetHeader()))
	nextBlock.Data.Data = [][]byte{protoutil.MarshalOrPanic(fixture.Envelope(t, next))}
	nextBlock.Header.DataHash = protoutil.ComputeBlockDataHash(nextBlock.GetData())
	nextBlock.Metadata.Metadata[cb.BlockMetadataIndex_LAST_CONFIG] = protoutil.MarshalOrPanic(&cb.Metadata{Value: protoutil.MarshalOrPanic(&cb.LastConfig{Index: 2})})
	require.NoError(t, validator.Validate(nextBlock))
	require.Equal(t, byte(pb.TxValidationCode_VALID), nextBlock.GetMetadata().GetMetadata()[cb.BlockMetadataIndex_TRANSACTIONS_FILTER][0])
	guarded := managedLifecycle.committer.(*protectedCommitter)
	originalCommitter := guarded.Committer
	guarded.Committer = failedBaselineCommitter{Committer: originalCommitter}
	defer func() { guarded.Committer = originalCommitter }()
	_, _, heldRelease, admitted = channel.AcquireEndorsement()
	require.True(t, admitted)
	heldRelease = sync.OnceFunc(heldRelease)
	defer heldRelease()
	failedCommit := make(chan error, 1)
	go func() {
		failedCommit <- guarded.CommitLegacy(&ledger.BlockAndPvtData{Block: nextBlock}, &ledger.CommitOptions{})
	}()
	select {
	case err = <-failedCommit:
	case <-time.After(10 * time.Second):
		t.Fatal("uncertain protected commit waited for an outstanding admission lease")
	}
	require.ErrorIs(t, err, fabricerrors.ErrProtectedChannelRecovery)
	heldRelease()
	require.ErrorContains(t, p.transportWorker.check(), "injected native commit failure")
	require.ErrorIs(t, p.GossipService.AddPayload(testfixture.ChannelID, nil), fabricerrors.ErrProtectedChannelRecovery)
	require.False(t, channel.activation.Ready())
	committedState, err := RetrievePersistedChannelConfig(channel.Ledger())
	require.NoError(t, err)
	require.EqualValues(t, 1, committedState.GetSequence())
}

func TestPQ40CPeerActivation(t *testing.T) {
	testPeerActivation(t, false)
}

func TestPQ40B1PeerActivation(t *testing.T) {
	testPeerActivation(t, true)
}

func testPeerActivation(t *testing.T, transportCapability bool) {
	for _, scenario := range []string{"authorized", "staged authorized", "staged transport handoff", "staged transport start failure", "staged publish retry", "staged recovery handoff", "staged missing operator", "missing operator", "invalid policy signature", "skipped operator generation", "wrong network", "wrong channel", "missing Fabric signature", "committed without preparation", "mismatching join"} {
		t.Run(scenario, func(t *testing.T) {
			fixture := testfixture.New(t)
			genesis := testfixture.Genesis(t)
			if transportCapability {
				genesis = testfixture.TransportGenesis(t)
			}
			base := testfixture.Config(t, genesis)
			update := fixture.Update(t, base)
			auth := fixture.Authorize(t, 1, base, update.GetConfig())
			if scenario == "missing Fabric signature" {
				update.LastUpdate = nil
			}
			if scenario == "missing operator" {
				auth = activation.Authorization{}
			}
			if scenario == "invalid policy signature" {
				auth.PolicySignature[0] ^= 1
			}
			if scenario == "skipped operator generation" {
				auth = fixture.Authorize(t, 2, base, update.GetConfig())
			}
			if scenario == "wrong network" {
				auth = fixture.AuthorizeWithIdentity(t, 1, base, update.GetConfig(), "wrong-network", testfixture.ChannelID)
			}
			if scenario == "wrong channel" {
				auth = fixture.AuthorizeWithIdentity(t, 1, base, update.GetConfig(), testfixture.Network, "wrong-channel")
			}
			block := protoutil.NewBlock(1, protoutil.BlockHeaderHash(genesis.GetHeader()))
			block.Data.Data = [][]byte{protoutil.MarshalOrPanic(fixture.Envelope(t, update))}
			block.Header.DataHash = protoutil.ComputeBlockDataHash(block.GetData())
			block.Metadata.Metadata[cb.BlockMetadataIndex_LAST_CONFIG] = protoutil.MarshalOrPanic(&cb.Metadata{
				Value: protoutil.MarshalOrPanic(&cb.LastConfig{Index: 1}),
			})
			ledgerRoot := t.TempDir()
			manager, err := constructLedgerMgrWithTestDefaults(ledgerRoot)
			require.NoError(t, err)
			t.Cleanup(func() { manager.Close() })
			lgr, err := manager.CreateLedger(testfixture.ChannelID, genesis)
			require.NoError(t, err)
			stateDir := t.TempDir()
			store, err := activation.OpenStore(stateDir, nil)
			require.NoError(t, err)
			if scenario == "mismatching join" {
				fixture.Provision(t, store, update.GetConfig())
			} else {
				fixture.Provision(t, store, base)
			}
			blockStore := kvledger.BlockStorePath(ledgerRoot)
			controller := fixture.Channel(store, activation.Ledger{
				LatestConfig: func() (*cb.Block, error) {
					committed, err := ConfigBlockFromLedger(lgr)
					if err != nil {
						return nil, err
					}
					worldState, err := RetrievePersistedChannelConfig(lgr)
					if err != nil {
						return nil, err
					}
					if !proto.Equal(worldState, testfixture.Config(t, committed)) {
						return nil, errors.New("world state conflicts with committed config block")
					}
					return committed, nil
				},
				Block: func(number uint64) (*cb.Block, error) { return lgr.GetBlockByNumber(number) },
				Height: func() (uint64, error) {
					info, err := lgr.GetBlockchainInfo()
					return info.GetHeight(), err
				},
				Sync: func() error {
					return activation.SyncDirectory(filepath.Join(blockStore, "chains", testfixture.ChannelID))
				},
			})
			var published []uint64
			var tlsPublished []uint64
			var tlsPeer *Peer
			failPublish := scenario == "staged publish retry" || scenario == "staged recovery handoff"
			if scenario == "staged authorized" || failPublish {
				ca, err := tlsgen.NewCA()
				require.NoError(t, err)
				pair, err := ca.NewServerCertKeyPair("127.0.0.1")
				require.NoError(t, err)
				config := comm.ServerConfig{SecOpts: comm.SecureOptions{UseTLS: true, Certificate: pair.Cert, Key: pair.Key}}
				server, err := comm.NewGRPCServer("127.0.0.1:0", config)
				require.NoError(t, err)
				t.Cleanup(func() { _ = server.Listener().Close() })
				tlsPeer = &Peer{ServerConfig: config, CredentialSupport: comm.NewCredentialSupport(), server: server}
				require.NoError(t, tlsPeer.AddProtectedConfigStage(func(bundle *channelconfig.Bundle) (ProtectedConfigPublication, error) {
					return ProtectedConfigPublication{
						Retire: func() error {
							if failPublish && bundle.ConfigtxValidator().Sequence() == 1 {
								failPublish = false
								return errors.New("injected cache retirement failure")
							}
							return nil
						},
						Publish: func() { tlsPublished = append(tlsPublished, bundle.ConfigtxValidator().Sequence()) },
					}, nil
				}))
			}
			var serving *channelconfig.BundleSource
			callback := func(bundle *channelconfig.Bundle) {
				_, _, _, admitted := controller.Gate.Acquire()
				require.False(t, admitted)
				published = append(published, bundle.ConfigtxValidator().Sequence())
			}
			controller.Publish = func(bundle *channelconfig.Bundle) error {
				if tlsPeer != nil {
					if err := tlsPeer.publishProtectedResources(bundle); err != nil {
						return err
					}
				}
				if serving == nil {
					serving = channelconfig.NewBundleSource(bundle, callback, func(bundle *channelconfig.Bundle) {
						mspmgmt.XXXSetMSPManager(testfixture.ChannelID, bundle.MSPManager())
					})
				} else {
					serving.Update(bundle)
				}
				return nil
			}
			if scenario == "mismatching join" {
				require.ErrorContains(t, controller.Recover(true), "conflicts with protected checkpoint")
				require.Empty(t, published)
				return
			}
			require.NoError(t, controller.Recover(true))
			require.Equal(t, []uint64{0}, published)
			private := &Channel{cryptoProvider: fixture.Crypto}
			private.bundleSource = channelconfig.NewBundleSource(serving.StableBundle(), private.bundleUpdate)
			validator := &validatorv20.TxValidator{
				ChannelID: testfixture.ChannelID, Semaphore: semaphore.New(1), ChannelResources: private,
				LedgerResources: lgr, CryptoProvider: fixture.Crypto,
			}
			if scenario != "missing Fabric signature" {
				require.NoError(t, validator.Validate(block))
				require.Equal(t, byte(pb.TxValidationCode_VALID), block.GetMetadata().GetMetadata()[cb.BlockMetadataIndex_TRANSACTIONS_FILTER][0])
				require.Equal(t, uint64(1), private.Sequence())
				require.Equal(t, uint64(0), serving.ConfigtxValidator().Sequence())
			}
			commit := func() error {
				native := committer.NewLedgerCommitter(lgr, func(*cb.Block) {
					require.Equal(t, uint64(0), serving.ConfigtxValidator().Sequence())
					if tlsPeer != nil {
						require.Equal(t, []uint64{0}, tlsPublished, "TLS roots changed before native commit completed")
					}
				})
				return native.CommitLegacy(&ledger.BlockAndPvtData{Block: block}, &ledger.CommitOptions{})
			}
			switch scenario {
			case "authorized":
				require.NoError(t, controller.Apply(block, auth, commit))
				require.Equal(t, []uint64{0, 1}, published)
			case "staged authorized", "staged transport handoff", "staged transport start failure", "staged publish retry", "staged recovery handoff", "staged missing operator":
				if scenario != "staged missing operator" {
					encoded, err := json.Marshal(auth)
					require.NoError(t, err)
					id := sha256.Sum256([]byte(testfixture.ChannelID))
					require.NoError(t, os.WriteFile(filepath.Join(stateDir, fmt.Sprintf("approval-%x-2", id)), encoded, 0o600))
				}
				native := committer.NewLedgerCommitter(lgr, func(*cb.Block) {
					require.Equal(t, uint64(0), serving.ConfigtxValidator().Sequence())
					if tlsPeer != nil {
						require.Equal(t, []uint64{0}, tlsPublished, "TLS and cache changed before native commit completed")
					}
				})
				guarded := &protectedCommitter{Committer: native, controller: &controller}
				transportPublished := false
				if scenario == "staged missing operator" {
					controller.StartPeerTransport = func(*channelconfig.Bundle) (func() error, error) {
						t.Fatal("unauthorized update reached peer transport handoff")
						return nil, nil
					}
				}
				if scenario == "staged transport start failure" {
					controller.StartPeerTransport = func(*channelconfig.Bundle) (func() error, error) {
						// An uncertain handoff deliberately leaves its barrier held.
						store.BeginTransportAdmission()
						return nil, errors.New("injected peer handoff failure")
					}
				}
				if scenario == "staged transport handoff" {
					controller.StartPeerTransport = func(bundle *channelconfig.Bundle) (func() error, error) {
						require.Equal(t, uint64(1), bundle.ConfigtxValidator().Sequence())
						barrier := store.BeginTransportAdmission()
						return func() error {
							barrier.Drain()
							candidate, err := controller.StagePeerTransport()
							if err != nil {
								return err
							}
							return candidate.CoordinateAfterBarrier(barrier, func(*channelconfig.Bundle) (func(*channelconfig.Bundle) error, error) {
								return func(*channelconfig.Bundle) error { transportPublished = true; return nil }, nil
							}, func() (func(), error) { return func() {}, nil })
						}, nil
					}
				}
				err := guarded.CommitLegacy(&ledger.BlockAndPvtData{Block: block}, &ledger.CommitOptions{})
				if scenario == "staged transport start failure" {
					require.ErrorContains(t, err, "injected peer handoff failure")
					require.False(t, controller.Ready())
					info, infoErr := lgr.GetBlockchainInfo()
					require.NoError(t, infoErr)
					require.Equal(t, uint64(1), info.GetHeight(), "failed handoff must not commit the candidate")
					return
				}
				if scenario == "staged transport handoff" {
					require.NoError(t, err)
					require.True(t, transportPublished)
					require.False(t, controller.Ready())
					require.Equal(t, []uint64{0}, published)
					require.NoError(t, controller.Recover(true))
					require.Equal(t, []uint64{0, 1}, published)
					break
				}
				if scenario == "staged publish retry" {
					require.ErrorContains(t, err, "injected cache retirement failure")
					require.False(t, controller.Ready())
					require.Equal(t, []uint64{0}, published)
					require.Equal(t, []uint64{0}, tlsPublished)
					require.NoError(t, controller.Recover(true))
				}
				if scenario == "staged recovery handoff" {
					require.ErrorContains(t, err, "injected cache retirement failure")
					var barrier *activation.TransportAdmissionBarrier
					controller.StartPeerRecoveryTransport = func(bundle *channelconfig.Bundle) (func() error, error) {
						require.Equal(t, uint64(1), bundle.ConfigtxValidator().Sequence())
						require.Equal(t, []uint64{0}, published)
						require.Equal(t, []uint64{0}, tlsPublished)
						barrier = store.BeginTransportAdmission()
						return func() error {
							candidate, err := controller.StagePeerTransport()
							if err == nil {
								require.Equal(t, uint64(1), candidate.Bundle().ConfigtxValidator().Sequence())
							}
							return err
						}, nil
					}
					require.NoError(t, controller.RecoverPeer())
					require.False(t, controller.Ready())
					require.Equal(t, []uint64{0}, published)
					require.Equal(t, []uint64{0}, tlsPublished)
					barrier.Drain()
					barrier.Release()
					controller.StartPeerRecoveryTransport = nil
					require.NoError(t, controller.Recover(true))
					err = nil
				}
				if scenario != "staged missing operator" {
					if scenario == "staged publish retry" {
						err = nil
					}
					require.NoError(t, err)
					require.Equal(t, []uint64{0, 1}, published)
					require.Equal(t, []uint64{0, 1}, tlsPublished)
					require.NotEmpty(t, tlsPeer.CredentialSupport.AppRootCAsByChain())
				} else {
					require.ErrorContains(t, err, "load operator approval")
				}
			case "missing operator", "invalid policy signature", "skipped operator generation", "wrong network", "wrong channel":
				require.ErrorContains(t, controller.Apply(block, auth, commit), "operator authorization")
			case "missing Fabric signature":
				require.ErrorContains(t, controller.Apply(block, auth, commit), "Fabric config authorization")
			case "committed without preparation":
				require.NoError(t, commit())
			}
			lgr.Close()
			manager.Close()
			manager, err = constructLedgerMgrWithTestDefaults(ledgerRoot)
			require.NoError(t, err)
			lgr, err = manager.OpenLedger(testfixture.ChannelID)
			require.NoError(t, err)
			controller.Gate = &activation.Gate{}
			err = controller.Recover(true)
			if scenario == "missing operator" || scenario == "invalid policy signature" || scenario == "skipped operator generation" || scenario == "wrong network" || scenario == "wrong channel" || scenario == "staged missing operator" || scenario == "committed without preparation" {
				require.ErrorContains(t, err, "quarantined")
				require.ErrorContains(t, controller.Recover(true), "quarantined")
				require.Equal(t, []uint64{0}, published)
				return
			}
			require.NoError(t, err)
			bundle, _, release, admitted := controller.Gate.Acquire()
			require.True(t, admitted)
			defer release()
			want := uint64(0)
			if scenario == "authorized" || scenario == "staged authorized" || scenario == "staged transport handoff" || scenario == "staged publish retry" || scenario == "staged recovery handoff" {
				want = 1
			}
			require.Equal(t, want, bundle.ConfigtxValidator().Sequence())
		})
	}
}

type blockingPeerCommitter struct {
	committer.Committer
	started chan struct{}
	finish  chan struct{}
}

func (c *blockingPeerCommitter) CommitLegacy(*ledger.BlockAndPvtData, *ledger.CommitOptions) error {
	close(c.started)
	<-c.finish
	return nil
}

func TestPQ40EProtectedPeerCommitDrainsGeneration(t *testing.T) {
	fixture := testfixture.New(t)
	genesis := testfixture.Genesis(t)
	store, err := activation.OpenStore(t.TempDir(), nil)
	require.NoError(t, err)
	fixture.Provision(t, store, testfixture.Config(t, genesis))
	controller := fixture.Channel(store, activation.Ledger{
		LatestConfig: func() (*cb.Block, error) { return genesis, nil },
		Block: func(number uint64) (*cb.Block, error) {
			if number != 0 {
				return nil, errors.New("missing block")
			}
			return genesis, nil
		},
		Height: func() (uint64, error) { return 1, nil },
		Sync:   func() error { return nil },
	})
	require.NoError(t, controller.Recover(true))
	channel := &Channel{activation: &controller}
	peer := &Peer{channels: map[string]*Channel{testfixture.ChannelID: channel}}
	stage := func(*channelconfig.Bundle) (ProtectedConfigPublication, error) {
		return ProtectedConfigPublication{Publish: func() {}}, nil
	}
	require.ErrorContains(t, peer.AddProtectedConfigStage(stage), "must be closed")
	require.Empty(t, peer.protectedConfigStages)
	deserializer, generation, release, admitted := channel.AcquireEndorsement()
	require.True(t, admitted)
	require.NotNil(t, deserializer)
	require.NoError(t, generation.Err())
	release()
	envelope, err := protoutil.CreateSignedEnvelope(cb.HeaderType_ENDORSER_TRANSACTION, testfixture.ChannelID, nil, &cb.Config{}, 0, 0)
	require.NoError(t, err)
	block := protoutil.NewBlock(1, protoutil.BlockHeaderHash(genesis.GetHeader()))
	block.Data.Data = [][]byte{protoutil.MarshalOrPanic(envelope)}
	block.Header.DataHash = protoutil.ComputeBlockDataHash(block.GetData())
	native := &blockingPeerCommitter{started: make(chan struct{}), finish: make(chan struct{})}
	guarded := &protectedCommitter{Committer: native, controller: &controller}
	done := make(chan error, 1)
	go func() { done <- guarded.CommitLegacy(&ledger.BlockAndPvtData{Block: block}, &ledger.CommitOptions{}) }()
	select {
	case <-native.started:
	case <-time.After(5 * time.Second):
		t.Fatal("native commit did not start")
	}
	drained := make(chan struct{})
	go func() { controller.Suspend(); close(drained) }()
	<-controller.Gate.Errored()
	select {
	case <-drained:
		t.Fatal("generation drained before native commit finished")
	default:
	}
	close(native.finish)
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("native commit did not finish")
	}
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
		t.Fatal("generation did not drain")
	}
	_, _, _, admitted = channel.AcquireEndorsement()
	require.False(t, admitted)
	require.NoError(t, peer.AddProtectedConfigStage(stage))
	require.ErrorContains(t, guarded.CommitLegacy(&ledger.BlockAndPvtData{Block: block}, &ledger.CommitOptions{}), "admission is closed")
}

func TestPQ40EProtectedLifecycleUsesPrivateValidationAndPublishedResources(t *testing.T) {
	fixture := testfixture.New(t)
	genesis := testfixture.Genesis(t)
	base := testfixture.Config(t, genesis)
	update := fixture.Update(t, base)
	block := protoutil.NewBlock(1, protoutil.BlockHeaderHash(genesis.GetHeader()))
	block.Data.Data = [][]byte{protoutil.MarshalOrPanic(fixture.Envelope(t, update))}
	block.Header.DataHash = protoutil.ComputeBlockDataHash(block.GetData())
	block.Metadata.Metadata[cb.BlockMetadataIndex_LAST_CONFIG] = protoutil.MarshalOrPanic(&cb.Metadata{
		Value: protoutil.MarshalOrPanic(&cb.LastConfig{Index: 1}),
	})
	root := t.TempDir()
	manager, err := constructLedgerMgrWithTestDefaults(root)
	require.NoError(t, err)
	t.Cleanup(func() { manager.Close() })
	lgr, err := manager.CreateLedger(testfixture.ChannelID, genesis)
	require.NoError(t, err)
	stateDir := t.TempDir()
	store, err := activation.OpenStore(stateDir, nil)
	require.NoError(t, err)
	fixture.Provision(t, store, base)
	controller := fixture.Channel(store, activation.Ledger{
		LatestConfig: func() (*cb.Block, error) { return ConfigBlockFromLedger(lgr) },
		Block:        func(number uint64) (*cb.Block, error) { return lgr.GetBlockByNumber(number) },
		Height:       func() (uint64, error) { info, err := lgr.GetBlockchainInfo(); return info.GetHeight(), err },
		Sync: func() error {
			return activation.SyncDirectory(filepath.Join(kvledger.BlockStorePath(root), "chains", testfixture.ChannelID))
		},
	})
	require.ErrorContains(t, controller.RecoverPeer(), "publisher is not installed")
	require.False(t, controller.Ready())
	initial, err := channelconfig.NewBundle(testfixture.ChannelID, base, fixture.Crypto)
	require.NoError(t, err)
	peer := &Peer{CryptoProvider: fixture.Crypto}
	var resources []uint64
	failPublication := true
	require.NoError(t, peer.AddProtectedConfigStage(func(bundle *channelconfig.Bundle) (ProtectedConfigPublication, error) {
		return ProtectedConfigPublication{
			Retire: func() error {
				if failPublication && bundle.ConfigtxValidator().Sequence() == 1 {
					failPublication = false
					return errors.New("injected protected resource failure")
				}
				return nil
			},
			Publish: func() { resources = append(resources, bundle.ConfigtxValidator().Sequence()) },
		}, nil
	}))
	var lifecycle *protectedLifecycle
	native := committer.NewLedgerCommitter(lgr, func(*cb.Block) {
		require.Equal(t, uint64(0), lifecycle.serving.Sequence())
		require.Equal(t, []uint64{0, 0}, resources)
	})
	var published []uint64
	firstPublication := true
	publicationEntered := make(chan struct{})
	publicationContinue := make(chan struct{})
	continuePublication := sync.OnceFunc(func() { close(publicationContinue) })
	defer continuePublication()
	lifecycle, err = peer.newProtectedLifecycle(&controller, lgr, initial, native, func(bundle *channelconfig.Bundle) {
		_, _, release, admitted := controller.Gate.Acquire()
		if admitted {
			release()
			t.Error("publication ran while admission was open")
		}
		if firstPublication {
			firstPublication = false
			close(publicationEntered)
			<-publicationContinue
		}
		mspmgmt.XXXSetMSPManager(testfixture.ChannelID, bundle.MSPManager())
		published = append(published, bundle.ConfigtxValidator().Sequence())
	})
	require.NoError(t, err)
	require.Nil(t, lifecycle.serving.Resources())
	require.Empty(t, resources)
	peer.channels = map[string]*Channel{testfixture.ChannelID: lifecycle.serving}
	recovered := make(chan error, 1)
	go func() { recovered <- lifecycle.recover() }()
	select {
	case <-publicationEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("publication did not start")
	}
	registrationStarted := make(chan struct{})
	registered := make(chan error, 1)
	go func() {
		close(registrationStarted)
		registered <- peer.AddProtectedConfigStage(func(*channelconfig.Bundle) (ProtectedConfigPublication, error) {
			return ProtectedConfigPublication{Publish: func() {}}, nil
		})
	}()
	<-registrationStarted
	select {
	case <-registered:
		t.Fatal("resource registration crossed an unfinished publication")
	case <-time.After(50 * time.Millisecond):
	}
	continuePublication()
	select {
	case err := <-recovered:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("recovery did not finish")
	}
	select {
	case err := <-registered:
		require.ErrorContains(t, err, "must be closed")
	case <-time.After(5 * time.Second):
		t.Fatal("resource registration did not finish")
	}
	require.Equal(t, []uint64{0}, published)
	require.ErrorContains(t, controller.InstallPublisher(func(*channelconfig.Bundle) error { return nil }), "before admission opens")
	validator := &validatorv20.TxValidator{
		ChannelID: testfixture.ChannelID, Semaphore: semaphore.New(1), ChannelResources: lifecycle.validation,
		LedgerResources: lgr, CryptoProvider: fixture.Crypto,
	}
	require.NoError(t, validator.Validate(block))
	require.Equal(t, byte(pb.TxValidationCode_VALID), block.GetMetadata().GetMetadata()[cb.BlockMetadataIndex_TRANSACTIONS_FILTER][0])
	require.Equal(t, uint64(1), lifecycle.validation.Sequence())
	require.Equal(t, uint64(0), lifecycle.serving.Sequence())
	invalidUpdate := proto.Clone(update).(*cb.ConfigEnvelope)
	invalidUpdate.LastUpdate = nil
	invalidBlock := proto.Clone(block).(*cb.Block)
	invalidBlock.Data.Data = [][]byte{protoutil.MarshalOrPanic(fixture.Envelope(t, invalidUpdate))}
	invalidBlock.Header.DataHash = protoutil.ComputeBlockDataHash(invalidBlock.GetData())
	err = lifecycle.committer.CommitLegacy(&ledger.BlockAndPvtData{Block: invalidBlock}, &ledger.CommitOptions{})
	require.ErrorContains(t, err, "Fabric config authorization")
	require.False(t, controller.Ready())
	require.Equal(t, uint64(1), lifecycle.validation.Sequence())
	require.NoError(t, lifecycle.recover())
	require.Equal(t, uint64(0), lifecycle.validation.Sequence())
	require.Equal(t, uint64(0), lifecycle.serving.Sequence())
	require.NoError(t, validator.Validate(block))
	require.Equal(t, uint64(1), lifecycle.validation.Sequence())
	auth, err := json.Marshal(fixture.Authorize(t, 1, base, update.GetConfig()))
	require.NoError(t, err)
	id := sha256.Sum256([]byte(testfixture.ChannelID))
	require.NoError(t, os.WriteFile(filepath.Join(stateDir, fmt.Sprintf("approval-%x-2", id)), auth, 0o600))
	err = lifecycle.committer.CommitLegacy(&ledger.BlockAndPvtData{Block: block}, &ledger.CommitOptions{})
	require.ErrorContains(t, err, "injected protected resource failure")
	require.False(t, controller.Ready())
	require.Equal(t, uint64(0), lifecycle.serving.Sequence())
	require.Equal(t, []uint64{0, 0}, resources)
	require.NoError(t, lifecycle.recover())
	require.Equal(t, uint64(1), lifecycle.serving.Sequence())
	require.Equal(t, []uint64{0, 0, 1}, published)
	require.Equal(t, []uint64{0, 0, 1}, resources)
	controller.Suspend()
	lgr.Close()
	manager.Close()
	manager, err = constructLedgerMgrWithTestDefaults(root)
	require.NoError(t, err)
	lgr, err = manager.OpenLedger(testfixture.ChannelID)
	require.NoError(t, err)
	controller = fixture.Channel(store, controller.Ledger)
	restoredConfig, err := RetrievePersistedChannelConfig(lgr)
	require.NoError(t, err)
	restoredBundle, err := channelconfig.NewBundle(testfixture.ChannelID, restoredConfig, fixture.Crypto)
	require.NoError(t, err)
	restoredPeer := &Peer{CryptoProvider: fixture.Crypto}
	var restoredResources []uint64
	require.NoError(t, restoredPeer.AddProtectedConfigStage(func(bundle *channelconfig.Bundle) (ProtectedConfigPublication, error) {
		return ProtectedConfigPublication{Publish: func() {
			restoredResources = append(restoredResources, bundle.ConfigtxValidator().Sequence())
		}}, nil
	}))
	restored, err := restoredPeer.newProtectedLifecycle(&controller, lgr, restoredBundle, committer.NewLedgerCommitter(lgr, nil))
	require.NoError(t, err)
	require.Nil(t, restored.serving.Resources())
	require.NoError(t, restored.recover())
	require.Equal(t, uint64(1), restored.serving.Sequence())
	require.Equal(t, []uint64{1}, restoredResources)
	require.Equal(t, []uint64{0, 0, 1}, resources)
}
