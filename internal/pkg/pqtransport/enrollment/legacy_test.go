//go:build linux

/*
SPDX-License-Identifier: Apache-2.0
*/

package enrollment_test

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/enrollment"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/provisioning"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
)

type legacyEnrollmentFixture struct {
	t          *testing.T
	authority  *mldsa.PrivateKey
	fixture    testfixture.Fixture
	genesis    *cb.Block
	state      string
	ledger     string
	signerPath string
	signerHash string
	checkpoint pqtransport.Checkpoint
	manifest   enrollment.Manifest
}

func newLegacyEnrollmentFixture(t *testing.T, genesis *cb.Block) *legacyEnrollmentFixture {
	t.Helper()
	authority, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	fixture := testfixture.New(t)
	state := t.TempDir()
	store, err := activation.OpenStore(state, nil)
	require.NoError(t, err)
	fixture.Provision(t, store, testfixture.Config(t, genesis))
	rawCheckpoint, err := os.ReadFile(filepath.Join(state, "checkpoint"))
	require.NoError(t, err)
	var durable struct {
		Version uint64
		Digest  [sha256.Size]byte
	}
	require.NoError(t, json.Unmarshal(rawCheckpoint, &durable))
	signer := fixture.Channel(store, activation.Ledger{}).Signer.Bytes()
	signerPath := filepath.Join(t.TempDir(), "policy.pub")
	require.NoError(t, os.WriteFile(signerPath, signer, 0o600))
	signerDigest := sha256.Sum256(signer)
	channelHash := sha256.Sum256([]byte(testfixture.ChannelID))
	encodedGenesisHash, err := json.Marshal(hex.EncodeToString(protoutil.BlockHeaderHash(genesis.GetHeader())))
	require.NoError(t, err)
	genesisName := filepath.Join(state, "genesis-"+hex.EncodeToString(channelHash[:]))
	require.NoError(t, os.WriteFile(genesisName, encodedGenesisHash, 0o600))
	require.NoError(t, os.WriteFile(genesisName+".block", protoutil.MarshalOrPanic(genesis), 0o600))
	ledger := t.TempDir()
	manifest := enrollment.Manifest{
		Network: testfixture.Network, Node: testfixture.Node, Mode: enrollment.Protected, Generation: 1,
		Executable: filepath.Join(t.TempDir(), "peer"), Arguments: []string{"node", "start"},
		Profile: pqtransport.ProfileV1, PolicySigner: signerPath,
		PolicySignerDigest: hex.EncodeToString(signerDigest[:]), StateDir: state, LedgerDir: ledger,
	}
	return &legacyEnrollmentFixture{
		t: t, authority: authority, fixture: fixture, genesis: genesis,
		state: state, ledger: ledger, signerPath: signerPath,
		signerHash: hex.EncodeToString(signerDigest[:]),
		checkpoint: pqtransport.Checkpoint{Version: durable.Version, Digest: durable.Digest},
		manifest:   manifest,
	}
}

func (f *legacyEnrollmentFixture) roster() enrollment.LegacyGenesisRoster {
	return enrollment.LegacyGenesisRoster{
		FormatVersion: enrollment.LegacyGenesisFormatV1,
		CutoverID:     "pq42-f01-controlled-cutover",
		RosterVersion: 1,
		Network:       testfixture.Network,
		Node:          testfixture.Node,
		Channels: []enrollment.LegacyGenesisEntry{{
			Class: enrollment.LegacyGenesisClass, Channel: testfixture.ChannelID,
			GenesisHash:       hex.EncodeToString(protoutil.BlockHeaderHash(f.genesis.GetHeader())),
			CheckpointVersion: f.checkpoint.Version,
			CheckpointDigest:  hex.EncodeToString(f.checkpoint.Digest[:]),
		}},
	}
}

func (f *legacyEnrollmentFixture) open(roster *enrollment.LegacyGenesisRoster) *enrollment.Registry {
	f.t.Helper()
	verified := f.verifiedManifest(roster)
	registry, err := enrollment.OpenProtectedRegistry(verified)
	require.NoError(f.t, err)
	return registry
}

func (f *legacyEnrollmentFixture) verifiedManifest(roster *enrollment.LegacyGenesisRoster) *enrollment.Manifest {
	f.t.Helper()
	manifest := f.manifest
	if roster != nil {
		rawRoster := sign(f.t, f.authority, enrollment.LegacyGenesisRosterDomain, *roster)
		rosterPath := filepath.Join(f.t.TempDir(), "legacy-roster")
		require.NoError(f.t, os.WriteFile(rosterPath, rawRoster, 0o600))
		rosterDigest := sha256.Sum256(rawRoster)
		manifest.LegacyAllowlist = rosterPath
		manifest.LegacyAllowlistDigest = hex.EncodeToString(rosterDigest[:])
	}
	manifestBytes, historyBytes := documents(f.t, f.authority, manifest, true)
	verified, err := enrollment.Verify(manifestBytes, historyBytes, f.authority.Public().(*mldsa.PublicKey))
	require.NoError(f.t, err)
	return verified
}

func (f *legacyEnrollmentFixture) authorizeGenesis(registry *enrollment.Registry) error {
	return registry.Controller(testfixture.ChannelID, f.fixture.Crypto).AuthorizeGenesis(f.genesis)
}

func TestPQ42F01FreshProtectedGenesisRequiresCapability(t *testing.T) {
	baseline := newLegacyEnrollmentFixture(t, testfixture.Genesis(t))
	require.ErrorContains(t, baseline.authorizeGenesis(baseline.open(nil)), "fresh protected genesis requires PactwayPQTransportV1")

	protected := newLegacyEnrollmentFixture(t, testfixture.TransportGenesis(t))
	require.NoError(t, protected.authorizeGenesis(protected.open(nil)))
}

func TestPQ42F01AuthenticatedLegacyGenesisSurvivesRestart(t *testing.T) {
	legacy := newLegacyEnrollmentFixture(t, testfixture.Genesis(t))
	roster := legacy.roster()
	manifest := legacy.verifiedManifest(&roster)
	first, err := enrollment.OpenProtectedRegistry(manifest)
	require.NoError(t, err)
	require.NoError(t, legacy.authorizeGenesis(first))
	second, err := enrollment.OpenProtectedRegistry(manifest)
	require.NoError(t, err)
	require.NoError(t, legacy.authorizeGenesis(second))
}

func TestPQ42F01LegacyExceptionRejectsWrongIdentityOrCheckpoint(t *testing.T) {
	legacy := newLegacyEnrollmentFixture(t, testfixture.Genesis(t))
	valid := legacy.roster()

	wrongNetwork := valid
	wrongNetwork.Network = "other-network"
	manifest := legacy.manifest
	rosterPath := filepath.Join(t.TempDir(), "legacy-roster")
	require.NoError(t, os.WriteFile(rosterPath, sign(t, legacy.authority, enrollment.LegacyGenesisRosterDomain, wrongNetwork), 0o600))
	rosterBytes, err := os.ReadFile(rosterPath)
	require.NoError(t, err)
	rosterDigest := sha256.Sum256(rosterBytes)
	manifest.LegacyAllowlist = rosterPath
	manifest.LegacyAllowlistDigest = hex.EncodeToString(rosterDigest[:])
	manifestBytes, historyBytes := documents(t, legacy.authority, manifest, true)
	verified, err := enrollment.Verify(manifestBytes, historyBytes, legacy.authority.Public().(*mldsa.PublicKey))
	require.NoError(t, err)
	_, err = enrollment.OpenProtectedRegistry(verified)
	require.ErrorContains(t, err, "conflicts with enrollment identity")

	wrongNode := valid
	wrongNode.Node = "other-node"
	require.ErrorContains(t, legacy.openWithoutChecking(&wrongNode).err, "conflicts with enrollment identity")

	wrongChannel := valid
	wrongChannel.Channels = append([]enrollment.LegacyGenesisEntry(nil), valid.Channels...)
	wrongChannel.Channels[0].Channel = "other-channel"
	registry := legacy.openWithoutChecking(&wrongChannel)
	require.ErrorContains(t, registry.err, "not bound to protected policy")

	wrongGenesis := valid
	wrongGenesis.Channels = append([]enrollment.LegacyGenesisEntry(nil), valid.Channels...)
	wrongGenesis.Channels[0].GenesisHash = hex.EncodeToString(make([]byte, sha256.Size))
	require.ErrorContains(t, legacy.authorizeGenesis(legacy.open(&wrongGenesis)), "conflicts with authentic genesis")

	staleCheckpoint := valid
	staleCheckpoint.Channels = append([]enrollment.LegacyGenesisEntry(nil), valid.Channels...)
	staleCheckpoint.Channels[0].CheckpointVersion++
	require.ErrorContains(t, legacy.authorizeGenesis(legacy.open(&staleCheckpoint)), "authenticated migration checkpoint")
}

func TestPQ42F01LegacyExceptionRequiresProvisioningAuthorityAndManifestDigest(t *testing.T) {
	legacy := newLegacyEnrollmentFixture(t, testfixture.Genesis(t))
	roster := legacy.roster()
	otherAuthority, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	rosterPath := filepath.Join(t.TempDir(), "legacy-roster")
	wrongSignature := sign(t, otherAuthority, enrollment.LegacyGenesisRosterDomain, roster)
	require.NoError(t, os.WriteFile(rosterPath, wrongSignature, 0o600))
	rosterDigest := sha256.Sum256(wrongSignature)
	manifest := legacy.manifest
	manifest.LegacyAllowlist = rosterPath
	manifest.LegacyAllowlistDigest = hex.EncodeToString(rosterDigest[:])
	manifestBytes, historyBytes := documents(t, legacy.authority, manifest, true)
	verified, err := enrollment.Verify(manifestBytes, historyBytes, legacy.authority.Public().(*mldsa.PublicKey))
	require.NoError(t, err)
	_, err = enrollment.OpenProtectedRegistry(verified)
	require.ErrorContains(t, err, "invalid signature")

	rawRoster := sign(t, legacy.authority, enrollment.LegacyGenesisRosterDomain, roster)
	require.NoError(t, os.WriteFile(rosterPath, rawRoster, 0o600))
	manifest.LegacyAllowlistDigest = hex.EncodeToString(make([]byte, sha256.Size))
	manifestBytes, historyBytes = documents(t, legacy.authority, manifest, true)
	verified, err = enrollment.Verify(manifestBytes, historyBytes, legacy.authority.Public().(*mldsa.PublicKey))
	require.NoError(t, err)
	_, err = enrollment.OpenProtectedRegistry(verified)
	require.ErrorContains(t, err, "conflicts with signed manifest digest")

	insideState := filepath.Join(legacy.state, "legacy-roster")
	require.NoError(t, os.WriteFile(insideState, rawRoster, 0o600))
	insideDigest := sha256.Sum256(rawRoster)
	manifest.LegacyAllowlist = insideState
	manifest.LegacyAllowlistDigest = hex.EncodeToString(insideDigest[:])
	manifestBytes, historyBytes = documents(t, legacy.authority, manifest, true)
	verified, err = enrollment.Verify(manifestBytes, historyBytes, legacy.authority.Public().(*mldsa.PublicKey))
	require.NoError(t, err)
	_, err = enrollment.OpenProtectedRegistry(verified)
	require.ErrorContains(t, err, "outside protected runtime state")
}

func TestPQ42F01LegacyExceptionRequiresIndependentPolicySigner(t *testing.T) {
	legacy := newLegacyEnrollmentFixture(t, testfixture.Genesis(t))
	seed := sha256.Sum256([]byte("PQ4.0C activation fixture operator"))
	authority, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:])
	require.NoError(t, err)
	legacy.authority = authority
	require.Empty(t, legacy.manifest.SnapshotAuthority)

	roster := legacy.roster()
	manifest := legacy.verifiedManifest(&roster)
	_, err = enrollment.OpenProtectedRegistry(manifest)
	require.ErrorContains(t, err, "legacy roster provisioning authority must be independent of the policy signer")
}

func TestPQ42F01LegacyCutoverCannotBeReclassified(t *testing.T) {
	legacy := newLegacyEnrollmentFixture(t, testfixture.Genesis(t))
	original := legacy.roster()
	require.NoError(t, legacy.authorizeGenesis(legacy.open(&original)))

	changed := original
	changed.CutoverID = "later-unapproved-cutover"
	require.ErrorContains(t, legacy.openWithoutChecking(&changed).err, "conflicts with durable cutover")

	fresh := newLegacyEnrollmentFixture(t, testfixture.TransportGenesis(t))
	require.NoError(t, fresh.authorizeGenesis(fresh.open(nil)))
	added := fresh.roster()
	require.ErrorContains(t, fresh.openWithoutChecking(&added).err, "conflicts with durable cutover")
}

func TestPQ42F01JoinAndSnapshotBootstrapRejectUnclassifiedGenesis(t *testing.T) {
	legacy := newLegacyEnrollmentFixture(t, testfixture.Genesis(t))
	registry := legacy.open(nil)
	controller := registry.Controller(testfixture.ChannelID, legacy.fixture.Crypto)
	update := legacy.fixture.Update(t, testfixture.Config(t, legacy.genesis))
	target := legacy.fixture.SignedBlock(t, legacy.genesis, legacy.fixture.Envelope(t, update), 1)
	require.ErrorContains(t, controller.AuthorizeBootstrapConfig(target), "fresh protected genesis requires PactwayPQTransportV1")
	_, err := provisioning.VerifyJoinHistory(
		registry, testfixture.ChannelID, []*cb.Block{legacy.genesis, target}, 1, legacy.fixture.Crypto,
	)
	require.ErrorContains(t, err, "fresh protected genesis requires PactwayPQTransportV1")
}

type registryResult struct {
	registry *enrollment.Registry
	err      error
}

func (f *legacyEnrollmentFixture) openWithoutChecking(roster *enrollment.LegacyGenesisRoster) registryResult {
	f.t.Helper()
	manifest := f.manifest
	rawRoster := sign(f.t, f.authority, enrollment.LegacyGenesisRosterDomain, *roster)
	rosterPath := filepath.Join(f.t.TempDir(), "legacy-roster")
	require.NoError(f.t, os.WriteFile(rosterPath, rawRoster, 0o600))
	rosterDigest := sha256.Sum256(rawRoster)
	manifest.LegacyAllowlist = rosterPath
	manifest.LegacyAllowlistDigest = hex.EncodeToString(rosterDigest[:])
	manifestBytes, historyBytes := documents(f.t, f.authority, manifest, true)
	verified, err := enrollment.Verify(manifestBytes, historyBytes, f.authority.Public().(*mldsa.PublicKey))
	if err != nil {
		return registryResult{err: err}
	}
	registry, err := enrollment.OpenProtectedRegistry(verified)
	return registryResult{registry: registry, err: err}
}
