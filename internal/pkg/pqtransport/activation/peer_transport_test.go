// SPDX-License-Identifier: Apache-2.0

package activation

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

func TestPeerTransportStagingRequiresAuthenticatedReconciledState(t *testing.T) {
	const channelID = "peer-stage"
	genesis, err := configtxtest.MakeGenesisBlock(channelID)
	require.NoError(t, err)
	envelope, err := protoutil.ExtractEnvelope(genesis, 0)
	require.NoError(t, err)
	config := &cb.ConfigEnvelope{}
	_, err = protoutil.UnmarshalEnvelopeOfType(envelope, cb.HeaderType_CONFIG, config)
	require.NoError(t, err)
	encodedConfig, err := (proto.MarshalOptions{Deterministic: true}).Marshal(config.GetConfig())
	require.NoError(t, err)
	digest := sha256.Sum256(encodedConfig)
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	document, err := json.Marshal(pqtransport.Document{
		Network: "network", Node: "node", Version: 1, Profile: pqtransport.ProfileV1,
		Channels: map[string]pqtransport.ChannelBinding{channelID: {
			Sequence: config.GetConfig().GetSequence(), Digest: hex.EncodeToString(digest[:]),
		}},
	})
	require.NoError(t, err)
	signature, err := key.Sign(rand.Reader, document, nil)
	require.NoError(t, err)
	store := &Store{dir: t.TempDir(), gates: make(map[string]*Gate)}
	saved := checkpoint{Version: 1, Digest: sha256.Sum256(document), Policy: signedDocument{Payload: document, Signature: signature}}
	encoded, err := json.Marshal(saved)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(store.dir, "checkpoint"), encoded, 0o600))
	crypto, err := sw.NewDefaultSecurityLevelWithKeystore(sw.NewDummyKeyStore())
	require.NoError(t, err)
	public, ok := key.Public().(*mldsa.PublicKey)
	require.True(t, ok)
	channel := &Channel{
		Store: store, Gate: &Gate{}, Network: "network", Node: "node", ID: channelID,
		LegacyGenesis: &LegacyGenesis{
			Class: LegacyGenesisClass, Network: "network", Node: "node", Channel: channelID,
			GenesisHash: hex.EncodeToString(protoutil.BlockHeaderHash(genesis.GetHeader())),
		},
		Signer: public, Crypto: crypto, Ledger: Ledger{
			LatestConfig: func() (*cb.Block, error) { return genesis, nil },
			Block:        func(uint64) (*cb.Block, error) { return genesis, nil },
			Height:       func() (uint64, error) { return 1, nil },
		},
	}
	_, err = channel.StagePeerTransport()
	require.ErrorContains(t, err, "publisher is not installed")
	channel.Publish = func(*channelconfig.Bundle) error {
		t.Fatal("ordinary resources were published during staging")
		return nil
	}
	candidate, err := channel.StagePeerTransport()
	require.NoError(t, err)
	require.Equal(t, channelID, candidate.Bundle().ConfigtxValidator().ChannelID())
	require.False(t, channel.Ready())
	called := false
	require.ErrorContains(t, candidate.Publish(func(*channelconfig.Bundle) error { called = true; return nil }), "requires fenced admission")
	require.False(t, called)
	candidate, err = channel.StagePeerTransport()
	require.NoError(t, err)
	otherGate := &Gate{}
	store.mu.Lock()
	store.gates["other-channel"] = otherGate
	store.registerGate(otherGate)
	store.mu.Unlock()
	require.True(t, otherGate.publish(nil))
	barrier := store.BeginTransportAdmission()
	require.False(t, otherGate.isOpen(), "shared admission must close the other channel")
	retired := false
	err = candidate.CoordinateAfterBarrier(barrier, func(*channelconfig.Bundle) (func(*channelconfig.Bundle) error, error) {
		return func(*channelconfig.Bundle) error { require.True(t, retired); called = true; return nil }, nil
	}, func() (func(), error) { retired = true; return func() {}, nil })
	require.NoError(t, err)
	require.True(t, called)
	require.False(t, channel.Ready())
	require.False(t, otherGate.isOpen(), "transport publication must not reopen another channel")

	candidate, err = channel.StagePeerTransport()
	require.NoError(t, err)
	var replacement pqtransport.Document
	require.NoError(t, json.Unmarshal(document, &replacement))
	replacement.Version++
	replacementDocument, err := json.Marshal(replacement)
	require.NoError(t, err)
	replacementSignature, err := key.Sign(rand.Reader, replacementDocument, nil)
	require.NoError(t, err)
	replacementCheckpoint := checkpoint{
		Version: replacement.Version, Digest: sha256.Sum256(replacementDocument),
		Policy: signedDocument{Payload: replacementDocument, Signature: replacementSignature},
	}
	replacementBytes, err := json.Marshal(replacementCheckpoint)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(store.dir, "checkpoint"), replacementBytes, 0o600))
	fenceRelease, err := store.FenceTransportAdmission()
	require.NoError(t, err)
	called = false
	err = candidate.Publish(func(*channelconfig.Bundle) error { called = true; return nil })
	require.ErrorContains(t, err, "candidate became stale")
	require.False(t, called)
	fenceRelease()
	require.NoError(t, os.WriteFile(filepath.Join(store.dir, "checkpoint"), encoded, 0o600))
	channel.Gate.publish(nil)
	_, err = channel.StagePeerTransport()
	require.ErrorContains(t, err, "requires closed channel admission")
	channel.Gate.close()

	pending, err := json.Marshal(journal{Phase: prepared, Channel: "other-channel", Base: blockIdentity{Header: "base"}, Block: blockIdentity{Header: "next"}})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(store.dir, "journal"), pending, 0o600))
	_, err = channel.StagePeerTransport()
	require.ErrorContains(t, err, "requires reconciled activation recovery")
	require.NoError(t, os.Remove(filepath.Join(store.dir, "journal")))
	forged := saved
	forged.Policy.Signature = append([]byte(nil), saved.Policy.Signature...)
	forged.Policy.Signature[0] ^= 1
	forgedBytes, err := json.Marshal(forged)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(store.dir, "checkpoint"), forgedBytes, 0o600))
	_, err = channel.StagePeerTransport()
	require.Error(t, err)
	require.False(t, channel.Ready())
}
