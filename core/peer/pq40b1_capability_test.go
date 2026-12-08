// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/enrollment"
	"github.com/stretchr/testify/require"
)

func TestPQ40B1PeerRejectsUnmanagedCapabilityGenesis(t *testing.T) {
	fixture := testfixture.New(t)
	p := &Peer{CryptoProvider: fixture.Crypto}
	err := p.CreateChannel(testfixture.ChannelID, testfixture.TransportGenesis(t), nil, nil, nil)
	require.ErrorContains(t, err, "requires authenticated managed channel protection")
}

func TestPQ42F01PeerRejectsUnclassifiedBaselineBeforeLedger(t *testing.T) {
	fixture := testfixture.New(t)
	genesis := testfixture.Genesis(t)
	state := t.TempDir()
	store, err := activation.OpenStore(state, nil)
	require.NoError(t, err)
	fixture.Provision(t, store, testfixture.Config(t, genesis))
	key := fixture.Channel(store, activation.Ledger{}).Signer.Bytes()
	keyPath := filepath.Join(state, "policy-key")
	require.NoError(t, os.WriteFile(keyPath, key, 0o600))
	keyDigest := sha256.Sum256(key)
	registry, err := enrollment.OpenProtectedRegistry(&enrollment.Manifest{
		Mode: enrollment.Protected, Network: testfixture.Network, Node: testfixture.Node,
		Profile: pqtransport.ProfileV1, PolicySigner: keyPath,
		PolicySignerDigest: hex.EncodeToString(keyDigest[:]),
		StateDir:           state, LedgerDir: t.TempDir(),
	})
	require.NoError(t, err)
	p := &Peer{CryptoProvider: fixture.Crypto, ProtectedRegistry: registry}
	err = p.CreateChannel(testfixture.ChannelID, genesis, nil, nil, nil)
	require.ErrorContains(t, err, "fresh protected genesis requires PactwayPQTransportV1")
}
