// SPDX-License-Identifier: Apache-2.0

package multichannel

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric/common/capabilities"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/enrollment"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestPQ40B1OrdererRejectsUnmanagedCapabilityGenesis(t *testing.T) {
	fixture := testfixture.New(t)
	r := &Registrar{bccsp: fixture.Crypto}
	envelope, err := protoutil.ExtractEnvelope(testfixture.TransportGenesis(t), 0)
	require.NoError(t, err)
	_, err = r.newLedgerResources(envelope)
	require.ErrorContains(t, err, "requires authenticated managed channel protection")
}

func TestPQ42F01OrdererRejectsUnclassifiedBaselineBeforeLedger(t *testing.T) {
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
	r := &Registrar{bccsp: fixture.Crypto, protected: managedProtectedChannels(registry)}
	envelope, err := protoutil.ExtractEnvelope(genesis, 0)
	require.NoError(t, err)
	_, err = r.newLedgerResources(envelope)
	require.ErrorContains(t, err, "fresh protected genesis requires PactwayPQTransportV1")
}

func TestPQ40B1OrdererRejectsFabricAuthorizedCapabilityChanges(t *testing.T) {
	fixture := testfixture.New(t)
	for _, tc := range []struct {
		name    string
		genesis *cb.Block
		add     bool
		replace bool
		want    string
	}{
		{name: "add after genesis", genesis: testfixture.Genesis(t), add: true, want: "only be selected in genesis"},
		{name: "remove after genesis", genesis: testfixture.TransportGenesis(t), want: "cannot be removed"},
		{name: "replace with unknown capability", genesis: testfixture.TransportGenesis(t), replace: true, want: "not supported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := testfixture.Config(t, tc.genesis)
			next := proto.CloneOf(base)
			value := next.GetChannelGroup().GetValues()[channelconfig.CapabilitiesKey]
			if value == nil {
				value = &cb.ConfigValue{}
				next.GetChannelGroup().Values[channelconfig.CapabilitiesKey] = value
			}
			caps := &cb.Capabilities{}
			if len(value.GetValue()) != 0 {
				require.NoError(t, proto.Unmarshal(value.GetValue(), caps))
			}
			if caps.GetCapabilities() == nil {
				caps.Capabilities = map[string]*cb.Capability{}
			}
			if tc.add {
				caps.Capabilities[capabilities.PactwayPQTransportV1] = &cb.Capability{}
			} else {
				delete(caps.GetCapabilities(), capabilities.PactwayPQTransportV1)
			}
			if tc.replace {
				caps.Capabilities["PactwayPQTransportV0"] = &cb.Capability{}
			}
			value.Value = protoutil.MarshalOrPanic(caps)
			update := fixture.UpdateTo(t, base, next)
			lgr, _ := ordererActivationLedger(t, t.TempDir(), func(string) {})
			require.NoError(t, lgr.Append(tc.genesis))
			_, support := activationWriter(t, fixture, lgr, tc.genesis)
			_, err := support.ProposeConfigUpdate(update.GetLastUpdate())
			require.ErrorContains(t, err, tc.want)
		})
	}
}
