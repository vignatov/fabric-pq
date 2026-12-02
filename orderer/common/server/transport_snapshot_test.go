// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	msppb "github.com/hyperledger/fabric-protos-go-apiv2/msp"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	raftpb "github.com/hyperledger/fabric-protos-go-apiv2/orderer/etcdraft"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/orderer/common/cluster"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestChannelSecurityProjectionNormalizesRaftOptions(t *testing.T) {
	metadata := &raftpb.ConfigMetadata{
		Consenters: []*raftpb.Consenter{
			{Host: "one.example", Port: 7050, ClientTlsCert: []byte("client-one"), ServerTlsCert: []byte("server-one")},
			{Host: "two.example", Port: 7050, ClientTlsCert: []byte("client-two"), ServerTlsCert: []byte("server-two")},
		},
		Options: &raftpb.Options{TickInterval: "500ms", ElectionTick: 10, HeartbeatTick: 1, MaxInflightBlocks: 5, SnapshotIntervalSize: 100},
	}
	valueFor := func(meta *raftpb.ConfigMetadata) []byte {
		encoded, err := proto.Marshal(meta)
		require.NoError(t, err)
		encoded, err = proto.Marshal(&ab.ConsensusType{Type: "etcdraft", Metadata: encoded})
		require.NoError(t, err)
		return encoded
	}
	value := &cb.ConfigValue{Value: valueFor(metadata)}
	config := &cb.Config{ChannelGroup: &cb.ConfigGroup{Groups: map[string]*cb.ConfigGroup{
		channelconfig.OrdererGroupKey: {Values: map[string]*cb.ConfigValue{channelconfig.ConsensusTypeKey: value}},
	}}}
	base, err := channelSecurityProjection(config)
	require.NoError(t, err)
	metadata.Options.TickInterval = "1s"
	metadata.Options.ElectionTick = 20
	metadata.Options.MaxInflightBlocks = 10
	metadata.Options.SnapshotIntervalSize = 200
	value.Value = valueFor(metadata)
	same, err := channelSecurityProjection(config)
	require.NoError(t, err)
	require.Equal(t, base, same, "Raft timing and buffering changes do not alter transport authorization")
	metadata.Consenters[0].ClientTlsCert = []byte("client-one\n")
	value.Value = valueFor(metadata)
	changed, err := channelSecurityProjection(config)
	require.NoError(t, err)
	require.NotEqual(t, base, changed, "Fabric uses exact client certificate bytes for membership")
	metadata.Consenters[0].ClientTlsCert = []byte("client-one")
	metadata.Consenters[0], metadata.Consenters[1] = metadata.GetConsenters()[1], metadata.GetConsenters()[0]
	value.Value = valueFor(metadata)
	changed, err = channelSecurityProjection(config)
	require.NoError(t, err)
	require.NotEqual(t, base, changed, "consenter order must stay conservative")
	metadata.Consenters[0], metadata.Consenters[1] = metadata.GetConsenters()[1], metadata.GetConsenters()[0]
	metadata.GetOptions().ProtoReflect().SetUnknown([]byte{0x98, 0x06, 0x01})
	value.Value = valueFor(metadata)
	changed, err = channelSecurityProjection(config)
	require.NoError(t, err)
	require.NotEqual(t, base, changed, "unknown option fields must remain in the snapshot")
}

func TestChannelSecurityProjectionCanonicalizesKnownProtobufValues(t *testing.T) {
	marshal := func(m proto.Message) []byte {
		encoded, err := proto.Marshal(m)
		require.NoError(t, err)
		return encoded
	}
	capA := marshal(&cb.Capabilities{Capabilities: map[string]*cb.Capability{"A": {}}})
	capB := marshal(&cb.Capabilities{Capabilities: map[string]*cb.Capability{"B": {}}})
	policyName := marshal(&cb.ImplicitMetaPolicy{SubPolicy: "Readers"})
	policyRule := marshal(&cb.ImplicitMetaPolicy{Rule: cb.ImplicitMetaPolicy_MAJORITY})
	config := &cb.Config{ChannelGroup: &cb.ConfigGroup{
		Values: map[string]*cb.ConfigValue{channelconfig.CapabilitiesKey: {Value: append(bytes.Clone(capA), capB...)}},
		Policies: map[string]*cb.ConfigPolicy{"Readers": {Policy: &cb.Policy{
			Type: int32(cb.Policy_IMPLICIT_META), Value: append(bytes.Clone(policyName), policyRule...),
		}}},
	}}
	first, err := channelSecurityProjection(config)
	require.NoError(t, err)
	config.ChannelGroup.Values[channelconfig.CapabilitiesKey].Value = append(bytes.Clone(capB), capA...)
	config.ChannelGroup.Policies["Readers"].Policy.Value = append(bytes.Clone(policyRule), policyName...)
	second, err := channelSecurityProjection(config)
	require.NoError(t, err)
	require.Equal(t, first, second, "protobuf field or map ordering must not alter effective security")
	config.ChannelGroup.Policies["Readers"].Policy.Value = marshal(&cb.ImplicitMetaPolicy{SubPolicy: "Writers", Rule: cb.ImplicitMetaPolicy_MAJORITY})
	changed, err := channelSecurityProjection(config)
	require.NoError(t, err)
	require.NotEqual(t, first, changed, "policy authorization changes must remain visible")
}

func TestChannelSecurityProjectionNormalizesMSPTLSRoots(t *testing.T) {
	firstCA, err := tlsgen.NewCA()
	require.NoError(t, err)
	secondCA, err := tlsgen.NewCA()
	require.NoError(t, err)
	a, b := firstCA.CertBytes(), secondCA.CertBytes()
	encodeMSP := func(config *msppb.FabricMSPConfig) []byte {
		inner, err := proto.Marshal(config)
		require.NoError(t, err)
		outer, err := proto.Marshal(&msppb.MSPConfig{Config: inner})
		require.NoError(t, err)
		return outer
	}
	config := &cb.Config{ChannelGroup: &cb.ConfigGroup{Groups: map[string]*cb.ConfigGroup{
		"Application": {Groups: map[string]*cb.ConfigGroup{"Org": {Values: map[string]*cb.ConfigValue{
			channelconfig.MSPKey: {Value: encodeMSP(&msppb.FabricMSPConfig{Name: "OrgMSP", TlsRootCerts: [][]byte{a, b}, Admins: [][]byte{[]byte("admin")}})},
		}}}},
	}}}
	base, err := channelSecurityProjection(config)
	require.NoError(t, err)
	value := config.GetChannelGroup().GetGroups()["Application"].GetGroups()["Org"].GetValues()[channelconfig.MSPKey]
	value.Value = encodeMSP(&msppb.FabricMSPConfig{Name: "OrgMSP", TlsRootCerts: [][]byte{b, append([]byte("\n"), a...), b}, Admins: [][]byte{[]byte("admin")}})
	same, err := channelSecurityProjection(config)
	require.NoError(t, err)
	require.Equal(t, base, same, "root order, duplicates and PEM whitespace do not alter the TLS CA set")
	value.Value = encodeMSP(&msppb.FabricMSPConfig{Name: "OrgMSP", TlsRootCerts: [][]byte{a}, TlsIntermediateCerts: [][]byte{b}, Admins: [][]byte{[]byte("admin")}})
	changed, err := channelSecurityProjection(config)
	require.NoError(t, err)
	require.NotEqual(t, base, changed, "root and intermediate roles must remain distinct")
	value.Value = encodeMSP(&msppb.FabricMSPConfig{Name: "OrgMSP", TlsRootCerts: [][]byte{a, b}, Admins: [][]byte{[]byte("different admin")}})
	changed, err = channelSecurityProjection(config)
	require.NoError(t, err)
	require.NotEqual(t, base, changed, "non-TLS MSP authorization data must remain part of the projection")
	value.Value = encodeMSP(&msppb.FabricMSPConfig{Name: "OrgMSP", TlsRootCerts: [][]byte{append(append([]byte{}, a...), b...)}, Admins: [][]byte{[]byte("admin")}})
	ambiguous, err := channelSecurityProjection(config)
	require.NoError(t, err)
	require.NotEqual(t, base, ambiguous, "multi-certificate entries must remain conservative")
	unknown := &cb.Config{ChannelGroup: &cb.ConfigGroup{Groups: map[string]*cb.ConfigGroup{
		"Unknown": {Groups: map[string]*cb.ConfigGroup{"Org": {Values: map[string]*cb.ConfigValue{
			channelconfig.MSPKey: {Value: encodeMSP(&msppb.FabricMSPConfig{Name: "OrgMSP", TlsRootCerts: [][]byte{a, b}})},
		}}}},
	}}}
	unknownBefore, err := channelSecurityProjection(unknown)
	require.NoError(t, err)
	unknown.ChannelGroup.Groups["Unknown"].Groups["Org"].Values[channelconfig.MSPKey].Value = encodeMSP(&msppb.FabricMSPConfig{Name: "OrgMSP", TlsRootCerts: [][]byte{b, a}})
	unknownAfter, err := channelSecurityProjection(unknown)
	require.NoError(t, err)
	require.NotEqual(t, unknownBefore, unknownAfter, "unknown config groups must be retained byte-for-byte")
}

func TestChannelSecurityProjectionNormalizesScopedEndpoints(t *testing.T) {
	addresses := func(values ...string) []byte {
		encoded, err := proto.Marshal(&cb.OrdererAddresses{Addresses: values})
		require.NoError(t, err)
		return encoded
	}
	config := &cb.Config{ChannelGroup: &cb.ConfigGroup{
		Values: map[string]*cb.ConfigValue{channelconfig.OrdererAddressesKey: {Value: addresses("b:1", "a:1")}},
		Groups: map[string]*cb.ConfigGroup{channelconfig.OrdererGroupKey: {Groups: map[string]*cb.ConfigGroup{
			"OrgA": {Values: map[string]*cb.ConfigValue{channelconfig.EndpointsKey: {Value: addresses("a:1", "b:1")}}},
			"OrgB": {Values: map[string]*cb.ConfigValue{channelconfig.EndpointsKey: {Value: addresses("c:1")}}},
		}}},
	}}
	base, err := channelSecurityProjection(config)
	require.NoError(t, err)
	config.ChannelGroup.Values[channelconfig.OrdererAddressesKey].Value = addresses("a:1", "b:1", "a:1")
	orgA := config.GetChannelGroup().GetGroups()[channelconfig.OrdererGroupKey].GetGroups()["OrgA"]
	orgA.Values[channelconfig.EndpointsKey].Value = addresses("b:1", "a:1", "b:1")
	same, err := channelSecurityProjection(config)
	require.NoError(t, err)
	require.Equal(t, base, same)
	orgA.Values[channelconfig.EndpointsKey].Value = addresses("a:1", "c:1")
	changed, err := channelSecurityProjection(config)
	require.NoError(t, err)
	require.NotEqual(t, base, changed, "moving an endpoint across organizations changes authorization scope")
}

func TestLocalTransportProjection(t *testing.T) {
	signer, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	policyFor := func(version uint64, channel string) *pqtransport.Policy {
		doc := pqtransport.Document{
			Network: "network", Node: "node", Version: version, Profile: pqtransport.ProfileV1,
			Channels: map[string]pqtransport.ChannelBinding{channel: {Sequence: version, Digest: strings.Repeat("ab", sha256.Size)}},
		}
		payload, err := json.Marshal(doc)
		require.NoError(t, err)
		signature, err := signer.Sign(rand.Reader, payload, nil)
		require.NoError(t, err)
		policy, err := pqtransport.Authenticate(payload, signature, signer.Public().(*mldsa.PublicKey),
			&pqtransport.Checkpoint{Version: version, Digest: sha256.Sum256(payload)}, "network", "node")
		require.NoError(t, err)
		return policy
	}
	identity := func(serial int64) ([]byte, []byte) {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		require.NoError(t, err)
		cert := &x509.Certificate{
			SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Hour),
			NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true,
			KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
		require.NoError(t, err)
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		require.NoError(t, err)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	}
	policy := policyFor(1, "channel")
	cert, key := identity(1)
	root, _ := identity(2)
	opt := comm.SecureOptions{
		UseTLS: true, TransportPolicy: policy, Certificate: cert, Key: key,
		ServerRootCAs: [][]byte{root, cert}, RequireClientCert: true, ServerNameOverride: "orderer.example",
	}
	first, err := localTransportProjection(policy, opt)
	require.NoError(t, err)
	same := opt
	same.TransportPolicy = policyFor(2, "channel")
	same.ServerRootCAs = [][]byte{cert, root, root}
	second, err := localTransportProjection(same.TransportPolicy, same)
	require.NoError(t, err)
	require.Equal(t, first, second, "checkpoint generation and root ordering must not change effective trust")
	channelConfig := sha256.Sum256([]byte("channel security"))
	configurations := map[string][sha256.Size]byte{"channel": channelConfig}
	app := map[string][][]byte{"channel": {root, cert}}
	orderers := map[string][][]byte{"channel": {cert}}
	combined, err := combinedTransportProjection(first, configurations, app, orderers)
	require.NoError(t, err)
	app["channel"] = [][]byte{cert, root, root}
	combinedSame, err := combinedTransportProjection(second, configurations, app, orderers)
	require.NoError(t, err)
	require.Equal(t, combined, combinedSame)
	orderers["channel"] = [][]byte{root}
	combinedChanged, err := combinedTransportProjection(first, configurations, app, orderers)
	require.NoError(t, err)
	require.NotEqual(t, combined, combinedChanged)
	delete(app, "channel")
	_, err = combinedTransportProjection(first, configurations, app, orderers)
	require.ErrorContains(t, err, "assignments are incomplete")
	changed := same
	changed.ServerNameOverride = "other.example"
	got, err := localTransportProjection(changed.TransportPolicy, changed)
	require.NoError(t, err)
	require.NotEqual(t, first, got)
	changed = same
	changed.Certificate, changed.Key = identity(3)
	got, err = localTransportProjection(changed.TransportPolicy, changed)
	require.NoError(t, err)
	require.NotEqual(t, first, got)
	changed = same
	changed.VerifyCertificate = func([][]byte, [][]*x509.Certificate) error { return nil }
	_, err = localTransportProjection(changed.TransportPolicy, changed)
	require.ErrorContains(t, err, "opaque verification callbacks")
	_, err = localTransportProjection(policyFor(2, "other-channel"), same)
	require.ErrorContains(t, err, "channel bindings conflict")

	listenerOptions := opt
	listenerOptions.ClientRootCAs = [][]byte{cert}
	listener, err := comm.NewGRPCServer("127.0.0.1:0", comm.ServerConfig{SecOpts: listenerOptions})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Listener().Close() })
	state, err := listener.ListenerTransportSnapshot()
	require.NoError(t, err)
	require.Zero(t, state.Revision)
	state.Certificates[0][0] ^= 1
	rootBlock, _ := pem.Decode(root)
	rootCert, err := x509.ParseCertificate(rootBlock.Bytes)
	require.NoError(t, err)
	state.ClientCAs.AddCert(rootCert)
	mgr := &caManager{clientRootCAs: [][]byte{cert}}
	dialer := &cluster.PredicateDialer{Config: comm.ClientConfig{SecOpts: opt}}
	live, revision, err := mgr.liveTransportSnapshot(policy, []*comm.GRPCServer{listener, listener}, dialer)
	require.NoError(t, err)
	require.Zero(t, revision)
	observation, err := mgr.observeTransport(policy, []*comm.GRPCServer{listener}, dialer)
	require.NoError(t, err)
	require.True(t, observation.current())
	release, ok := observation.reserve()
	require.True(t, ok)
	_, err = listener.ListenerTransportSnapshot()
	require.NoError(t, err, "a reservation must not block listener observation")
	_ = dialer.SecureOptionsSnapshot()
	_, ok = observation.reserve()
	require.False(t, ok, "a competing reservation must fail without waiting")
	originalCert, err := tls.X509KeyPair(cert, key)
	require.NoError(t, err)
	started, updates := make(chan struct{}, 4), make(chan error, 4)
	go func() { started <- struct{}{}; updates <- listener.SetServerCertificate(originalCert) }()
	go func() { started <- struct{}{}; updates <- listener.SetClientRootCAs([][]byte{cert}) }()
	go func() { started <- struct{}{}; dialer.UpdateRootCAs(opt.ServerRootCAs); updates <- nil }()
	managerCandidate := &managedTrustCandidate{manager: mgr, revision: mgr.revision, dialer: dialer, clusterRoots: opt.ServerRootCAs}
	go func() { started <- struct{}{}; updates <- managerCandidate.publish() }()
	for range 4 {
		<-started
	}
	select {
	case err := <-updates:
		release()
		t.Fatalf("TLS update passed a held reservation: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	release()
	release()
	for range 4 {
		select {
		case err := <-updates:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Fatal("TLS update did not resume after reservation release")
		}
	}
	require.False(t, observation.current(), "released updates must invalidate the observation")
	_, ok = observation.reserve()
	require.False(t, ok, "a stale observation cannot acquire a reservation")
	observation, err = mgr.observeTransport(policy, []*comm.GRPCServer{listener}, dialer)
	require.NoError(t, err)
	listenerRelease, ok := listener.TryReserveTransport()
	require.True(t, ok)
	_, ok = observation.reserve()
	require.False(t, ok, "a partial reservation must fail without waiting")
	require.True(t, mgr.transportReservation.TryLock(), "failed reservation must release the manager")
	mgr.transportReservation.Unlock()
	listenerRelease()
	state, err = listener.ListenerTransportSnapshot()
	require.NoError(t, err)
	rotatedCert, rotatedKey := identity(4)
	rotated, err := tls.X509KeyPair(rotatedCert, rotatedKey)
	require.NoError(t, err)
	require.NoError(t, listener.SetServerCertificate(rotated))
	require.False(t, observation.current(), "certificate updates must invalidate a prior observation")
	require.Equal(t, state.Revision+1, listener.ListenerTransportRevision())
	rotated.Certificate[0][0] ^= 1
	require.NotEqual(t, rotated.Certificate[0][0], listener.ServerCertificate().Certificate[0][0], "listener must own the published certificate bytes")
	rotatedSnapshot, _, err := mgr.liveTransportSnapshot(policy, []*comm.GRPCServer{listener}, dialer)
	require.NoError(t, err)
	require.NotEqual(t, live, rotatedSnapshot, "snapshot must observe the live listener identity")
	observation, err = mgr.observeTransport(policy, []*comm.GRPCServer{listener}, dialer)
	require.NoError(t, err)
	previousDialerRevision := dialer.TransportRevision()
	dialer.UpdateRootCAs([][]byte{root})
	require.False(t, observation.current(), "dialer root updates must invalidate a prior observation")
	require.Equal(t, previousDialerRevision+1, dialer.TransportRevision())
	dialerSnapshot, _, err := mgr.liveTransportSnapshot(policy, []*comm.GRPCServer{listener}, dialer)
	require.NoError(t, err)
	require.NotEqual(t, rotatedSnapshot, dialerSnapshot, "snapshot must observe the current dialer roots")
	fixture := testfixture.New(t)
	bundle, err := channelconfig.NewBundle(testfixture.ChannelID, testfixture.Config(t, testfixture.Genesis(t)), fixture.Crypto)
	require.NoError(t, err)
	candidate, err := mgr.prepareManagedTrust(bundle, dialer, [][]byte{root}, []*comm.GRPCServer{listener})
	require.NoError(t, err)
	require.NoError(t, candidate.publish())
	unchangedRelease, unchanged, err := mgr.reserveUnchangedManagedTrust(bundle, policy, dialer, [][]byte{root}, []*comm.GRPCServer{listener})
	require.NoError(t, err)
	require.True(t, unchanged, "identical channel and live transport inputs should be reservable")
	unchangedRelease()
	duplicateConfig := proto.Clone(bundle.ConfigtxValidator().ConfigProto()).(*cb.Config)
	duplicated := false
	var targetMSP string
	var duplicateMSP func(*cb.ConfigGroup)
	duplicateMSP = func(group *cb.ConfigGroup) {
		if value := group.GetValues()[channelconfig.MSPKey]; value != nil {
			outer := &msppb.MSPConfig{}
			require.NoError(t, proto.Unmarshal(value.GetValue(), outer))
			if outer.GetType() == 0 {
				inner := &msppb.FabricMSPConfig{}
				require.NoError(t, proto.Unmarshal(outer.GetConfig(), inner))
				if len(inner.GetTlsRootCerts()) != 0 {
					if targetMSP == "" {
						targetMSP = inner.GetName()
					}
					if inner.GetName() == targetMSP {
						inner.TlsRootCerts = append(inner.TlsRootCerts, bytes.Clone(inner.GetTlsRootCerts()[0]))
						outer.Config, err = proto.Marshal(inner)
						require.NoError(t, err)
						value.Value, err = proto.Marshal(outer)
						require.NoError(t, err)
						duplicated = true
					}
				}
			}
		}
		for _, child := range group.GetGroups() {
			duplicateMSP(child)
		}
	}
	duplicateMSP(duplicateConfig.GetChannelGroup())
	require.True(t, duplicated, "fixture must contain a TLS MSP root")
	duplicateBundle, err := channelconfig.NewBundle(testfixture.ChannelID, duplicateConfig, fixture.Crypto)
	require.NoError(t, err)
	unchangedRelease, unchanged, err = mgr.reserveUnchangedManagedTrust(duplicateBundle, policy, dialer, [][]byte{root}, []*comm.GRPCServer{listener})
	require.NoError(t, err)
	require.True(t, unchanged, "duplicate TLS roots must not require connection retirement")
	unchangedRelease()
	_, unchanged, err = mgr.reserveUnchangedManagedTrust(bundle, policy, dialer, [][]byte{cert}, []*comm.GRPCServer{listener})
	require.NoError(t, err)
	// Local roots affect the candidate cluster roots even if channel roots and
	// configuration are unchanged; a comparison must not skip that update.
	require.False(t, unchanged)
	beforeRootUpdate := listener.ListenerTransportRevision()
	require.NoError(t, listener.SetClientRootCAs([][]byte{root}))
	require.Equal(t, beforeRootUpdate+1, listener.ListenerTransportRevision())
	_, _, err = mgr.liveTransportSnapshot(policy, []*comm.GRPCServer{listener}, dialer)
	require.ErrorContains(t, err, "conflicts with managed transport trust")
}

func TestChannelSecurityProjection(t *testing.T) {
	base := &cb.Config{Sequence: 3, ChannelGroup: &cb.ConfigGroup{
		Version: 4, Groups: map[string]*cb.ConfigGroup{
			channelconfig.OrdererGroupKey: {Version: 5, Values: map[string]*cb.ConfigValue{
				channelconfig.BatchSizeKey:     {Version: 2, Value: []byte("old batch")},
				channelconfig.BatchTimeoutKey:  {Version: 2, Value: []byte("old timeout")},
				channelconfig.ConsensusTypeKey: {Version: 1, Value: []byte("identity and endpoints")},
			}},
		}, Policies: map[string]*cb.ConfigPolicy{"Readers": {Version: 1, Policy: &cb.Policy{Type: 1, Value: []byte("authorization")}}},
	}}
	first, err := channelSecurityProjection(base)
	require.NoError(t, err)
	same := proto.Clone(base).(*cb.Config)
	same.Sequence++
	same.ChannelGroup.Version++
	orderer := same.GetChannelGroup().GetGroups()[channelconfig.OrdererGroupKey]
	orderer.Version++
	orderer.Values[channelconfig.ConsensusTypeKey].Version++
	orderer.Values[channelconfig.BatchSizeKey].Value = []byte("new batch")
	orderer.Values[channelconfig.BatchTimeoutKey].Value = []byte("new timeout")
	same.ChannelGroup.Policies["Readers"].Version++
	second, err := channelSecurityProjection(same)
	require.NoError(t, err)
	require.Equal(t, first, second, "configuration versions and batching controls must not cause transport retirement")
	orderer.Values[channelconfig.ConsensusTypeKey].Value = []byte("changed identity or endpoints")
	changed, err := channelSecurityProjection(same)
	require.NoError(t, err)
	require.NotEqual(t, first, changed)
	orderer.Values[channelconfig.ConsensusTypeKey].Value = []byte("identity and endpoints")
	same.ChannelGroup.Policies["Readers"].Policy.Value = []byte("changed authorization")
	changed, err = channelSecurityProjection(same)
	require.NoError(t, err)
	require.NotEqual(t, first, changed)
	require.Equal(t, uint64(3), base.GetSequence(), "snapshot construction must not modify the config")
	_, err = channelSecurityProjection(nil)
	require.Error(t, err)
}
