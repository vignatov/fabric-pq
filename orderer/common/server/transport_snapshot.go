// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"sync"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	msppb "github.com/hyperledger/fabric-protos-go-apiv2/msp"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	raftpb "github.com/hyperledger/fabric-protos-go-apiv2/orderer/etcdraft"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/hyperledger/fabric/orderer/common/cluster"
	"google.golang.org/protobuf/proto"
)

// ordererTransportObservation records the independent revisions that must
// remain stable after a comparison. It is not itself a reservation: callers
// cannot use current() as authority to skip fencing without also preventing a
// subsequent update before the config commit.
type ordererTransportObservation struct {
	digest            [sha256.Size]byte
	manager           *caManager
	managerRevision   uint64
	dialer            *cluster.PredicateDialer
	dialerRevision    uint64
	listenerRevisions map[*comm.GRPCServer]uint64
}

// reserveUnchangedManagedTrust stages a candidate privately, compares its
// channel security and roots against the current managed state, then pins a
// coherent live observation through the caller's commit. The caller must
// validate and commit the candidate using the normal Fabric/activation path.
// Any contention or changed input requires the normal retirement path.
func (mgr *caManager) reserveUnchangedManagedTrust(bundle *channelconfig.Bundle, policy *pqtransport.Policy,
	dialer *cluster.PredicateDialer, localRoots [][]byte, listeners []*comm.GRPCServer,
) (func(), bool, error) {
	if mgr == nil || dialer == nil || len(listeners) == 0 || bundle == nil || bundle.ConfigtxValidator() == nil {
		return nil, false, errors.New("unchanged transport comparison requires a channel bundle")
	}
	candidate, err := mgr.prepareManagedTrust(bundle, dialer, localRoots, listeners)
	if err != nil {
		return nil, false, err
	}
	if candidate.rootsChanged || candidate.channelChanged {
		return nil, false, nil
	}
	observation, err := mgr.observeTransport(policy, listeners, dialer)
	if err != nil {
		return nil, false, err
	}
	if observation.managerRevision != candidate.revision {
		return nil, false, nil
	}
	release, ok := observation.reserve()
	if !ok {
		return nil, false, nil
	}
	actualRoots, err := certificateSet(dialer.SecureOptionsSnapshot().ServerRootCAs)
	if err != nil {
		release()
		return nil, false, err
	}
	candidateRoots, err := certificateSet(candidate.clusterRoots)
	if err != nil {
		release()
		return nil, false, err
	}
	if !slices.Equal(actualRoots, candidateRoots) {
		release()
		return nil, false, nil
	}
	return release, true, nil
}

func (o *ordererTransportObservation) current() bool {
	if o == nil || o.manager == nil || o.dialer == nil {
		return false
	}
	o.manager.Lock()
	defer o.manager.Unlock()
	if o.manager.revision != o.managerRevision || o.dialer.TransportRevision() != o.dialerRevision {
		return false
	}
	for listener, revision := range o.listenerRevisions {
		if listener.ListenerTransportRevision() != revision {
			return false
		}
	}
	return true
}

// reserve pins the observed manager, listeners and dialer without waiting.
// On failure it releases every partial reservation. While held, only updates
// to trust or TLS identity wait; connection acquisition and handshakes do not.
// The caller must compare the complete candidate security snapshot before
// treating this as an unchanged transition and retain it through commit.
func (o *ordererTransportObservation) reserve() (func(), bool) {
	if o == nil || o.manager == nil || o.dialer == nil || !o.manager.transportReservation.TryLock() {
		return nil, false
	}
	releases := []func(){o.manager.transportReservation.Unlock}
	release := sync.OnceFunc(func() {
		for _, release := range slices.Backward(releases) {
			release()
		}
	})
	for listener := range o.listenerRevisions {
		unlock, ok := listener.TryReserveTransport()
		if !ok {
			release()
			return nil, false
		}
		releases = append(releases, unlock)
	}
	unlockDialer, ok := o.dialer.TryReserveTransport()
	if !ok {
		release()
		return nil, false
	}
	releases = append(releases, unlockDialer)
	if !o.manager.TryLock() {
		release()
		return nil, false
	}
	valid := o.manager.revision == o.managerRevision && o.dialer.TransportRevision() == o.dialerRevision
	for listener, revision := range o.listenerRevisions {
		valid = valid && listener.ListenerTransportRevision() == revision
	}
	o.manager.Unlock()
	if !valid {
		release()
		return nil, false
	}
	return release, true
}

func (mgr *caManager) observeTransport(policy *pqtransport.Policy, listeners []*comm.GRPCServer,
	dialer *cluster.PredicateDialer,
) (*ordererTransportObservation, error) {
	first, managerRevision, err := mgr.liveTransportSnapshot(policy, listeners, dialer)
	if err != nil {
		return nil, err
	}
	observation := &ordererTransportObservation{
		digest: first, manager: mgr, managerRevision: managerRevision,
		dialer: dialer, dialerRevision: dialer.TransportRevision(), listenerRevisions: make(map[*comm.GRPCServer]uint64, len(listeners)),
	}
	for _, listener := range listeners {
		observation.listenerRevisions[listener] = listener.ListenerTransportRevision()
	}
	second, secondRevision, err := mgr.liveTransportSnapshot(policy, listeners, dialer)
	if err != nil {
		return nil, err
	}
	if first != second || managerRevision != secondRevision || !observation.current() {
		return nil, errors.New("transport changed during snapshot comparison")
	}
	return observation, nil
}

// liveTransportSnapshot observes actual listener identities and current
// dialer settings while the trust manager's publication lock is held. The
// returned revision detects intervening manager publications. Individual
// listener updates serialize with their own observations, but an update can
// still occur after this function returns: this is not a reuse reservation.
func (mgr *caManager) liveTransportSnapshot(policy *pqtransport.Policy, listeners []*comm.GRPCServer,
	dialer *cluster.PredicateDialer,
) ([sha256.Size]byte, uint64, error) {
	if mgr == nil || dialer == nil || len(listeners) == 0 {
		return [sha256.Size]byte{}, 0, errors.New("live transport snapshot requires a trust manager, listeners and dialer")
	}
	mgr.Lock()
	defer mgr.Unlock()
	options, dialerRevision := dialer.SecureOptionsSnapshotWithRevision()
	local, err := localTransportProjection(policy, options)
	if err != nil {
		return [sha256.Size]byte{}, 0, err
	}
	trusted := copyTrustRoots(mgr.clientRootCAs)
	for _, roots := range mgr.appRootCAsByChain {
		trusted = append(trusted, roots...)
	}
	for _, roots := range mgr.ordererRootCAsByChain {
		trusted = append(trusted, roots...)
	}
	pool := x509.NewCertPool()
	for _, root := range trusted {
		if !pool.AppendCertsFromPEM(root) {
			return [sha256.Size]byte{}, 0, errors.New("invalid live listener trust root")
		}
	}
	type listenerSnapshot struct {
		Address  string
		Identity [][sha256.Size]byte
		Auth     tls.ClientAuthType
	}
	observed := struct {
		Dialer    [sha256.Size]byte
		Listeners []listenerSnapshot
	}{Dialer: local}
	seen := make(map[*comm.GRPCServer]struct{}, len(listeners))
	listenerRevisions := make(map[*comm.GRPCServer]uint64, len(listeners))
	for _, listener := range listeners {
		if listener == nil {
			return [sha256.Size]byte{}, 0, errors.New("live transport listener is missing")
		}
		if _, ok := seen[listener]; ok {
			continue
		}
		seen[listener] = struct{}{}
		state, err := listener.ListenerTransportSnapshot()
		if err != nil {
			return [sha256.Size]byte{}, 0, err
		}
		listenerRevisions[listener] = state.Revision
		if len(state.Certificates) == 0 || state.MinVersion != tls.VersionTLS13 || state.MaxVersion != tls.VersionTLS13 ||
			!slices.Equal(state.Curves, []tls.CurveID{tls.X25519MLKEM768}) ||
			state.ClientAuth != tls.RequireAndVerifyClientCert || !state.SessionTicketsDisabled ||
			state.TimeOverride || state.CustomPeerVerification || state.AlternateConfig ||
			state.ClientCAs == nil || !state.ClientCAs.Equal(pool) {
			return [sha256.Size]byte{}, 0, errors.New("live listener conflicts with managed transport trust or TLS profile")
		}
		entry := listenerSnapshot{Address: listener.Address(), Auth: state.ClientAuth}
		for _, certificate := range state.Certificates {
			entry.Identity = append(entry.Identity, sha256.Sum256(certificate))
		}
		observed.Listeners = append(observed.Listeners, entry)
	}
	encoded, err := json.Marshal(observed)
	if err != nil {
		return [sha256.Size]byte{}, 0, err
	}
	combined, err := combinedTransportProjection(sha256.Sum256(encoded), mgr.channelSecurity, mgr.appRootCAsByChain, mgr.ordererRootCAsByChain)
	if err == nil {
		if dialer.TransportRevision() != dialerRevision {
			return [sha256.Size]byte{}, 0, errors.New("dialer changed while taking transport snapshot")
		}
		for listener, revision := range listenerRevisions {
			if listener.ListenerTransportRevision() != revision {
				return [sha256.Size]byte{}, 0, errors.New("listener changed while taking transport snapshot")
			}
		}
	}
	return combined, mgr.revision, err
}

// localTransportProjection is the local, process-scoped input to a transport
// snapshot. Callers must pass each listener and outbound TLS configuration in
// stable role order. It refuses opaque verification callbacks because their
// semantics cannot be compared. It is not an authorization to publish trust.
func localTransportProjection(policy *pqtransport.Policy, options ...comm.SecureOptions) ([sha256.Size]byte, error) {
	if err := policy.Check(); err != nil {
		return [sha256.Size]byte{}, err
	}
	channels, err := policy.Channels()
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	type optionSnapshot struct {
		Identity          [][sha256.Size]byte
		ServerRoots       [][sha256.Size]byte
		ClientRoots       [][sha256.Size]byte
		RequireClientCert bool
		ServerName        string
		CipherSuites      []uint16
	}
	type localSnapshot struct {
		Profile  string
		Network  string
		Node     string
		MinTLS   uint16
		MaxTLS   uint16
		Curve    tls.CurveID
		Channels []string
		Options  []optionSnapshot
	}
	snapshot := localSnapshot{
		Profile: policy.Profile(), Network: policy.Network(), Node: policy.Node(),
		MinTLS: tls.VersionTLS13, MaxTLS: tls.VersionTLS13, Curve: tls.X25519MLKEM768,
	}
	for channel := range channels {
		snapshot.Channels = append(snapshot.Channels, channel)
	}
	slices.Sort(snapshot.Channels)
	if len(options) == 0 {
		return [sha256.Size]byte{}, errors.New("local transport snapshot requires TLS configurations")
	}
	for _, option := range options {
		if !option.UseTLS || option.TimeShift != 0 || option.VerifyCertificate != nil {
			return [sha256.Size]byte{}, errors.New("local transport snapshot requires strict TLS without opaque verification callbacks")
		}
		if option.TransportPolicy == nil || option.TransportPolicy.Check() != nil ||
			option.TransportPolicy.Profile() != snapshot.Profile || option.TransportPolicy.Network() != snapshot.Network || option.TransportPolicy.Node() != snapshot.Node {
			return [sha256.Size]byte{}, errors.New("local TLS configuration conflicts with authenticated transport policy")
		}
		optionChannels, err := option.TransportPolicy.Channels()
		if err != nil || len(optionChannels) != len(channels) {
			return [sha256.Size]byte{}, errors.New("local TLS channel bindings conflict with authenticated transport policy")
		}
		for channel := range channels {
			if _, ok := optionChannels[channel]; !ok {
				return [sha256.Size]byte{}, errors.New("local TLS channel bindings conflict with authenticated transport policy")
			}
		}
		entry := optionSnapshot{
			RequireClientCert: option.RequireClientCert, ServerName: option.ServerNameOverride,
			CipherSuites: slices.Clone(option.CipherSuites),
		}
		slices.Sort(entry.CipherSuites)
		entry.CipherSuites = slices.Compact(entry.CipherSuites)
		if len(entry.CipherSuites) == 0 {
			entry.CipherSuites = nil
		}
		if len(option.Certificate) != 0 || len(option.Key) != 0 {
			cert, err := tls.X509KeyPair(option.Certificate, option.Key)
			if err != nil {
				return [sha256.Size]byte{}, fmt.Errorf("local TLS identity: %w", err)
			}
			if err := pqtransport.CheckCertificate(&cert); err != nil {
				return [sha256.Size]byte{}, fmt.Errorf("local TLS identity: %w", err)
			}
			for _, der := range cert.Certificate {
				entry.Identity = append(entry.Identity, sha256.Sum256(der))
			}
		}
		entry.ServerRoots, err = certificateSet(option.ServerRootCAs)
		if err != nil {
			return [sha256.Size]byte{}, fmt.Errorf("local server roots: %w", err)
		}
		entry.ClientRoots, err = certificateSet(option.ClientRootCAs)
		if err != nil {
			return [sha256.Size]byte{}, fmt.Errorf("local client roots: %w", err)
		}
		snapshot.Options = append(snapshot.Options, entry)
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

func certificateSet(pems [][]byte) ([][sha256.Size]byte, error) {
	var result [][sha256.Size]byte
	for _, content := range pems {
		found := false
		content = bytes.TrimSpace(content)
		for len(content) != 0 {
			block, rest := pem.Decode(content)
			if block == nil {
				return nil, errors.New("invalid PEM certificate")
			}
			content = bytes.TrimSpace(rest)
			if block.Type != "CERTIFICATE" {
				return nil, errors.New("unexpected PEM block in certificate set")
			}
			if _, err := x509.ParseCertificate(block.Bytes); err != nil {
				return nil, err
			}
			result = append(result, sha256.Sum256(block.Bytes))
			found = true
		}
		if !found {
			return nil, errors.New("empty PEM certificate")
		}
	}
	slices.SortFunc(result, func(a, b [sha256.Size]byte) int { return slices.Compare(a[:], b[:]) })
	return slices.Compact(result), nil
}

// normalizedMSPTLSRoots canonicalizes only the two Fabric MSP TLS CA lists.
// Every entry must contain exactly one certificate: accepting multiple PEM
// blocks would conflate the MSP's first-certificate semantics with the
// listener's whole-PEM trust pool. Unsupported or ambiguous values are left
// byte-for-byte unchanged by the caller.
func normalizedMSPTLSRoots(raw []byte) ([]byte, error) {
	outer := &msppb.MSPConfig{}
	if err := proto.Unmarshal(raw, outer); err != nil || outer.GetType() != 0 || len(outer.GetConfig()) == 0 {
		return nil, errors.New("not a Fabric MSP configuration")
	}
	inner := &msppb.FabricMSPConfig{}
	if err := proto.Unmarshal(outer.GetConfig(), inner); err != nil {
		return nil, err
	}
	canonical := func(values [][]byte) ([][]byte, error) {
		var hashes [][sha256.Size]byte
		for _, value := range values {
			block, rest := pem.Decode(bytes.TrimSpace(value))
			if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
				return nil, errors.New("ambiguous MSP TLS certificate")
			}
			if _, err := x509.ParseCertificate(block.Bytes); err != nil {
				return nil, err
			}
			hashes = append(hashes, sha256.Sum256(block.Bytes))
		}
		slices.SortFunc(hashes, func(a, b [sha256.Size]byte) int { return slices.Compare(a[:], b[:]) })
		hashes = slices.Compact(hashes)
		result := make([][]byte, len(hashes))
		for i := range hashes {
			result[i] = bytes.Clone(hashes[i][:])
		}
		return result, nil
	}
	var err error
	inner.TlsRootCerts, err = canonical(inner.GetTlsRootCerts())
	if err != nil {
		return nil, err
	}
	inner.TlsIntermediateCerts, err = canonical(inner.GetTlsIntermediateCerts())
	if err != nil {
		return nil, err
	}
	outer.Config, err = (proto.MarshalOptions{Deterministic: true}).Marshal(inner)
	if err != nil {
		return nil, err
	}
	return (proto.MarshalOptions{Deterministic: true}).Marshal(outer)
}

// normalizedOrdererEndpoints compares endpoint membership within its existing
// channel/org scope. It leaves unknown protobuf fields intact and does not
// rewrite hostnames, ports or Raft consenter identities.
func normalizedOrdererEndpoints(raw []byte) ([]byte, error) {
	addresses := &cb.OrdererAddresses{}
	if err := proto.Unmarshal(raw, addresses); err != nil {
		return nil, err
	}
	slices.Sort(addresses.GetAddresses())
	addresses.Addresses = slices.Compact(addresses.GetAddresses())
	return (proto.MarshalOptions{Deterministic: true}).Marshal(addresses)
}

// normalizedRaftTransport excludes only known Raft timing, flow-control and
// snapshot-size options. Consenter order, endpoint and certificate bytes,
// consensus state, and all unknown fields remain security-relevant.
func normalizedRaftTransport(raw []byte) ([]byte, error) {
	consensus := &ab.ConsensusType{}
	if err := proto.Unmarshal(raw, consensus); err != nil || consensus.GetType() != "etcdraft" || len(consensus.GetMetadata()) == 0 {
		return nil, errors.New("not an etcdraft consensus configuration")
	}
	metadata := &raftpb.ConfigMetadata{}
	if err := proto.Unmarshal(consensus.GetMetadata(), metadata); err != nil {
		return nil, err
	}
	if metadata.GetOptions() != nil {
		metadata.Options.TickInterval = ""
		metadata.Options.ElectionTick = 0
		metadata.Options.HeartbeatTick = 0
		metadata.Options.MaxInflightBlocks = 0
		metadata.Options.SnapshotIntervalSize = 0
		if proto.Size(metadata.GetOptions()) == 0 {
			metadata.Options = nil
		}
	}
	var err error
	consensus.Metadata, err = (proto.MarshalOptions{Deterministic: true}).Marshal(metadata)
	if err != nil {
		return nil, err
	}
	return (proto.MarshalOptions{Deterministic: true}).Marshal(consensus)
}

// normalizedPolicyEncoding canonicalizes only understood policy envelopes.
// It preserves principal and rule ordering and all unknown fields.
func normalizedPolicyEncoding(policy *cb.Policy) ([]byte, error) {
	var envelope proto.Message
	switch cb.Policy_PolicyType(policy.GetType()) {
	case cb.Policy_SIGNATURE:
		envelope = &cb.SignaturePolicyEnvelope{}
	case cb.Policy_IMPLICIT_META:
		envelope = &cb.ImplicitMetaPolicy{}
	default:
		return nil, errors.New("unsupported policy encoding")
	}
	if err := proto.Unmarshal(policy.GetValue(), envelope); err != nil {
		return nil, err
	}
	return (proto.MarshalOptions{Deterministic: true}).Marshal(envelope)
}

// combinedTransportProjection binds local settings to each channel's
// configuration and root assignments. It remains only a comparison aid: the
// caller must obtain all inputs from the live transports and authenticated
// channel lifecycle, and synchronize comparison with later publication.
func combinedTransportProjection(local [sha256.Size]byte, channels map[string][sha256.Size]byte,
	appRoots, ordererRoots map[string][][]byte,
) ([sha256.Size]byte, error) {
	if local == ([sha256.Size]byte{}) {
		return [sha256.Size]byte{}, errors.New("local transport snapshot is missing")
	}
	type channelSnapshot struct {
		Config       [sha256.Size]byte
		AppRoots     [][sha256.Size]byte
		OrdererRoots [][sha256.Size]byte
	}
	snapshot := struct {
		Local    [sha256.Size]byte
		Channels map[string]channelSnapshot
	}{Local: local, Channels: make(map[string]channelSnapshot, len(channels))}
	if len(channels) != len(appRoots) || len(channels) != len(ordererRoots) {
		return [sha256.Size]byte{}, errors.New("transport snapshot channel assignments are incomplete")
	}
	for channel, config := range channels {
		app, appOK := appRoots[channel]
		orderer, ordererOK := ordererRoots[channel]
		if channel == "" || config == ([sha256.Size]byte{}) || !appOK || !ordererOK {
			return [sha256.Size]byte{}, errors.New("transport snapshot channel assignments are incomplete")
		}
		appSet, err := certificateSet(app)
		if err != nil {
			return [sha256.Size]byte{}, fmt.Errorf("channel %s application roots: %w", channel, err)
		}
		ordererSet, err := certificateSet(orderer)
		if err != nil {
			return [sha256.Size]byte{}, fmt.Errorf("channel %s orderer roots: %w", channel, err)
		}
		snapshot.Channels[channel] = channelSnapshot{Config: config, AppRoots: appSet, OrdererRoots: ordererSet}
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

// channelSecurityProjection is one input to an effective transport snapshot.
// It retains policies, MSPs, endpoints, consenter metadata, capabilities and
// unknown values conservatively. Only Fabric's version counters and the two
// orderer batching controls are excluded. It is not sufficient by itself to
// decide whether a shared transport can be reused: local TLS identities,
// profile, listener settings and aggregate channel trust must also match.
func channelSecurityProjection(config *cb.Config) ([sha256.Size]byte, error) {
	if config == nil || config.GetChannelGroup() == nil {
		return [sha256.Size]byte{}, errors.New("channel transport snapshot requires a configuration group")
	}
	copy := proto.Clone(config).(*cb.Config)
	copy.Sequence = 0
	var clearVersions func(*cb.ConfigGroup, []string)
	clearVersions = func(group *cb.ConfigGroup, path []string) {
		if group == nil {
			return
		}
		group.Version = 0
		for key, value := range group.GetValues() {
			if value != nil {
				value.Version = 0
				isOrg := len(path) == 2 && (path[0] == channelconfig.ApplicationGroupKey || path[0] == channelconfig.OrdererGroupKey) ||
					len(path) == 3 && path[0] == channelconfig.ConsortiumsGroupKey
				if key == channelconfig.MSPKey && isOrg {
					if normalized, err := normalizedMSPTLSRoots(value.GetValue()); err == nil {
						value.Value = normalized
					}
				}
				isGlobalEndpoints := len(path) == 0 && key == channelconfig.OrdererAddressesKey
				isOrgEndpoints := len(path) == 2 && path[0] == channelconfig.OrdererGroupKey && key == channelconfig.EndpointsKey
				if isGlobalEndpoints || isOrgEndpoints {
					if normalized, err := normalizedOrdererEndpoints(value.GetValue()); err == nil {
						value.Value = normalized
					}
				}
				if len(path) == 1 && path[0] == channelconfig.OrdererGroupKey && key == channelconfig.ConsensusTypeKey {
					if normalized, err := normalizedRaftTransport(value.GetValue()); err == nil {
						value.Value = normalized
					}
				}
				isCapabilities := key == channelconfig.CapabilitiesKey && (len(path) == 0 ||
					len(path) == 1 && (path[0] == channelconfig.OrdererGroupKey || path[0] == channelconfig.ApplicationGroupKey))
				if isCapabilities {
					capabilities := &cb.Capabilities{}
					if err := proto.Unmarshal(value.GetValue(), capabilities); err == nil {
						if normalized, err := (proto.MarshalOptions{Deterministic: true}).Marshal(capabilities); err == nil {
							value.Value = normalized
						}
					}
				}
			}
		}
		for _, policy := range group.GetPolicies() {
			if policy != nil {
				policy.Version = 0
				if policy.GetPolicy() != nil {
					if normalized, err := normalizedPolicyEncoding(policy.GetPolicy()); err == nil {
						policy.Policy.Value = normalized
					}
				}
			}
		}
		for name, child := range group.GetGroups() {
			childPath := append(slices.Clone(path), name)
			clearVersions(child, childPath)
		}
	}
	clearVersions(copy.GetChannelGroup(), nil)
	if orderer := copy.GetChannelGroup().GetGroups()[channelconfig.OrdererGroupKey]; orderer != nil {
		delete(orderer.GetValues(), channelconfig.BatchSizeKey)
		delete(orderer.GetValues(), channelconfig.BatchTimeoutKey)
	}
	encoded, err := (proto.MarshalOptions{Deterministic: true}).Marshal(copy)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}
