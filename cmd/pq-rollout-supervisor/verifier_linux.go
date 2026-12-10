//go:build linux

// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
	"github.com/hyperledger/fabric-lib-go/bccsp/sw"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	raftpb "github.com/hyperledger/fabric-protos-go-apiv2/orderer/etcdraft"
	"github.com/hyperledger/fabric/common/configtx"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/rollout"
	"github.com/hyperledger/fabric/msp"
	"github.com/hyperledger/fabric/orderer/common/types"
	"github.com/hyperledger/fabric/protoutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
)

type nativeVerifier struct {
	binary  string
	timeout time.Duration
}

func newNativeVerifier(config *rollout.Config) (*nativeVerifier, error) {
	file, err := os.Open(config.OSNAdmin.Path)
	if err != nil {
		return nil, err
	}
	hash := sha256.New()
	_, copyErr := io.Copy(hash, file)
	_ = file.Close()
	if copyErr != nil {
		return nil, copyErr
	}
	if hex.EncodeToString(hash.Sum(nil)) != config.OSNAdmin.SHA256 {
		return nil, errors.New("pinned osnadmin executable digest mismatch")
	}
	return &nativeVerifier{binary: config.OSNAdmin.Path, timeout: time.Duration(config.VerificationTimeout) * time.Second}, nil
}

func (v *nativeVerifier) Preflight(ctx context.Context, config *rollout.Config, state *rollout.State) (rollout.BlockEvidence, error) {
	block, err := v.waitForCommonNewerBlock(ctx, config, state, nil)
	if err != nil {
		return rollout.BlockEvidence{}, err
	}
	for i := range config.Members {
		member := &config.Members[i]
		configBlock, err := v.fetchBlock(ctx, config, member, "config")
		if err != nil {
			return rollout.BlockEvidence{}, err
		}
		if err := validateRaftConfiguration(configBlock, config); err != nil {
			return rollout.BlockEvidence{}, err
		}
	}
	return block, nil
}

func (v *nativeVerifier) Verify(ctx context.Context, config *rollout.Config, state *rollout.State) (rollout.BlockEvidence, error) {
	if state == nil || state.Intent == nil {
		return rollout.BlockEvidence{}, errors.New("verification requires a current member intent")
	}
	select {
	case <-ctx.Done():
		return rollout.BlockEvidence{}, ctx.Err()
	case <-time.After(10 * time.Second):
	}
	member := &config.Members[state.MemberIndex]
	replacement := member.Replacement.ReplacementClient
	if err := v.waitForParticipation(ctx, config, member, replacement, member.Replacement.ServerLeaf, replacement.ClientLeaf); err != nil {
		return rollout.BlockEvidence{}, err
	}
	fmt.Fprintf(os.Stderr, "F02 replacement admin endpoint=%s status=200 server_leaf=%s client_leaf=%s version=0x304 group=X25519MLKEM768 resumed=false\n",
		member.AdminAddress, member.Replacement.ServerLeaf, replacement.ClientLeaf)
	if err := v.rejectRevokedClient(ctx, member); err != nil {
		return rollout.BlockEvidence{}, err
	}
	block, err := v.waitForCommonNewerBlock(ctx, config, state, &state.Intent.StopBlock)
	if err != nil {
		return rollout.BlockEvidence{}, err
	}
	configBlock, err := v.fetchBlock(ctx, config, member, "config")
	if err != nil {
		return rollout.BlockEvidence{}, fmt.Errorf("fetch authenticated Raft configuration: %w", err)
	}
	if err := validateRaftConfiguration(configBlock, config); err != nil {
		return rollout.BlockEvidence{}, err
	}
	return block, nil
}

func (v *nativeVerifier) waitForParticipation(ctx context.Context, config *rollout.Config, member *rollout.Member, access rollout.AdminAccess, serverLeaf, clientLeaf string) error {
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	var last error
	for {
		if err := v.participation(ctx, config, member, access, serverLeaf, clientLeaf); err == nil {
			return nil
		} else {
			last = err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("orderer did not become active: %w", errors.Join(ctx.Err(), last))
		case <-ticker.C:
		}
	}
}

func (v *nativeVerifier) waitForCommonNewerBlock(ctx context.Context, config *rollout.Config, state *rollout.State, newerThan *rollout.BlockEvidence) (rollout.BlockEvidence, error) {
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	var last error
	for {
		blocks := make([]rollout.BlockEvidence, len(config.Members))
		ok := true
		for i := range config.Members {
			member := &config.Members[i]
			access := v.accessFor(config, state, i)
			if _, err := v.participationResult(ctx, config, member, access, expectedServerLeaf(config, state, i), access.ClientLeaf); err != nil {
				last = err
				ok = false
				break
			}
			block, err := v.fetch(ctx, config, member, "newest")
			if err != nil {
				last = err
				ok = false
				break
			}
			blocks[i] = block
		}
		if ok {
			expected := blocks[0]
			for i := 1; i < len(blocks); i++ {
				if blocks[i].Number != expected.Number || blocks[i].Hash != expected.Hash {
					ok = false
					last = errors.New("orderers do not serve the same newest committed block")
					break
				}
			}
			if ok && (newerThan == nil || expected.Number > newerThan.Number) {
				for i := range config.Members {
					member := &config.Members[i]
					served, err := v.fetch(ctx, config, member, strconv.FormatUint(expected.Number, 10))
					if err != nil || served.Hash != expected.Hash || served.Number != expected.Number {
						last = errors.New("member could not serve the exact quorum-committed block")
						ok = false
						break
					}
				}
			}
			if ok && (newerThan == nil || expected.Number > newerThan.Number) {
				return expected, nil
			}
		}
		select {
		case <-ctx.Done():
			if last != nil {
				return rollout.BlockEvidence{}, fmt.Errorf("strict Raft/block verification timed out: %w", last)
			}
			return rollout.BlockEvidence{}, fmt.Errorf("strict Raft/block verification timed out: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func (v *nativeVerifier) accessFor(config *rollout.Config, state *rollout.State, index int) rollout.AdminAccess {
	if state != nil {
		if index < len(state.Verified) || state.Intent != nil && index == state.MemberIndex &&
			(state.Phase == rollout.PhaseStarting || state.Phase == rollout.PhaseVerifying || state.Phase == rollout.PhaseVerified || state.Phase == rollout.PhaseBlocked) {
			return config.Members[index].Replacement.ReplacementClient
		}
	}
	return config.Members[index].CurrentClient
}

func expectedServerLeaf(config *rollout.Config, state *rollout.State, index int) string {
	return vAccessFingerprint(config, state, index)
}

func vAccessFingerprint(config *rollout.Config, state *rollout.State, index int) string {
	if state != nil && (index < len(state.Verified) || state.Intent != nil && index == state.MemberIndex &&
		(state.Phase == rollout.PhaseStarting || state.Phase == rollout.PhaseVerifying || state.Phase == rollout.PhaseVerified || state.Phase == rollout.PhaseBlocked)) {
		return config.Members[index].Replacement.ServerLeaf
	}
	return config.Members[index].ActiveServerLeaf
}

func (v *nativeVerifier) participation(ctx context.Context, config *rollout.Config, member *rollout.Member, access rollout.AdminAccess, serverLeaf, clientLeaf string) error {
	_, err := v.participationResult(ctx, config, member, access, serverLeaf, clientLeaf)
	return err
}

func (v *nativeVerifier) rejectRevokedClient(ctx context.Context, member *rollout.Member) error {
	old := member.CurrentClient
	old.CA = member.Replacement.ReplacementClient.CA
	rootsPEM, err := os.ReadFile(old.CA)
	if err != nil {
		return fmt.Errorf("load replacement server trust for revoked client probe: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootsPEM) {
		return errors.New("invalid replacement server trust for revoked client probe")
	}
	certificatePEM, err := os.ReadFile(old.Certificate)
	if err != nil {
		return fmt.Errorf("load revoked administration client certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(old.PrivateKey)
	if err != nil {
		return fmt.Errorf("load revoked administration private key: %w", err)
	}
	pair, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		return fmt.Errorf("parse revoked administration client keypair: %w", err)
	}
	if err := pqtls.CheckLocalCertificate(&pair, x509.ExtKeyUsageClientAuth); err != nil {
		return fmt.Errorf("validate revoked administration client keypair: %w", err)
	}
	leaf := sha256.Sum256(pair.Certificate[0])
	if hex.EncodeToString(leaf[:]) != old.ClientLeaf {
		return errors.New("revoked administration client certificate conflicts with approved fingerprint")
	}
	config := &tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{pair}, ServerName: member.AdminServerName,
		VerifyConnection: func(state tls.ConnectionState) error {
			if fmt.Sprintf("%x", sha256.Sum256(state.VerifiedChains[0][0].Raw)) != member.Replacement.ServerLeaf {
				return errors.New("revoked client probe reached an unexpected replacement server")
			}
			return nil
		},
	}
	config, err = pqtls.ClientConfig(config)
	if err != nil {
		return err
	}
	// A replacement CA can omit the retired issuer from its certificate
	// request. Present the validated retired pair explicitly for this probe.
	var presented atomic.Bool
	config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		presented.Store(true)
		return &pair, nil
	}
	transport := &http.Transport{TLSClientConfig: config, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://"+member.AdminAddress+"/participation/v1/channels", nil)
	if err != nil {
		return err
	}
	response, err := (&http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("strict revoked client probe refuses redirects")
	}}).Do(request)
	if err == nil {
		_ = response.Body.Close()
		return errors.New("replacement orderer accepted the revoked administration client")
	}
	if !presented.Load() || !strings.Contains(err.Error(), "remote error: tls:") {
		return fmt.Errorf("revoked client probe did not receive a remote TLS refusal: %w", err)
	}
	fmt.Fprintf(os.Stderr, "F02 revoked admin client_leaf=%x server_leaf=%s result=%s\n",
		leaf, member.Replacement.ServerLeaf, err)
	return nil
}

func (v *nativeVerifier) participationResult(ctx context.Context, config *rollout.Config, member *rollout.Member, access rollout.AdminAccess, serverLeaf, clientLeaf string) (*types.ChannelInfo, error) {
	output, err := v.run(ctx, member, access, "channel", "list", "--channelID", config.Channel)
	if err != nil {
		return nil, fmt.Errorf("strict osnadmin participation query failed: %w: %s", err, strings.TrimSpace(output))
	}
	for _, evidence := range []string{
		"Status: 200", "server_leaf=" + serverLeaf, "client_leaf=" + clientLeaf,
		"version=0x304 group=X25519MLKEM768 resumed=false",
	} {
		if !strings.Contains(output, evidence) {
			return nil, fmt.Errorf("strict osnadmin evidence is missing %q", evidence)
		}
	}
	start := strings.Index(output, "\n{")
	if start < 0 {
		return nil, errors.New("osnadmin participation response omitted its payload")
	}
	var info types.ChannelInfo
	decoder := json.NewDecoder(strings.NewReader(output[start+1:]))
	if err := decoder.Decode(&info); err != nil {
		return nil, fmt.Errorf("decode participation result: %w", err)
	}
	if info.Status != types.StatusActive {
		return nil, fmt.Errorf("orderer channel participation is %s", info.Status)
	}
	return &info, nil
}

func (v *nativeVerifier) fetch(ctx context.Context, config *rollout.Config, member *rollout.Member, block string) (rollout.BlockEvidence, error) {
	fetched, err := v.fetchBlock(ctx, config, member, block)
	if err != nil {
		return rollout.BlockEvidence{}, err
	}
	return rollout.BlockEvidence{Number: fetched.GetHeader().GetNumber(), Hash: hex.EncodeToString(protoutil.BlockHeaderHash(fetched.GetHeader()))}, nil
}

func (v *nativeVerifier) fetchBlock(ctx context.Context, config *rollout.Config, member *rollout.Member, block string) (*cb.Block, error) {
	position, err := strconv.ParseUint(block, 10, 64)
	switch block {
	case "newest":
		return v.deliverBlock(ctx, config.Channel, member.Delivery, nil)
	case "config":
		latest, err := v.deliverBlock(ctx, config.Channel, member.Delivery, nil)
		if err != nil {
			return nil, err
		}
		configNumber, err := protoutil.GetLastConfigIndexFromBlock(latest)
		if err != nil {
			return nil, err
		}
		return v.deliverBlock(ctx, config.Channel, member.Delivery, &configNumber)
	default:
		if err != nil {
			return nil, fmt.Errorf("invalid block selector %q", block)
		}
		return v.deliverBlock(ctx, config.Channel, member.Delivery, &position)
	}
}

func (v *nativeVerifier) deliverBlock(ctx context.Context, channel string, delivery rollout.DeliveryClient, number *uint64) (*cb.Block, error) {
	caPEM, err := os.ReadFile(delivery.TLS.CA)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid Deliver server roots")
	}
	certPEM, err := os.ReadFile(delivery.TLS.Certificate)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(delivery.TLS.PrivateKey)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	if err := pqtls.CheckLocalCertificate(&pair, x509.ExtKeyUsageClientAuth); err != nil {
		return nil, err
	}
	clientLeaf := sha256.Sum256(pair.Certificate[0])
	if hex.EncodeToString(clientLeaf[:]) != delivery.TLS.ClientLeaf {
		return nil, errors.New("Deliver TLS client leaf conflicts with rollout plan")
	}
	tlsConfig := &tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{pair}, ServerName: delivery.ServerName,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
				return errors.New("Deliver did not provide a verified server chain")
			}
			serverLeaf := sha256.Sum256(state.VerifiedChains[0][0].Raw)
			if hex.EncodeToString(serverLeaf[:]) != delivery.ServerLeaf {
				return errors.New("Deliver server leaf conflicts with rollout plan")
			}
			return nil
		},
	}
	tlsConfig, err = pqtls.ClientConfig(tlsConfig)
	if err != nil {
		return nil, err
	}
	signer, err := loadDeliverySigner(delivery)
	if err != nil {
		return nil, err
	}
	seek := &ab.SeekPosition{}
	if number == nil {
		seek.Type = &ab.SeekPosition_Newest{Newest: &ab.SeekNewest{}}
	} else {
		seek.Type = &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: *number}}
	}
	envelope, err := protoutil.CreateSignedEnvelopeWithTLSBinding(
		cb.HeaderType_DELIVER_SEEK_INFO, channel, signer,
		&ab.SeekInfo{
			Start: seek, Stop: seek, Behavior: ab.SeekInfo_FAIL_IF_NOT_READY,
		}, 0, 0, clientLeaf[:],
	)
	if err != nil {
		return nil, err
	}
	conn, err := grpc.NewClient(delivery.Address, grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stream, err := ab.NewAtomicBroadcastClient(conn).Deliver(ctx, grpc.WaitForReady(true))
	if err != nil {
		return nil, err
	}
	if err := stream.Send(envelope); err != nil {
		return nil, err
	}
	response, err := stream.Recv()
	if err != nil {
		return nil, err
	}
	block := response.GetBlock()
	if block == nil {
		return nil, fmt.Errorf("strict Deliver returned %s", response.GetStatus())
	}
	if number != nil && block.GetHeader().GetNumber() != *number {
		return nil, fmt.Errorf("strict Deliver returned block %d instead of %d", block.GetHeader().GetNumber(), *number)
	}
	return block, nil
}

func loadDeliverySigner(delivery rollout.DeliveryClient) (msp.SigningIdentity, error) {
	keystore, err := sw.NewFileBasedKeyStore(nil, filepath.Join(delivery.MSPDir, "keystore"), true)
	if err != nil {
		return nil, err
	}
	crypto, err := sw.NewDefaultSecurityLevelWithKeystore(keystore)
	if err != nil {
		return nil, err
	}
	config, err := msp.GetLocalMspConfig(delivery.MSPDir, nil, delivery.MSPID)
	if err != nil {
		return nil, err
	}
	options := &msp.BCCSPNewOpts{Version: msp.MSPv3_0}
	local, err := msp.New(options, crypto)
	if err != nil {
		return nil, err
	}
	if err := local.Setup(config); err != nil {
		return nil, err
	}
	return local.GetDefaultSigningIdentity()
}

func (v *nativeVerifier) run(ctx context.Context, member *rollout.Member, access rollout.AdminAccess, args ...string) (string, error) {
	commandArgs := []string{
		args[0], args[1], "-o", member.AdminAddress,
		"--ca-file", access.CA, "--client-cert", access.Certificate, "--client-key", access.PrivateKey,
	}
	commandArgs = append(commandArgs, args[2:]...)
	command := exec.CommandContext(ctx, v.binary, commandArgs...)
	command.Env = slices.DeleteFunc(os.Environ(), func(value string) bool {
		return strings.HasPrefix(value, pqtls.ProfileEnv+"=") || strings.HasPrefix(value, "FABRIC_LOGGING_SPEC=")
	})
	command.Env = append(command.Env, pqtls.ProfileEnv+"="+pqtls.ProfileV1, "FABRIC_LOGGING_SPEC=osnadmin.tls=debug:info")
	data, err := command.CombinedOutput()
	return string(data), err
}

func validateRaftConfiguration(block *cb.Block, config *rollout.Config) error {
	envelope, err := protoutil.ExtractEnvelope(block, 0)
	if err != nil {
		return fmt.Errorf("extract Raft config envelope: %w", err)
	}
	payload, err := protoutil.UnmarshalPayload(envelope.GetPayload())
	if err != nil {
		return fmt.Errorf("decode Raft config payload: %w", err)
	}
	configEnvelope, err := configtx.UnmarshalConfigEnvelope(payload.GetData())
	if err != nil {
		return fmt.Errorf("decode Raft config envelope: %w", err)
	}
	orderer := configEnvelope.GetConfig().GetChannelGroup().GetGroups()["Orderer"]
	consensus := &ab.ConsensusType{}
	if orderer == nil || orderer.GetValues()["ConsensusType"] == nil {
		return errors.New("Raft config block has no orderer consensus type")
	}
	if err := proto.Unmarshal(orderer.GetValues()["ConsensusType"].GetValue(), consensus); err != nil {
		return err
	}
	if consensus.GetType() != "etcdraft" {
		return fmt.Errorf("rollout requires native Raft, found %q", consensus.GetType())
	}
	metadata := &raftpb.ConfigMetadata{}
	if err := proto.Unmarshal(consensus.GetMetadata(), metadata); err != nil {
		return err
	}
	if len(metadata.GetConsenters()) != len(config.Members) {
		return errors.New("Raft membership does not contain the approved three members")
	}
	expected := make(map[string]rollout.Member, len(config.Members))
	for i := range config.Members {
		expected[config.Members[i].Raft.Address] = config.Members[i]
	}
	seen := make(map[string]bool, len(metadata.GetConsenters()))
	for _, consenter := range metadata.GetConsenters() {
		address := netJoin(consenter.GetHost(), consenter.GetPort())
		member, ok := expected[address]
		if !ok || seen[address] {
			return fmt.Errorf("Raft configuration contains unapproved consenter %s", address)
		}
		seen[address] = true
		client, err := certificateFingerprint(consenter.GetClientTlsCert())
		if err != nil {
			return err
		}
		server, err := certificateFingerprint(consenter.GetServerTlsCert())
		if err != nil {
			return err
		}
		if client != member.Raft.ClientLeaf || server != member.Raft.ServerLeaf {
			return fmt.Errorf("Raft consenter identities changed for %s", address)
		}
	}
	return nil
}

func netJoin(host string, port uint32) string {
	return host + ":" + strconv.FormatUint(uint64(port), 10)
}

func certificateFingerprint(data []byte) (string, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errors.New("Raft consenter certificate is not PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(leaf.Raw)
	return hex.EncodeToString(digest[:]), nil
}
