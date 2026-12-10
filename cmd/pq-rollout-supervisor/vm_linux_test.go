//go:build linux

// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hyperledger/fabric-lib-go/common/metrics/disabled"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	mb "github.com/hyperledger/fabric-protos-go-apiv2/msp"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	raftpb "github.com/hyperledger/fabric-protos-go-apiv2/orderer/etcdraft"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/hyperledger/fabric/common/ledger/blockledger/fileledger"
	"github.com/hyperledger/fabric/core/config/configtest"
	coreledger "github.com/hyperledger/fabric/core/ledger"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/enrollment"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/rollout"
	"github.com/hyperledger/fabric/orderer/common/types"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
)

const (
	f02Root     = "/var/lib/fabric-pq-f02"
	f02Config   = "/etc/fabric-pq-f02"
	f02Install  = "/usr/local/libexec/fabric-pq-f02"
	f02Channel  = testfixture.ChannelID
	f02UserName = "fabric-pq"
)

type f02AdminGeneration struct {
	name, serviceDir, caFile, clientCert, clientKey, serverLeaf, clientLeaf string
}

type f02VMNode struct {
	index                               int
	name, nodeID                        string
	unit, fragment                      string
	state, ledger                       string
	credentialRoot                      string
	authority, manifest, history        string
	mainPort, adminPort, operationsPort string
	generalPair                         *tlsgen.CertKeyPair
	active, next, third, fourth         *f02AdminGeneration
	delivery                            rollout.DeliveryClient
}

func TestPQ40B4F02DisposableVM(t *testing.T) {
	if os.Getenv("PQ40B4_F02_DISPOSABLE_VM") != "1" {
		t.Skip("requires a disposable Ubuntu 24.04 systemd VM")
	}
	require.Zero(t, os.Geteuid())
	require.DirExists(t, "/run/systemd/system")
	assets := f02RequiredAssets(t)
	for _, path := range []string{f02Root, f02Config, f02Install} {
		_, err := os.Lstat(path)
		require.ErrorIs(t, err, os.ErrNotExist, "use a fresh disposable VM: %s", path)
	}
	require.NoError(t, os.MkdirAll(f02Root, 0o755))
	require.NoError(t, os.MkdirAll(f02Config, 0o755))
	require.NoError(t, os.MkdirAll(f02Install, 0o755))
	f02Run(t, "/usr/sbin/useradd", "--system", "--user-group", "--shell", "/usr/sbin/nologin", f02UserName)
	account, err := user.Lookup(f02UserName)
	require.NoError(t, err)
	uid, err := strconv.Atoi(account.Uid)
	require.NoError(t, err)
	gid, err := strconv.Atoi(account.Gid)
	require.NoError(t, err)
	for name, source := range assets {
		target := filepath.Join(f02Install, name)
		f02InstallFile(t, source, target, 0o755)
	}

	fixture := testfixture.New(t)
	generalCA, err := tlsgen.NewMLDSA65CA()
	require.NoError(t, err)
	generalClient, err := generalCA.NewClientCertKeyPair()
	require.NoError(t, err)
	generalTLS := f02ClientTLS(t, generalCA.CertBytes(), generalClient)
	nodes := make([]*f02VMNode, 3)
	ports := make(map[string]bool)
	allocate := func() string {
		for {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			_, port, err := net.SplitHostPort(listener.Addr().String())
			require.NoError(t, err)
			_ = listener.Close()
			if !ports[port] {
				ports[port] = true
				return port
			}
		}
	}
	for i := range nodes {
		pair, err := generalCA.NewServerCertKeyPair("127.0.0.1")
		require.NoError(t, err)
		name := fmt.Sprintf("orderer-%d", i)
		root := filepath.Join(f02Root, name)
		configRoot := filepath.Join(f02Config, name)
		nodes[i] = &f02VMNode{
			index: i, name: name, nodeID: "proof-" + name,
			unit:     fmt.Sprintf("fabric-pq-f02-orderer-%d.service", i),
			fragment: fmt.Sprintf("/etc/systemd/system/fabric-pq-f02-orderer-%d.service", i),
			state:    filepath.Join(root, "state"), ledger: filepath.Join(root, "ledger"),
			credentialRoot: filepath.Join(root, "service-credentials"),
			authority:      filepath.Join(configRoot, "enrollment", "authority.pub"),
			manifest:       filepath.Join(configRoot, "enrollment", "manifest.json"),
			history:        filepath.Join(configRoot, "enrollment", "history.json"),
			mainPort:       allocate(), adminPort: allocate(), operationsPort: allocate(),
			generalPair: pair,
		}
		for _, dir := range []string{nodes[i].state, nodes[i].ledger, nodes[i].credentialRoot, filepath.Dir(nodes[i].authority)} {
			require.NoError(t, os.MkdirAll(dir, 0o700))
		}
		require.NoError(t, os.Chmod(filepath.Dir(nodes[i].state), 0o755))
	}

	genesis, baseConfig, transitions, updates := f02PrepareRaft(t, fixture, generalCA.CertBytes(), nodes)
	for _, node := range nodes {
		f02ProvisionOrderer(t, fixture, node, genesis, baseConfig, transitions)
		node.active = f02StageAdmin(t, node.credentialRoot, "snapshot-original")
		node.next = f02StageAdmin(t, node.credentialRoot, "snapshot-next")
		node.third = f02StageAdmin(t, node.credentialRoot, "snapshot-third")
		node.fourth = f02StageAdmin(t, node.credentialRoot, "snapshot-fourth")
		f02Select(t, node.credentialRoot, "active", node.active.name)
		f02WritePair(t, node, generalCA.CertBytes(), configtest.GetDevConfigDir(), configtest.GetDevMspDir())
		node.delivery = f02StageDelivery(t, node, generalCA.CertBytes(), generalClient)
		f02WriteEnrollment(t, fixture, node, assets["orderer"], uid, gid)
		f02WriteUnit(t, node, false, "")
	}
	for _, node := range nodes {
		f02ChownTree(t, node.state, uid, gid)
		f02ChownTree(t, node.ledger, uid, gid)
		f02ChownTree(t, node.credentialRoot, uid, gid)
	}
	f02Run(t, "/usr/bin/systemctl", "daemon-reload")
	for _, node := range nodes {
		f02Run(t, "/usr/bin/systemctl", "start", node.unit)
	}
	t.Cleanup(func() {
		if t.Failed() {
			for _, node := range nodes {
				data, _ := exec.Command("/usr/bin/journalctl", "--no-pager", "-u", node.unit, "-n", "200").CombinedOutput()
				t.Logf("journal %s:\n%s", node.unit, data)
			}
		}
		for _, node := range nodes {
			_ = exec.Command("/usr/bin/systemctl", "stop", node.unit).Run()
		}
		_ = exec.Command("/usr/bin/systemctl", "daemon-reload").Run()
	})
	for _, node := range nodes {
		f02WaitAdmin(t, node, node.active)
	}

	// A pinned pre-start pause leaves the retiring member fully down while the
	// VM submits its quorum commit.
	for _, node := range nodes {
		f02WriteUnit(t, node, true, "ExecStartPre=/usr/bin/sleep 90\nExecStartPost=/usr/bin/sleep 30")
	}
	f02Run(t, "/usr/bin/systemctl", "daemon-reload")
	positiveConfig := f02RolloutConfig(t, nodes, "f02-positive", filepath.Join(f02Root, "positive-state"), "snapshot-next")
	f02WriteJSON(t, filepath.Join(f02Config, "positive.json"), positiveConfig)
	for _, node := range nodes {
		f02Select(t, node.credentialRoot, "staged", node.next.name)
	}
	t.Log(f02Supervisor(t, assets["pq-rollout-supervisor"], "prepare", "-config", filepath.Join(f02Config, "positive.json")))
	positiveFeed := f02FeedUpdates(t, positiveConfig, nodes, generalTLS, 0, updates[:3])
	supervisorLog, err := os.Create(filepath.Join(f02Root, "ambiguous-supervisor.log"))
	require.NoError(t, err)
	ambiguous := exec.Command(assets["pq-rollout-supervisor"], "step", "-config", filepath.Join(f02Config, "positive.json"))
	ambiguous.Stdout, ambiguous.Stderr = supervisorLog, supervisorLog
	require.NoError(t, ambiguous.Start())
	require.Eventually(t, func() bool {
		state, err := f02TryState(positiveConfig.StateDir)
		return err == nil && state.Phase == rollout.PhaseStarting && state.MemberIndex == 0 &&
			f02RunOptional("/usr/bin/systemctl", "show", nodes[0].unit, "--property=MainPID", "--value") != "0" &&
			f02AdminResponding(nodes[0], nodes[0].next)
	}, 150*time.Second, 10*time.Millisecond, "supervisor did not retain STARTING while the replacement process responded")
	require.NoError(t, ambiguous.Process.Kill())
	_ = ambiguous.Wait()
	require.NoError(t, supervisorLog.Close())
	require.Eventually(t, func() bool {
		return f02RunOptional("/usr/bin/systemctl", "is-active", nodes[0].unit) == "active"
	}, 45*time.Second, 100*time.Millisecond, "systemd did not complete the already-requested replacement start")
	require.Equal(t, rollout.PhaseStarting, f02ReadState(t, positiveConfig.StateDir).Phase)
	t.Log("F02-N04 terminated supervisor after replacement process success but before durable verification")
	for i := range nodes {
		output := f02Supervisor(t, assets["pq-rollout-supervisor"], "step", "-config", filepath.Join(f02Config, "positive.json"))
		member := positiveConfig.Members[i]
		refusal := fmt.Sprintf("F02 revoked admin client_leaf=%s server_leaf=%s result=", member.CurrentClient.ClientLeaf, member.Replacement.ServerLeaf)
		require.Contains(t, output, refusal)
		require.Contains(t, output, "remote error: tls:")
		for line := range strings.SplitSeq(output, "\n") {
			if strings.HasPrefix(line, refusal) {
				require.Contains(t, line, "remote error: tls:")
				t.Log(line)
			}
		}
		t.Logf("F02 positive supervisor restart %d:\n%s", i+1, output)
	}
	require.NoError(t, <-positiveFeed)
	state := f02ReadState(t, positiveConfig.StateDir)
	require.Equal(t, rollout.PhaseComplete, state.Phase)
	require.Len(t, state.Verified, 3)
	t.Logf("F02-P02 F02-P03 completed three real systemd admin rotations rollout=%s", state.RolloutID)

	// Commit a new envelope after all three replacements have rejoined.
	postRollout := updates[7]
	require.NoError(t, f02Broadcast(positiveConfig, nodes, generalTLS, postRollout))
	verifier, err := newNativeVerifier(positiveConfig)
	require.NoError(t, err)
	before := state.Verified[len(state.Verified)-1].Block
	committed, err := verifier.waitForCommonNewerBlock(t.Context(), positiveConfig, state, &before)
	require.NoError(t, err)
	for i := range nodes {
		block, err := verifier.fetchBlock(t.Context(), positiveConfig, &positiveConfig.Members[i], strconv.FormatUint(committed.Number, 10))
		require.NoError(t, err)
		require.True(t, slices.ContainsFunc(block.GetData().GetData(), func(data []byte) bool {
			envelope, err := protoutil.GetEnvelopeFromBlock(data)
			return err == nil && proto.Equal(envelope, postRollout)
		}), "member %d did not deliver the post-rollout envelope", i)
	}
	t.Logf("F02 VM committed after rollout block %d hash=%s members=%d", committed.Number, committed.Hash, len(nodes))

	// A fresh signed rollout uses a valid replacement snapshot. At the real
	// VERIFYING phase the VM kills only member 1; native osnadmin must observe
	// the failed authenticated readiness.
	f02WriteUnit(t, nodes[0], true, "ExecStartPre=/usr/bin/sleep 90")
	f02Run(t, "/usr/bin/systemctl", "daemon-reload")
	negativeConfig := f02RolloutConfig(t, nodes, "f02-negative", filepath.Join(f02Root, "negative-state"), "snapshot-third")
	negativeConfig.VerificationTimeout = 60
	negativeConfigPath := filepath.Join(f02Config, "negative.json")
	f02WriteJSON(t, negativeConfigPath, negativeConfig)
	for _, node := range nodes {
		f02Select(t, node.credentialRoot, "staged", node.third.name)
	}
	t.Log(f02Supervisor(t, assets["pq-rollout-supervisor"], "prepare", "-config", negativeConfigPath))
	unitsBefore := map[string]string{}
	for _, node := range nodes[1:] {
		unitsBefore[node.unit] = f02Run(t, "/usr/bin/systemctl", "show", node.unit, "--property=InvocationID", "--value")
	}
	negativeFeed := f02FeedUpdates(t, negativeConfig, nodes, generalTLS, 0, updates[3:4])
	faultCertificate := nodes[0].third.clientCert
	approvedCertificate, err := os.ReadFile(faultCertificate)
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.WriteFile(faultCertificate, approvedCertificate, 0o600) })
	faultDone := make(chan error, 1)
	go func() {
		deadline := time.Now().Add(150 * time.Second)
		for time.Now().Before(deadline) {
			state, err := f02TryState(negativeConfig.StateDir)
			if err == nil && state.Phase == rollout.PhaseVerifying && state.MemberIndex == 0 {
				time.Sleep(500 * time.Millisecond)
				faultDone <- os.WriteFile(faultCertificate, []byte("invalid replacement client certificate\n"), 0o600)
				return
			}
			time.Sleep(1 * time.Millisecond)
		}
		faultDone <- errors.New("supervisor never entered VERIFYING for failed-readiness injection")
	}()
	negative := f02SupervisorExpectFailure(t, assets["pq-rollout-supervisor"], "step", "-config", negativeConfigPath)
	t.Logf("F02-N02 injected readiness rejection:\n%s", negative)
	blocked := f02ReadState(t, negativeConfig.StateDir)
	require.Equal(t, rollout.PhaseBlocked, blocked.Phase)
	require.Zero(t, blocked.MemberIndex)
	require.Contains(t, blocked.FailureReason, "strict osnadmin", "readiness failure bypassed native administration")
	require.Contains(t, negative, "strict osnadmin", "process log omitted the native readiness rejection")
	require.NoError(t, <-negativeFeed)
	require.NoError(t, <-faultDone)
	require.NoError(t, os.WriteFile(faultCertificate, approvedCertificate, 0o600))
	for _, node := range nodes[1:] {
		require.Equal(t, unitsBefore[node.unit], f02Run(t, "/usr/bin/systemctl", "show", node.unit, "--property=InvocationID", "--value"),
			"later unit %s was touched after failed readiness", node.unit)
	}
	// A new process observes the same durable block and refuses to resume.
	refusal := f02SupervisorExpectFailure(t, assets["pq-rollout-supervisor"], "resume", "-config", negativeConfigPath)
	require.Contains(t, refusal, "BLOCKED")
	t.Logf("F02-N03 supervisor restart retained durable refusal")
	output := f02Supervisor(t, assets["pq-rollout-supervisor"], "recover", "-config", negativeConfigPath)
	t.Logf("F02-R01 authenticated member recovery:\n%s", output)
	recovered := f02ReadState(t, negativeConfig.StateDir)
	require.Equal(t, rollout.PhaseVerified, recovered.Phase)
	require.Len(t, recovered.Verified, 1)
	continuation := f02FeedUpdates(t, negativeConfig, nodes, generalTLS, 1, updates[4:6])
	resumed := f02Supervisor(t, assets["pq-rollout-supervisor"], "resume", "-config", negativeConfigPath)
	t.Log(resumed)
	require.NoError(t, <-continuation)
	final := f02ReadState(t, negativeConfig.StateDir)
	require.Equal(t, rollout.PhaseComplete, final.Phase)
	require.Len(t, final.Verified, 3)
	t.Log("F02-R01 recovered member 1 and safely continued members 2 and 3")

	// A second, independent readiness failure keeps the replacement
	// orderer unavailable after its real authenticated restart.
	serviceConfig := f02RolloutConfig(t, nodes, "f02-service-readiness", filepath.Join(f02Root, "service-readiness-state"), "snapshot-fourth")
	serviceConfigPath := filepath.Join(f02Config, "service-readiness.json")
	f02WriteJSON(t, serviceConfigPath, serviceConfig)
	for _, node := range nodes {
		f02Select(t, node.credentialRoot, "staged", node.fourth.name)
	}
	t.Log(f02Supervisor(t, assets["pq-rollout-supervisor"], "prepare", "-config", serviceConfigPath))
	serviceFeed := f02FeedUpdates(t, serviceConfig, nodes, generalTLS, 0, updates[6:7])
	stopDone := make(chan error, 1)
	go func() {
		deadline := time.Now().Add(150 * time.Second)
		for time.Now().Before(deadline) {
			state, err := f02TryState(serviceConfig.StateDir)
			if err == nil && state.Phase == rollout.PhaseVerifying && state.MemberIndex == 0 {
				stopDone <- exec.Command("/usr/bin/systemctl", "stop", nodes[0].unit).Run()
				return
			}
			time.Sleep(time.Millisecond)
		}
		stopDone <- errors.New("supervisor never reached service-readiness VERIFYING")
	}()
	serviceFailure := f02SupervisorExpectFailure(t, assets["pq-rollout-supervisor"], "step", "-config", serviceConfigPath)
	require.Contains(t, serviceFailure, "strict osnadmin")
	require.NoError(t, <-serviceFeed)
	require.NoError(t, <-stopDone)
	serviceBlocked := f02ReadState(t, serviceConfig.StateDir)
	require.Equal(t, rollout.PhaseBlocked, serviceBlocked.Phase)
	t.Log("F02-N02 real orderer remained unavailable after managed restart; later members untouched")

	// The same blocked rollout still has staged material for member 3.
	// Its unexpected systemd restart must fail through pq-launcher.
	_, restartErr := exec.Command("/usr/bin/systemctl", "restart", nodes[2].unit).CombinedOutput()
	_ = restartErr
	var restartJournal string
	require.Eventually(t, func() bool {
		restartJournal = f02RunOptional("/usr/bin/journalctl", "--no-pager", "-u", nodes[2].unit, "-n", "100")
		return f02RunOptional("/usr/bin/systemctl", "is-active", nodes[2].unit) != "active" &&
			strings.Contains(restartJournal, "service credential handoff requires supervised recovery")
	}, 15*time.Second, 100*time.Millisecond)
	require.Equal(t, rollout.PhaseBlocked, f02ReadState(t, serviceConfig.StateDir).Phase)
	t.Log("F02-N08 unexpected systemd restart retained BLOCKED and pq-launcher refused staged material: service credential handoff requires supervised recovery")

	// Root-owned configuration selection is also proven before any stop.
	missing := f02RolloutConfig(t, nodes, "f02-missing", filepath.Join(f02Root, "missing-state"), "snapshot-unused")
	missing.Members[0].ServiceCredentials = filepath.Join(f02Root, "missing-credentials")
	missingPath := filepath.Join(f02Config, "missing.json")
	f02WriteJSON(t, missingPath, missing)
	rejected := f02SupervisorExpectFailure(t, assets["pq-rollout-supervisor"], "prepare", "-config", missingPath)
	require.Contains(t, rejected, "service credential")
	t.Log("F02-N01 missing signed credential directory refused before member stop")

	// The actual supervisor lock rejects another coordinator.
	lockCommand := exec.Command("/usr/bin/flock", negativeConfig.LockFile, "/usr/bin/sleep", "10")
	require.NoError(t, lockCommand.Start())
	t.Cleanup(func() { _ = lockCommand.Process.Kill() })
	require.Eventually(t, func() bool {
		output := f02SupervisorExpectFailure(t, assets["pq-rollout-supervisor"], "status", "-config", negativeConfigPath)
		return strings.Contains(output, "another rollout supervisor")
	}, 3*time.Second, 100*time.Millisecond)
	t.Log("F02-N06 competing rollout supervisor excluded by exclusive lock")
}

func f02RequiredAssets(t *testing.T) map[string]string {
	t.Helper()
	names := map[string]string{
		"orderer": "PQ40B4_F02_ORDERER", "pq-launcher": "PQ40B4_F02_LAUNCHER",
		"osnadmin": "PQ40B4_F02_OSNADMIN", "pq-rollout-supervisor": "PQ40B4_F02_SUPERVISOR",
	}
	assets := make(map[string]string, len(names))
	for name, env := range names {
		assets[name] = os.Getenv(env)
		require.NotEmpty(t, assets[name], "set %s", env)
		require.FileExists(t, assets[name])
	}
	return assets
}

func f02PrepareRaft(t *testing.T, fixture testfixture.Fixture, root []byte, nodes []*f02VMNode) (*cb.Block, *cb.Config, [][2]*cb.Config, []*cb.Envelope) {
	t.Helper()
	genesis := testfixture.TransportGenesis(t)
	config := testfixture.Config(t, genesis)
	delete(config.GetChannelGroup().GetGroups(), "Consortiums")
	for _, group := range []*cb.ConfigGroup{config.GetChannelGroup().GetGroups()["Orderer"], config.GetChannelGroup().GetGroups()["Application"]} {
		for _, org := range group.GetGroups() {
			outer := &mb.MSPConfig{}
			require.NoError(t, proto.Unmarshal(org.GetValues()["MSP"].GetValue(), outer))
			inner := &mb.FabricMSPConfig{}
			require.NoError(t, proto.Unmarshal(outer.GetConfig(), inner))
			inner.TlsRootCerts = [][]byte{root}
			inner.TlsIntermediateCerts = nil
			outer.Config = protoutil.MarshalOrPanic(inner)
			org.GetValues()["MSP"].Value = protoutil.MarshalOrPanic(outer)
		}
	}
	metadata := &raftpb.ConfigMetadata{
		Options: &raftpb.Options{
			TickInterval: "50ms", HeartbeatTick: 1, ElectionTick: 5, MaxInflightBlocks: 4,
		},
	}
	for _, node := range nodes {
		port, err := strconv.Atoi(node.mainPort)
		require.NoError(t, err)
		metadata.Consenters = append(metadata.Consenters, &raftpb.Consenter{
			Host: "127.0.0.1", Port: uint32(port), ClientTlsCert: node.generalPair.Cert, ServerTlsCert: node.generalPair.Cert,
		})
	}
	consensusType := &ab.ConsensusType{
		Type:     "etcdraft",
		Metadata: protoutil.MarshalOrPanic(metadata),
	}
	config.GetChannelGroup().GetGroups()["Orderer"].GetValues()["ConsensusType"].Value = protoutil.MarshalOrPanic(consensusType)
	_, err := channelconfig.NewBundle(f02Channel, config, fixture.Crypto)
	require.NoError(t, err)
	genesis.Data.Data[0] = protoutil.MarshalOrPanic(fixture.Envelope(t, &cb.ConfigEnvelope{Config: config}))
	genesis.Header.DataHash = protoutil.ComputeBlockDataHash(genesis.GetData())
	base := testfixture.Config(t, genesis)
	var transitions [][2]*cb.Config
	var updates []*cb.Envelope
	for range 9 {
		envelope, err := protoutil.CreateSignedEnvelope(
			cb.HeaderType_MESSAGE, f02Channel, fixture.Fabric, &cb.Config{}, 0, 0,
		)
		require.NoError(t, err)
		updates = append(updates, envelope)
	}
	return genesis, base, transitions, updates
}

func f02ProvisionOrderer(t *testing.T, fixture testfixture.Fixture, node *f02VMNode, genesis *cb.Block, base *cb.Config, transitions [][2]*cb.Config) {
	t.Helper()
	factory, err := fileledger.New(node.ledger, coreledger.GoLevelDB, &disabled.Provider{})
	require.NoError(t, err)
	ledger, err := factory.GetOrCreate(f02Channel)
	require.NoError(t, err)
	require.NoError(t, ledger.Append(genesis))
	factory.Close()
	store, err := activation.OpenStore(node.state, nil)
	require.NoError(t, err)
	fixture.ProvisionForNode(t, store, base, node.nodeID)
	channelHash := sha256.Sum256([]byte(f02Channel))
	anchor, err := json.Marshal(hex.EncodeToString(protoutil.BlockHeaderHash(genesis.GetHeader())))
	require.NoError(t, err)
	f02WritePrivate(t, filepath.Join(node.state, "genesis-"+hex.EncodeToString(channelHash[:])), anchor)
	for version, transition := range transitions {
		authorization, err := json.Marshal(fixture.AuthorizeForNode(t, uint64(version+1), transition[0], transition[1], node.nodeID))
		require.NoError(t, err)
		f02WritePrivate(t, filepath.Join(node.state, fmt.Sprintf("approval-%x-%d", channelHash, version+2)), authorization)
	}
}

func f02StageAdmin(t *testing.T, root, name string) *f02AdminGeneration {
	t.Helper()
	dir := filepath.Join(root, name)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	ca, err := tlsgen.NewMLDSA65CA()
	require.NoError(t, err)
	server, err := ca.NewServerCertKeyPair("127.0.0.1")
	require.NoError(t, err)
	client, err := ca.NewClientCertKeyPair()
	require.NoError(t, err)
	f02WritePrivate(t, filepath.Join(dir, "server-cert.pem"), server.Cert)
	f02WritePrivate(t, filepath.Join(dir, "server-key.pem"), server.Key)
	f02WritePrivate(t, filepath.Join(dir, "client-roots.pem"), ca.CertBytes())
	descriptor := map[string]any{
		"certificate": "server-cert.pem", "private_key": "server-key.pem",
		"client_roots": "client-roots.pem", "server_name": "127.0.0.1",
		"client_leaves": []string{f02Leaf(t, client)},
	}
	encoded, err := json.Marshal(descriptor)
	require.NoError(t, err)
	f02WritePrivate(t, filepath.Join(dir, "server.json"), encoded)
	clientRoot := filepath.Join(f02Config, "clients", name+"-"+f02Leaf(t, server)[:12])
	require.NoError(t, os.MkdirAll(clientRoot, 0o700))
	caFile := filepath.Join(clientRoot, "server-roots.pem")
	clientCert := filepath.Join(clientRoot, "client-cert.pem")
	clientKey := filepath.Join(clientRoot, "client-key.pem")
	f02WritePrivate(t, caFile, ca.CertBytes())
	f02WritePrivate(t, clientCert, client.Cert)
	f02WritePrivate(t, clientKey, client.Key)
	return &f02AdminGeneration{
		name: name, serviceDir: dir, caFile: caFile, clientCert: clientCert, clientKey: clientKey,
		serverLeaf: f02Leaf(t, server), clientLeaf: f02Leaf(t, client),
	}
}

func f02WriteEnrollment(t *testing.T, fixture testfixture.Fixture, node *f02VMNode, executable string, uid, gid int) {
	t.Helper()
	require.NoError(t, os.Chmod(filepath.Dir(node.authority), 0o755))
	require.NoError(t, os.Chmod(filepath.Dir(filepath.Dir(node.authority)), 0o755))
	installed := filepath.Join(f02Install, "orderer")
	f02WritePrivate(t, filepath.Join(node.credentialRoot, "reserved"), nil)
	_ = os.Remove(filepath.Join(node.credentialRoot, "reserved"))
	store, err := activation.OpenStore(node.state, nil)
	require.NoError(t, err)
	signer := fixture.Channel(store, activation.Ledger{}).Signer.Bytes()
	policy := filepath.Join(filepath.Dir(node.authority), "policy.pub")
	f02InstallFile(t, executable, installed, 0o755)
	f02WriteRoot(t, policy, signer)
	authority, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	f02WriteRoot(t, node.authority, authority.Public().(*mldsa.PublicKey).Bytes())
	manifest := enrollment.Manifest{
		Network: testfixture.Network, Node: node.nodeID, Mode: enrollment.Protected, Generation: 1,
		Executable: installed, Arguments: []string{"start"}, Profile: "pactway-pq-tls-v1",
		PolicySigner: policy, PolicySignerDigest: fmt.Sprintf("%x", sha256.Sum256(signer)),
		StateDir: node.state, LedgerDir: node.ledger, ServiceCredentials: node.credentialRoot,
	}
	payload, err := json.Marshal(manifest)
	require.NoError(t, err)
	f02WriteRoot(t, node.manifest, f02Signed(t, authority, "fabric-pq/enrollment/v1\x00", manifest))
	f02WriteRoot(t, node.history, f02Signed(t, authority, "fabric-pq/enrollment-history/v1\x00", enrollment.History{
		Network: manifest.Network, Node: manifest.Node, Generation: 1,
		ProtectedEver: true, ManifestDigest: fmt.Sprintf("%x", sha256.Sum256(payload)),
	}))
	_ = uid
	_ = gid
}

func f02WritePair(t *testing.T, node *f02VMNode, ca []byte, configDir, mspDir string) {
	t.Helper()
	root := filepath.Join(f02Config, node.name, "fabric")
	require.NoError(t, os.MkdirAll(root, 0o755))
	f02InstallFile(t, filepath.Join(configDir, "orderer.yaml"), filepath.Join(root, "orderer.yaml"), 0o644)
	require.NoError(t, os.CopyFS(filepath.Join(root, "msp"), os.DirFS(mspDir)))
	f02WriteRoot(t, filepath.Join(root, "general-ca.pem"), ca)
	f02WriteRoot(t, filepath.Join(root, "general-cert.pem"), node.generalPair.Cert)
	key := filepath.Join(root, "general-key.pem")
	f02WritePrivate(t, key, node.generalPair.Key)
	account, err := user.Lookup(f02UserName)
	require.NoError(t, err)
	uid, err := strconv.Atoi(account.Uid)
	require.NoError(t, err)
	gid, err := strconv.Atoi(account.Gid)
	require.NoError(t, err)
	require.NoError(t, os.Chown(key, uid, gid))
	require.NoError(t, os.Chmod(key, 0o600))
}

func f02WriteUnit(t *testing.T, node *f02VMNode, includeFault bool, faultLine string) {
	t.Helper()
	config := filepath.Join(f02Config, node.name, "fabric")
	lines := []string{
		"# SPDX-License-Identifier: Apache-2.0",
		"[Unit]",
		"Description=PQ F02 managed orderer " + node.name,
		"After=network-online.target",
		"[Service]",
		"Type=exec",
		"User=" + f02UserName,
		"Group=" + f02UserName,
		"Environment=FABRIC_CFG_PATH=" + config,
		"Environment=FABRIC_LOGGING_SPEC=orderer.common.server=debug:osnadmin=debug:info",
		"Environment=ORDERER_GENERAL_BOOTSTRAPMETHOD=none",
		"Environment=ORDERER_GENERAL_LOCALMSPDIR=" + filepath.Join(config, "msp"),
		"Environment=ORDERER_GENERAL_LISTENADDRESS=127.0.0.1",
		"Environment=ORDERER_GENERAL_LISTENPORT=" + node.mainPort,
		"Environment=ORDERER_FILELEDGER_LOCATION=" + node.ledger,
		"Environment=ORDERER_GENERAL_TLS_ENABLED=true",
		"Environment=ORDERER_GENERAL_TLS_CLIENTAUTHREQUIRED=true",
		"Environment=ORDERER_GENERAL_TLS_CERTIFICATE=" + filepath.Join(config, "general-cert.pem"),
		"Environment=ORDERER_GENERAL_TLS_PRIVATEKEY=" + filepath.Join(config, "general-key.pem"),
		"Environment=ORDERER_GENERAL_TLS_ROOTCAS=" + filepath.Join(config, "general-ca.pem"),
		"Environment=ORDERER_GENERAL_TLS_CLIENTROOTCAS=" + filepath.Join(config, "general-ca.pem"),
		"Environment=ORDERER_GENERAL_CLUSTER_ROOTCAS=" + filepath.Join(config, "general-ca.pem"),
		"Environment=ORDERER_GENERAL_CLUSTER_CLIENTCERTIFICATE=" + filepath.Join(config, "general-cert.pem"),
		"Environment=ORDERER_GENERAL_CLUSTER_CLIENTPRIVATEKEY=" + filepath.Join(config, "general-key.pem"),
		"Environment=ORDERER_ADMIN_LISTENADDRESS=127.0.0.1:" + node.adminPort,
		"Environment=ORDERER_ADMIN_TLS_ENABLED=true",
		"Environment=ORDERER_ADMIN_TLS_CLIENTAUTHREQUIRED=true",
		"Environment=ORDERER_OPERATIONS_LISTENADDRESS=127.0.0.1:" + node.operationsPort,
		"Environment=ORDERER_OPERATIONS_TLS_ENABLED=true",
		"Environment=ORDERER_OPERATIONS_TLS_CERTIFICATE=" + filepath.Join(config, "general-cert.pem"),
		"Environment=ORDERER_OPERATIONS_TLS_PRIVATEKEY=" + filepath.Join(config, "general-key.pem"),
		"Environment=ORDERER_OPERATIONS_TLS_CLIENTAUTHREQUIRED=true",
		"Environment=ORDERER_OPERATIONS_TLS_CLIENTROOTCAS=" + filepath.Join(config, "general-ca.pem"),
		"Environment=ORDERER_CONSENSUS_WALDIR=" + filepath.Join(node.ledger, "wal"),
		"Environment=ORDERER_CONSENSUS_SNAPDIR=" + filepath.Join(node.ledger, "snap"),
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"ProtectHome=true",
		"PrivateTmp=true",
		"TimeoutStartSec=3m",
		"ReadWritePaths=" + node.state + " " + node.ledger,
		"ExecStart=" + filepath.Join(f02Install, "pq-launcher") + " -authority " + node.authority + " -manifest " + node.manifest + " -history " + node.history,
		"Restart=on-failure",
		"RestartSec=5s",
	}
	if includeFault {
		lines = append(lines, faultLine)
	}
	lines = append(lines, "", "[Install]", "WantedBy=multi-user.target", "")
	f02WriteRoot(t, node.fragment, []byte(strings.Join(lines, "\n")))
}

func f02RolloutConfig(t *testing.T, nodes []*f02VMNode, id, stateDir, replacement string) *rollout.Config {
	t.Helper()
	config := &rollout.Config{
		Version: rollout.FormatVersion, RolloutID: id, Network: testfixture.Network, Channel: f02Channel,
		StateDir: stateDir, LockFile: filepath.Join(stateDir, "rollout.lock"),
		OSNAdmin: f02Executable(t, filepath.Join(f02Install, "osnadmin")), MinimumQuorum: 2,
		MemberStartTimeout: 90, VerificationTimeout: 90,
		Source: rollout.SourceEvidence{
			Commit: f02Run(t, "/usr/bin/git", "-c", "safe.directory=*", "rev-parse", "HEAD"),
			Tree:   f02Run(t, "/usr/bin/git", "-c", "safe.directory=*", "rev-parse", "HEAD^{tree}"),
		},
	}
	for _, node := range nodes {
		current, next := node.next, node.third
		active := "snapshot-next"
		switch replacement {
		case "snapshot-next":
			current, next = node.active, node.next
			active = "snapshot-original"
		case "snapshot-fourth":
			current, next = node.third, node.fourth
			active = "snapshot-third"
		}
		config.Members = append(config.Members, rollout.Member{
			Name: node.name, Node: node.nodeID, Executable: f02Executable(t, filepath.Join(f02Install, "orderer")),
			Unit: rollout.Unit{
				Name: node.unit, FragmentPath: node.fragment, FragmentSHA256: f02HashFile(t, node.fragment), User: f02UserName,
				Launcher:   filepath.Join(f02Install, "pq-launcher"),
				Enrollment: rollout.EnrollmentEvidence{Authority: node.authority, Manifest: node.manifest, History: node.history},
			},
			ServiceCredentials: node.credentialRoot, ActiveSnapshot: active, ActiveServerLeaf: current.serverLeaf,
			CurrentClient: rollout.AdminAccess{
				CA: current.caFile, Certificate: current.clientCert, PrivateKey: current.clientKey, ClientLeaf: current.clientLeaf,
			},
			Replacement: rollout.SnapshotPlan{
				Name: next.name, Generation: 2, ServerLeaf: next.serverLeaf,
				AuthorizedClientLeaves: []string{next.clientLeaf}, RevokedClientLeaves: []string{current.clientLeaf},
				ReplacementClient: rollout.AdminAccess{
					CA: next.caFile, Certificate: next.clientCert, PrivateKey: next.clientKey, ClientLeaf: next.clientLeaf,
				},
			},
			AdminAddress: "127.0.0.1:" + node.adminPort, AdminServerName: "127.0.0.1",
			Delivery: node.delivery,
			Raft: rollout.RaftIdentity{
				Address: "127.0.0.1:" + node.mainPort, ClientLeaf: f02Leaf(t, node.generalPair), ServerLeaf: f02Leaf(t, node.generalPair),
			},
		})
	}
	require.NoError(t, config.Validate())
	return config
}

func f02StageDelivery(t *testing.T, node *f02VMNode, serverCA []byte, client *tlsgen.CertKeyPair) rollout.DeliveryClient {
	t.Helper()
	root := filepath.Join(f02Config, node.name, "delivery")
	mspDir := filepath.Join(f02Config, node.name, "delivery-msp")
	caFile := filepath.Join(root, "server-roots.pem")
	certFile := filepath.Join(root, "client-cert.pem")
	keyFile := filepath.Join(root, "client-key.pem")
	f02WritePrivate(t, caFile, serverCA)
	f02WritePrivate(t, certFile, client.Cert)
	f02WritePrivate(t, keyFile, client.Key)
	require.NoError(t, os.CopyFS(mspDir, os.DirFS(configtest.GetDevMspDir())))
	require.NoError(t, filepath.WalkDir(filepath.Join(mspDir, "keystore"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			return os.Chmod(path, 0o600)
		}
		return nil
	}))
	return rollout.DeliveryClient{
		Address: "127.0.0.1:" + node.mainPort, ServerName: "127.0.0.1", ServerLeaf: f02Leaf(t, node.generalPair),
		TLS: rollout.AdminAccess{
			CA: caFile, Certificate: certFile, PrivateKey: keyFile, ClientLeaf: f02Leaf(t, client),
		},
		MSPDir: mspDir, MSPID: "SampleOrg",
	}
}

func f02FeedUpdates(t *testing.T, config *rollout.Config, nodes []*f02VMNode, clientTLS *tls.Config, firstMember int, updates []*cb.Envelope) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		sequence := 0
		for sequence < len(updates) {
			state, err := f02TryState(config.StateDir)
			stoppedWindow := err == nil && state.MemberIndex >= 0 &&
				(state.Phase == rollout.PhaseStopping || state.Phase == rollout.PhaseActivating || state.Phase == rollout.PhaseStarting)
			if stoppedWindow {
				if state.MemberIndex != firstMember+sequence {
					time.Sleep(10 * time.Millisecond)
					continue
				}
				target := nodes[state.MemberIndex]
				active := f02RunOptional("/usr/bin/systemctl", "show", target.unit, "--property=ActiveState", "--value")
				pid := f02RunOptional("/usr/bin/systemctl", "show", target.unit, "--property=MainPID", "--value")
				if active == "active" || pid != "0" {
					time.Sleep(20 * time.Millisecond)
					continue
				}
				committed, err := f02CommitDuringOutage(config, nodes, target, clientTLS, updates[sequence], state.Intent.StopBlock)
				if err != nil {
					t.Logf("F02 VM commit proof failed member %d: %v", state.MemberIndex, err)
					done <- err
					return
				}
				t.Logf("F02 VM committed member %d outage block %d hash=%s", state.MemberIndex, committed.Number, committed.Hash)
				pid = f02RunOptional("/usr/bin/systemctl", "show", target.unit, "--property=MainPID", "--value")
				if pid != "0" || f02RunOptional("/usr/bin/systemctl", "show", target.unit, "--property=ActiveState", "--value") == "active" {
					done <- errors.New("retiring orderer started before the quorum update committed")
					return
				}
				sequence++
				continue
			}
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Logf("F02 VM feeder state error: %v", err)
				done <- err
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		done <- nil
	}()
	return done
}

func f02CommitDuringOutage(config *rollout.Config, nodes []*f02VMNode, target *f02VMNode, clientTLS *tls.Config, envelope *cb.Envelope, baseline rollout.BlockEvidence) (*rollout.BlockEvidence, error) {
	deadline := time.Now().Add(70 * time.Second)
	var last error
	retired := 0
	for i := range nodes {
		if nodes[i] == target {
			retired = i
			break
		}
	}
	for time.Now().Before(deadline) {
		pid := f02RunOptional("/usr/bin/systemctl", "show", target.unit, "--property=MainPID", "--value")
		if pid != "0" {
			return nil, fmt.Errorf("target orderer started before exact outage commit: %w", last)
		}
		if err := f02Broadcast(config, nodes, clientTLS, envelope); err != nil {
			last = err
		} else if committed, err := f02WaitCommit(config, nodes, retired, baseline); err == nil {
			return committed, nil
		} else {
			last = err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, fmt.Errorf("outage commit retry exhausted: %w", last)
}

func f02WaitCommit(config *rollout.Config, nodes []*f02VMNode, retired int, baseline rollout.BlockEvidence) (*rollout.BlockEvidence, error) {
	verifier := &nativeVerifier{}
	deadline := time.Now().Add(5 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		var shared *rollout.BlockEvidence
		count := 0
		for index := range nodes {
			if index == retired {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			block, err := verifier.fetch(ctx, config, &config.Members[index], "newest")
			cancel()
			if err != nil {
				last = err
				continue
			}
			if block.Number <= baseline.Number {
				last = fmt.Errorf("survivor %s remained at block %d after %d", nodes[index].name, block.Number, baseline.Number)
				continue
			}
			if shared == nil {
				shared = &block
			} else if shared.Number != block.Number || shared.Hash != block.Hash {
				last = errors.New("surviving orderers disagree on the committed block")
				continue
			}
			count++
		}
		if shared != nil && count >= config.MinimumQuorum {
			return shared, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	if last != nil {
		return nil, fmt.Errorf("surviving quorum did not commit after %s: %w", baseline.Hash, last)
	}
	return nil, fmt.Errorf("surviving quorum did not commit after %s", baseline.Hash)
}

func f02Broadcast(config *rollout.Config, nodes []*f02VMNode, tlsConfig *tls.Config, envelope *cb.Envelope) error {
	deadline := time.Now().Add(5 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		for _, node := range nodes {
			conn, err := grpc.NewClient("127.0.0.1:"+node.mainPort, grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig.Clone())))
			if err != nil {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			stream, err := ab.NewAtomicBroadcastClient(conn).Broadcast(ctx)
			if err == nil {
				err = stream.Send(envelope)
			}
			var response *ab.BroadcastResponse
			if err == nil {
				response, err = stream.Recv()
			}
			cancel()
			_ = conn.Close()
			if err == nil && response.GetStatus() == cb.Status_SUCCESS {
				return nil
			}
			if err != nil {
				last = err
			} else {
				last = fmt.Errorf("broadcast status %s: %s", response.GetStatus(), response.GetInfo())
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("no Raft quorum accepted config update for %s: %w", config.Channel, last)
}

func f02WaitAdmin(t *testing.T, node *f02VMNode, admin *f02AdminGeneration) {
	t.Helper()
	require.Eventually(t, func() bool {
		return f02AdminReady(node, admin)
	}, 60*time.Second, 200*time.Millisecond)
}

func f02AdminReady(node *f02VMNode, admin *f02AdminGeneration) bool {
	return f02AdminHTTP(node, admin, true)
}

func f02AdminResponding(node *f02VMNode, admin *f02AdminGeneration) bool {
	return f02AdminHTTP(node, admin, false)
}

func f02AdminHTTP(node *f02VMNode, admin *f02AdminGeneration, requireActive bool) bool {
	caPEM, err := os.ReadFile(admin.caFile)
	if err != nil {
		return false
	}
	pair, err := tls.LoadX509KeyPair(admin.clientCert, admin.clientKey)
	if err != nil {
		return false
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return false
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}}
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport, Timeout: 500 * time.Millisecond}).Get("https://127.0.0.1:" + node.adminPort + "/participation/v1/channels/" + f02Channel)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	var info types.ChannelInfo
	return response.StatusCode == http.StatusOK &&
		json.NewDecoder(response.Body).Decode(&info) == nil &&
		(!requireActive || info.Status == types.StatusActive)
}

func f02Supervisor(t *testing.T, binary string, args ...string) string {
	t.Helper()
	command := exec.Command(binary, args...)
	data, err := command.CombinedOutput()
	require.NoError(t, err, "%s", data)
	return strings.TrimSpace(string(data))
}

func f02SupervisorExpectFailure(t *testing.T, binary string, args ...string) string {
	t.Helper()
	command := exec.Command(binary, args...)
	data, err := command.CombinedOutput()
	require.Error(t, err, "output: "+string(data))
	return strings.TrimSpace(string(data))
}

func f02TryState(stateDir string) (*rollout.State, error) {
	data, err := os.ReadFile(filepath.Join(stateDir, "rollout-state.json"))
	if err != nil {
		return nil, err
	}
	var state rollout.State
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, err
	}
	return &state, nil
}

func f02ReadState(t *testing.T, stateDir string) *rollout.State {
	t.Helper()
	state, err := f02TryState(stateDir)
	require.NoError(t, err)
	return state
}

func f02ClientTLS(t *testing.T, caPEM []byte, pair *tlsgen.CertKeyPair) *tls.Config {
	t.Helper()
	cert, err := tls.X509KeyPair(pair.Cert, pair.Key)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(caPEM))
	return &tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{cert},
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
}

func f02Executable(t *testing.T, path string) rollout.Executable {
	t.Helper()
	return rollout.Executable{Path: path, SHA256: f02HashFile(t, path)}
}

func f02HashFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func f02Signed(t *testing.T, key *mldsa.PrivateKey, domain string, value any) []byte {
	t.Helper()
	payload, err := json.Marshal(value)
	require.NoError(t, err)
	signature, err := key.Sign(rand.Reader, append([]byte(domain), payload...), nil)
	require.NoError(t, err)
	encoded, err := json.Marshal(enrollment.Envelope{Payload: payload, Signature: signature})
	require.NoError(t, err)
	return encoded
}

func f02Select(t *testing.T, root, marker, snapshot string) {
	t.Helper()
	temp := filepath.Join(root, marker+"-new")
	f02WritePrivate(t, temp, []byte(snapshot+"\n"))
	info, err := os.Stat(root)
	require.NoError(t, err)
	owner := info.Sys().(*syscall.Stat_t)
	require.NoError(t, os.Chown(temp, int(owner.Uid), int(owner.Gid)))
	require.NoError(t, os.Rename(temp, filepath.Join(root, marker)))
}

func f02Leaf(t *testing.T, pair *tlsgen.CertKeyPair) string {
	t.Helper()
	certificate, err := tls.X509KeyPair(pair.Cert, pair.Key)
	require.NoError(t, err)
	return fmt.Sprintf("%x", sha256.Sum256(certificate.Certificate[0]))
}

func f02WriteJSON(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	require.NoError(t, err)
	f02WriteRoot(t, path, data)
}

func f02WriteRoot(t *testing.T, path string, data []byte) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, data, 0o644))
}

func f02WritePrivate(t *testing.T, path string, data []byte) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, data, 0o600))
}

func f02InstallFile(t *testing.T, source, destination string, mode fs.FileMode) {
	t.Helper()
	data, err := os.ReadFile(source)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(destination), 0o755))
	require.NoError(t, os.WriteFile(destination, data, mode))
}

func f02ChownTree(t *testing.T, root string, uid, gid int) {
	t.Helper()
	require.NoError(t, filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Chown(path, uid, gid)
	}))
}

func f02Run(t *testing.T, name string, args ...string) string {
	t.Helper()
	data, err := exec.Command(name, args...).CombinedOutput()
	require.NoError(t, err, "%s: %s", name, data)
	return strings.TrimSpace(string(data))
}

func f02RunOptional(name string, args ...string) string {
	data, _ := exec.Command(name, args...).CombinedOutput()
	return strings.TrimSpace(string(data))
}

var _ *syscall.Stat_t
