// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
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

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/hyperledger/fabric/core/config/configtest"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/rollout"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
)

const pq45Service = "fabric-pq"

func TestPQ45CandidateLifecycle(t *testing.T) {
	if os.Getenv("PQ45_VM_ROOT") == "" {
		t.Skip("requires scripts/pq45-candidate.sh on a disposable systemd VM")
	}
	require.Zero(t, os.Geteuid())
	require.DirExists(t, "/run/systemd/system")
	requireCCAASProcessInputs(t)
	testPQ40B2ManagedThreeOrderers(t, os.Getenv("PQ40E_MANAGED_PEER"), false, false, managedPeerCCAASPublication, "")
}

func pq45Record(t *testing.T, caseID string, details any) {
	t.Helper()
	data, err := json.Marshal(details)
	require.NoError(t, err)
	t.Logf("PQ45_CASE %s %s", caseID, data)
}

func pq45Environment(env []string, key string) string {
	for _, item := range slices.Backward(env) {
		if value, ok := strings.CutPrefix(item, key+"="); ok {
			return value
		}
	}
	return ""
}

func pq45Enrollment(env []string) rollout.EnrollmentEvidence {
	return rollout.EnrollmentEvidence{
		Authority: pq45Environment(env, "PQ40E_AUTHORITY"),
		Manifest:  pq45Environment(env, "PQ40E_MANIFEST"),
		History:   pq45Environment(env, "PQ40E_HISTORY"),
	}
}

func pq45LaunchCommand(ctx context.Context, env []string) *exec.Cmd {
	launcher := os.Getenv("PQ45_LAUNCHER")
	if launcher == "" {
		return exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPQ40EManagedOrdererRestart$")
	}
	paths := pq45Enrollment(env)
	return exec.CommandContext(ctx, launcher, "-authority", paths.Authority, "-manifest", paths.Manifest, "-history", paths.History)
}

func pq45Systemctl(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "/usr/bin/systemctl", args...).CombinedOutput()
	require.NoError(t, err, "%s", output)
	return strings.TrimSpace(string(output))
}

func pq45StartOrderer(t *testing.T, node *managedRaftNode, index int) {
	t.Helper()
	account, err := user.Lookup(pq45Service)
	require.NoError(t, err)
	uid, err := strconv.Atoi(account.Uid)
	require.NoError(t, err)
	gid, err := strconv.Atoi(account.Gid)
	require.NoError(t, err)
	own := func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Chown(path, uid, gid)
	}
	for _, path := range []string{node.state, node.ledger, node.b3Admin.dir} {
		require.NoError(t, filepath.WalkDir(path, own))
	}
	require.NoError(t, os.Chown(filepath.Join(node.root, "tls.key"), uid, gid))
	for _, name := range []string{"tls.crt", "ca.crt", "enrollment/authority", "enrollment/manifest", "enrollment/history", "enrollment/policy.pub"} {
		require.NoError(t, os.Chmod(filepath.Join(node.root, name), 0o644))
	}
	require.NoError(t, os.Chmod(node.root, 0o755))
	config := filepath.Join(node.root, "fabric")
	require.NoError(t, os.Mkdir(config, 0o755))
	ordererConfig, err := os.ReadFile(filepath.Join(configtest.GetDevConfigDir(), "orderer.yaml"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(config, "orderer.yaml"), ordererConfig, 0o644))
	msp := filepath.Join(config, "msp")
	require.NoError(t, os.CopyFS(msp, os.DirFS(configtest.GetDevMspDir())))
	require.NoError(t, filepath.WalkDir(msp, own))
	node.unit = fmt.Sprintf("fabric-pq45-orderer-%d.service", index)
	node.fragment = filepath.Join("/etc/systemd/system", node.unit)
	node.log, err = os.Create(filepath.Join(node.root, "orderer.log"))
	require.NoError(t, err)
	lines := []string{
		"[Service]", "Type=exec", "User=" + pq45Service, "Group=" + pq45Service,
		"Restart=on-failure", "RestartSec=2", "TimeoutStartSec=3min",
		"NoNewPrivileges=true", "ProtectSystem=strict", "ProtectHome=true", "PrivateTmp=true",
		"ReadWritePaths=" + node.state + " " + node.ledger,
		"StandardOutput=append:" + node.log.Name(), "StandardError=inherit",
		"Environment=GOFIPS140=off", "Environment=FABRIC_CFG_PATH=" + config,
		"Environment=ORDERER_GENERAL_LOCALMSPDIR=" + msp,
	}
	for _, item := range node.env {
		if strings.HasPrefix(item, "ORDERER_") && !strings.HasPrefix(item, "ORDERER_GENERAL_LOCALMSPDIR=") {
			lines = append(lines, "Environment="+item)
		}
	}
	lines = append(lines, "Environment=FABRIC_LOGGING_SPEC="+pq45Environment(node.env, "FABRIC_LOGGING_SPEC"))
	evidence := pq45Enrollment(node.env)
	lines = append(lines, fmt.Sprintf("ExecStart=%s -authority %s -manifest %s -history %s",
		os.Getenv("PQ45_LAUNCHER"), evidence.Authority, evidence.Manifest, evidence.History))
	require.NoError(t, os.WriteFile(node.fragment, []byte(strings.Join(lines, "\n")+"\n"), 0o644))
	t.Cleanup(func() {
		_ = exec.Command("/usr/bin/systemctl", "stop", node.unit).Run()
		_ = os.Remove(node.fragment)
		_ = exec.Command("/usr/bin/systemctl", "daemon-reload").Run()
		_ = node.log.Close()
	})
	pq45Systemctl(t, "daemon-reload")
	pq45Systemctl(t, "start", node.unit)
}

func pq45HashFile(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	require.NoError(t, err)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func pq45Rollout(t *testing.T, nodes []*managedRaftNode, ca tlsgen.CA, client *tlsgen.CertKeyPair,
	invoke func(string) uint64, selectMember func(int), fetch func(int, uint64) *cb.Block,
) {
	t.Helper()
	root := os.Getenv("PQ45_VM_ROOT")
	stateDir := filepath.Join(root, "rollout")
	require.NoError(t, os.Mkdir(stateDir, 0o700))
	executable := func(path string) rollout.Executable {
		return rollout.Executable{Path: path, SHA256: pq45HashFile(t, path)}
	}
	config := rollout.Config{
		Version: rollout.FormatVersion, RolloutID: "pq45-candidate", Network: testfixture.Network, Channel: testfixture.ChannelID,
		StateDir: stateDir, LockFile: filepath.Join(stateDir, "rollout.lock"), OSNAdmin: executable(os.Getenv("PQ40B3_OSNADMIN")),
		MinimumQuorum: 2, MemberStartTimeout: 150, VerificationTimeout: 90,
		Source: rollout.SourceEvidence{Commit: os.Getenv("PQ45_COMMIT"), Tree: os.Getenv("PQ45_TREE")},
	}
	for i, node := range nodes {
		path := filepath.Join(root, fmt.Sprintf("supervisor-%d", i))
		require.NoError(t, os.Mkdir(path, 0o700))
		stage := func(name string, root []byte, pair *tlsgen.CertKeyPair) rollout.AdminAccess {
			return rollout.AdminAccess{
				CA: b3Write(t, path, name+"-ca", root), Certificate: b3Write(t, path, name+"-cert", pair.Cert),
				PrivateKey: b3Write(t, path, name+"-key", pair.Key), ClientLeaf: b3Leaf(t, pair),
			}
		}
		msp := filepath.Join(path, "msp")
		require.NoError(t, os.CopyFS(msp, os.DirFS(configtest.GetDevMspDir())))
		private, err := os.ReadDir(filepath.Join(msp, "keystore"))
		require.NoError(t, err)
		for _, key := range private {
			require.NoError(t, os.Chmod(filepath.Join(msp, "keystore", key.Name()), 0o600))
		}
		current, next := node.b3Admin.current, node.b3Admin.next
		original := stage("admin-original", current.ca.CertBytes(), current.client)
		replacement := stage("admin-replacement", next.ca.CertBytes(), next.client)
		delivery := stage("deliver", ca.CertBytes(), client)
		unit, err := os.ReadFile(node.fragment)
		require.NoError(t, err)
		// F02 observes a real outage while start is pending and both survivors can commit.
		unit = append(unit, "ExecStartPre=/usr/bin/sleep 70\n"...)
		require.NoError(t, os.WriteFile(node.fragment, unit, 0o644))
		b3Select(t, node.b3Admin.dir, "staged", "snapshot-next")
		require.NoError(t, os.Chown(filepath.Join(node.b3Admin.dir, "staged"), intUID(t), -1))
		leaf := b3Leaf(t, node.pair)
		config.Members = append(config.Members, rollout.Member{
			Name: fmt.Sprintf("orderer-%d", i), Node: fmt.Sprintf("proof-orderer-%d", i),
			Executable: executable(os.Getenv("PQ40E_MANAGED_ORDERER")),
			Unit: rollout.Unit{
				Name: node.unit, FragmentPath: node.fragment, FragmentSHA256: pq45HashFile(t, node.fragment),
				User: pq45Service, Launcher: os.Getenv("PQ45_LAUNCHER"), Enrollment: pq45Enrollment(node.env),
			},
			ServiceCredentials: node.b3Admin.dir, ActiveSnapshot: "snapshot-original", ActiveServerLeaf: b3Leaf(t, current.server),
			CurrentClient: original, Replacement: rollout.SnapshotPlan{
				Name: "snapshot-next", Generation: 2,
				ServerLeaf: b3Leaf(t, next.server), AuthorizedClientLeaves: []string{replacement.ClientLeaf},
				RevokedClientLeaves: []string{original.ClientLeaf}, ReplacementClient: replacement,
			},
			AdminAddress: "127.0.0.1:" + node.admin, AdminServerName: "127.0.0.1",
			Delivery: rollout.DeliveryClient{
				Address: "127.0.0.1:" + node.port, ServerName: "127.0.0.1",
				ServerLeaf: leaf, TLS: delivery, MSPDir: msp, MSPID: "SampleOrg",
			},
			Raft: rollout.RaftIdentity{Address: "127.0.0.1:" + node.raftPort, ClientLeaf: leaf, ServerLeaf: leaf},
		})
	}
	pq45Systemctl(t, "daemon-reload")
	require.NoError(t, config.Validate())
	data, err := json.Marshal(config)
	require.NoError(t, err)
	plan := b3Write(t, root, "rollout.json", data)
	supervisor := func(action string) *exec.Cmd {
		return exec.CommandContext(t.Context(), os.Getenv("PQ45_SUPERVISOR"), action, "-config", plan)
	}
	out, err := supervisor("prepare").CombinedOutput()
	require.NoError(t, err, "%s", out)
	var blocks []uint64
	for i, node := range nodes {
		member := config.Members[i]
		node.b3Admin.current.checkCLI(t, member.AdminAddress)
		held := node.b3Admin.current.holdConnection(t, member.AdminAddress)
		step := supervisor("step")
		var output bytes.Buffer
		step.Stdout, step.Stderr = &output, &output
		require.NoError(t, step.Start())
		t.Cleanup(func() { _ = step.Process.Kill() })
		require.Eventually(t, func() bool {
			return pq45Systemctl(t, "show", node.unit, "--property=ActiveState", "--value") == "activating" &&
				pq45Systemctl(t, "show", node.unit, "--property=MainPID", "--value") == "0"
		}, 45*time.Second, 100*time.Millisecond)
		require.NoError(t, held.SetReadDeadline(time.Now().Add(3*time.Second)))
		_, err := held.Read(make([]byte, 1))
		require.Error(t, err)
		if timeout, ok := errors.AsType[net.Error](err); ok {
			require.False(t, timeout.Timeout(), "retired admin stream timed out")
		}
		require.NoError(t, held.Close())
		selectMember(i)
		block := invoke(fmt.Sprintf("pq45-outage-%d", i))
		require.Equal(t, "0", pq45Systemctl(t, "show", node.unit, "--property=MainPID", "--value"))
		require.NoError(t, step.Wait(), "%s", output.String())
		refusal := "F02 revoked admin client_leaf=" + member.CurrentClient.ClientLeaf +
			" server_leaf=" + member.Replacement.ServerLeaf + " result="
		require.True(t, slices.ContainsFunc(strings.Split(output.String(), "\n"), func(line string) bool {
			return strings.HasPrefix(line, refusal) && strings.Contains(line, "remote error: tls:")
		}), "supervisor did not record a fresh remote TLS refusal for %s", member.Name)
		node.b3Admin.current = node.b3Admin.next
		node.b3Admin.current.checkCLI(t, member.AdminAddress)
		blocks = append(blocks, block)
		pq45Record(t, fmt.Sprintf("f02-member-%d", i), map[string]any{
			"block": block, "retired_admin_leaf": member.CurrentClient.ClientLeaf,
			"replacement_server_leaf": member.Replacement.ServerLeaf, "quorum": 2, "remote_tls_refusal": true,
		})
	}
	store, err := rollout.NewStore(stateDir)
	require.NoError(t, err)
	state, err := store.Load(&config)
	require.NoError(t, err)
	require.Equal(t, rollout.PhaseComplete, state.Phase)
	require.Len(t, state.Verified, len(nodes))
	selectMember(-1)
	blocks = append(blocks, invoke("pq45-after-rollout"))
	var hashes []string
	for _, number := range blocks {
		block := fetch(0, number)
		hash := protoutil.BlockHeaderHash(block.GetHeader())
		dataHash, err := protoutil.BlockDataHash(block.GetData())
		require.NoError(t, err)
		require.Equal(t, block.GetHeader().GetDataHash(), dataHash)
		for i := 1; i < len(nodes); i++ {
			delivered := fetch(i, number)
			// Raft block metadata contains member-local signatures.
			require.Equal(t, hash, protoutil.BlockHeaderHash(delivered.GetHeader()), "orderer %d header for block %d", i, number)
			require.True(t, proto.Equal(block.GetData(), delivered.GetData()), "orderer %d transactions for block %d", i, number)
		}
		hashes = append(hashes, hex.EncodeToString(hash))
	}
	pq45Record(t, "f02-rejoin", map[string]any{"blocks": blocks, "hashes": hashes, "members": len(nodes)})
}

func intUID(t *testing.T) int {
	t.Helper()
	account, err := user.Lookup(pq45Service)
	require.NoError(t, err)
	uid, err := strconv.Atoi(account.Uid)
	require.NoError(t, err)
	return uid
}

func pq45PeerBlock(t *testing.T, peer *managedOrgPeer, fixture testfixture.Fixture, number uint64) *cb.Block {
	t.Helper()
	position := &ab.SeekPosition{Type: &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: number}}}
	request, err := protoutil.CreateSignedEnvelopeWithTLSBinding(cb.HeaderType_DELIVER_SEEK_INFO, testfixture.ChannelID,
		fixture.Fabric, &ab.SeekInfo{Start: position, Stop: position, Behavior: ab.SeekInfo_BLOCK_UNTIL_READY}, 0, 0, peer.clientHash[:])
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	stream, err := pb.NewDeliverClient(peer.conn).Deliver(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(request))
	response, err := stream.Recv()
	require.NoError(t, err)
	block := response.GetBlock()
	require.NotNil(t, block)
	require.Equal(t, number, block.GetHeader().GetNumber())
	return block
}

func pq45ReloadPeers(t *testing.T, peers []*managedOrgPeer, ca tlsgen.CA, fixture testfixture.Fixture) {
	t.Helper()
	held := make([]func(), len(peers))
	for i, peer := range peers {
		held[i] = holdManagedPeerDeliver(t, peer, fixture, testfixture.ChannelID)
	}
	staged := stageManagedPeerTLSLeaves(t, peers, ca)
	for i, peer := range peers {
		require.NoError(t, peer.process.Signal(syscall.SIGHUP))
		held[i]()
		b3WaitLog(t, peer.logPath, "Published managed peer TLS rotation")
		require.Equal(t, staged[i].pid, peer.process.Pid)
		pq45SetPeerTLS(t, peer, staged[i])
	}
}

func pq45SetPeerTLS(t *testing.T, peer *managedOrgPeer, staged stagedManagedPeerLeaves) {
	t.Helper()
	config := peer.clientTLS.Clone()
	config.Certificates = []tls.Certificate{staged.client}
	probe, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", peer.address, config)
	require.NoError(t, err, "%s fresh handshake after TLS reload", peer.mspID)
	state := probe.ConnectionState()
	require.NoError(t, probe.Close())
	verifyManagedTLSState(t, peer.mspID+" reloaded listener", &state, nil)
	require.Equal(t, staged.serverHash, sha256.Sum256(state.VerifiedChains[0][0].Raw),
		"%s did not present the staged server TLS leaf", peer.mspID)

	peer.clientTLS = config
	peer.clientHash = staged.clientHash
	peer.serverHash = staged.serverHash
	require.NoError(t, peer.conn.Close())
	peer.conn, err = grpc.NewClient(peer.address, grpc.WithTransportCredentials(credentials.NewTLS(config.Clone())))
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer.conn.Close() })
}

func pq45RequireServingBlock(t *testing.T, block *cb.Block, tx *cb.Envelope) {
	t.Helper()
	require.True(t, slices.ContainsFunc(block.GetData().GetData(), func(data []byte) bool {
		envelope, err := protoutil.GetEnvelopeFromBlock(data)
		return err == nil && proto.Equal(envelope, tx)
	}), "exact transaction envelope missing from block %d", block.GetHeader().GetNumber())
}

func pq45ExerciseCandidate(t *testing.T, peerBinary string, fixture testfixture.Fixture, peers []*managedOrgPeer,
	nodes []*managedRaftNode, genesis *cb.Block, ca tlsgen.CA, client *tlsgen.CertKeyPair, clientTLS *tls.Config, clientHash [32]byte,
	transitions [][2]*cb.Config, update, updateAfterRestart, rotation *cb.ConfigEnvelope,
	commitConfig func(*cb.ConfigEnvelope, uint64), configs func(uint64, uint64) []*cb.Block, port func() string,
) {
	t.Helper()
	fetch := func(member int, number uint64) *cb.Block {
		node := nodes[member]
		conn, err := grpc.NewClient("127.0.0.1:"+node.port, grpc.WithTransportCredentials(credentials.NewTLS(clientTLS.Clone())))
		require.NoError(t, err)
		defer conn.Close()
		_, block := managedDeliver(t, ab.NewAtomicBroadcastClient(conn), fixture, testfixture.ChannelID, number, clientHash[:])
		return block
	}
	for i, node := range nodes {
		block := fetch(i, 0)
		require.Equal(t, protoutil.BlockHeaderHash(genesis.GetHeader()), protoutil.BlockHeaderHash(block.GetHeader()))
		pq45StrictOrderer(t, "127.0.0.1:"+node.port, clientTLS)
	}
	pq45Record(t, "fresh-genesis", map[string]any{
		"block": 0, "block_hash": hex.EncodeToString(protoutil.BlockHeaderHash(genesis.GetHeader())),
		"capability": "PactwayPQTransportV1", "peer_orgs": 2, "orderers": 3,
	})
	commitConfig(update, 1)
	configs(1, 1)
	commitConfig(updateAfterRestart, 2)
	configs(2, 2)
	offline, leader := -1, -1
	selectMember := func(retired int) {
		offline = retired
		logs := make(map[int]string)
		for i, node := range nodes {
			if i != retired {
				logs[i+1] = node.log.Name()
			}
		}
		leader = b3WaitRaftLeader(t, logs) - 1
	}
	selectMember(-1)
	submit := func(tx *cb.Envelope) {
		retired := ""
		if offline >= 0 {
			retired = "127.0.0.1:" + nodes[offline].raftPort
		}
		b3Broadcast(t, "127.0.0.1:"+nodes[leader].port, retired, clientTLS, tx)
	}
	publication := func(number uint64) *cb.Config {
		commitConfig(rotation, number)
		for _, block := range configs(number, rotation.GetConfig().GetSequence()) {
			require.True(t, proto.Equal(rotation.GetConfig(), testfixture.Config(t, block)))
		}
		requireMixedServingConfig(t, peers[1], testfixture.ChannelID, rotation.GetConfig())
		selectMember(-1)
		return rotation.GetConfig()
	}
	confirm := func(number uint64, _ string, tx *cb.Envelope) {
		var hash []byte
		for i := range nodes {
			if i == offline {
				continue
			}
			block := fetch(i, number)
			pq45RequireServingBlock(t, block, tx)
			digest := protoutil.BlockHeaderHash(block.GetHeader())
			if hash != nil {
				require.Equal(t, hash, digest)
			}
			hash = digest
		}
	}
	invoke := exerciseB3CCAAS(t, peerBinary, fixture, peers, genesis, ca, transitions, submit, port, publication, confirm)
	pq45Rollout(t, nodes, ca, client, invoke, selectMember, fetch)
}

func pq45StrictOrderer(t *testing.T, address string, config *tls.Config) {
	t.Helper()
	weak := config.Clone()
	weak.CurvePreferences = []tls.CurveID{tls.X25519}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}, "tcp", address, weak)
	if conn != nil {
		_ = conn.Close()
	}
	require.ErrorContains(t, err, "handshake")
}
