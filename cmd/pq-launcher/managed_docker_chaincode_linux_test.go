// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	lb "github.com/hyperledger/fabric-protos-go-apiv2/peer/lifecycle"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/hyperledger/fabric/core/config/configtest"
	"github.com/hyperledger/fabric/core/container/dockercontroller"
	"github.com/hyperledger/fabric/integration/chaincode/kvexecutor"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/msp"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestPQ40B2ManagedDockerChaincode(t *testing.T) {
	peer := os.Getenv("PQ40E_MANAGED_PEER")
	if peer == "" || os.Getenv("PQ40E_MANAGED_ORDERER") == "" || os.Getenv("PQ40B2_DOCKER_BUILDER") == "" {
		t.Skip("set PQ40E_MANAGED_PEER, PQ40E_MANAGED_ORDERER and PQ40B2_DOCKER_BUILDER")
	}
	testPQ40B2ManagedThreeOrderers(t, peer, false, false, managedPeerDockerChaincode, "")
}

func exerciseManagedDockerChaincode(t *testing.T, peerBinary string, fixture testfixture.Fixture, peers []*managedOrgPeer,
	genesis *cb.Block, ca tlsgen.CA, transitions [][2]*cb.Config, submit func(*cb.Envelope),
) {
	t.Helper()
	endpoint := os.Getenv("DOCKER_HOST")
	if endpoint == "" {
		endpoint = "unix:///var/run/docker.sock"
	}
	runtimeImage := os.Getenv("PQ40B2_DOCKER_RUNTIME")
	if runtimeImage == "" {
		runtimeImage = "debian:bookworm-slim"
	}
	docker := func(args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, "docker", append([]string{"--host", endpoint}, args...)...).CombinedOutput()
	}
	engine, err := docker("version", "--format", "{{.Server.Os}}/{{.Server.Arch}} {{.Server.Version}}")
	require.NoError(t, err, "%s", engine)
	require.Contains(t, string(engine), "linux/")
	t.Logf("Docker engine %s", strings.TrimSpace(string(engine)))
	networkID := fmt.Sprintf("pq40b2-n22-%d", os.Getpid())
	for _, peer := range peers {
		peer.extraEnv = []string{
			"CORE_VM_ENDPOINT=" + endpoint, "CORE_VM_DOCKER_HOSTCONFIG_NETWORKMODE=host",
			"CORE_CHAINCODE_BUILDER=" + os.Getenv("PQ40B2_DOCKER_BUILDER"), "CORE_CHAINCODE_GOLANG_RUNTIME=" + runtimeImage,
			"CORE_CHAINCODE_GOLANG_DYNAMICLINK=true", "CORE_PEER_ID=" + peer.node, "CORE_PEER_NETWORKID=" + networkID,
			"FABRIC_LOGGING_SPEC=chaincode.platform=info:chaincode=debug:info",
		}
		peer.start(t, peerBinary, fixture, genesis, ca, transitions)
	}

	makeProposal := func(signer msp.SigningIdentity, channel, name string, args ...[]byte) (*pb.Proposal, *pb.SignedProposal, string) {
		t.Helper()
		creator, err := signer.Serialize()
		require.NoError(t, err)
		proposal, txID, err := protoutil.CreateChaincodeProposal(cb.HeaderType_ENDORSER_TRANSACTION, channel,
			&pb.ChaincodeInvocationSpec{ChaincodeSpec: &pb.ChaincodeSpec{
				ChaincodeId: &pb.ChaincodeID{Name: name}, Input: &pb.ChaincodeInput{Args: args},
			}}, creator)
		require.NoError(t, err)
		signed, err := protoutil.GetSignedProposal(proposal, signer)
		require.NoError(t, err)
		return proposal, signed, txID
	}
	endorse := func(node *managedOrgPeer, signed *pb.SignedProposal, timeout time.Duration) *pb.ProposalResponse {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		defer cancel()
		response, err := pb.NewEndorserClient(node.conn).ProcessProposal(ctx, signed)
		require.NoError(t, err, "%s", node.mspID)
		require.Equal(t, int32(200), response.GetResponse().GetStatus(), "%s: %s", node.mspID, response.GetResponse().GetMessage())
		return response
	}
	chaincodePackage := packageManagedDockerChaincode(t, peerBinary)
	var packageID string
	for _, node := range peers {
		_, signed, _ := makeProposal(node.admin, "", "_lifecycle", []byte("InstallChaincode"),
			protoutil.MarshalOrPanic(&lb.InstallChaincodeArgs{ChaincodeInstallPackage: chaincodePackage}))
		installed := &lb.InstallChaincodeResult{}
		require.NoError(t, proto.Unmarshal(endorse(node, signed, 4*time.Minute).GetResponse().GetPayload(), installed))
		require.NotEmpty(t, installed.GetPackageId())
		if packageID == "" {
			packageID = installed.GetPackageId()
		}
		require.Equal(t, packageID, installed.GetPackageId())
		vm := &dockercontroller.DockerVM{PeerID: node.node, NetworkID: networkID}
		image, err := vm.GetVMNameForDocker(packageID)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, _ = docker("container", "rm", "-f", vm.GetVMName(packageID))
			_, _ = docker("image", "rm", image)
		})
		t.Logf("%s installed %s in Docker image %s", node.mspID, packageID, image)
	}
	const name = "n22-docker-kv"
	exerciseManagedLifecycleTransaction(t, peers, fixture, submit, name, packageID)

	const key, value = "n22-proof", "strict-shim-committed"
	encode := func(values ...kvexecutor.KVData) []byte {
		t.Helper()
		payload, err := json.Marshal(values)
		require.NoError(t, err)
		return []byte(base64.StdEncoding.EncodeToString(payload))
	}
	proposal, signed, txID := makeProposal(fixture.Fabric, testfixture.ChannelID, name, []byte("readWriteKVs"),
		encode(), encode(kvexecutor.KVData{Key: key, Value: value}))
	var responses []*pb.ProposalResponse
	for _, node := range peers {
		responses = append(responses, endorse(node, signed, 75*time.Second))
	}
	transaction, err := protoutil.CreateSignedTx(proposal, fixture.Fabric, responses...)
	require.NoError(t, err)
	submit(transaction)
	for _, node := range peers {
		verifyManagedTransactionCommitted(t, t.Context(), node, fixture, testfixture.ChannelID, txID)
	}

	_, signedQuery, queryID := makeProposal(fixture.Fabric, testfixture.ChannelID, name, []byte("readWriteKVs"),
		encode(kvexecutor.KVData{Key: key}), encode())
	for _, node := range peers {
		response := endorse(node, signedQuery, 20*time.Second)
		var state []kvexecutor.KVData
		require.NoError(t, json.Unmarshal(response.GetResponse().GetPayload(), &state))
		require.Len(t, state, 1)
		require.Equal(t, key, state[0].Key)
		require.Equal(t, value, state[0].Value)

		vm := &dockercontroller.DockerVM{PeerID: node.node, NetworkID: networkID}
		container := vm.GetVMName(packageID)
		inspect, err := docker("inspect", "--type=container", "--format", "{{.Id}} {{.Image}} {{.State.Running}} {{json .Config.Env}}", container)
		require.NoError(t, err, "%s", inspect)
		identity := strings.SplitN(strings.TrimSpace(string(inspect)), " ", 4)
		require.Len(t, identity, 4)
		require.Equal(t, "true", identity[2])
		var environment []string
		require.NoError(t, json.Unmarshal([]byte(identity[3]), &environment))
		require.Contains(t, environment, pqtls.ProfileEnv+"="+pqtls.ProfileV1)

		leafFile := filepath.Join(t.TempDir(), "shim.crt")
		output, err := docker("cp", container+":"+dockercontroller.TLSClientCertFile, leafFile)
		require.NoError(t, err, "%s", output)
		encodedLeaf, err := os.ReadFile(leafFile)
		require.NoError(t, err)
		leaf, _ := pem.Decode(encodedLeaf)
		require.NotNil(t, leaf)
		digest := fmt.Sprintf("%x", sha256.Sum256(leaf.Bytes))
		written := managedShimTransactionTransport(t, node, packageID, txID, digest)
		read := managedShimTransactionTransport(t, node, packageID, queryID, digest)
		require.Equal(t, written, read, "query and committed write should use the same running shim")
		t.Logf("%s container=%s image=%s returned committed state %s=%s", node.mspID, identity[0], identity[1], key, value)
	}
}

func managedShimTransactionTransport(t *testing.T, node *managedOrgPeer, packageID, txID, digest string) string {
	t.Helper()
	data, err := os.ReadFile(node.logPath)
	require.NoError(t, err)
	prefix := fmt.Sprintf("Shim completed transaction tls channel=%s txid=%s package=%s local=%s remote=",
		testfixture.ChannelID, txID, packageID, node.chaincode)
	suffix := fmt.Sprintf(" leaf=%s version=0x304 group=X25519MLKEM768 resumed=false", digest)
	for line := range strings.SplitSeq(string(data), "\n") {
		_, fields, found := strings.Cut(line, prefix)
		if remote, match := strings.CutSuffix(fields, suffix); found && match && remote != "" {
			t.Log(prefix + fields)
			return remote
		}
	}
	t.Fatalf("%s did not attribute shim transaction %s to the running Docker container's verified TLS leaf", node.mspID, txID)
	return ""
}

func packageManagedDockerChaincode(t *testing.T, peerBinary string) []byte {
	t.Helper()
	root := filepath.Dir(configtest.GetDevConfigDir())
	stage := t.TempDir()
	// Include the fixture and this checkout's vendored Go shim rather than
	// allowing the Docker builder to resolve a public, unpatched module.
	for _, file := range []string{"go.mod", "go.sum"} {
		data, err := os.ReadFile(filepath.Join(root, file))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(stage, file), data, 0o600))
	}
	const source = "integration/chaincode/kvexecutor"
	for _, dir := range []string{"vendor", source} {
		require.NoError(t, os.CopyFS(filepath.Join(stage, dir), os.DirFS(filepath.Join(root, dir))))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	pkg := filepath.Join(t.TempDir(), "chaincode.tar.gz")
	command := exec.CommandContext(ctx, peerBinary, "lifecycle", "chaincode", "package", pkg,
		"--path", filepath.Join(stage, source, "cmd"), "--lang", "golang", "--label", "n22-docker-kv")
	command.Env = append(os.Environ(), "FABRIC_CFG_PATH="+configtest.GetDevConfigDir(), "GOFLAGS=-mod=vendor -buildvcs=false")
	output, err := command.CombinedOutput()
	require.NoError(t, err, "%s", output)
	payload, err := os.ReadFile(pkg)
	require.NoError(t, err)
	return payload
}
