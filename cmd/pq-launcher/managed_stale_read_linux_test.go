//go:build linux

// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	"github.com/hyperledger/fabric/core/config/configtest"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	grpcpeer "google.golang.org/grpc/peer"
	"google.golang.org/protobuf/proto"
)

//go:embed testdata/b4_replay_probe.txt
var managedReplayProbeSource string

func TestPQ40B4ManagedStaleQuorumRead(t *testing.T) {
	testPQ40B2ManagedThreeOrderers(t, "", false, false, managedOrdererStaleRead, "")
}

// Build one orderer with a fixture-only scheduling probe. The overlay leaves
// the native ReadIndex, recovery, and RPC admission decisions in place.
func buildManagedReplayProbeOrderer(t *testing.T) string {
	t.Helper()
	repo := filepath.Dir(configtest.GetDevConfigDir())
	path := filepath.Join(repo, "orderer", "consensus", "etcdraft", "node.go")
	source, err := os.ReadFile(path)
	require.NoError(t, err)
	modified := string(source)
	replace := func(from, to string) {
		t.Helper()
		require.Equal(t, 1, strings.Count(modified, from), "replay probe requires its original source boundary")
		modified = strings.Replace(modified, from, to, 1)
	}
	replace("\t\"crypto/sha256\"\n", "\t\"crypto/sha256\"\n\t\"encoding/json\"\n\t\"fmt\"\n\t\"os\"\n\t\"path/filepath\"\n")
	replace("case rd := <-n.Ready():\n\t\t\tprotected := n.chain.activation != nil\n\t\t\tif protected {",
		`case rd := <-n.Ready():
			protected := n.chain.activation != nil
			var replayProbe func() error
			if protected {
				var probeErr error
				replayProbe, probeErr = n.b4ProbeReplay(&barrier, rd)
				if probeErr != nil {
					n.chain.failProtected(probeErr)
					return
				}`)
	replace("case err := <-app.ack:\n\t\t\t\t\tif err != nil {\n\t\t\t\t\t\treturn\n\t\t\t\t\t}",
		`case err := <-app.ack:
					if err != nil {
						return
					}
					if replayProbe != nil {
						if err := replayProbe(); err != nil {
							n.chain.failProtected(err)
							return
						}
					}`)
	dir := t.TempDir()
	replacement := filepath.Join(dir, "node.go")
	require.NoError(t, os.WriteFile(replacement, []byte(modified+"\n"+managedReplayProbeSource), 0o600))
	overlay, err := json.Marshal(struct{ Replace map[string]string }{map[string]string{path: replacement}})
	require.NoError(t, err)
	overlayFile := filepath.Join(dir, "overlay.json")
	require.NoError(t, os.WriteFile(overlayFile, overlay, 0o600))
	binary := filepath.Join(dir, "orderer")
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "build", "-mod=vendor", "-buildvcs=false", "-overlay", overlayFile, "-o", binary, "./cmd/orderer")
	build.Dir = repo
	output, err := build.CombinedOutput()
	require.NoError(t, err, "%s", output)
	contents, err := os.ReadFile(binary)
	require.NoError(t, err)
	t.Logf("B4-R06 instrumented native orderer sha256=%x", sha256.Sum256(contents))
	return binary
}

func verifyManagedReplayProbe(t *testing.T, dir, endpoint string, config *tls.Config, serverLeaf []byte,
	fixture testfixture.Fixture, genesis *cb.Block, update *cb.Envelope,
) {
	t.Helper()
	type witness struct {
		Request     string
		Term        uint64
		Leader      uint64
		ReadIndex   uint64
		CommitIndex uint64
		ReadEpoch   uint64
		Epoch       uint64
		Height      uint64
		Ready       bool
	}
	await := func(stage string) witness {
		t.Helper()
		var result witness
		require.Eventually(t, func() bool {
			data, err := os.ReadFile(filepath.Join(dir, stage))
			return err == nil && json.Unmarshal(data, &result) == nil
		}, 25*time.Second, 25*time.Millisecond, "native orderer did not reach replay phase %s", stage)
		require.NotEmpty(t, result.Request)
		require.Positive(t, result.Term)
		require.Positive(t, result.Leader)
		require.Positive(t, result.ReadIndex)
		require.Equal(t, result.ReadIndex, result.CommitIndex)
		require.Equal(t, uint64(1), result.Height, "the ledger must retain only genesis through replay")
		t.Logf("B4-R06 %s request=%s term=%d leader=%d read=%d commit=%d read_epoch=%d transport_epoch=%d height=%d ready=%t",
			stage, result.Request, result.Term, result.Leader, result.ReadIndex, result.CommitIndex, result.ReadEpoch, result.Epoch, result.Height, result.Ready)
		return result
	}
	conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(credentials.NewTLS(config.Clone())))
	require.NoError(t, err)
	defer conn.Close()
	client := ab.NewAtomicBroadcastClient(conn)
	refused := func(stage string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		broadcast, err := client.Broadcast(ctx, grpc.WaitForReady(true))
		require.NoError(t, err)
		require.NoError(t, broadcast.Send(update))
		result, err := broadcast.Recv()
		require.NoError(t, err)
		require.Equal(t, cb.Status_BAD_REQUEST, result.GetStatus())
		require.Equal(t, "protected channel admission is closed", result.GetInfo())
		remote, ok := grpcpeer.FromContext(broadcast.Context())
		require.True(t, ok)
		verifyManagedRPCTransport(t, "B4-R06 "+stage+" Broadcast", remote, serverLeaf)

		deliver, err := client.Deliver(ctx, grpc.WaitForReady(true))
		require.NoError(t, err)
		require.NoError(t, deliver.Send(managedConfigBlockSeek(t, fixture, config, testfixture.ChannelID, 0)))
		reply, err := deliver.Recv()
		require.NoError(t, err)
		require.Equal(t, cb.Status_SERVICE_UNAVAILABLE, reply.GetStatus())
		require.Nil(t, reply.GetBlock())
		t.Logf("B4-R06 %s strict Broadcast refused closed admission and Deliver returned SERVICE_UNAVAILABLE", stage)
	}
	stale := await("stale")
	require.False(t, stale.Ready)
	require.Greater(t, stale.Epoch, stale.ReadEpoch)
	refused("after stale result")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "release-stale"), nil, 0o600))

	fresh := await("fresh")
	require.False(t, fresh.Ready)
	require.NotEqual(t, stale.Request, fresh.Request)
	require.GreaterOrEqual(t, fresh.Term, stale.Term)
	require.GreaterOrEqual(t, fresh.ReadIndex, stale.ReadIndex)
	require.Greater(t, fresh.Epoch, stale.Epoch)
	require.Equal(t, fresh.ReadEpoch, fresh.Epoch)
	refused("before fresh replay")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "release-fresh"), nil, 0o600))

	opened := await("opened")
	require.True(t, opened.Ready)
	require.Equal(t, fresh.Request, opened.Request)
	require.Equal(t, fresh.Epoch, opened.Epoch)
	hash := sha256.Sum256(config.Certificates[0].Certificate[0])
	stream, committed := managedDeliver(t, client, fixture, testfixture.ChannelID, 0, hash[:])
	require.True(t, proto.Equal(genesis.GetHeader(), committed.GetHeader()))
	require.True(t, proto.Equal(genesis.GetData(), committed.GetData()))
	require.NoError(t, stream.CloseSend())
	t.Logf("B4-R06 recovered orderer served exact block 0 hash=%x only after fresh replay", protoutil.BlockHeaderHash(committed.GetHeader()))
}
