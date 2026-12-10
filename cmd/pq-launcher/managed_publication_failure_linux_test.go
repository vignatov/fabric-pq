// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"github.com/hyperledger/fabric/core/config/configtest"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

const (
	managedPublicationFaultFile = ".r09-test-publication-fault"
	managedPublicationFault     = "R09 injected TLS root publication failure"
)

// Build a fixture-only peer. Production receives no fault hook or environment
// option. The overlay fails just before installing the authenticated new roots.
func buildManagedPublicationFailurePeer(t *testing.T) string {
	t.Helper()
	repo := filepath.Dir(configtest.GetDevConfigDir())
	path := filepath.Join(repo, "core", "peer", "transport_publication.go")
	src, err := os.ReadFile(path)
	require.NoError(t, err)
	target := "if err := publishRoots(); err != nil {"
	require.Equal(t, 1, strings.Count(string(src), target), "fixture must inject at exactly one root installation site")
	injection := `if authenticated.ConfigtxValidator().Sequence() == 3 {
		filename := filepath.Join(os.Getenv("CORE_PEER_FILESYSTEMPATH"), "` + managedPublicationFaultFile + `")
		if _, err := os.Stat(filename); err == nil {
			p.protectedStagesLock.RUnlock()
			return nil, errors.New("` + managedPublicationFault + `")
		}
	}
	`
	modified := strings.Replace(string(src), target, injection+target, 1)
	modified = strings.Replace(modified, `"errors"`, `"errors"
	"os"
	"path/filepath"`, 1)
	dir := t.TempDir()
	replacement := filepath.Join(dir, "transport_publication.go")
	require.NoError(t, os.WriteFile(replacement, []byte(modified), 0o600))
	overlay, err := json.Marshal(struct{ Replace map[string]string }{map[string]string{path: replacement}})
	require.NoError(t, err)
	overlayFile := filepath.Join(dir, "overlay.json")
	require.NoError(t, os.WriteFile(overlayFile, overlay, 0o600))
	binary := filepath.Join(dir, "peer")
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "build", "-mod=vendor", "-buildvcs=false", "-overlay", overlayFile, "-o", binary, "./cmd/peer")
	build.Dir = repo
	output, err := build.CombinedOutput()
	require.NoError(t, err, "%s", output)
	image, err := os.ReadFile(binary)
	require.NoError(t, err)
	t.Logf("fault-injection peer executable sha256=%x", sha256.Sum256(image))
	return binary
}

func assertManagedPublicationAdmissionClosed(t *testing.T, node *managedOrgPeer) {
	t.Helper()
	require.NoError(t, node.process.Signal(syscall.Signal(0)), "failed peer must remain alive")
	signed := node.configProposal(t, testfixture.ChannelID)
	for range 5 {
		conn, err := grpc.NewClient(node.address, grpc.WithTransportCredentials(credentials.NewTLS(node.clientTLS.Clone())))
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		response, err := pb.NewEndorserClient(conn).ProcessProposal(ctx, signed)
		cancel()
		require.NoError(t, conn.Close())
		if err != nil {
			require.Equal(t, codes.Unavailable, status.Code(err), "a timeout does not prove rejection: %v", err)
		} else {
			require.EqualValues(t, 503, response.GetResponse().GetStatus())
			require.Contains(t, response.GetResponse().GetMessage(), "protected channel admission is closed")
			require.Empty(t, response.GetResponse().GetPayload())
		}
		time.Sleep(100 * time.Millisecond)
	}
	require.NoError(t, node.process.Signal(syscall.Signal(0)), "failed peer exited instead of retaining closed admission")
}

func exerciseManagedPublicationFailure(t *testing.T, fixture testfixture.Fixture, peers []*managedOrgPeer,
	expected *cb.Config, oldTLS, newTLS *tls.Config, rotate func(), rotationBlock func() *cb.Block,
) {
	t.Helper()
	failed, healthy := peers[0], peers[1]
	waitManagedBilateralGossip(t, peers, 3)
	verifyGossipClientTrust(t, peers, oldTLS, nil)
	oldDeliverClosed := holdManagedPeerDeliver(t, failed, fixture, testfixture.ChannelID)
	fault := filepath.Join(failed.root, "peer", managedPublicationFaultFile)
	require.NoError(t, os.WriteFile(fault, []byte("fail root installation"), 0o600))
	logBefore, err := os.ReadFile(failed.logPath)
	require.NoError(t, err)
	rotate()
	require.Eventually(t, func() bool {
		log, err := os.ReadFile(failed.logPath)
		return err == nil && strings.Contains(string(log[len(logBefore):]), "peer transport publication requires recovery: publish pre-replay transport: "+managedPublicationFault)
	}, 25*time.Second, 100*time.Millisecond, "did not observe the post-fence root publication failure")
	log, err := os.ReadFile(failed.logPath)
	require.NoError(t, err)
	since := string(log[len(logBefore):])
	fence := strings.Index(since, "Gossip transport fence applied")
	failure := strings.Index(since, managedPublicationFault)
	require.GreaterOrEqual(t, fence, 0, "failure must occur after live gossip transport retirement")
	require.Greater(t, failure, fence)
	oldDeliverClosed()
	requireMixedServingConfig(t, healthy, testfixture.ChannelID, expected)
	verifyGossipClientTrust(t, []*managedOrgPeer{healthy}, oldTLS, newTLS)
	committed := rotationBlock()

	store, err := activation.OpenStore(filepath.Join(failed.root, "authenticated"), nil)
	require.NoError(t, err)
	policy, err := store.AuthenticateRegistry(fixture.Channel(store, activation.Ledger{}).Signer, testfixture.Network, failed.node)
	require.NoError(t, err)
	bindings, err := policy.Channels()
	require.NoError(t, err)
	require.Equal(t, expected.GetSequence(), bindings[testfixture.ChannelID].Sequence)
	assertManagedPublicationAdmissionClosed(t, failed)
	require.NoError(t, os.Remove(fault))
	assertManagedPublicationAdmissionClosed(t, failed)
	t.Log("failed peer remained alive with protected admission closed after removing the publication fault")

	failed.stop()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	withoutHistory := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPQ40EManagedOrdererRestart$")
	withoutHistory.Env = append(append([]string(nil), failed.launchEnvironment...), "PQ40E_HISTORY="+filepath.Join(failed.root, "missing-history"))
	output, err := withoutHistory.CombinedOutput()
	require.Error(t, err)
	require.Contains(t, string(output), "read enrollment history")
	t.Log("managed restart without authenticated enrollment history was refused")

	failed.launch()
	requireMixedServingConfig(t, failed, testfixture.ChannelID, expected)
	verifyGossipClientTrust(t, []*managedOrgPeer{failed}, oldTLS, newTLS)
	waitManagedBilateralGossip(t, peers, 4)
	verifyRecoveredGossipStateReply(t, healthy, failed, newTLS, committed)
	t.Log("authenticated restart reopened protected admission on the existing ledger and checkpoint")
}
