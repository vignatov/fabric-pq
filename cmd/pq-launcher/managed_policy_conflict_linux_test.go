// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	"github.com/hyperledger/fabric/common/capabilities"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/common/ledger/blkstorage"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/hyperledger/fabric/orderer/common/types"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	grpcpeer "google.golang.org/grpc/peer"
	"google.golang.org/protobuf/proto"
)

const managedPolicyConflict = "committed configuration conflicts with protected checkpoint"

// Read the protected channel's block files with the native process stopped.
// Indexes and other auxiliary state can legitimately change during startup.
func managedProtectedBlockFiles(t *testing.T, storage string) []string {
	t.Helper()
	directory := filepath.Join(storage, blkstorage.ChainsDir, testfixture.ChannelID)
	entries, err := os.ReadDir(directory)
	require.NoError(t, err)
	var files []string
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "blockfile_") {
			continue
		}
		require.True(t, entry.Type().IsRegular())
		data, err := os.ReadFile(filepath.Join(directory, entry.Name()))
		require.NoError(t, err)
		require.NotEmpty(t, data)
		digest := sha256.Sum256(data)
		files = append(files, entry.Name()+"="+hex.EncodeToString(digest[:]))
	}
	require.NotEmpty(t, files, "protected channel block files are required")
	return files
}

// Provision an independently authenticated checkpoint for the same node and
// channel, at the ledger's sequence but with a different capability digest.
// Keep the native ledger and its genesis anchor. A separate state directory
// isolates this conflict from interrupted transitions and earlier quarantine.
func contradictoryManagedPolicy(t *testing.T, ledger, binary string, args []string,
	fixture testfixture.Fixture, genesis *cb.Block, ledgerConfig *cb.Config,
) ([]string, string) {
	t.Helper()
	policyConfig := proto.CloneOf(ledgerConfig)
	value := policyConfig.GetChannelGroup().GetValues()[channelconfig.CapabilitiesKey]
	caps := &cb.Capabilities{}
	require.NoError(t, proto.Unmarshal(value.GetValue(), caps))
	require.Contains(t, caps.GetCapabilities(), capabilities.PactwayPQTransportV1)
	delete(caps.GetCapabilities(), capabilities.PactwayPQTransportV1)
	value.Value = protoutil.MarshalOrPanic(caps)

	root := t.TempDir()
	state := filepath.Join(root, "authenticated")
	require.NoError(t, os.Mkdir(state, 0o700))
	store, err := activation.OpenStore(state, nil)
	require.NoError(t, err)
	fixture.Provision(t, store, policyConfig)
	policy, err := store.AuthenticateRegistry(fixture.Channel(store, activation.Ledger{}).Signer, testfixture.Network, testfixture.Node)
	require.NoError(t, err, "the alternative checkpoint must authenticate before native restart")
	binding, ok := policy.Channel(testfixture.ChannelID)
	require.True(t, ok)
	require.Equal(t, ledgerConfig.GetSequence(), binding.Sequence)
	ledgerBytes, err := (proto.MarshalOptions{Deterministic: true}).Marshal(ledgerConfig)
	require.NoError(t, err)
	ledgerDigest := sha256.Sum256(ledgerBytes)
	require.NotEqual(t, hex.EncodeToString(ledgerDigest[:]), binding.Digest)
	channel := sha256.Sum256([]byte(testfixture.ChannelID))
	anchor, err := json.Marshal(hex.EncodeToString(protoutil.BlockHeaderHash(genesis.GetHeader())))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(state, "genesis-"+hex.EncodeToString(channel[:])), anchor, 0o600))
	t.Logf("authenticated alternate checkpoint sequence=%d policy=%s native ledger=%x", binding.Sequence, binding.Digest, ledgerDigest)
	return managedEvidence(t, root, state, ledger, binary, args, fixture, store), state
}

func verifyManagedPolicyConflict(t *testing.T, state, log string) {
	t.Helper()
	channel := sha256.Sum256([]byte(testfixture.ChannelID))
	data, err := os.ReadFile(filepath.Join(state, "quarantine-"+hex.EncodeToString(channel[:])))
	require.NoError(t, err)
	var reason string
	require.NoError(t, json.Unmarshal(data, &reason))
	require.Equal(t, managedPolicyConflict, reason)
	trace, err := os.ReadFile(log)
	require.NoError(t, err)
	require.Contains(t, string(trace), managedPolicyConflict)
	t.Logf("native restart persisted channel quarantine: %s", reason)
}

func managedConflictSeek(t *testing.T, fixture testfixture.Fixture, hash []byte) *cb.Envelope {
	t.Helper()
	oldest := &ab.SeekPosition{Type: &ab.SeekPosition_Oldest{Oldest: &ab.SeekOldest{}}}
	env, err := protoutil.CreateSignedEnvelopeWithTLSBinding(cb.HeaderType_DELIVER_SEEK_INFO, testfixture.ChannelID,
		fixture.Fabric, &ab.SeekInfo{Start: oldest, Stop: oldest, Behavior: ab.SeekInfo_FAIL_IF_NOT_READY}, 0, 0, hash)
	require.NoError(t, err)
	return env
}

func verifyManagedOrdererPolicyConflict(t *testing.T, cmd *exec.Cmd, client *http.Client,
	url, endpoint, baseline string, fixture testfixture.Fixture, latest *cb.Config, state string, serverLeaf []byte,
) {
	t.Helper()
	log, err := os.CreateTemp(t.TempDir(), "orderer-conflict-*.log")
	require.NoError(t, err)
	defer log.Close()
	cmd.Stdout, cmd.Stderr = log, log
	require.NoError(t, cmd.Start())
	done := make(chan struct{})
	var result error
	go func() {
		result = cmd.Wait()
		close(done)
	}()
	defer func() {
		_ = cmd.Process.Kill()
		<-done
		if t.Failed() {
			trace, _ := os.ReadFile(log.Name())
			t.Logf("managed orderer conflict log:\n%s", trace)
		}
	}()
	require.Eventually(t, func() bool {
		response, err := client.Get(url)
		if err != nil {
			return false
		}
		defer response.Body.Close()
		var info types.ChannelInfo
		return response.StatusCode == http.StatusOK && response.TLS.CurveID == tls.X25519MLKEM768 &&
			json.NewDecoder(response.Body).Decode(&info) == nil && info.Name == testfixture.ChannelID && info.Status == types.StatusFailed
	}, 15*time.Second, 100*time.Millisecond, "protected channel must report failed on the live managed orderer")
	verifyManagedPolicyConflict(t, state, log.Name())

	config := client.Transport.(*http.Transport).TLSClientConfig
	conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(credentials.NewTLS(config.Clone())))
	require.NoError(t, err)
	defer conn.Close()
	abClient := ab.NewAtomicBroadcastClient(conn)
	hash := sha256.Sum256(config.Certificates[0].Certificate[0])
	baselineStream, block := managedDeliver(t, abClient, fixture, baseline, 1, hash[:])
	require.EqualValues(t, 1, testfixture.Config(t, block).GetSequence())
	require.NoError(t, baselineStream.CloseSend())

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	deliver, err := abClient.Deliver(ctx)
	require.NoError(t, err)
	require.NoError(t, deliver.Send(managedConflictSeek(t, fixture, hash[:])))
	reply, err := deliver.Recv()
	require.NoError(t, err)
	require.Equal(t, cb.Status_NOT_FOUND, reply.GetStatus())
	require.Nil(t, reply.GetBlock())
	remote, ok := grpcpeer.FromContext(deliver.Context())
	require.True(t, ok)
	verifyManagedRPCTransport(t, "conflicting policy orderer Deliver refusal", remote, serverLeaf)

	broadcast, err := abClient.Broadcast(ctx)
	require.NoError(t, err)
	require.NoError(t, broadcast.Send(fixture.Update(t, latest).GetLastUpdate()))
	rejected, err := broadcast.Recv()
	require.NoError(t, err)
	require.Equal(t, cb.Status_BAD_REQUEST, rejected.GetStatus(), rejected.GetInfo())
	require.Equal(t, types.ErrChannelNotExist.Error(), rejected.GetInfo())
	remote, ok = grpcpeer.FromContext(broadcast.Context())
	require.True(t, ok)
	verifyManagedRPCTransport(t, "conflicting policy orderer Broadcast refusal", remote, serverLeaf)
	t.Log("native orderer rejected protected Deliver and Broadcast while baseline Deliver continued")
	require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))
	select {
	case <-done:
		require.NoError(t, result)
	case <-time.After(5 * time.Second):
		t.Fatal("managed orderer did not stop")
	}
}
