// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestConfigRequiresThreeDistinctManagedMembers(t *testing.T) {
	config := validTestConfig(t)
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
	digest, err := config.Digest()
	if err != nil {
		t.Fatal(err)
	}
	nextDigest, err := config.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if digest != nextDigest {
		t.Fatal("identical configuration did not produce a stable digest")
	}
	config.Members[1].Unit.Name = config.Members[0].Unit.Name
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "duplicate systemd unit") {
		t.Fatalf("expected duplicate unit rejection, got %v", err)
	}
	config = validTestConfig(t)
	config.Members[0].ServiceCredentials = ""
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "absolute clean path") {
		t.Fatalf("expected missing credential selection rejection, got %v", err)
	}
}

func TestConfigRejectsUnapprovedReplacement(t *testing.T) {
	config := validTestConfig(t)
	config.Members[0].Replacement.ReplacementClient.ClientLeaf = fmt.Sprintf("%064x", 9)
	if err := config.Validate(); err == nil || !strings.Contains(err.Error(), "not authorized") {
		t.Fatalf("expected replacement client rejection, got %v", err)
	}
}

func validTestConfig(t *testing.T) *Config {
	t.Helper()
	root := t.TempDir()
	digest := strings.Repeat("a", 64)
	commit := strings.Repeat("b", 40)
	leaf := func(index int) string { return fmt.Sprintf("%064x", index+1) }
	config := &Config{
		Version: FormatVersion, RolloutID: "f02-test", Network: "test-network", Channel: "test-channel",
		StateDir: filepath.Join(root, "state"), LockFile: filepath.Join(root, "state", "lock"),
		OSNAdmin:      Executable{Path: filepath.Join(root, "osnadmin"), SHA256: digest},
		MinimumQuorum: 2, MemberStartTimeout: 60, VerificationTimeout: 120,
		Source: SourceEvidence{Commit: commit, Tree: commit},
	}
	for i := range 3 {
		base := filepath.Join(root, fmt.Sprintf("member-%d", i))
		config.Members = append(config.Members, Member{
			Name: fmt.Sprintf("orderer-%d", i), Node: fmt.Sprintf("proof-orderer-%d", i),
			Executable: Executable{Path: filepath.Join(base, "orderer"), SHA256: digest},
			Unit: Unit{
				Name: fmt.Sprintf("fabric-pq-orderer-%d.service", i), FragmentPath: filepath.Join(root, "systemd", fmt.Sprintf("fabric-pq-orderer-%d.service", i)),
				FragmentSHA256: digest, User: "fabric-pq", Launcher: filepath.Join(root, "pq-launcher"),
				Enrollment: EnrollmentEvidence{
					Authority: filepath.Join(base, "authority.pub"), Manifest: filepath.Join(base, "manifest.json"), History: filepath.Join(base, "history.json"),
				},
			},
			ServiceCredentials: filepath.Join(base, "credentials"), ActiveSnapshot: "snapshot-original",
			ActiveServerLeaf: leaf(i * 10),
			CurrentClient: AdminAccess{
				CA: filepath.Join(base, "old-ca.pem"), Certificate: filepath.Join(base, "old-client.pem"),
				PrivateKey: filepath.Join(base, "old-client-key.pem"), ClientLeaf: leaf(i*10 + 1),
			},
			Replacement: SnapshotPlan{
				Name: "snapshot-next", Generation: 2, ServerLeaf: leaf(i*10 + 2),
				AuthorizedClientLeaves: []string{leaf(i*10 + 3)},
				RevokedClientLeaves:    []string{leaf(i*10 + 1)},
				ReplacementClient: AdminAccess{
					CA: filepath.Join(base, "new-ca.pem"), Certificate: filepath.Join(base, "new-client.pem"),
					PrivateKey: filepath.Join(base, "new-client-key.pem"), ClientLeaf: leaf(i*10 + 3),
				},
			},
			AdminAddress: fmt.Sprintf("127.0.0.1:%d", 9500+i), AdminServerName: "127.0.0.1",
			Delivery: DeliveryClient{
				Address: "127.0.0.1:" + strconv.Itoa(7050+i), ServerName: "127.0.0.1", ServerLeaf: leaf(i*10 + 4),
				TLS: AdminAccess{
					CA: filepath.Join(base, "deliver-ca.pem"), Certificate: filepath.Join(base, "deliver-client.pem"),
					PrivateKey: filepath.Join(base, "deliver-client-key.pem"), ClientLeaf: leaf(i*10 + 5),
				},
				MSPDir: filepath.Join(base, "msp"), MSPID: "SampleOrg",
			},
			Raft: RaftIdentity{
				Address: fmt.Sprintf("127.0.0.1:%d", 8050+i), ClientLeaf: leaf(i*10 + 4), ServerLeaf: leaf(i*10 + 4),
			},
		})
	}
	return config
}
