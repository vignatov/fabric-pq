//go:build linux

// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAcquireLockRejectsConcurrentSupervisor(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("production rollout lock is intentionally root-owned")
	}
	dir := t.TempDir()
	lock, err := AcquireLock(filepath.Join(dir, "rollout.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	_, err = AcquireLock(filepath.Join(dir, "rollout.lock"))
	if err == nil || !strings.Contains(err.Error(), "another rollout supervisor") {
		t.Fatalf("expected exclusive-lock rejection, got %v", err)
	}
}
