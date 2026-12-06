//go:build linux

// SPDX-License-Identifier: Apache-2.0

package servicecred

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPromoteStagedIsIdempotentAndRejectsSubstitution(t *testing.T) {
	root := filepath.Join(t.TempDir(), "credentials")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"snapshot-original", "snapshot-next"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, value := range map[string]string{"active": "snapshot-original\n", "staged": "snapshot-next\n"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := PromoteStaged(root, "snapshot-other"); err == nil {
		t.Fatal("unapproved staged snapshot was promoted")
	}
	if err := PromoteStaged(root, "snapshot-next"); err != nil {
		t.Fatal(err)
	}
	if err := PromoteStaged(root, "snapshot-next"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "staged"), []byte("snapshot-next\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// This is the exact partial state possible after active rename and
	// before staged removal.
	if err := PromoteStaged(root, "snapshot-next"); err != nil {
		t.Fatal(err)
	}
	active, err := os.ReadFile(filepath.Join(root, "active"))
	if err != nil {
		t.Fatal(err)
	}
	if string(active) != "snapshot-next\n" {
		t.Fatalf("unexpected active selector %q", active)
	}
	if _, err := os.Stat(filepath.Join(root, "staged")); !errorsIsNotExist(err) {
		t.Fatalf("staged selector survived promotion: %v", err)
	}
}

func errorsIsNotExist(err error) bool {
	return err != nil && os.IsNotExist(err)
}
