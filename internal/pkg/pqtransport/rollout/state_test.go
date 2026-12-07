// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStateMachineRejectsAdvancementAndPreservesBlocked(t *testing.T) {
	config := validTestConfig(t)
	state, err := PreparedState(config, BlockEvidence{})
	if err != nil {
		t.Fatal(err)
	}
	if err := state.SelectMember(config, 1, BlockEvidence{}); err == nil {
		t.Fatal("expected sequence rejection")
	}
	if err := state.SelectMember(config, 0, BlockEvidence{Number: 7, Hash: "block"}); err != nil {
		t.Fatal(err)
	}
	if err := state.SetPhase(PhaseVerifying); err == nil {
		t.Fatal("expected skipped transition rejection")
	}
	for _, phase := range []Phase{PhaseStopping, PhaseActivating, PhaseStarting, PhaseVerifying} {
		if err := state.SetPhase(phase); err != nil {
			t.Fatal(err)
		}
	}
	if err := state.Block("admin readiness failed"); err != nil {
		t.Fatal(err)
	}
	if err := state.SelectMember(config, 1, BlockEvidence{}); err == nil {
		t.Fatal("blocked rollout advanced to another member")
	}
	if err := state.BeginRecovery(); err != nil {
		t.Fatal(err)
	}
	if state.Phase != PhaseVerifying {
		t.Fatalf("recovery did not retain prior phase: %s", state.Phase)
	}
}

func TestStoreIsDurableAndRejectsRegressedState(t *testing.T) {
	config := validTestConfig(t)
	store, err := NewStore(config.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	state, err := PreparedState(config, BlockEvidence{})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(state, config); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load(config)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Phase != PhasePrepared {
		t.Fatalf("unexpected loaded phase %s", loaded.Phase)
	}

	contents, err := os.ReadFile(store.Path())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.Path(), append(contents, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(config); err == nil || !strings.Contains(err.Error(), "canonical") {
		t.Fatalf("expected canonical journal rejection, got %v", err)
	}
}

func TestStoreDoesNotAdvanceOnPersistenceFailure(t *testing.T) {
	config := validTestConfig(t)
	store, err := NewStore(config.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	state, err := PreparedState(config, BlockEvidence{})
	if err != nil {
		t.Fatal(err)
	}
	injected := errors.New("injected write failure")
	store.write = func(string, string, string, []byte, os.FileMode) error { return injected }
	if err := store.Save(state, config); !errors.Is(err, injected) {
		t.Fatalf("expected injected persistence failure, got %v", err)
	}
	if _, err := store.Load(config); !errors.Is(err, ErrNoState) {
		t.Fatalf("failed persistence created state: %v", err)
	}
}

func TestStoreDirectorySyncFailureIsExplicit(t *testing.T) {
	config := validTestConfig(t)
	store, err := NewStore(config.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	state, err := PreparedState(config, BlockEvidence{})
	if err != nil {
		t.Fatal(err)
	}
	injected := errors.New("injected directory sync failure")
	store.syncDir = func(string) error { return injected }
	if err := store.Save(state, config); !errors.Is(err, injected) {
		t.Fatalf("expected directory sync failure, got %v", err)
	}
	if _, err := os.Stat(store.Path()); err != nil {
		t.Fatalf("atomic rename did not precede sync failure: %v", err)
	}
}

func TestVerifiedMemberRequiresExactCommittedBlock(t *testing.T) {
	config := validTestConfig(t)
	state, err := PreparedState(config, BlockEvidence{})
	if err != nil {
		t.Fatal(err)
	}
	if err := state.SelectMember(config, 0, BlockEvidence{Number: 1, Hash: "old"}); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []Phase{PhaseStopping, PhaseActivating, PhaseStarting, PhaseVerifying} {
		if err := state.SetPhase(phase); err != nil {
			t.Fatal(err)
		}
	}
	if err := state.MarkVerified(time.Now()); err == nil {
		t.Fatal("verification without block evidence succeeded")
	}
	state.Intent.VerifiedBlock = BlockEvidence{Number: 2, Hash: "new"}
	if err := state.MarkVerified(time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(state.Verified) != 1 {
		t.Fatal("member verification was not recorded")
	}
}

func TestStateRejectsPlanChange(t *testing.T) {
	config := validTestConfig(t)
	state, err := PreparedState(config, BlockEvidence{})
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(config.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(state, config); err != nil {
		t.Fatal(err)
	}
	config.Members[0].Replacement.Name = "snapshot-rolled-back"
	if _, err := store.Load(config); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("expected plan conflict, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(config.StateDir, journalName)); err != nil {
		t.Fatal(err)
	}
}
