// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

type controllerCredentials struct {
	active  map[string]string
	staged  map[string]string
	failed  error
	promote map[string]int
}

func newControllerCredentials(config *Config) *controllerCredentials {
	credentials := &controllerCredentials{
		active: make(map[string]string), staged: make(map[string]string), promote: make(map[string]int),
	}
	for i := range config.Members {
		member := &config.Members[i]
		credentials.active[member.Name] = member.ActiveSnapshot
		credentials.staged[member.Name] = member.Replacement.Name
	}
	return credentials
}

func (c *controllerCredentials) Authenticate(*Config, *Member) error {
	return c.failed
}

func (c *controllerCredentials) ValidateInitial(member *Member) error {
	if c.active[member.Name] != member.ActiveSnapshot || c.staged[member.Name] != member.Replacement.Name {
		return errors.New("mock original snapshot is unavailable")
	}
	return nil
}

func (c *controllerCredentials) ValidateReplacement(member *Member) error {
	if c.active[member.Name] != member.Replacement.Name || c.staged[member.Name] != "" {
		return errors.New("mock replacement snapshot is unavailable")
	}
	return nil
}

func (c *controllerCredentials) Observe(member *Member) (*CredentialObservation, error) {
	return &CredentialObservation{Active: c.active[member.Name], Staged: c.staged[member.Name]}, nil
}

func (c *controllerCredentials) Promote(member *Member) error {
	if c.staged[member.Name] != member.Replacement.Name {
		return errors.New("mock staged snapshot changed")
	}
	c.active[member.Name] = member.Replacement.Name
	c.staged[member.Name] = ""
	c.promote[member.Name]++
	return nil
}

type controllerSystem struct {
	active map[string]bool
	stops  map[string]int
	starts map[string]int
}

func newControllerSystem(config *Config) *controllerSystem {
	system := &controllerSystem{
		active: make(map[string]bool), stops: make(map[string]int), starts: make(map[string]int),
	}
	for i := range config.Members {
		system.active[config.Members[i].Name] = true
	}
	return system
}

func (s *controllerSystem) Validate(*Config, *Member) error { return nil }

func (s *controllerSystem) Observe(_ context.Context, member *Member) (*SystemObservation, error) {
	active := s.active[member.Name]
	pid := 0
	if active {
		pid = 100 + s.starts[member.Name]
	}
	state := "inactive"
	if active {
		state = "active"
	}
	return &SystemObservation{Active: active, MainPID: pid, ActiveState: state}, nil
}

func (s *controllerSystem) Stop(_ context.Context, member *Member) error {
	s.active[member.Name] = false
	s.stops[member.Name]++
	return nil
}

func (s *controllerSystem) Start(_ context.Context, member *Member) error {
	s.active[member.Name] = true
	s.starts[member.Name]++
	return nil
}

type controllerVerifier struct {
	failMember int
	failed     bool
	preflights int
	verifies   int
}

func (v *controllerVerifier) Preflight(context.Context, *Config, *State) (BlockEvidence, error) {
	v.preflights++
	return BlockEvidence{Number: uint64(v.preflights + 10), Hash: strings.Repeat("a", 64)}, nil
}

func (v *controllerVerifier) Verify(_ context.Context, _ *Config, state *State) (BlockEvidence, error) {
	v.verifies++
	if state.MemberIndex == v.failMember && v.failed {
		return BlockEvidence{}, errors.New("injected authenticated readiness failure")
	}
	return BlockEvidence{Number: uint64(state.MemberIndex + 20), Hash: fmt.Sprintf("%064x", state.MemberIndex+20)}, nil
}

func testController(t *testing.T) (*Config, *Store, *Controller, *controllerCredentials, *controllerSystem, *controllerVerifier) {
	t.Helper()
	config := validTestConfig(t)
	store, err := NewStore(config.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	credentials := newControllerCredentials(config)
	system := newControllerSystem(config)
	verifier := &controllerVerifier{failMember: -1}
	return config, store, NewController(config, store, credentials, system, verifier), credentials, system, verifier
}

func TestControllerRotatesExactlyOneMemberAtATime(t *testing.T) {
	config, _, controller, credentials, system, _ := testController(t)
	ctx := context.Background()
	if _, err := controller.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	state, err := controller.Resume(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.Phase != PhaseComplete || len(state.Verified) != 3 {
		t.Fatalf("rollout did not complete: phase=%s verified=%d", state.Phase, len(state.Verified))
	}
	for i := range config.Members {
		name := config.Members[i].Name
		if system.stops[name] != 1 || system.starts[name] != 1 || credentials.promote[name] != 1 {
			t.Fatalf("member %s stop/start/promote = %d/%d/%d", name, system.stops[name], system.starts[name], credentials.promote[name])
		}
	}
}

func TestControllerStepSurvivesProcessStyleRecreation(t *testing.T) {
	config, store, controller, credentials, system, verifier := testController(t)
	ctx := context.Background()
	if _, err := controller.Prepare(ctx); err != nil {
		t.Fatal(err)
	}

	first, err := controller.Step(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if first.Phase != PhaseVerified || first.MemberIndex != 0 || len(first.Verified) != 1 {
		t.Fatalf("step did not stop after the first member: %+v", first)
	}
	restarted := NewController(config, store, credentials, system, verifier)
	second, err := restarted.Step(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if second.MemberIndex != 1 || len(second.Verified) != 2 {
		t.Fatalf("fresh controller did not resume from verified member: %+v", second)
	}
	if system.stops[config.Members[2].Name] != 0 {
		t.Fatal("supervisor step advanced to the third member")
	}
}

func TestControllerStepCompletesThirdMember(t *testing.T) {
	_, _, controller, _, _, _ := testController(t)
	ctx := context.Background()
	if _, err := controller.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	var state *State
	var err error
	for range 3 {
		state, err = controller.Step(ctx)
		if err != nil {
			t.Fatal(err)
		}
	}
	if state.Phase != PhaseComplete || len(state.Verified) != 3 {
		t.Fatalf("third step did not persist completion: %+v", state)
	}
}

func TestControllerReadinessFailureLeavesLaterMembersUntouched(t *testing.T) {
	config, _, controller, _, system, verifier := testController(t)
	verifier.failMember = 0
	verifier.failed = true
	ctx := context.Background()
	if _, err := controller.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	state, err := controller.Resume(ctx)
	if err == nil || !strings.Contains(err.Error(), "readiness failure") {
		t.Fatalf("expected readiness failure, got %v", err)
	}
	if state.Phase != PhaseBlocked || state.MemberIndex != 0 {
		t.Fatalf("failed readiness did not block first member: %+v", state)
	}
	for _, index := range []int{1, 2} {
		name := config.Members[index].Name
		if system.stops[name] != 0 || system.starts[name] != 0 {
			t.Fatalf("later member %s was touched", name)
		}
	}

	reloaded, err := NewStore(config.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	restart, err := reloaded.Load(config)
	if err != nil {
		t.Fatal(err)
	}
	if restart.Phase != PhaseBlocked {
		t.Fatalf("supervisor restart lost BLOCKED state: %s", restart.Phase)
	}
	other := NewController(config, reloaded, newControllerCredentials(config), system, verifier)
	if _, err := other.Resume(ctx); err == nil || !strings.Contains(err.Error(), "BLOCKED") {
		t.Fatalf("supervisor restart did not refuse BLOCKED state: %v", err)
	}
}

func TestControllerRecoveryRequiresExplicitFreshVerification(t *testing.T) {
	config, store, controller, credentials, system, verifier := testController(t)
	verifier.failMember = 0
	verifier.failed = true
	ctx := context.Background()
	if _, err := controller.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	blocked, err := controller.Resume(ctx)
	if err == nil || blocked.Phase != PhaseBlocked {
		t.Fatalf("expected blocked rollout, got %+v %v", blocked, err)
	}
	verifier.failed = false
	recovered, err := NewController(config, store, credentials, system, verifier).Recover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Phase != PhaseVerified || len(recovered.Verified) != 1 {
		t.Fatalf("recovery advanced beyond failed member: %+v", recovered)
	}
	for _, index := range []int{1, 2} {
		name := config.Members[index].Name
		if system.stops[name] != 0 {
			t.Fatalf("recovery touched later member %s", name)
		}
	}
	complete, err := NewController(config, store, credentials, system, verifier).Resume(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if complete.Phase != PhaseComplete {
		t.Fatalf("authorized continuation did not complete: %s", complete.Phase)
	}
}

func TestControllerPendingPersistenceFailureDoesNotStopMember(t *testing.T) {
	_, store, controller, _, system, _ := testController(t)
	ctx := context.Background()
	state, err := controller.Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}

	originalWrite := store.write
	fail := true
	store.write = func(dir, temp, final string, data []byte, perm os.FileMode) error {
		if fail {
			fail = false
			return errors.New("injected pending journal write failure")
		}
		return originalWrite(dir, temp, final, data, perm)
	}
	_, err = controller.Resume(ctx)
	if err == nil || !strings.Contains(err.Error(), "pending journal write failure") {
		t.Fatalf("expected pending persistence failure, got %v", err)
	}
	for name, count := range system.stops {
		if count != 0 {
			t.Fatalf("member %s stopped after failed pending persistence", name)
		}
	}
	loaded, err := store.Load(controller.config)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Phase != PhaseBlocked || state.Phase != PhasePrepared {
		t.Fatalf("failed pending transition did not remain blocked: loaded=%s original=%s", loaded.Phase, state.Phase)
	}
}

func TestControllerRevalidatesFullPreparedCohortAfterBlockedWriteFailure(t *testing.T) {
	_, store, controller, credentials, system, _ := testController(t)
	credentials.failed = errors.New("member 3 enrollment rejected")
	originalWrite := store.write
	writes := 0
	store.write = func(dir, temp, final string, data []byte, perm os.FileMode) error {
		writes++
		if writes == 2 {
			return errors.New("injected BLOCKED journal failure")
		}
		return originalWrite(dir, temp, final, data, perm)
	}
	_, err := controller.Prepare(context.Background())
	if err == nil || !strings.Contains(err.Error(), "BLOCKED journal failure") {
		t.Fatalf("expected blocked journal failure, got %v", err)
	}
	store.write = originalWrite
	reloaded, err := store.Load(controller.config)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Phase != PhasePrepared {
		t.Fatalf("durable state unexpectedly advanced: %s", reloaded.Phase)
	}
	resumed := NewController(controller.config, store, credentials, system, controller.verifier)
	_, err = resumed.Resume(context.Background())
	if err == nil || !strings.Contains(err.Error(), "member 3 enrollment rejected") {
		t.Fatalf("resume skipped full preparation validation: %v", err)
	}
	for name, count := range system.stops {
		if count != 0 {
			t.Fatalf("member %s stopped after failed full-cohort validation", name)
		}
	}
}

func TestControllerRecoveryRestartsAnInactiveFailedMember(t *testing.T) {
	config, store, controller, credentials, system, verifier := testController(t)
	verifier.failMember = 0
	verifier.failed = true
	ctx := context.Background()
	if _, err := controller.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	blocked, err := controller.Resume(ctx)
	if err == nil || blocked.Phase != PhaseBlocked {
		t.Fatalf("expected blocked readiness, got %v", err)
	}
	system.active[config.Members[0].Name] = false
	verifier.failed = false
	recovered, err := NewController(config, store, credentials, system, verifier).Recover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Phase != PhaseVerified || system.starts[config.Members[0].Name] != 2 {
		t.Fatalf("recovery did not restart and freshly verify member 1: phase=%s starts=%d", recovered.Phase, system.starts[config.Members[0].Name])
	}
}
