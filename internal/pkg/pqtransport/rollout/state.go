// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

type Phase string

const (
	PhaseIdle       Phase = "IDLE"
	PhasePrepared   Phase = "PREPARED"
	PhasePending    Phase = "PENDING"
	PhaseStopping   Phase = "STOPPING"
	PhaseActivating Phase = "ACTIVATING"
	PhaseStarting   Phase = "STARTING"
	PhaseVerifying  Phase = "VERIFYING"
	PhaseVerified   Phase = "VERIFIED"
	PhaseBlocked    Phase = "BLOCKED"
	PhaseComplete   Phase = "COMPLETE"
)

type BlockEvidence struct {
	Number uint64 `json:"number"`
	Hash   string `json:"hash"`
}

type MemberIntent struct {
	MemberIndex      int           `json:"member_index"`
	Member           string        `json:"member"`
	PreviousSnapshot string        `json:"previous_snapshot"`
	Replacement      string        `json:"replacement_snapshot"`
	Generation       uint64        `json:"generation"`
	ServerLeaf       string        `json:"server_leaf"`
	ClientLeaves     []string      `json:"client_leaves"`
	StopBlock        BlockEvidence `json:"stop_block"`
	VerifiedBlock    BlockEvidence `json:"verified_block,omitempty"`
}

type VerifiedMember struct {
	Member      string        `json:"member"`
	MemberIndex int           `json:"member_index"`
	Generation  uint64        `json:"generation"`
	ServerLeaf  string        `json:"server_leaf"`
	Block       BlockEvidence `json:"block"`
	ObservedAt  time.Time     `json:"observed_at"`
}

func (s *State) RefreshVerified(block BlockEvidence, at time.Time) error {
	if s.Phase != PhaseVerified || len(s.Verified) == 0 || s.MemberIndex != len(s.Verified)-1 {
		return errors.New("fresh verification requires a durably verified member")
	}
	verified := &s.Verified[len(s.Verified)-1]
	verified.Block = block
	verified.ObservedAt = at.UTC()
	s.Intent.VerifiedBlock = block
	return nil
}

type State struct {
	Version       int              `json:"version"`
	RolloutID     string           `json:"rollout_id"`
	PlanDigest    string           `json:"plan_digest"`
	Phase         Phase            `json:"phase"`
	MemberIndex   int              `json:"member_index"`
	Intent        *MemberIntent    `json:"intent,omitempty"`
	Verified      []VerifiedMember `json:"verified"`
	PreviousPhase Phase            `json:"previous_phase,omitempty"`
	FailureReason string           `json:"failure_reason,omitempty"`
}

func PreparedState(config *Config, block BlockEvidence) (*State, error) {
	digest, err := config.Digest()
	if err != nil {
		return nil, err
	}
	state := &State{
		Version: FormatVersion, RolloutID: config.RolloutID, PlanDigest: digest,
		Phase: PhasePrepared, MemberIndex: -1, Verified: []VerifiedMember{},
	}
	state.Intent = nil
	if err := state.Validate(config); err != nil {
		return nil, err
	}
	_ = block
	return state, nil
}

func (s *State) SelectMember(config *Config, index int, stopBlock BlockEvidence) error {
	member, err := config.Member(index)
	if err != nil {
		return err
	}
	allowed := s.Phase == PhasePrepared || s.Phase == PhaseVerified
	if !allowed {
		return fmt.Errorf("cannot select member from phase %s", s.Phase)
	}
	expectedIndex := len(s.Verified)
	if index != expectedIndex {
		return fmt.Errorf("rollout sequence requires member %d, got %d", expectedIndex, index)
	}
	s.MemberIndex = index
	s.Intent = &MemberIntent{
		MemberIndex: index, Member: member.Name, PreviousSnapshot: member.ActiveSnapshot,
		Replacement: member.Replacement.Name, Generation: member.Replacement.Generation,
		ServerLeaf:   member.Replacement.ServerLeaf,
		ClientLeaves: slices.Clone(member.Replacement.AuthorizedClientLeaves),
		StopBlock:    stopBlock,
	}
	return s.SetPhase(PhasePending)
}

func (s *State) SetPhase(next Phase) error {
	if !validTransition(s.Phase, next) {
		return fmt.Errorf("invalid rollout state transition %s -> %s", s.Phase, next)
	}
	s.PreviousPhase = ""
	s.FailureReason = ""
	s.Phase = next
	return nil
}

func (s *State) MarkVerified(at time.Time) error {
	if s == nil || s.Intent == nil || s.Phase != PhaseVerifying {
		return errors.New("verified transition requires an active verification")
	}
	if s.Intent.VerifiedBlock.Hash == "" {
		return errors.New("verified transition requires committed block evidence")
	}
	verified := VerifiedMember{
		Member: s.Intent.Member, MemberIndex: s.Intent.MemberIndex,
		Generation: s.Intent.Generation, ServerLeaf: s.Intent.ServerLeaf,
		Block: s.Intent.VerifiedBlock, ObservedAt: at.UTC(),
	}
	if len(s.Verified) != s.Intent.MemberIndex {
		return errors.New("verified member would skip or regress the rollout sequence")
	}
	s.Verified = append(s.Verified, verified)
	return s.SetPhase(PhaseVerified)
}

func (s *State) Complete() error {
	if s.Phase != PhaseVerified || len(s.Verified) != 3 {
		return errors.New("rollout cannot complete before every member is verified")
	}
	return s.SetPhase(PhaseComplete)
}

func (s *State) Block(reason string) error {
	if s == nil {
		return errors.New("nil rollout state")
	}
	if s.Phase == PhaseBlocked {
		return nil
	}
	if s.Phase == PhaseIdle || s.Phase == PhaseComplete {
		return errors.New("terminal rollout phase cannot be blocked")
	}
	reason = strings.Join(strings.Fields(reason), " ")
	if reason == "" {
		reason = "mandatory rollout check failed"
	}
	if len(reason) > 512 {
		reason = reason[:512]
	}
	s.PreviousPhase = s.Phase
	s.FailureReason = reason
	s.Phase = PhaseBlocked
	return nil
}

func (s *State) BeginRecovery() error {
	return s.BeginRecoveryAt(s.PreviousPhase)
}

func (s *State) BeginRecoveryAt(phase Phase) error {
	if s.Phase != PhaseBlocked {
		return errors.New("recovery requires durable BLOCKED state")
	}
	switch s.PreviousPhase {
	case PhasePrepared, PhasePending, PhaseStopping, PhaseActivating, PhaseStarting, PhaseVerifying, PhaseVerified:
	default:
		return fmt.Errorf("cannot recover ambiguous prior phase %s", s.PreviousPhase)
	}
	if phase != s.PreviousPhase &&
		!(s.PreviousPhase == PhaseVerifying && phase == PhaseStarting) {
		return fmt.Errorf("cannot recover prior phase %s at %s", s.PreviousPhase, phase)
	}
	s.Phase = phase
	s.PreviousPhase = ""
	s.FailureReason = ""
	return nil
}

func (s *State) Validate(config *Config) error {
	digest, err := config.Digest()
	if err != nil {
		return err
	}
	if s.Version != FormatVersion || s.RolloutID != config.RolloutID || s.PlanDigest != digest {
		return errors.New("rollout state conflicts with protected plan")
	}
	if s.MemberIndex < -1 || s.MemberIndex >= len(config.Members) {
		return errors.New("rollout state member index is invalid")
	}
	if len(s.Verified) > len(config.Members) {
		return errors.New("rollout state has too many verified members")
	}
	for i, verified := range s.Verified {
		member, err := config.Member(i)
		if err != nil {
			return err
		}
		if verified.MemberIndex != i || verified.Member != member.Name ||
			verified.Generation != member.Replacement.Generation ||
			verified.ServerLeaf != member.Replacement.ServerLeaf ||
			verified.Block.Hash == "" {
			return fmt.Errorf("rollout verified member %d is inconsistent", i)
		}
	}
	switch s.Phase {
	case PhasePrepared:
		if s.MemberIndex != -1 || s.Intent != nil {
			return errors.New("prepared rollout contains active intent")
		}
	case PhasePending, PhaseStopping, PhaseActivating, PhaseStarting, PhaseVerifying:
		if s.Intent == nil || s.MemberIndex != s.Intent.MemberIndex || s.MemberIndex != len(s.Verified) {
			return errors.New("rollout phase conflicts with member intent")
		}
	case PhaseVerified:
		if s.Intent == nil || s.MemberIndex != s.Intent.MemberIndex || s.MemberIndex != len(s.Verified)-1 {
			return errors.New("rollout phase conflicts with member intent")
		}
	case PhaseBlocked:
		if s.PreviousPhase == PhasePrepared {
			if s.Intent != nil || s.MemberIndex != -1 {
				return errors.New("blocked preparation contains active intent")
			}
		} else {
			expected := len(s.Verified)
			if s.PreviousPhase == PhaseVerified {
				expected--
			}
			if s.Intent == nil || s.MemberIndex != s.Intent.MemberIndex || s.MemberIndex != expected {
				return errors.New("rollout phase conflicts with member intent")
			}
		}
	}
	switch s.Phase {
	case PhasePrepared:
		// Validated above.
	case PhaseBlocked:
		if s.PreviousPhase != PhasePrepared {
			member, err := config.Member(s.MemberIndex)
			if err != nil {
				return err
			}
			if s.Intent.Member != member.Name || s.Intent.PreviousSnapshot != member.ActiveSnapshot ||
				s.Intent.Replacement != member.Replacement.Name ||
				s.Intent.Generation != member.Replacement.Generation ||
				s.Intent.ServerLeaf != member.Replacement.ServerLeaf ||
				!slices.Equal(s.Intent.ClientLeaves, member.Replacement.AuthorizedClientLeaves) {
				return errors.New("rollout intent conflicts with protected plan")
			}
		}
	case PhasePending, PhaseStopping, PhaseActivating, PhaseStarting, PhaseVerifying, PhaseVerified:
		member, err := config.Member(s.MemberIndex)
		if err != nil {
			return err
		}
		if s.Intent.Member != member.Name || s.Intent.PreviousSnapshot != member.ActiveSnapshot ||
			s.Intent.Replacement != member.Replacement.Name ||
			s.Intent.Generation != member.Replacement.Generation ||
			s.Intent.ServerLeaf != member.Replacement.ServerLeaf ||
			!slices.Equal(s.Intent.ClientLeaves, member.Replacement.AuthorizedClientLeaves) {
			return errors.New("rollout intent conflicts with protected plan")
		}
	case PhaseComplete:
		if len(s.Verified) != len(config.Members) {
			return errors.New("complete rollout is missing verified members")
		}
	default:
		return fmt.Errorf("unknown rollout phase %q", s.Phase)
	}
	if s.Phase == PhaseBlocked && (s.PreviousPhase == "" || s.FailureReason == "") {
		return errors.New("blocked rollout requires previous phase and failure reason")
	}
	if s.Phase != PhaseBlocked && (s.PreviousPhase != "" || s.FailureReason != "") {
		return errors.New("non-blocked rollout contains failure state")
	}
	return nil
}

func validTransition(from, to Phase) bool {
	allowed := map[Phase][]Phase{
		PhasePrepared:   {PhasePending},
		PhasePending:    {PhaseStopping},
		PhaseStopping:   {PhaseActivating},
		PhaseActivating: {PhaseStarting},
		PhaseStarting:   {PhaseVerifying},
		PhaseVerifying:  {PhaseVerified},
		PhaseVerified:   {PhasePending, PhaseComplete},
	}
	return slices.Contains(allowed[from], to)
}
