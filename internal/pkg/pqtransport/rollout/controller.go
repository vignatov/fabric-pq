// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"context"
	"errors"
	"fmt"
	"time"
)

type SystemObservation struct {
	Active       bool
	ActiveState  string
	MainPID      int
	InvocationID string
}

type SystemManager interface {
	Validate(config *Config, member *Member) error
	Observe(ctx context.Context, member *Member) (*SystemObservation, error)
	Stop(ctx context.Context, member *Member) error
	Start(ctx context.Context, member *Member) error
}

type Verifier interface {
	Preflight(ctx context.Context, config *Config, state *State) (BlockEvidence, error)
	Verify(ctx context.Context, config *Config, state *State) (BlockEvidence, error)
}

type Controller struct {
	config      *Config
	store       *Store
	credentials CredentialManager
	system      SystemManager
	verifier    Verifier
	now         func() time.Time
}

func NewController(config *Config, store *Store, credentials CredentialManager, system SystemManager, verifier Verifier) *Controller {
	return &Controller{
		config: config, store: store, credentials: credentials, system: system, verifier: verifier, now: time.Now,
	}
}

func (c *Controller) Prepare(ctx context.Context) (*State, error) {
	_, err := c.store.Load(c.config)
	switch {
	case err == nil:
		return nil, errors.New("rollout state already exists; use status, resume, or recover")
	case !errors.Is(err, ErrNoState):
		return nil, err
	}
	state, err := PreparedState(c.config, BlockEvidence{})
	if err != nil {
		return nil, err
	}
	if err := c.store.Save(state, c.config); err != nil {
		return nil, err
	}
	block, err := c.validatePrepared(ctx, state)
	if err != nil {
		return state, c.block(state, err)
	}
	_ = block
	return state, nil
}

func (c *Controller) Status() (*State, error) {
	return c.store.Load(c.config)
}

func (c *Controller) Resume(ctx context.Context) (*State, error) {
	state, err := c.store.Load(c.config)
	if err != nil {
		return nil, err
	}
	if state.Phase == PhaseBlocked {
		return state, errors.New("rollout is durably BLOCKED; use recover for the affected member")
	}
	return c.advance(ctx, state, false)
}

func (c *Controller) Step(ctx context.Context) (*State, error) {
	state, err := c.store.Load(c.config)
	if err != nil {
		return nil, err
	}
	if state.Phase == PhaseBlocked {
		return state, errors.New("rollout is durably BLOCKED; use recover for the affected member")
	}
	if state.Phase == PhaseVerified {
		member, err := c.config.Member(state.MemberIndex)
		if err != nil {
			return state, c.block(state, err)
		}
		if err := c.credentials.Authenticate(c.config, member); err != nil {
			return state, c.block(state, err)
		}
		if err := c.credentials.ValidateReplacement(member); err != nil {
			return state, c.block(state, err)
		}
		block, err := c.verifier.Verify(ctx, c.config, state)
		if err != nil {
			return state, c.block(state, err)
		}
		if err := state.RefreshVerified(block, c.now()); err != nil {
			return state, c.block(state, err)
		}
		if err := c.store.Save(state, c.config); err != nil {
			return state, err
		}
		if len(state.Verified) == len(c.config.Members) {
			if err := state.Complete(); err != nil {
				return state, c.block(state, err)
			}
			return state, c.store.Save(state, c.config)
		}
		if err := c.selectNext(ctx, state); err != nil {
			return state, c.block(state, err)
		}
	}
	return c.advance(ctx, state, true)
}

func (c *Controller) Recover(ctx context.Context) (*State, error) {
	state, err := c.store.Load(c.config)
	if err != nil {
		return nil, err
	}
	if state.Phase != PhaseBlocked {
		return state, errors.New("recover requires durable BLOCKED state")
	}
	if state.PreviousPhase == PhasePrepared {
		if err := state.BeginRecoveryAt(PhasePrepared); err != nil {
			return state, err
		}
		if err := c.store.Save(state, c.config); err != nil {
			return state, err
		}
		if _, err := c.validatePrepared(ctx, state); err != nil {
			return state, c.block(state, err)
		}
		return state, nil
	}
	if err := c.authenticateAll(memberForIndex{current: state.MemberIndex, verified: len(state.Verified)}); err != nil {
		return state, err
	}
	recoveryPhase := state.PreviousPhase
	if recoveryPhase == PhaseVerifying {
		member, err := c.config.Member(state.MemberIndex)
		if err != nil {
			return state, err
		}
		observation, err := c.system.Observe(ctx, member)
		if err != nil {
			return state, err
		}
		if !observation.Active {
			if err := c.credentials.ValidateReplacement(member); err != nil {
				return state, err
			}
			recoveryPhase = PhaseStarting
		}
	}
	if err := state.BeginRecoveryAt(recoveryPhase); err != nil {
		return state, err
	}
	if err := c.store.Save(state, c.config); err != nil {
		return state, err
	}
	return c.advance(ctx, state, true)
}

func (c *Controller) advance(ctx context.Context, state *State, stopAfterCurrent bool) (*State, error) {
	for {
		switch state.Phase {
		case PhaseComplete:
			return state, nil
		case PhasePrepared:
			if _, err := c.validatePrepared(ctx, state); err != nil {
				return state, c.block(state, err)
			}
			if err := c.selectNext(ctx, state); err != nil {
				return state, c.block(state, err)
			}
		case PhaseVerified:
			member, err := c.config.Member(state.MemberIndex)
			if err != nil {
				return state, c.block(state, err)
			}
			if err := c.credentials.Authenticate(c.config, member); err != nil {
				return state, c.block(state, err)
			}
			if err := c.credentials.ValidateReplacement(member); err != nil {
				return state, c.block(state, err)
			}
			block, err := c.verifier.Verify(ctx, c.config, state)
			if err != nil {
				return state, c.block(state, err)
			}
			if err := state.RefreshVerified(block, c.now()); err != nil {
				return state, c.block(state, err)
			}
			if err := c.store.Save(state, c.config); err != nil {
				return state, err
			}
			if stopAfterCurrent {
				return state, nil
			}
			if len(state.Verified) == len(c.config.Members) {
				if err := state.Complete(); err != nil {
					return state, c.block(state, err)
				}
				if err := c.store.Save(state, c.config); err != nil {
					return state, err
				}
				continue
			}
			if err := c.selectNext(ctx, state); err != nil {
				return state, c.block(state, err)
			}
		case PhasePending, PhaseStopping, PhaseActivating, PhaseStarting, PhaseVerifying:
			verifiedNow, err := c.advanceCurrent(ctx, state)
			if err != nil {
				return state, c.block(state, err)
			}
			if verifiedNow && stopAfterCurrent {
				if len(state.Verified) == len(c.config.Members) {
					if err := state.Complete(); err != nil {
						return state, c.block(state, err)
					}
					if err := c.store.Save(state, c.config); err != nil {
						return state, err
					}
				}
				return state, nil
			}
		default:
			return state, fmt.Errorf("unsupported rollout phase %s", state.Phase)
		}
	}
}

func (c *Controller) selectNext(ctx context.Context, state *State) error {
	next := len(state.Verified)
	if next >= len(c.config.Members) {
		return errors.New("rollout has no member left to select")
	}
	block, err := c.verifier.Preflight(ctx, c.config, state)
	if err != nil {
		return err
	}
	member, err := c.config.Member(next)
	if err != nil {
		return err
	}
	if err := c.credentials.Authenticate(c.config, member); err != nil {
		return err
	}
	if err := c.credentials.ValidateInitial(member); err != nil {
		return err
	}
	if err := c.system.Validate(c.config, member); err != nil {
		return err
	}
	if err := state.SelectMember(c.config, next, block); err != nil {
		return err
	}
	return c.store.Save(state, c.config)
}

func (c *Controller) advanceCurrent(ctx context.Context, state *State) (bool, error) {
	member, err := c.config.Member(state.MemberIndex)
	if err != nil {
		return false, err
	}
	if err := c.credentials.Authenticate(c.config, member); err != nil {
		return false, err
	}
	if err := c.system.Validate(c.config, member); err != nil {
		return false, err
	}
	switch state.Phase {
	case PhasePending:
		if err := c.credentials.ValidateInitial(member); err != nil {
			return false, err
		}
		block, err := c.verifier.Preflight(ctx, c.config, state)
		if err != nil {
			return false, err
		}
		state.Intent.StopBlock = block
		if err := c.persistPhase(state, PhaseStopping); err != nil {
			return false, err
		}
		fallthrough
	case PhaseStopping:
		observation, err := c.system.Observe(ctx, member)
		if err != nil {
			return false, err
		}
		if observation.Active {
			if err := c.system.Stop(ctx, member); err != nil {
				return false, err
			}
		}
		observation, err = c.system.Observe(ctx, member)
		if err != nil {
			return false, err
		}
		if observation.Active || observation.MainPID != 0 {
			return false, errors.New("managed orderer process did not retire after stop")
		}
		if err := c.persistPhase(state, PhaseActivating); err != nil {
			return false, err
		}
		fallthrough
	case PhaseActivating:
		if err := c.credentials.Promote(member); err != nil {
			return false, err
		}
		if err := c.credentials.ValidateReplacement(member); err != nil {
			return false, err
		}
		if err := c.persistPhase(state, PhaseStarting); err != nil {
			return false, err
		}
		fallthrough
	case PhaseStarting:
		if err := c.credentials.ValidateReplacement(member); err != nil {
			return false, err
		}
		observation, err := c.system.Observe(ctx, member)
		if err != nil {
			return false, err
		}
		if !observation.Active {
			if err := c.system.Start(ctx, member); err != nil {
				return false, err
			}
		}
		observation, err = c.system.Observe(ctx, member)
		if err != nil {
			return false, err
		}
		if !observation.Active || observation.MainPID == 0 {
			return false, errors.New("managed orderer did not enter an active authenticated start")
		}
		if err := c.persistPhase(state, PhaseVerifying); err != nil {
			return false, err
		}
		fallthrough
	case PhaseVerifying:
		if err := c.credentials.ValidateReplacement(member); err != nil {
			return false, err
		}
		block, err := c.verifier.Verify(ctx, c.config, state)
		if err != nil {
			return false, err
		}
		state.Intent.VerifiedBlock = block
		if err := state.MarkVerified(c.now()); err != nil {
			return false, err
		}
		if err := c.store.Save(state, c.config); err != nil {
			return false, err
		}
		return true, nil
	default:
		return false, fmt.Errorf("member phase %s cannot advance", state.Phase)
	}
}

func (c *Controller) validatePrepared(ctx context.Context, state *State) (BlockEvidence, error) {
	for i := range c.config.Members {
		member := &c.config.Members[i]
		if err := c.credentials.Authenticate(c.config, member); err != nil {
			return BlockEvidence{}, err
		}
		if err := c.credentials.ValidateInitial(member); err != nil {
			return BlockEvidence{}, err
		}
		if err := c.system.Validate(c.config, member); err != nil {
			return BlockEvidence{}, err
		}
	}
	return c.verifier.Preflight(ctx, c.config, state)
}

type memberForIndex struct {
	current  int
	verified int
}

func (c *Controller) authenticateAll(scope memberForIndex) error {
	for i := range c.config.Members {
		member := &c.config.Members[i]
		if err := c.credentials.Authenticate(c.config, member); err != nil {
			return err
		}
		if i < scope.verified {
			if err := c.credentials.ValidateReplacement(member); err != nil {
				return err
			}
		}
	}
	for i := range c.config.Members {
		member := &c.config.Members[i]
		if err := c.system.Validate(c.config, member); err != nil {
			return err
		}
	}
	return nil
}

func (c *Controller) persistPhase(state *State, phase Phase) error {
	if err := state.SetPhase(phase); err != nil {
		return err
	}
	return c.store.Save(state, c.config)
}

func (c *Controller) block(state *State, cause error) error {
	if err := state.Block(cause.Error()); err != nil {
		return errors.Join(cause, err)
	}
	if err := c.store.Save(state, c.config); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}
