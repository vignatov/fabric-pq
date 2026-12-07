//go:build linux

// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/hyperledger/fabric/internal/pkg/pqtransport/rollout"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "rollout supervisor rejected:", err)
		os.Exit(1)
	}
}

func run(args []string, output *os.File) error {
	if len(args) == 0 {
		return errors.New("usage: pq-rollout-supervisor {prepare|run|step|resume|recover|status} -config /absolute/path")
	}
	command := args[0]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(ioDiscard{})
	configPath := flags.String("config", "", "absolute path to the protected rollout configuration")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || *configPath == "" {
		return errors.New("usage: pq-rollout-supervisor {prepare|run|step|resume|recover|status} -config /absolute/path")
	}
	config, err := rollout.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	store, err := rollout.NewStore(config.StateDir)
	if err != nil {
		return err
	}
	if err := rollout.ValidateProtectedInvocation(*configPath, config); err != nil {
		return err
	}
	lock, err := rollout.AcquireLock(config.LockFile)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	verifier, err := newNativeVerifier(config)
	if err != nil {
		return err
	}
	controller := rollout.NewController(config, store, rollout.LocalCredentials{}, systemdManager{}, verifier)
	phaseTimeout := time.Duration(config.MemberStartTimeout+config.VerificationTimeout) * time.Second * 4
	ctx, cancel := context.WithTimeout(context.Background(), phaseTimeout)
	defer cancel()
	var state *rollout.State
	switch command {
	case "prepare":
		state, err = controller.Prepare(ctx)
	case "run":
		state, err = controller.Status()
		if err == nil && state.Phase != rollout.PhasePrepared {
			return writeState(output, state, fmt.Errorf("run requires PREPARED state, found %s", state.Phase))
		}
		if err == nil {
			state, err = controller.Resume(ctx)
		}
	case "step":
		state, err = controller.Step(ctx)
	case "resume":
		state, err = controller.Resume(ctx)
	case "recover":
		state, err = controller.Recover(ctx)
	case "status":
		state, err = controller.Status()
	default:
		return fmt.Errorf("unknown rollout command %q", command)
	}
	return writeState(output, state, err)
}

func writeState(output *os.File, state *rollout.State, commandErr error) error {
	if state != nil {
		data, err := json.Marshal(state)
		if err != nil {
			return errors.Join(commandErr, err)
		}
		if _, err := fmt.Fprintln(output, string(data)); err != nil {
			return errors.Join(commandErr, err)
		}
	}
	return commandErr
}

type ioDiscard struct{}

func (ioDiscard) Write(data []byte) (int, error) {
	return len(data), nil
}
