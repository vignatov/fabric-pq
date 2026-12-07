//go:build linux

// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hyperledger/fabric/internal/pkg/pqtransport/rollout"
)

type systemdManager struct{}

func (systemdManager) Validate(_ *rollout.Config, member *rollout.Member) error {
	if member.Unit.Name != filepath.Base(member.Unit.FragmentPath) {
		return errors.New("approved systemd unit conflicts with fragment path")
	}
	fragment, err := os.ReadFile(member.Unit.FragmentPath)
	if err != nil {
		return fmt.Errorf("read approved systemd unit: %w", err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(fragment)) != member.Unit.FragmentSHA256 {
		return errors.New("systemd fragment digest conflicts with rollout plan")
	}
	expectedStart := fmt.Sprintf("ExecStart=%s -authority %s -manifest %s -history %s",
		member.Unit.Launcher, member.Unit.Enrollment.Authority, member.Unit.Enrollment.Manifest, member.Unit.Enrollment.History)
	execStarts := 0
	restartPolicy := false
	for line := range strings.SplitSeq(string(fragment), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ExecStart=") {
			execStarts++
			if line != expectedStart {
				return errors.New("systemd unit ExecStart conflicts with approved managed launcher")
			}
		}
		if line == "Restart=on-failure" {
			restartPolicy = true
		}
	}
	if execStarts != 1 || !restartPolicy {
		return errors.New("systemd unit must contain one approved ExecStart and Restart=on-failure")
	}
	fragmentPath, err := systemctlValue(member.Unit.Name, "FragmentPath")
	if err != nil {
		return err
	}
	if fragmentPath != member.Unit.FragmentPath {
		return errors.New("effective systemd fragment conflicts with rollout plan")
	}
	dropIns, err := systemctlValue(member.Unit.Name, "DropInPaths")
	if err != nil {
		return err
	}
	if dropIns != "" {
		return errors.New("approved systemd unit has unreviewed drop-ins")
	}
	user, err := systemctlValue(member.Unit.Name, "User")
	if err != nil {
		return err
	}
	if user != member.Unit.User {
		return errors.New("systemd service account conflicts with rollout plan")
	}
	execStart, err := systemctlValue(member.Unit.Name, "ExecStart")
	if err != nil {
		return err
	}
	for _, expected := range []string{
		member.Unit.Launcher, "-authority " + member.Unit.Enrollment.Authority,
		"-manifest " + member.Unit.Enrollment.Manifest, "-history " + member.Unit.Enrollment.History,
	} {
		if !strings.Contains(execStart, expected) {
			return fmt.Errorf("effective systemd ExecStart is missing %q", expected)
		}
	}
	return nil
}

func (systemdManager) Observe(_ context.Context, member *rollout.Member) (*rollout.SystemObservation, error) {
	activeState, err := systemctlValue(member.Unit.Name, "ActiveState")
	if err != nil {
		return nil, err
	}
	pidText, err := systemctlValue(member.Unit.Name, "MainPID")
	if err != nil {
		return nil, err
	}
	pid, err := strconv.Atoi(pidText)
	if err != nil {
		return nil, fmt.Errorf("parse systemd main PID: %w", err)
	}
	invocation, err := systemctlValue(member.Unit.Name, "InvocationID")
	if err != nil {
		return nil, err
	}
	observation := &rollout.SystemObservation{
		Active: activeState == "active", ActiveState: activeState, MainPID: pid, InvocationID: invocation,
	}
	if observation.Active {
		if pid == 0 {
			return nil, errors.New("active systemd unit has no main PID")
		}
		executable, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		if err != nil {
			return nil, fmt.Errorf("resolve managed orderer executable: %w", err)
		}
		executable, err = filepath.EvalSymlinks(executable)
		if err != nil {
			return nil, err
		}
		expected, err := filepath.EvalSymlinks(member.Executable.Path)
		if err != nil {
			return nil, err
		}
		if executable != expected {
			return nil, fmt.Errorf("systemd main PID executable %s conflicts with signed executable %s", executable, expected)
		}
		process, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
		if err != nil {
			return nil, err
		}
		owner, ok := process.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid == 0 {
			return nil, errors.New("managed orderer did not run under its service account")
		}
		account, err := user.Lookup(member.Unit.User)
		if err != nil {
			return nil, err
		}
		expectedUID, err := strconv.ParseUint(account.Uid, 10, 32)
		if err != nil {
			return nil, err
		}
		if uint64(owner.Uid) != expectedUID {
			return nil, errors.New("managed orderer process UID conflicts with approved service account")
		}
	}
	return observation, nil
}

func (s systemdManager) Stop(ctx context.Context, member *rollout.Member) error {
	if _, err := systemctl(ctx, "stop", member.Unit.Name); err != nil {
		return err
	}
	return waitForState(ctx, s, member, false)
}

func (s systemdManager) Start(ctx context.Context, member *rollout.Member) error {
	_, _ = systemctl(ctx, "reset-failed", member.Unit.Name)
	if _, err := systemctl(ctx, "start", member.Unit.Name); err != nil {
		return err
	}
	return waitForState(ctx, s, member, true)
}

func waitForState(ctx context.Context, system systemdManager, member *rollout.Member, active bool) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		observation, err := system.Observe(ctx, member)
		if err == nil && observation.Active == active {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for %s active=%t: %w", member.Unit.Name, active, ctx.Err())
		case <-ticker.C:
		}
	}
}

func systemctl(ctx context.Context, args ...string) (string, error) {
	command := exec.CommandContext(ctx, "/usr/bin/systemctl", args...)
	command.Env = append(os.Environ(), "LC_ALL=C")
	data, err := command.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(data)))
	}
	return strings.TrimSpace(string(data)), nil
}

func systemctlValue(unit, property string) (string, error) {
	return systemctl(context.Background(), "show", unit, "--property="+property, "--value")
}
