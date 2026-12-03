// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"errors"
	"testing"
	"time"

	fabricerrors "github.com/hyperledger/fabric/common/errors"
	"github.com/stretchr/testify/require"
)

func TestAsyncTransportFailureRejectsProtectedPayloads(t *testing.T) {
	provider := &GossipStateProviderImpl{}
	provider.RequireProtectedRecovery()
	require.ErrorIs(t, provider.AddPayload(nil), fabricerrors.ErrProtectedChannelRecovery)
}

func TestCommitAdmissionRetriesAfterReleasingCanceledGeneration(t *testing.T) {
	first, cancel := context.WithCancel(context.Background())
	defer cancel()
	acquisitions, releases, commits := 0, 0, 0
	provider := &GossipStateProviderImpl{stopCh: make(chan struct{})}
	provider.config = &StateConfig{AcquireCommitAdmission: func() (context.Context, func(), bool) {
		acquisitions++
		if acquisitions == 1 {
			return first, func() { releases++ }, true
		}
		require.Equal(t, 1, releases, "the previous lease must drain before retry")
		return context.Background(), func() { releases++ }, true
	}}
	err := provider.withCommitAdmission(func() error {
		commits++
		if commits == 1 {
			cancel()
			return fabricerrors.ErrProtectedAdmissionPending
		}
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, 2, commits)
	require.Equal(t, 2, releases)
}

func TestCommitAdmissionStopsOnAsyncRecovery(t *testing.T) {
	provider := &GossipStateProviderImpl{stopCh: make(chan struct{})}
	provider.config = &StateConfig{AcquireCommitAdmission: func() (context.Context, func(), bool) { return nil, nil, false }}
	result := make(chan error, 1)
	go func() {
		result <- provider.withCommitAdmission(func() error { return errors.New("unexpected commit") })
	}()
	provider.RequireProtectedRecovery()
	select {
	case err := <-result:
		require.ErrorIs(t, err, fabricerrors.ErrProtectedChannelRecovery)
	case <-time.After(5 * time.Second):
		t.Fatal("waiting admission did not stop for recovery")
	}
}
