// SPDX-License-Identifier: Apache-2.0

package extcc

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPQ40B3CCAASFenceRetiresPendingWork(t *testing.T) {
	const id = "package"
	manager := NewManagedTransports(&Snapshot{connections: map[string]connectionCredential{id: {address: "old:1000"}}})
	initial, generation, retire, err := manager.acquire(id)
	require.NoError(t, err)
	require.Equal(t, "old:1000", initial.address)
	type result struct {
		open func()
		err  error
	}
	retired := make(chan result, 1)
	go func() {
		open, err := manager.FenceAndRetire()
		retired <- result{open, err}
	}()
	select {
	case <-generation.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("pending work was never cancelled")
	}
	require.ErrorIs(t, generation.Err(), context.Canceled)
	_, _, _, err = manager.acquire(id)
	require.ErrorContains(t, err, "fenced")
	select {
	case <-retired:
		t.Fatal("fence opened before the old generation released its work")
	default:
	}
	retire()
	completed := <-retired
	require.NoError(t, completed.err)
	require.NoError(t, manager.Publish(&Snapshot{connections: map[string]connectionCredential{id: {address: "new:1000"}}}))
	completed.open()
	next, nextGeneration, release, err := manager.acquire(id)
	require.NoError(t, err)
	defer release()
	require.NoError(t, nextGeneration.Err())
	require.Equal(t, "new:1000", next.address)
}
