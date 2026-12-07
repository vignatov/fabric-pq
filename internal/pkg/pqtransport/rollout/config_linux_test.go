//go:build linux

// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"path/filepath"
	"testing"
)

func TestExampleConfigIsStrictlyDecodable(t *testing.T) {
	path := filepath.Join("..", "..", "..", "..", "sampleconfig", "pq-rollout-supervisor.example.json")
	config, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(config.Members) != 3 {
		t.Fatalf("example has %d members", len(config.Members))
	}
}
