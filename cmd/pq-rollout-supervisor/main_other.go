//go:build !linux

// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "pq-rollout-supervisor requires Linux")
	os.Exit(2)
}
