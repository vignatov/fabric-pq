//go:build !linux

// SPDX-License-Identifier: Apache-2.0

package main

func monotonicNS() int64 { return 0 }
