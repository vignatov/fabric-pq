// SPDX-License-Identifier: Apache-2.0

package main

import "golang.org/x/sys/unix"

func monotonicNS() int64 {
	var now unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &now); err != nil {
		return 0
	}
	return now.Nano()
}
