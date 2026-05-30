// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

//go:build !linux

package hostnet

import "runtime"

// Capture is a no-op off Linux, where these kernel UDP counters aren't exposed
// via /proc. The caller skips the host section when Available is false.
func Capture(ports []int) Snapshot {
	return Snapshot{
		Available: false,
		Reason:    "host UDP diagnostics are Linux-only (running on " + runtime.GOOS + ")",
	}
}
