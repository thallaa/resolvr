// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package cmd

import (
	"net"
	"strconv"

	"github.com/thallaa/resolvr/internal/hostnet"
	"github.com/thallaa/resolvr/internal/report"
)

// captureHostUDP snapshots local-host UDP health, watching the given resolvers'
// local ports. Returns an unavailable snapshot when --no-host-checks is set, so
// callers can treat "disabled" and "not on Linux" identically.
func captureHostUDP(resolvers []string) hostnet.Snapshot {
	if Cfg.NoHostChecks {
		return hostnet.Snapshot{Available: false, Reason: "disabled via --no-host-checks"}
	}
	return hostnet.Capture(resolverPorts(resolvers))
}

// resolverPorts extracts de-duplicated numeric ports from resolver addresses,
// skipping "system" and any entry without an explicit port.
func resolverPorts(resolvers []string) []int {
	seen := make(map[int]bool)
	var ports []int
	for _, r := range resolvers {
		_, p, err := net.SplitHostPort(r)
		if err != nil {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil || seen[n] {
			continue
		}
		seen[n] = true
		ports = append(ports, n)
	}
	return ports
}

// hostUDPReport diffs two snapshots into a report, or returns nil when host
// checks are unavailable (non-Linux, /proc unreadable, or disabled).
func hostUDPReport(before, after hostnet.Snapshot) *report.HostUDPReport {
	if !before.Available || !after.Available {
		return nil
	}
	d := after.Sub(before)
	return &report.HostUDPReport{
		Datagrams:    d.InDatagrams + d.InErrors,
		InErrors:     d.InErrors,
		RcvbufErrors: d.RcvbufErrors,
		DropRate:     d.DropRate(),
		SocketDrops:  d.SocketDrops,
	}
}
