// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

// Package hostnet reads kernel UDP health counters so the troubleshooter can
// tell whether the *host* it runs on is dropping UDP packets (e.g. socket
// receive-buffer overflow) — the kind of fault that looks like random DNS
// timeouts but is invisible to a pure query test.
//
// All readings come from world-readable /proc files, so no elevated privileges
// are required. The counters are Linux-only; on other platforms Capture reports
// Available=false and the caller simply skips the host section.
package hostnet

// UDPStat holds kernel UDP counters at a point in time.
type UDPStat struct {
	InDatagrams  uint64 `json:"in_datagrams"`
	InErrors     uint64 `json:"in_errors"`
	RcvbufErrors uint64 `json:"rcvbuf_errors"`
	SndbufErrors uint64 `json:"sndbuf_errors"`
	// SocketDrops maps a local UDP port to the summed sk_drops across all
	// sockets bound to it. Populated only for the ports requested at capture.
	SocketDrops map[int]uint64 `json:"socket_drops,omitempty"`
}

// Snapshot is a UDP health reading. Available is false where the counters can't
// be read (non-Linux, or /proc unreadable), with Reason explaining why.
type Snapshot struct {
	Available bool    `json:"available"`
	Reason    string  `json:"reason,omitempty"`
	UDP       UDPStat `json:"udp"`
}

// UDPDelta is the change in UDP counters between two snapshots.
type UDPDelta struct {
	InDatagrams  uint64
	InErrors     uint64
	RcvbufErrors uint64
	SndbufErrors uint64
	SocketDrops  map[int]uint64
}

// Sub returns after-minus-before. The counters are monotonic; if one appears to
// have decreased (e.g. it was reset, or the process restarted), its delta is
// clamped to zero rather than wrapping.
func (after Snapshot) Sub(before Snapshot) UDPDelta {
	d := UDPDelta{
		InDatagrams:  monoSub(after.UDP.InDatagrams, before.UDP.InDatagrams),
		InErrors:     monoSub(after.UDP.InErrors, before.UDP.InErrors),
		RcvbufErrors: monoSub(after.UDP.RcvbufErrors, before.UDP.RcvbufErrors),
		SndbufErrors: monoSub(after.UDP.SndbufErrors, before.UDP.SndbufErrors),
		SocketDrops:  map[int]uint64{},
	}
	for port, a := range after.UDP.SocketDrops {
		if v := monoSub(a, before.UDP.SocketDrops[port]); v > 0 {
			d.SocketDrops[port] = v
		}
	}
	return d
}

// DropRate returns RcvbufErrors as a fraction of all datagrams the host took in
// during the interval (received + errored), or 0 if it took in none.
func (d UDPDelta) DropRate() float64 {
	total := d.InDatagrams + d.InErrors
	if total == 0 {
		return 0
	}
	return float64(d.RcvbufErrors) / float64(total)
}

// SocketDropsTotal sums the per-socket drop deltas across the watched ports.
func (d UDPDelta) SocketDropsTotal() uint64 {
	var n uint64
	for _, v := range d.SocketDrops {
		n += v
	}
	return n
}

func monoSub(a, b uint64) uint64 {
	if a < b {
		return 0
	}
	return a - b
}
