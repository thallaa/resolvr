// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

//go:build linux

package hostnet

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Capture reads current UDP health from /proc. If ports is non-empty, per-socket
// sk_drops are summed for sockets bound to those local ports (useful for naming
// the resolver's own socket). No privileges are required: /proc/net/snmp and
// /proc/net/udp{,6} are world-readable.
func Capture(ports []int) Snapshot {
	udp, err := readSNMPUDP()
	if err != nil {
		return Snapshot{Available: false, Reason: err.Error()}
	}
	if len(ports) > 0 {
		udp.SocketDrops = readSocketDrops(ports)
	}
	return Snapshot{Available: true, UDP: udp}
}

// readSNMPUDP parses the "Udp:" header/value line pair from /proc/net/snmp.
func readSNMPUDP() (UDPStat, error) {
	f, err := os.Open("/proc/net/snmp")
	if err != nil {
		return UDPStat{}, fmt.Errorf("cannot read /proc/net/snmp: %w", err)
	}
	defer f.Close()

	var header, values string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "Udp:") {
			continue
		}
		if header == "" {
			header = line // first "Udp:" line is the column names
		} else {
			values = line // second is the values
			break
		}
	}
	if header == "" || values == "" {
		return UDPStat{}, fmt.Errorf("no Udp section in /proc/net/snmp")
	}

	h := strings.Fields(header)
	v := strings.Fields(values)
	var stat UDPStat
	for i := 1; i < len(h) && i < len(v); i++ {
		n, _ := strconv.ParseUint(v[i], 10, 64)
		switch h[i] {
		case "InDatagrams":
			stat.InDatagrams = n
		case "InErrors":
			stat.InErrors = n
		case "RcvbufErrors":
			stat.RcvbufErrors = n
		case "SndbufErrors":
			stat.SndbufErrors = n
		}
	}
	return stat, nil
}

// readSocketDrops sums sk_drops (the last column of /proc/net/udp{,6}) per local
// port, for the requested ports.
func readSocketDrops(ports []int) map[int]uint64 {
	want := make(map[int]bool, len(ports))
	for _, p := range ports {
		want[p] = true
	}
	out := make(map[int]uint64, len(ports))

	for _, path := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Scan() // discard header row
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 2 {
				continue
			}
			local := fields[1] // "HEXIP:HEXPORT"
			colon := strings.LastIndex(local, ":")
			if colon < 0 {
				continue
			}
			port, err := strconv.ParseInt(local[colon+1:], 16, 32)
			if err != nil || !want[int(port)] {
				continue
			}
			drops, _ := strconv.ParseUint(fields[len(fields)-1], 10, 64)
			out[int(port)] += drops
		}
		f.Close()
	}
	return out
}
