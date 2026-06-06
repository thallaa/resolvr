// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package smtp

import (
	"bufio"
	"context"
	"net"
	"strconv"
	"time"
)

// PortProbeResult holds the result of a TCP port probe.
type PortProbeResult struct {
	Host    string        `json:"host"`
	Port    int           `json:"port"`
	Open    bool          `json:"open"`
	Latency time.Duration `json:"latency_ms"`
	Banner  string        `json:"banner,omitempty"`
	Error   string        `json:"error,omitempty"`
}

// SMTPPorts is the list of standard SMTP ports to probe.
var SMTPPorts = []int{25, 465, 587}

// ProbePort attempts a TCP connection to host:port and reads the banner.
func ProbePort(ctx context.Context, host string, port int, timeout time.Duration) PortProbeResult {
	result := PortProbeResult{Host: host, Port: port}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(probeCtx, "tcp", addr)
	result.Latency = time.Since(start)

	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer conn.Close()
	result.Open = true

	// Try to read the SMTP banner (220 line)
	conn.SetDeadline(time.Now().Add(timeout))
	scanner := bufio.NewScanner(conn)
	if scanner.Scan() {
		result.Banner = scanner.Text()
	}
	return result
}

// ProbeMXHosts probes all SMTP ports on a list of MX hostnames.
func ProbeMXHosts(ctx context.Context, hosts []string, timeout time.Duration) []PortProbeResult {
	var results []PortProbeResult
	ch := make(chan PortProbeResult, len(hosts)*len(SMTPPorts))

	for _, host := range hosts {
		for _, port := range SMTPPorts {
			go func(h string, p int) {
				ch <- ProbePort(ctx, h, p, timeout)
			}(host, port)
		}
	}

	total := len(hosts) * len(SMTPPorts)
	for i := 0; i < total; i++ {
		results = append(results, <-ch)
	}
	return results
}
