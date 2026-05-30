// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package dns

import (
	"net"

	"github.com/miekg/dns"
)

// BlockStatus describes the Pi-hole blocking state detected for a domain.
type BlockStatus int

const (
	NotBlocked      BlockStatus = iota
	BlockedNull                 // A=0.0.0.0 or AAAA=:: (null blocking mode)
	BlockedNXDomain             // NXDOMAIN from local, NOERROR from reference
	BlockedRedirect             // private/LAN IP from local, public IP from reference
	Unknown                     // query errors or ambiguous comparison
)

// String returns a human-readable label for the block status.
func (b BlockStatus) String() string {
	switch b {
	case NotBlocked:
		return "OK"
	case BlockedNull:
		return "BLOCKED (null)"
	case BlockedNXDomain:
		return "BLOCKED (NXDOMAIN)"
	case BlockedRedirect:
		return "BLOCKED (redirect)"
	default:
		return "unknown"
	}
}

// MarshalText implements encoding.TextMarshaler so BlockStatus serializes
// to its string form in JSON and other text-based encodings.
func (b BlockStatus) MarshalText() ([]byte, error) {
	return []byte(b.String()), nil
}

// DetectBlock compares a local (Pi-hole) QueryResult against a clean reference
// resolver QueryResult and returns the blocking classification.
func DetectBlock(local, reference QueryResult) BlockStatus {
	// If either query produced a network error, we cannot determine status.
	if local.Error != nil || reference.Error != nil {
		return Unknown
	}

	localCode := local.RCode
	refCode := reference.RCode

	// Mode 2: NXDOMAIN blocking — local says "not found", reference says "found".
	if localCode == dns.RcodeNameError && refCode == dns.RcodeSuccess {
		return BlockedNXDomain
	}

	// For NOERROR comparisons, examine actual answer IPs.
	if localCode == dns.RcodeSuccess {
		localIPs := extractIPs(local)

		// Mode 1: NULL blocking — any local answer is 0.0.0.0 or ::
		for _, ip := range localIPs {
			if isNullIP(ip) {
				return BlockedNull
			}
		}

		// Mode 3: Redirect blocking — all local IPs are private, reference has public IPs.
		if refCode == dns.RcodeSuccess {
			refIPs := extractIPs(reference)
			if len(localIPs) > 0 && len(refIPs) > 0 && allPrivate(localIPs) && allPublic(refIPs) {
				return BlockedRedirect
			}
		}
	}

	return NotBlocked
}

// extractIPs collects net.IP values from A and AAAA answer records.
func extractIPs(r QueryResult) []net.IP {
	var ips []net.IP
	for _, rr := range r.Answers {
		switch v := rr.(type) {
		case *dns.A:
			ips = append(ips, v.A)
		case *dns.AAAA:
			ips = append(ips, v.AAAA)
		}
	}
	return ips
}

// isNullIP returns true for 0.0.0.0 and :: — the addresses Pi-hole uses in null-blocking mode.
func isNullIP(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		return v4.Equal(net.IPv4(0, 0, 0, 0))
	}
	v6 := ip.To16()
	if v6 == nil {
		return false
	}
	for _, b := range v6 {
		if b != 0 {
			return false
		}
	}
	return true
}

// allPrivate reports whether every IP is in a private/loopback/link-local range.
func allPrivate(ips []net.IP) bool {
	for _, ip := range ips {
		if !isPrivateIP(ip) {
			return false
		}
	}
	return true
}

// allPublic reports whether every IP is a globally routable public address.
func allPublic(ips []net.IP) bool {
	for _, ip := range ips {
		if isPrivateIP(ip) {
			return false
		}
	}
	return true
}

// privateRanges covers RFC1918, loopback, link-local, ULA, null, and shared space.
var privateRanges []*net.IPNet

func init() {
	cidrs := []string{
		"0.0.0.0/8",      // "this" network — Pi-hole null block returns 0.0.0.0
		"10.0.0.0/8",     // RFC1918
		"172.16.0.0/12",  // RFC1918
		"192.168.0.0/16", // RFC1918
		"127.0.0.0/8",    // loopback
		"169.254.0.0/16", // link-local
		"100.64.0.0/10",  // shared address space (RFC6598)
		"::1/128",        // IPv6 loopback
		"::/128",         // IPv6 null — Pi-hole null block returns ::
		"fc00::/7",       // IPv6 ULA
		"fe80::/10",      // IPv6 link-local
	}
	for _, cidr := range cidrs {
		_, network, err := net.ParseCIDR(cidr)
		if err == nil {
			privateRanges = append(privateRanges, network)
		}
	}
}

func isPrivateIP(ip net.IP) bool {
	for _, network := range privateRanges {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}
