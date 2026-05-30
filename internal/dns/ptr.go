// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package dns

import (
	"context"
	"strings"

	"github.com/miekg/dns"
)

// PTRValidation holds the result of a reverse DNS lookup and FCrDNS check.
type PTRValidation struct {
	IP           string   `json:"ip"`
	PTRRecords   []string `json:"ptr_records"`
	ForwardMatch bool     `json:"forward_match"`
	Error        string   `json:"error,omitempty"`
}

// ReverseLookup performs a PTR query for an IP address.
func (c *Client) ReverseLookup(ctx context.Context, ip string) ([]string, error) {
	arpa, err := dns.ReverseAddr(ip)
	if err != nil {
		return nil, err
	}
	// ReverseAddr returns with trailing dot; strip it for our Query helper
	arpa = strings.TrimSuffix(arpa, ".")

	result := c.Query(ctx, arpa, dns.TypePTR)
	if result.Error != nil {
		return nil, result.Error
	}

	var names []string
	for _, ans := range result.Answers {
		if ptr, ok := ans.(*dns.PTR); ok {
			names = append(names, strings.TrimSuffix(ptr.Ptr, "."))
		}
	}
	return names, nil
}

// ValidatePTR does a reverse lookup and then forward-confirms each PTR name
// back to the original IP (FCrDNS check).
func (c *Client) ValidatePTR(ctx context.Context, ip string) PTRValidation {
	v := PTRValidation{IP: ip}

	ptrs, err := c.ReverseLookup(ctx, ip)
	if err != nil {
		v.Error = err.Error()
		return v
	}
	v.PTRRecords = ptrs

	// Forward-confirm: resolve each PTR name and see if original IP is present
	for _, name := range ptrs {
		res := c.Query(ctx, name, dns.TypeA)
		for _, ans := range res.Answers {
			if a, ok := ans.(*dns.A); ok {
				if a.A.String() == ip {
					v.ForwardMatch = true
					break
				}
			}
		}
		if v.ForwardMatch {
			break
		}
		// Try AAAA too
		res6 := c.Query(ctx, name, dns.TypeAAAA)
		for _, ans := range res6.Answers {
			if a, ok := ans.(*dns.AAAA); ok {
				if a.AAAA.String() == ip {
					v.ForwardMatch = true
					break
				}
			}
		}
		if v.ForwardMatch {
			break
		}
	}

	return v
}
