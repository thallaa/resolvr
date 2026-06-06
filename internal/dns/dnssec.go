// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package dns

import (
	"context"
	"strings"

	"github.com/miekg/dns"
)

// DNSSECResult holds DNSSEC evidence returned by the configured recursive resolver.
type DNSSECResult struct {
	Domain      string   `json:"domain"`
	Signed      bool     `json:"signed"`       // RRSIG records present in A/AAAA response
	DNSKEYFound bool     `json:"dnskey_found"` // DNSKEY records present at this domain
	DSPresent   bool     `json:"ds_present"`   // Recursive resolver returned a DS record for this domain
	ValidSig    bool     `json:"valid_sig"`    // RRSIG verified against DNSKEY when enough records were returned
	Errors      []string `json:"errors,omitempty"`
	Warnings    []string `json:"warnings,omitempty"`
}

// ValidateDNSSEC performs a DNSSEC evidence check for domain.
// It queries the configured recursive resolver with the DO bit set, inspects
// RRSIG/DNSKEY/DS records, and attempts to verify at least one returned
// signature. This is not a full authoritative root-to-leaf validator.
func (c *Client) ValidateDNSSEC(ctx context.Context, domain string) DNSSECResult {
	result := DNSSECResult{Domain: domain}

	resolver, err := c.PrimaryResolver()
	if err != nil {
		result.Errors = append(result.Errors, "no resolver: "+err.Error())
		return result
	}

	// Step 1: Query A records with DO bit — check for RRSIG in answer
	aResult := c.QueryDNSSEC(ctx, domain, dns.TypeA, resolver)
	if aResult.Error != nil {
		result.Errors = append(result.Errors, "A query failed: "+aResult.Error.Error())
	} else {
		for _, rr := range aResult.Answers {
			if _, ok := rr.(*dns.RRSIG); ok {
				result.Signed = true
				break
			}
		}
		// Recursive resolvers may place DNSSEC evidence outside Answer.
		if !result.Signed {
			for _, rr := range append(aResult.Authority, aResult.Extra...) {
				if _, ok := rr.(*dns.RRSIG); ok {
					result.Signed = true
					break
				}
			}
		}
	}

	// Step 2: Fetch DNSKEY records
	dnskeyResult := c.QueryDNSSEC(ctx, domain, dns.TypeDNSKEY, resolver)
	var dnskeys []*dns.DNSKEY
	if dnskeyResult.Error == nil && dnskeyResult.RCode == dns.RcodeSuccess {
		for _, rr := range dnskeyResult.Answers {
			if dk, ok := rr.(*dns.DNSKEY); ok {
				dnskeys = append(dnskeys, dk)
				result.DNSKEYFound = true
			}
		}
	}

	// Step 3: Ask the recursive resolver for the DS RRset at this domain name.
	// The authoritative owner of that data is the parent zone, but this function
	// intentionally reports the resolver's returned evidence rather than walking
	// the authoritative chain itself.
	if parentZone(domain) != "" {
		dsResult := c.QueryDNSSEC(ctx, domain, dns.TypeDS, resolver)
		if dsResult.Error == nil && dsResult.RCode == dns.RcodeSuccess {
			for _, rr := range append(dsResult.Answers, dsResult.Authority...) {
				if _, ok := rr.(*dns.DS); ok {
					result.DSPresent = true
					break
				}
			}
		}
	}

	// Step 4: Attempt to verify an RRSIG against a DNSKEY
	if result.Signed && result.DNSKEYFound {
		// Collect RRSIG records covering the A type
		var rrsigs []*dns.RRSIG
		var rrset []dns.RR

		aResultVerify := c.QueryDNSSEC(ctx, domain, dns.TypeA, resolver)
		if aResultVerify.Error == nil {
			for _, rr := range append(aResultVerify.Answers, aResultVerify.Authority...) {
				if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == dns.TypeA {
					rrsigs = append(rrsigs, sig)
				} else if rr.Header().Rrtype == dns.TypeA {
					rrset = append(rrset, rr)
				}
			}
		}

		for _, sig := range rrsigs {
			for _, dk := range dnskeys {
				if dk.KeyTag() == sig.KeyTag {
					if err := sig.Verify(dk, rrset); err == nil {
						result.ValidSig = true
						break
					}
				}
			}
			if result.ValidSig {
				break
			}
		}

		if !result.ValidSig && len(rrsigs) > 0 {
			result.Warnings = append(result.Warnings, "RRSIG present but could not verify signature (resolver may be stripping DNSKEY)")
		}
	}

	// Summarize state
	if !result.Signed && !result.DNSKEYFound {
		result.Warnings = append(result.Warnings, "Domain does not appear to be DNSSEC-signed")
	} else if result.Signed && !result.DSPresent {
		result.Warnings = append(result.Warnings, "Resolver returned signatures but no DS evidence; this may mean an unsigned delegation, incomplete resolver evidence, or a broken chain")
	}
	result.Warnings = append(result.Warnings, "DNSSEC result is based on recursive resolver evidence, not a full authoritative chain validation")

	return result
}

// parentZone returns the parent zone label of a domain.
// e.g. "sub.example.com" → "example.com", "example.com" → "com", "com" → "".
func parentZone(domain string) string {
	labels := dns.SplitDomainName(domain)
	if len(labels) <= 1 {
		return ""
	}
	return strings.Join(labels[1:], ".")
}
