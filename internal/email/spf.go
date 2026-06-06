// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package email

import (
	"context"
	"fmt"
	"strings"

	dnspkg "github.com/thallaa/resolvr/internal/dns"

	"github.com/miekg/dns"
)

// SPFResult holds the parsed SPF record for a domain.
type SPFResult struct {
	Raw          string         `json:"raw"`
	Version      string         `json:"version"`
	Mechanisms   []SPFMechanism `json:"mechanisms"`
	AllQualifier string         `json:"all_qualifier"` // "+", "-", "~", "?"
	Valid        bool           `json:"valid"`
	Warnings     []string       `json:"warnings,omitempty"`
	LookupCount  int            `json:"lookup_count"`
}

// SPFMechanism represents a single SPF mechanism token.
type SPFMechanism struct {
	Qualifier string `json:"qualifier"` // "+", "-", "~", "?"
	Type      string `json:"type"`      // "ip4", "ip6", "a", "mx", "include", "redirect", "exists", "ptr", "all"
	Value     string `json:"value,omitempty"`
}

// FetchSPF retrieves and parses the SPF TXT record for the domain.
func FetchSPF(ctx context.Context, client *dnspkg.Client, domain string) (*SPFResult, error) {
	result := client.Query(ctx, domain, dns.TypeTXT)
	if result.Error != nil {
		return nil, fmt.Errorf("TXT query failed: %w", result.Error)
	}

	var spfRaw string
	for _, ans := range result.Answers {
		if t, ok := ans.(*dns.TXT); ok {
			joined := strings.Join(t.Txt, "")
			if strings.HasPrefix(strings.ToLower(joined), "v=spf1") {
				spfRaw = joined
				break
			}
		}
	}

	if spfRaw == "" {
		return nil, fmt.Errorf("no SPF record found for %s", domain)
	}

	return parseSPF(spfRaw), nil
}

func parseSPF(raw string) *SPFResult {
	r := &SPFResult{
		Raw:   raw,
		Valid: true,
	}

	tokens := strings.Fields(raw)
	if len(tokens) == 0 {
		r.Valid = false
		return r
	}

	r.Version = tokens[0] // "v=spf1"

	dnsLookupTypes := map[string]bool{
		"a": true, "mx": true, "include": true, "exists": true, "redirect": true, "ptr": true,
	}

	for _, tok := range tokens[1:] {
		qualifier := "+"
		if len(tok) > 0 {
			switch tok[0] {
			case '+', '-', '~', '?':
				qualifier = string(tok[0])
				tok = tok[1:]
			}
		}

		var mechType, mechValue string
		if idx := strings.IndexByte(tok, ':'); idx >= 0 {
			mechType = strings.ToLower(tok[:idx])
			mechValue = tok[idx+1:]
		} else if idx := strings.IndexByte(tok, '/'); idx >= 0 {
			mechType = strings.ToLower(tok[:idx])
			mechValue = tok[idx:]
		} else {
			mechType = strings.ToLower(tok)
		}

		m := SPFMechanism{
			Qualifier: qualifier,
			Type:      mechType,
			Value:     mechValue,
		}
		r.Mechanisms = append(r.Mechanisms, m)

		if mechType == "all" {
			r.AllQualifier = qualifier
		}
		if dnsLookupTypes[mechType] {
			r.LookupCount++
		}
	}

	// RFC 7208: max 10 DNS lookups
	if r.LookupCount > 10 {
		r.Warnings = append(r.Warnings, fmt.Sprintf("Too many DNS lookups: %d (RFC 7208 limit is 10)", r.LookupCount))
		r.Valid = false
	}

	if r.AllQualifier == "" {
		r.Warnings = append(r.Warnings, "No 'all' mechanism found — SPF policy is incomplete")
	}

	return r
}
