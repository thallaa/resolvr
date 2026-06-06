// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package email

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	dnspkg "github.com/thallaa/resolvr/internal/dns"

	"github.com/miekg/dns"
)

// DMARCResult holds the parsed DMARC policy for a domain.
type DMARCResult struct {
	Raw          string   `json:"raw"`
	Version      string   `json:"version"`
	Policy       string   `json:"policy"`     // "none", "quarantine", "reject"
	SubPolicy    string   `json:"sub_policy"` // sp=
	SPFAlign     string   `json:"spf_align"`  // "r" or "s"
	DKIMAlign    string   `json:"dkim_align"` // "r" or "s"
	Pct          int      `json:"pct"`
	ReportURIs   []string `json:"report_uris,omitempty"`   // rua=
	ForensicURIs []string `json:"forensic_uris,omitempty"` // ruf=
	Valid        bool     `json:"valid"`
	Warnings     []string `json:"warnings,omitempty"`
}

// FetchDMARC retrieves and parses the DMARC TXT record at _dmarc.<domain>.
func FetchDMARC(ctx context.Context, client *dnspkg.Client, domain string) (*DMARCResult, error) {
	queryDomain := "_dmarc." + domain
	result := client.Query(ctx, queryDomain, dns.TypeTXT)
	if result.Error != nil {
		return nil, fmt.Errorf("DMARC query failed: %w", result.Error)
	}

	var raw string
	for _, ans := range result.Answers {
		if t, ok := ans.(*dns.TXT); ok {
			joined := strings.Join(t.Txt, "")
			if strings.HasPrefix(strings.ToLower(joined), "v=dmarc1") {
				raw = joined
				break
			}
		}
	}

	if raw == "" {
		return nil, fmt.Errorf("no DMARC record found at %s", queryDomain)
	}

	return parseDMARC(raw), nil
}

func parseDMARC(raw string) *DMARCResult {
	r := &DMARCResult{
		Raw:       raw,
		Valid:     true,
		Pct:       100, // default per RFC 7489
		SPFAlign:  "r",
		DKIMAlign: "r",
	}

	tags := parseDKIMTags(raw) // reuse tag parser (same k=v; syntax)

	if v, ok := tags["v"]; ok {
		r.Version = v
	}
	if v, ok := tags["p"]; ok {
		r.Policy = strings.ToLower(v)
	} else {
		r.Warnings = append(r.Warnings, "No policy (p=) tag found")
		r.Valid = false
	}
	if v, ok := tags["sp"]; ok {
		r.SubPolicy = strings.ToLower(v)
	}
	if v, ok := tags["aspf"]; ok {
		r.SPFAlign = strings.ToLower(v)
	}
	if v, ok := tags["adkim"]; ok {
		r.DKIMAlign = strings.ToLower(v)
	}
	if v, ok := tags["pct"]; ok {
		if n, err := strconv.Atoi(v); err == nil {
			r.Pct = n
		}
	}
	if v, ok := tags["rua"]; ok {
		for _, uri := range strings.Split(v, ",") {
			r.ReportURIs = append(r.ReportURIs, strings.TrimSpace(uri))
		}
	}
	if v, ok := tags["ruf"]; ok {
		for _, uri := range strings.Split(v, ",") {
			r.ForensicURIs = append(r.ForensicURIs, strings.TrimSpace(uri))
		}
	}

	// Warnings
	if r.Policy == "none" {
		r.Warnings = append(r.Warnings, "Policy is 'none' — emails are monitored but not rejected or quarantined")
	}
	if r.Pct < 100 {
		r.Warnings = append(r.Warnings, fmt.Sprintf("Policy applies to only %d%% of messages", r.Pct))
	}
	if len(r.ReportURIs) == 0 {
		r.Warnings = append(r.Warnings, "No aggregate report URI (rua=) configured — DMARC reports will not be sent")
	}

	return r
}
