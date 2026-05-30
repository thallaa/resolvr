// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package email

import (
	"context"
	"strings"

	dnspkg "github.com/thallaa/resolvr/internal/dns"

	"github.com/miekg/dns"
)

// DKIMResult holds the DKIM public key record for one selector.
type DKIMResult struct {
	Selector  string `json:"selector"`
	Domain    string `json:"domain"`
	QueryName string `json:"query_name"`
	Found     bool   `json:"found"`
	PublicKey string `json:"public_key,omitempty"`
	KeyType   string `json:"key_type,omitempty"`
	HashAlgs  string `json:"hash_algs,omitempty"`
	Flags     string `json:"flags,omitempty"`
	Notes     string `json:"notes,omitempty"`
	Raw       string `json:"raw,omitempty"`
}

// DefaultDKIMSelectors is the list of common DKIM selectors to probe.
var DefaultDKIMSelectors = []string{
	"google", "selector1", "selector2", "default", "mail",
	"k1", "dkim", "email", "smtp", "mx", "key1", "key2",
}

// LookupDKIMSelector queries <selector>._domainkey.<domain> for a DKIM TXT record.
func LookupDKIMSelector(ctx context.Context, client *dnspkg.Client, domain, selector string) DKIMResult {
	queryName := selector + "._domainkey." + domain
	r := DKIMResult{
		Selector:  selector,
		Domain:    domain,
		QueryName: queryName,
	}

	result := client.Query(ctx, queryName, dns.TypeTXT)
	if result.Error != nil || result.RCode != dns.RcodeSuccess {
		return r
	}

	for _, ans := range result.Answers {
		if t, ok := ans.(*dns.TXT); ok {
			raw := strings.Join(t.Txt, "")
			if strings.Contains(strings.ToLower(raw), "v=dkim1") || strings.Contains(raw, "p=") {
				r.Found = true
				r.Raw = raw
				parseDKIMRecord(&r, raw)
				break
			}
		}
	}
	return r
}

// ProbeSelectors tries all provided selectors and returns those found.
func ProbeSelectors(ctx context.Context, client *dnspkg.Client, domain string, selectors []string) []DKIMResult {
	results := make([]DKIMResult, len(selectors))
	ch := make(chan struct {
		idx int
		res DKIMResult
	}, len(selectors))

	for i, sel := range selectors {
		go func(idx int, selector string) {
			ch <- struct {
				idx int
				res DKIMResult
			}{idx, LookupDKIMSelector(ctx, client, domain, selector)}
		}(i, sel)
	}

	for range selectors {
		item := <-ch
		results[item.idx] = item.res
	}

	// Filter to only found ones
	var found []DKIMResult
	for _, r := range results {
		if r.Found {
			found = append(found, r)
		}
	}
	return found
}

func parseDKIMRecord(r *DKIMResult, raw string) {
	tags := parseDKIMTags(raw)
	if v, ok := tags["k"]; ok {
		r.KeyType = v
	} else {
		r.KeyType = "rsa" // default per RFC 6376
	}
	if v, ok := tags["h"]; ok {
		r.HashAlgs = v
	}
	if v, ok := tags["f"]; ok {
		r.Flags = v
	}
	if v, ok := tags["t"]; ok {
		r.Flags = v
	}
	if v, ok := tags["p"]; ok {
		r.PublicKey = v
		if v == "" {
			r.Notes = "Key revoked (empty p= value)"
		}
	}
	if v, ok := tags["n"]; ok {
		r.Notes = v
	}
}

// parseDKIMTags parses "tag=value; tag=value" DNS record syntax.
func parseDKIMTags(raw string) map[string]string {
	tags := make(map[string]string)
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if idx := strings.IndexByte(part, '='); idx >= 0 {
			key := strings.TrimSpace(part[:idx])
			val := strings.TrimSpace(part[idx+1:])
			tags[key] = val
		}
	}
	return tags
}
