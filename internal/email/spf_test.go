// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package email

import "testing"

func TestParseSPFCountsDNSLookupMechanisms(t *testing.T) {
	spf := parseSPF("v=spf1 include:_spf.example.com a mx ip4:192.0.2.1 -all")
	if !spf.Valid {
		t.Fatalf("SPF should be valid: %#v", spf.Warnings)
	}
	if spf.LookupCount != 3 {
		t.Fatalf("LookupCount = %d, want 3", spf.LookupCount)
	}
	if spf.AllQualifier != "-" {
		t.Fatalf("AllQualifier = %q, want -", spf.AllQualifier)
	}
}

func TestParseDMARCDefaults(t *testing.T) {
	dmarc := parseDMARC("v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com")
	if !dmarc.Valid {
		t.Fatalf("DMARC should be valid: %#v", dmarc.Warnings)
	}
	if dmarc.Pct != 100 || dmarc.SPFAlign != "r" || dmarc.DKIMAlign != "r" {
		t.Fatalf("unexpected defaults: %#v", dmarc)
	}
}
