// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package dns

import (
	"strings"
	"testing"
)

func TestGenerateRandomDomainValidation(t *testing.T) {
	if got := GenerateRandomDomain(-1, "com"); got != "" {
		t.Fatalf("GenerateRandomDomain(-1) = %q, want empty string", got)
	}
	got := GenerateRandomDomain(16, "com")
	if !strings.HasSuffix(got, ".com") || len(strings.TrimSuffix(got, ".com")) != 16 {
		t.Fatalf("GenerateRandomDomain() = %q", got)
	}
}

func TestGenerateRandomDomainsValidation(t *testing.T) {
	if got := GenerateRandomDomains(0, 16, "com"); got != nil {
		t.Fatalf("GenerateRandomDomains(0) = %#v, want nil", got)
	}
	if got := GenerateRandomDomains(3, 8, "com"); len(got) != 3 {
		t.Fatalf("GenerateRandomDomains() len = %d, want 3", len(got))
	}
}
