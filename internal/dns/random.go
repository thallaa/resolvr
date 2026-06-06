// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package dns

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

// GenerateRandomDomain generates a domain with a cryptographically random label
// that will never appear in any resolver cache.
func GenerateRandomDomain(labelLen int, tld string) string {
	if labelLen < 1 || labelLen > 63 {
		return ""
	}
	if tld == "" {
		return ""
	}
	b := make([]byte, (labelLen+1)/2)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	label := hex.EncodeToString(b)[:labelLen]
	return label + "." + tld
}

// GenerateRandomDomains returns n unique random domains.
func GenerateRandomDomains(n, labelLen int, tld string) []string {
	if n <= 0 || labelLen < 1 || labelLen > 63 || tld == "" {
		return nil
	}
	seen := make(map[string]struct{}, n)
	domains := make([]string, 0, n)
	for len(domains) < n {
		d := GenerateRandomDomain(labelLen, tld)
		if _, exists := seen[d]; !exists {
			seen[d] = struct{}{}
			domains = append(domains, d)
		}
	}
	return domains
}
