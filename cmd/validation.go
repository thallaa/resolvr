// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package cmd

import (
	"fmt"
	"strings"
	"time"
)

const (
	maxQueryCount    = 10000
	maxParallelism   = 500
	maxRetries       = 10
	maxDKIMSelectors = 100
)

func validateCount(name string, n int) error {
	if n < 1 {
		return fmt.Errorf("%s must be greater than 0", name)
	}
	if n > maxQueryCount {
		return fmt.Errorf("%s must be <= %d", name, maxQueryCount)
	}
	return nil
}

func validateDuration(name string, d time.Duration) error {
	if d <= 0 {
		return fmt.Errorf("%s must be greater than 0", name)
	}
	return nil
}

func validateRandomOptions() error {
	if err := validateCount("--count", randomCount); err != nil {
		return err
	}
	if randomLabelLen < 1 || randomLabelLen > 63 {
		return fmt.Errorf("--label-len must be between 1 and 63")
	}
	if strings.TrimSpace(randomTLD) == "" {
		return fmt.Errorf("--tld cannot be empty")
	}
	if strings.Contains(randomTLD, ".") {
		return fmt.Errorf("--tld must be a single DNS label, not a domain")
	}
	if randomRetries < 0 || randomRetries > maxRetries {
		return fmt.Errorf("--retry must be between 0 and %d", maxRetries)
	}
	if randomParallel < 1 || randomParallel > maxParallelism {
		return fmt.Errorf("--parallel must be between 1 and %d", maxParallelism)
	}
	return nil
}

func validateAnalyzeOptions(domain string) error {
	if strings.TrimSpace(domain) == "" {
		return fmt.Errorf("domain cannot be empty")
	}
	if len(analyzeDKIMSels) > maxDKIMSelectors {
		return fmt.Errorf("--dkim-selectors accepts at most %d selectors", maxDKIMSelectors)
	}
	for _, sel := range analyzeDKIMSels {
		if strings.TrimSpace(sel) == "" {
			return fmt.Errorf("--dkim-selectors cannot contain empty selectors")
		}
	}
	return nil
}
