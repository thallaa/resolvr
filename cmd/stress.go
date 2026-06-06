// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package cmd

import (
	"context"
	"fmt"
	"os"
	"time"

	dnspkg "github.com/thallaa/resolvr/internal/dns"
	"github.com/thallaa/resolvr/internal/report"

	"github.com/miekg/dns"
	"github.com/schollz/progressbar/v3"
	"github.com/spf13/cobra"
)

var stressCmd = &cobra.Command{
	Use:   "stress",
	Short: "Long-running DNS reliability test with statistics",
	Long: `Runs a sustained DNS query loop for the specified duration, firing one query
per interval. Collects success rate, latency percentiles (p50/p95/p99), timeout
rate, and per-resolver breakdowns.

Use --random to generate a fresh random domain per iteration (bypasses all caching).
Use --domain to repeatedly query a specific domain.`,
	RunE: runStress,
}

var (
	stressDuration time.Duration
	stressInterval time.Duration
	stressDomain   string
	stressRandom   bool
	stressType     string
)

func init() {
	stressCmd.Flags().DurationVar(&stressDuration, "duration", time.Minute, "How long to run the test")
	stressCmd.Flags().DurationVar(&stressInterval, "interval", time.Second, "Interval between queries")
	stressCmd.Flags().StringVar(&stressDomain, "domain", "", "Domain to query repeatedly (mutually exclusive with --random)")
	stressCmd.Flags().BoolVar(&stressRandom, "random", false, "Generate a new random domain for each query")
	stressCmd.Flags().StringVar(&stressType, "type", "A", "DNS record type to query")
}

func runStress(cmd *cobra.Command, args []string) error {
	if err := validateDuration("--duration", stressDuration); err != nil {
		return err
	}
	if err := validateDuration("--interval", stressInterval); err != nil {
		return err
	}
	if stressInterval > stressDuration {
		return fmt.Errorf("--interval must be <= --duration")
	}

	if stressDomain == "" && !stressRandom {
		return fmt.Errorf("specify either --domain <domain> or --random")
	}
	if stressDomain != "" && stressRandom {
		return fmt.Errorf("--domain and --random are mutually exclusive")
	}

	qtype, ok := dns.StringToType[stressType]
	if !ok {
		return fmt.Errorf("unknown DNS type: %s", stressType)
	}

	client := dnspkg.NewClient(Cfg.Resolvers, Cfg.Timeout, Cfg.Verbose)
	resolvers, err := client.Resolvers()
	if err != nil {
		return err
	}

	stats := dnspkg.NewStatsCollector()

	// Compute expected total queries for progress bar
	expectedTotal := int(stressDuration / stressInterval)
	if expectedTotal < 1 {
		expectedTotal = 1
	}

	var bar *progressbar.ProgressBar
	if !Cfg.JSON {
		bar = progressbar.NewOptions(expectedTotal,
			progressbar.OptionSetDescription(buildStressDesc(0, 0, 0)),
			progressbar.OptionSetWriter(os.Stderr),
			progressbar.OptionShowCount(),
			progressbar.OptionSetTheme(progressbar.Theme{
				Saucer:        "█",
				SaucerPadding: "░",
				BarStart:      "▕",
				BarEnd:        "▏",
			}),
			progressbar.OptionOnCompletion(func() { fmt.Fprint(os.Stderr, "\n") }),
			progressbar.OptionShowElapsedTimeOnFinish(),
		)
	}

	ctx, cancel := context.WithTimeout(context.Background(), stressDuration)
	defer cancel()

	ticker := time.NewTicker(stressInterval)
	defer ticker.Stop()

	queryCount := 0
	resolverIdx := 0

	for {
		select {
		case <-ctx.Done():
			goto done
		case <-ticker.C:
			if ctx.Err() != nil {
				goto done
			}
			// Pick resolver round-robin if multiple
			resolver := resolvers[resolverIdx%len(resolvers)]
			resolverIdx++

			var domain string
			if stressRandom {
				domain = dnspkg.GenerateRandomDomain(16, "com")
			} else {
				domain = stressDomain
			}

			result := client.QueryAt(ctx, domain, qtype, resolver)
			stats.Record(result)
			queryCount++

			if bar != nil {
				total, successes, failures, timeouts := stats.LiveStats()
				bar.Describe(buildStressDesc(total, successes+failures, timeouts))
				bar.Add(1)
			}
		}
	}

done:
	summary := stats.Summary()

	if Cfg.JSON {
		return report.PrintJSON(os.Stdout, summary)
	}

	report.RenderStressSummary(os.Stdout, summary)
	return nil
}

func buildStressDesc(total, responded, timeouts int) string {
	if total == 0 {
		return "Running stress test..."
	}
	successRate := 0.0
	if responded > 0 {
		successRate = float64(responded) / float64(total) * 100
	}
	return fmt.Sprintf("Queries: %d | Success: %.0f%% | Timeouts: %d",
		total, successRate, timeouts)
}
