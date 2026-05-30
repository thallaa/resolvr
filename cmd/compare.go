// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package cmd

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	dnspkg "github.com/thallaa/resolvr/internal/dns"
	"github.com/thallaa/resolvr/internal/report"

	"github.com/fatih/color"
	"github.com/miekg/dns"
	"github.com/schollz/progressbar/v3"
	"github.com/spf13/cobra"
)

var compareCmd = &cobra.Command{
	Use:   "compare <domain>",
	Short: "Query the same domain from multiple resolvers and diff the answers",
	Long: `Sends the same DNS query to multiple resolvers concurrently and compares
the results. Detects mismatches in answers (different IPs, TTLs) that could
indicate split-brain DNS, stale caches, or propagation issues.

Resolvers can be specified with --resolver (global flag) or the default set
of 8.8.8.8, 1.1.1.1, and the system resolver is used.`,
	Args: cobra.ExactArgs(1),
	RunE: runCompare,
}

var (
	compareCount int
	compareType  string
)

func init() {
	compareCmd.Flags().IntVar(&compareCount, "count", 5, "Number of queries per resolver (averaged)")
	compareCmd.Flags().StringVar(&compareType, "type", "A", "DNS record type to query")

	// Default resolvers for compare — override with global --resolver flag
	compareCmd.Flags().StringSlice("resolvers", []string{"8.8.8.8:53", "1.1.1.1:53", "system"},
		"Resolvers to compare (overrides global --resolver)")
}

func runCompare(cmd *cobra.Command, args []string) error {
	domain := args[0]

	qtype, ok := dns.StringToType[compareType]
	if !ok {
		return fmt.Errorf("unknown DNS type: %s", compareType)
	}

	// Determine resolvers: prefer --resolvers local flag, fall back to global --resolver
	resolversRaw, _ := cmd.Flags().GetStringSlice("resolvers")
	if cmd.Flags().Changed("resolver") {
		// Global --resolver was explicitly set — use that
		resolversRaw = Cfg.Resolvers
	}

	// Expand "system" entries
	var resolvers []string
	for _, r := range resolversRaw {
		if r == "system" {
			sys, err := dnspkg.SystemResolvers()
			if err == nil {
				resolvers = append(resolvers, sys...)
			}
		} else {
			if !strings.Contains(r, ":") {
				r = r + ":53"
			}
			resolvers = append(resolvers, r)
		}
	}
	if len(resolvers) == 0 {
		return fmt.Errorf("no resolvers configured")
	}

	client := dnspkg.NewClient(resolvers, Cfg.Timeout, Cfg.Verbose)

	totalQueries := len(resolvers) * compareCount
	var bar *progressbar.ProgressBar
	if !Cfg.JSON {
		fmt.Fprintf(os.Stderr, "\nComparing %s (%s) across %d resolvers...\n\n",
			color.New(color.Bold).Sprint(domain), compareType, len(resolvers))
		bar = progressbar.NewOptions(totalQueries,
			progressbar.OptionSetDescription("Querying resolvers"),
			progressbar.OptionSetWriter(os.Stderr),
			progressbar.OptionShowCount(),
			progressbar.OptionSetTheme(progressbar.Theme{
				Saucer:        "█",
				SaucerPadding: "░",
				BarStart:      "▕",
				BarEnd:        "▏",
			}),
			progressbar.OptionOnCompletion(func() { fmt.Fprint(os.Stderr, "\n") }),
		)
	}

	type resolverRun struct {
		resolver string
		results  []dnspkg.QueryResult
	}

	ch := make(chan resolverRun, len(resolvers))

	for _, res := range resolvers {
		go func(resolver string) {
			run := resolverRun{resolver: resolver}
			for i := 0; i < compareCount; i++ {
				ctx, cancel := context.WithTimeout(context.Background(), Cfg.Timeout)
				result := client.QueryAt(ctx, domain, qtype, resolver)
				cancel()
				run.results = append(run.results, result)
				if bar != nil {
					bar.Add(1)
				}
			}
			ch <- run
		}(res)
	}

	runs := make(map[string][]dnspkg.QueryResult, len(resolvers))
	for i := 0; i < len(resolvers); i++ {
		run := <-ch
		runs[run.resolver] = run.results
	}

	compareReport := buildCompareReport(domain, compareType, resolvers, runs)

	if Cfg.JSON {
		return report.PrintJSON(os.Stdout, compareReport)
	}

	report.RenderCompareReport(os.Stdout, compareReport)
	return nil
}

func buildCompareReport(domain, typeName string, resolvers []string, runs map[string][]dnspkg.QueryResult) *report.CompareReport {
	r := &report.CompareReport{
		Domain:    domain,
		Type:      typeName,
		Timestamp: time.Now(),
		Results:   make(map[string]report.ResolverResult),
	}

	allAnswerSets := make(map[string][]string) // resolver → sorted answers

	for _, resolver := range resolvers {
		results := runs[resolver]
		rr := report.ResolverResult{Resolver: resolver}

		var latencies []time.Duration
		var answerSet []string
		var lastRCode string

		for _, res := range results {
			if res.Error != nil {
				rr.Errors++
				continue
			}
			lastRCode = res.RCodeString()
			latencies = append(latencies, res.Latency)

			// Collect answer strings (deduplicated per resolver)
			for _, ans := range res.Answers {
				s := rrString(ans)
				if s != "" {
					answerSet = append(answerSet, s)
				}
			}
		}

		// Deduplicate and sort answers
		seen := make(map[string]struct{})
		var uniq []string
		for _, a := range answerSet {
			if _, ok := seen[a]; !ok {
				seen[a] = struct{}{}
				uniq = append(uniq, a)
			}
		}
		sort.Strings(uniq)
		rr.Answers = uniq
		allAnswerSets[resolver] = uniq
		rr.RCode = lastRCode

		if len(latencies) > 0 {
			var total time.Duration
			rr.MinRTT = latencies[0]
			rr.MaxRTT = latencies[0]
			for _, l := range latencies {
				total += l
				if l < rr.MinRTT {
					rr.MinRTT = l
				}
				if l > rr.MaxRTT {
					rr.MaxRTT = l
				}
			}
			rr.AvgRTT = total / time.Duration(len(latencies))
		}

		r.Results[resolver] = rr
	}

	// Check for mismatches
	var referenceAnswers []string
	for _, resolver := range resolvers {
		answers := allAnswerSets[resolver]
		if referenceAnswers == nil {
			referenceAnswers = answers
			continue
		}
		if !stringSlicesEqual(referenceAnswers, answers) {
			r.Mismatch = true
			break
		}
	}

	if r.Mismatch {
		// Build a diff note
		for _, res := range resolvers {
			answers := allAnswerSets[res]
			r.Notes = append(r.Notes, fmt.Sprintf("%s → %s", res, strings.Join(answers, ", ")))
		}
	}

	return r
}

func rrString(rr interface{}) string {
	switch v := rr.(type) {
	case interface{ String() string }:
		// Extract just the RDATA portion from the full RR string
		s := v.String()
		// Full RR format: "name TTL class type rdata"
		// We want just the rdata
		parts := strings.Fields(s)
		if len(parts) >= 5 {
			return strings.Join(parts[4:], " ")
		}
		return s
	default:
		return fmt.Sprintf("%v", rr)
	}
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
