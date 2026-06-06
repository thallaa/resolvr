// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package cmd

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	dnspkg "github.com/thallaa/resolvr/internal/dns"
	domainspkg "github.com/thallaa/resolvr/internal/domains"
	"github.com/thallaa/resolvr/internal/report"

	"github.com/miekg/dns"
	"github.com/schollz/progressbar/v3"
	"github.com/spf13/cobra"
)

var randomCmd = &cobra.Command{
	Use:   "random",
	Short: "Fire DNS queries to random domains (fake or real) with optional Pi-hole detection",
	Long: `Two modes for generating test domains:

  Default (hex):  generates fake random domains guaranteed not to exist, e.g.
                  b7c60a8fc5a787c8.com — NXDOMAIN is the expected success result.

  --real:         picks random real, popular domains from a curated embedded list
                  (~270 entries). Use --domain-list to supply your own file instead.

Retry (--retry N, default 1):
  On timeout or error, the query is retried up to N times. The results table shows
  how many attempts were needed and marks retried successes with ↺. A domain that
  fails on attempt 1 but succeeds on attempt 2 is a strong indicator of an
  intermittent resolver problem. Set --retry 0 to disable.

Pi-hole detection (--pihole):
  Queries each domain against both your local/system resolver (which goes through
  Pi-hole) AND a clean reference resolver (default: 8.8.8.8). Detects three
  Pi-hole blocking modes: null (0.0.0.0/::), NXDOMAIN, and redirect (LAN IP).
  --pihole implies --real.

Parallel queries (--parallel N, default 1):
  Fire N queries concurrently instead of sequentially. Useful for reproducing
  intermittent failures that only appear under load (e.g. home router congestion).
  Combines with --retry: each slot may make up to retry+1 attempts independently.

Fair multi-resolver comparison (--warm-cache, --interleave):
  By default resolvers are measured one after another, so the first resolver pays
  the cold-cache tax (slow upstream lookups, transient SERVFAILs) while later ones
  benefit from the cache it just warmed — especially when one resolver forwards to
  another (e.g. bind -> Pi-hole). Two flags make the comparison apples-to-apples:

    --warm-cache  Pre-query every domain against every resolver once (discarded)
                  before measuring, so all resolvers start warm.
    --interleave  Query all resolvers per-domain, shuffling resolver order for each
                  domain, so cold lookups are spread evenly instead of landing on
                  whichever resolver happens to be queried first.

  The two are independent and can be combined.`,
	RunE: runRandom,
}

var (
	randomCount              int
	randomType               string
	randomTLD                string
	randomLabelLen           int
	randomReal               bool
	randomDomainList         string
	randomRetries            int
	randomAnswers            bool
	randomPihole             bool
	randomRefResolver        string
	randomCrosscheck         bool
	randomCrosscheckResolver string
	randomParallel           int
	randomWarmCache          bool
	randomInterleave         bool
)

func init() {
	randomCmd.Flags().IntVar(&randomCount, "count", 20, "Number of domains to query")
	randomCmd.Flags().StringVar(&randomType, "type", "A", "DNS record type to query")
	randomCmd.Flags().StringVar(&randomTLD, "tld", "com", "TLD for hex-generated domains")
	randomCmd.Flags().IntVar(&randomLabelLen, "label-len", 16, "Label length for hex-generated domains")
	randomCmd.Flags().BoolVar(&randomReal, "real", false, "Use real popular domains from embedded list")
	randomCmd.Flags().StringVar(&randomDomainList, "domain-list", "", "Path to custom domain list file (implies --real)")
	randomCmd.Flags().IntVar(&randomRetries, "retry", 1, "Max retries on timeout or error (0 = no retry)")
	randomCmd.Flags().BoolVar(&randomAnswers, "answers", false, "Show resolved IPs/values in the results table")
	randomCmd.Flags().BoolVar(&randomPihole, "pihole", false, "Enable Pi-hole blocking detection (implies --real)")
	randomCmd.Flags().StringVar(&randomRefResolver, "reference-resolver", "8.8.8.8:53", "Clean reference resolver for Pi-hole comparison")
	randomCmd.Flags().BoolVar(&randomCrosscheck, "crosscheck", false, "Re-query timed-out/failed domains against a reference resolver to isolate local vs. upstream failures")
	randomCmd.Flags().StringVar(&randomCrosscheckResolver, "crosscheck-resolver", "8.8.8.8:53", "Reference resolver for --crosscheck (default: 8.8.8.8:53)")
	randomCmd.Flags().IntVar(&randomParallel, "parallel", 1, "Number of concurrent queries (default 1 = sequential). Higher values stress the resolver more aggressively.")
	randomCmd.Flags().BoolVar(&randomWarmCache, "warm-cache", false, "Query every domain against every resolver once (results discarded) before measuring, so all resolvers start with warm caches")
	randomCmd.Flags().BoolVar(&randomInterleave, "interleave", false, "Interleave queries per-domain across resolvers, shuffling resolver order each domain, so no single resolver always pays the cold-cache tax")
}

func runRandom(cmd *cobra.Command, args []string) error {
	if err := validateRandomOptions(); err != nil {
		return err
	}
	if randomCrosscheck {
		if _, err := normalizeResolverAddress(randomCrosscheckResolver); err != nil {
			return err
		}
	}

	qtype, ok := dns.StringToType[randomType]
	if !ok {
		return fmt.Errorf("unknown DNS type: %s", randomType)
	}

	// --pihole and --domain-list both imply --real
	if randomPihole || randomDomainList != "" {
		randomReal = true
	}

	// Build the domain list
	var domains []string
	var err error
	switch {
	case randomDomainList != "":
		domains, err = domainspkg.RandomFromFile(randomDomainList, randomCount)
		if err != nil {
			return err
		}
	case randomReal:
		domains = domainspkg.Random(randomCount)
	default:
		domains = dnspkg.GenerateRandomDomains(randomCount, randomLabelLen, randomTLD)
	}

	client := dnspkg.NewClient(Cfg.Resolvers, Cfg.Timeout, Cfg.Verbose)
	resolvers, err := client.Resolvers()
	if err != nil {
		return err
	}
	localResolver := resolvers[0]

	if randomPihole {
		ref, err := normalizeResolverAddress(randomRefResolver)
		if err != nil {
			return err
		}
		return runRandomPihole(domains, qtype, localResolver, ref, client)
	}
	return runRandomBasic(domains, qtype, resolvers, client)
}

// queryDomains fires the query loop for one resolver against a domain list.
// concurrency controls how many queries run simultaneously (1 = sequential).
// The progress bar, if non-nil, is incremented once per completed domain.
func queryDomains(domains []string, qtype uint16, resolver string, concurrency int,
	client *dnspkg.Client, bar *progressbar.ProgressBar) []report.RandomResult {

	n := len(domains)
	results := make([]report.RandomResult, n)

	if concurrency <= 1 {
		for i, domain := range domains {
			r, attempts := queryWithRetry(client, domain, qtype, resolver, randomRetries)
			results[i] = report.RandomResult{
				Result:   r,
				Attempts: attempts,
				Answers:  extractAnswers(r, qtype),
				RealMode: randomReal,
			}
			if bar != nil {
				bar.Add(1)
			}
		}
	} else {
		sem := make(chan struct{}, concurrency)
		var wg sync.WaitGroup
		for i, domain := range domains {
			wg.Add(1)
			sem <- struct{}{}
			go func(idx int, d string) {
				defer wg.Done()
				defer func() { <-sem }()
				r, attempts := queryWithRetry(client, d, qtype, resolver, randomRetries)
				results[idx] = report.RandomResult{
					Result:   r,
					Attempts: attempts,
					Answers:  extractAnswers(r, qtype),
					RealMode: randomReal,
				}
				if bar != nil {
					bar.Add(1)
				}
			}(i, domain)
		}
		wg.Wait()
	}
	return results
}

// resolverBreakdown computes a ResolverBreakdown summary from a slice of RandomResults.
// Only NOERROR responses count as successes; SERVFAIL/REFUSED/etc. go to BadRCode.
func resolverBreakdown(resolver string, results []report.RandomResult) report.ResolverBreakdown {
	b := report.ResolverBreakdown{Resolver: resolver, Total: len(results)}
	var latencies []time.Duration
	for _, rr := range results {
		r := rr.Result
		switch {
		case r.TimedOut:
			b.Timeouts++
		case r.Error != nil:
			b.Errors++
		case r.RCode != 0:
			// DNS-level error: SERVFAIL (2), REFUSED (5), NXDOMAIN (3) in real mode, etc.
			b.BadRCode++
		default:
			// NOERROR
			b.Successes++
			latencies = append(latencies, r.Latency)
		}
	}
	if b.Total > 0 {
		b.SuccessRate = float64(b.Successes) / float64(b.Total)
	}
	if len(latencies) > 0 {
		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		b.P50 = latencies[int(float64(len(latencies))*0.50)]
		b.P95 = latencies[int(float64(len(latencies)-1)*0.95)]
		b.P99 = latencies[int(float64(len(latencies)-1)*0.99)]
	}
	return b
}

// runRandomBasic sends queries with retries and collects enriched results.
// When multiple resolvers are configured the same domain set is queried against
// each one and a per-resolver breakdown is shown after the primary table.
func runRandomBasic(domains []string, qtype uint16, resolvers []string, client *dnspkg.Client) error {
	concurrency := randomParallel
	if concurrency < 1 {
		concurrency = 1
	}
	primaryResolver := resolvers[0]

	// --warm-cache: prime every resolver's cache before measuring so none of them
	// pays the cold-cache tax just for being queried first.
	if randomWarmCache {
		warmBar := newProgressBar(len(domains)*len(resolvers), "Warming caches")
		for _, res := range resolvers {
			queryDomains(domains, qtype, res, concurrency, client, warmBar)
		}
		if warmBar != nil {
			fmt.Fprint(os.Stderr, "\n")
		}
	}

	// Snapshot local-host UDP counters around the measured run (after warming, so
	// warm-up traffic isn't counted) to surface host packet loss. printHostFooter
	// renders the delta after the results, and is a no-op off Linux or in JSON mode.
	hostBefore := captureHostUDP(resolvers)
	printHostFooter := func() {
		if Cfg.JSON {
			return
		}
		if rep := hostUDPReport(hostBefore, captureHostUDP(resolvers)); rep != nil {
			report.RenderHostUDP(os.Stdout, rep)
		}
	}

	// --interleave: query all resolvers per-domain (shuffled order) in a single
	// pass, so cold lookups are spread across resolvers instead of all landing on
	// the primary. Only meaningful with more than one resolver.
	if randomInterleave && len(resolvers) > 1 {
		bar := newProgressBar(len(domains), fmt.Sprintf("Querying %d resolvers interleaved", len(resolvers)))
		byResolver := queryDomainsInterleaved(domains, qtype, resolvers, concurrency, client, bar)
		if bar != nil {
			fmt.Fprint(os.Stderr, "\n")
		}
		results := byResolver[primaryResolver]
		crosscheckFailures(results, qtype, client)

		if Cfg.JSON {
			return report.PrintJSON(os.Stdout, results)
		}
		report.RenderRandomResults(os.Stdout, results, randomAnswers)

		breakdowns := make([]report.ResolverBreakdown, 0, len(resolvers))
		for _, res := range resolvers {
			breakdowns = append(breakdowns, resolverBreakdown(res, byResolver[res]))
		}
		report.RenderResolverBreakdown(os.Stdout, breakdowns)
		printHostFooter()
		return nil
	}

	desc := fmt.Sprintf("Querying via %s", primaryResolver)
	if concurrency > 1 {
		desc = fmt.Sprintf("Querying via %s (parallel=%d)", primaryResolver, concurrency)
	}
	bar := newProgressBar(len(domains), desc)
	results := queryDomains(domains, qtype, primaryResolver, concurrency, client, bar)
	if bar != nil {
		fmt.Fprint(os.Stderr, "\n")
	}

	crosscheckFailures(results, qtype, client)

	if Cfg.JSON {
		return report.PrintJSON(os.Stdout, results)
	}
	report.RenderRandomResults(os.Stdout, results, randomAnswers)

	// Multi-resolver breakdown: query the same domains against each additional
	// resolver and show a side-by-side summary so the failing hop is obvious.
	if len(resolvers) > 1 {
		breakdowns := []report.ResolverBreakdown{resolverBreakdown(primaryResolver, results)}
		for _, res := range resolvers[1:] {
			b2 := newProgressBar(len(domains), fmt.Sprintf("Querying via %s", res))
			extra := queryDomains(domains, qtype, res, concurrency, client, b2)
			if b2 != nil {
				fmt.Fprint(os.Stderr, "\n")
			}
			breakdowns = append(breakdowns, resolverBreakdown(res, extra))
		}
		report.RenderResolverBreakdown(os.Stdout, breakdowns)
	}

	printHostFooter()
	return nil
}

// crosscheckFailures re-queries every timed-out or errored domain against the
// reference resolver (--crosscheck) to isolate local failures from upstream ones.
// It mutates results in place and is a no-op when --crosscheck is not set.
func crosscheckFailures(results []report.RandomResult, qtype uint16, client *dnspkg.Client) {
	if !randomCrosscheck {
		return
	}
	ref, err := normalizeResolverAddress(randomCrosscheckResolver)
	if err != nil {
		for i := range results {
			if results[i].Result.TimedOut || results[i].Result.Error != nil {
				results[i].Result.Error = err
				results[i].Result.ErrorKind = "BAD RESOLVER"
			}
		}
		return
	}
	var failedIdx []int
	for i, rr := range results {
		if rr.Result.TimedOut || rr.Result.Error != nil {
			failedIdx = append(failedIdx, i)
		}
	}
	if len(failedIdx) == 0 {
		return
	}
	ccBar := newProgressBar(len(failedIdx), fmt.Sprintf("Crosschecking via %s", ref))
	for _, i := range failedIdx {
		r := client.QueryAt(context.Background(), results[i].Result.Domain, qtype, ref)
		results[i].Crosscheck = &report.CrosscheckResult{
			Resolver: ref,
			Result:   r,
			Answers:  extractAnswers(r, qtype),
		}
		if ccBar != nil {
			ccBar.Add(1)
		}
	}
	if ccBar != nil {
		fmt.Fprint(os.Stderr, "\n")
	}
}

// queryDomainsInterleaved queries every domain against every resolver in a single
// pass, shuffling the resolver order independently for each domain so no resolver
// consistently hits a cold cache first. Results are returned keyed by resolver.
// concurrency parallelizes across domains; the resolvers for a given domain are
// queried sequentially in the shuffled order.
func queryDomainsInterleaved(domains []string, qtype uint16, resolvers []string, concurrency int,
	client *dnspkg.Client, bar *progressbar.ProgressBar) map[string][]report.RandomResult {

	out := make(map[string][]report.RandomResult, len(resolvers))
	for _, res := range resolvers {
		out[res] = make([]report.RandomResult, len(domains))
	}

	queryOne := func(i int, domain string) {
		order := make([]string, len(resolvers))
		copy(order, resolvers)
		rand.Shuffle(len(order), func(a, b int) { order[a], order[b] = order[b], order[a] })
		for _, res := range order {
			r, attempts := queryWithRetry(client, domain, qtype, res, randomRetries)
			out[res][i] = report.RandomResult{
				Result:   r,
				Attempts: attempts,
				Answers:  extractAnswers(r, qtype),
				RealMode: randomReal,
			}
		}
		if bar != nil {
			bar.Add(1)
		}
	}

	if concurrency <= 1 {
		for i, domain := range domains {
			queryOne(i, domain)
		}
	} else {
		sem := make(chan struct{}, concurrency)
		var wg sync.WaitGroup
		for i, domain := range domains {
			wg.Add(1)
			sem <- struct{}{}
			go func(idx int, d string) {
				defer wg.Done()
				defer func() { <-sem }()
				queryOne(idx, d)
			}(i, domain)
		}
		wg.Wait()
	}
	return out
}

// runRandomPihole queries each domain against both local and reference resolver.
func runRandomPihole(domains []string, qtype uint16, localResolver, refResolver string, client *dnspkg.Client) error {
	n := len(domains)
	bar := newProgressBar(n, "Querying (local + reference)")

	type dualResult struct {
		idx   int
		local dnspkg.QueryResult
		ref   dnspkg.QueryResult
		block dnspkg.BlockStatus
	}

	ch := make(chan dualResult, n)
	var wg sync.WaitGroup

	for i, domain := range domains {
		wg.Add(1)
		go func(idx int, d string) {
			defer wg.Done()
			ctx := context.Background()

			localCh := make(chan dnspkg.QueryResult, 1)
			refCh := make(chan dnspkg.QueryResult, 1)
			go func() { localCh <- client.QueryAt(ctx, d, qtype, localResolver) }()
			go func() { refCh <- client.QueryAt(ctx, d, qtype, refResolver) }()

			local := <-localCh
			ref := <-refCh
			block := dnspkg.DetectBlock(local, ref)

			ch <- dualResult{idx, local, ref, block}
		}(i, domain)
	}

	go func() {
		wg.Wait()
		close(ch)
	}()

	results := make([]report.PiholeResult, n)
	for r := range ch {
		results[r.idx] = report.PiholeResult{
			Local:     r.local,
			Reference: r.ref,
			Block:     r.block,
		}
		if bar != nil {
			bar.Add(1)
		}
	}
	if bar != nil {
		fmt.Fprint(os.Stderr, "\n")
	}

	if Cfg.JSON {
		return report.PrintJSON(os.Stdout, results)
	}
	report.RenderPiholeResults(os.Stdout, results)
	return nil
}

// queryWithRetry executes a DNS query and retries on timeout/error up to maxRetries times.
// Returns the final result and the total number of attempts made.
func queryWithRetry(client *dnspkg.Client, domain string, qtype uint16, resolver string, maxRetries int) (dnspkg.QueryResult, int) {
	var result dnspkg.QueryResult
	for attempt := 1; attempt <= maxRetries+1; attempt++ {
		result = client.QueryAt(context.Background(), domain, qtype, resolver)
		// Stop retrying if the query succeeded or got a definitive DNS response
		if !result.TimedOut && result.Error == nil {
			return result, attempt
		}
	}
	return result, maxRetries + 1
}

// extractAnswers pulls human-readable answer strings from a QueryResult.
func extractAnswers(r dnspkg.QueryResult, qtype uint16) []string {
	if r.Error != nil || r.TimedOut || len(r.Answers) == 0 {
		return nil
	}
	var out []string
	for _, rr := range r.Answers {
		switch v := rr.(type) {
		case interface{ String() string }:
			// Strip the owner/TTL/class/type prefix from the full RR string.
			// Full format: "name. TTL IN TYPE value"
			fields := strings.Fields(v.String())
			if len(fields) >= 5 {
				out = append(out, strings.Join(fields[4:], " "))
			}
		}
	}
	return out
}

func newProgressBar(total int, desc string) *progressbar.ProgressBar {
	if Cfg.JSON {
		return nil
	}
	bar := progressbar.NewOptions(total,
		progressbar.OptionSetDescription(desc),
		progressbar.OptionSetWriter(os.Stderr),
		progressbar.OptionShowCount(),
		progressbar.OptionSetTheme(progressbar.Theme{
			Saucer:        "█",
			SaucerPadding: "░",
			BarStart:      "▕",
			BarEnd:        "▏",
		}),
	)
	return bar
}
