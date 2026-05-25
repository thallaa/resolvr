package cmd

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"

	domainspkg "dnstroubleshooter/internal/domains"
	dnspkg "dnstroubleshooter/internal/dns"
	"dnstroubleshooter/internal/report"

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
  Combines with --retry: each slot may make up to retry+1 attempts independently.`,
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
}

func runRandom(cmd *cobra.Command, args []string) error {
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
		ref := randomRefResolver
		if _, _, e := net.SplitHostPort(ref); e != nil {
			ref = ref + ":53"
		}
		return runRandomPihole(domains, qtype, localResolver, ref, client)
	}
	return runRandomBasic(domains, qtype, localResolver, client)
}

// runRandomBasic sends queries with retries and collects enriched results.
func runRandomBasic(domains []string, qtype uint16, resolver string, client *dnspkg.Client) error {
	n := len(domains)

	concurrency := randomParallel
	if concurrency < 1 {
		concurrency = 1
	}

	desc := "Querying domains"
	if concurrency > 1 {
		desc = fmt.Sprintf("Querying domains (parallel=%d)", concurrency)
	}
	bar := newProgressBar(n, desc)

	results := make([]report.RandomResult, n)

	if concurrency == 1 {
		// Sequential path — preserves original ordering in the output.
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
		// Parallel path — semaphore limits concurrency; each goroutine writes
		// to its own index so no mutex is needed on the results slice.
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

	if bar != nil {
		fmt.Fprint(os.Stderr, "\n")
	}

	// --crosscheck: re-query every failed/timed-out domain against the reference resolver
	// to determine whether the failure is local or upstream.
	if randomCrosscheck {
		ref := randomCrosscheckResolver
		if _, _, e := net.SplitHostPort(ref); e != nil {
			ref = ref + ":53"
		}
		var failedCount int
		for _, rr := range results {
			if rr.Result.TimedOut || rr.Result.Error != nil {
				failedCount++
			}
		}
		if failedCount > 0 {
			ccBar := newProgressBar(failedCount, fmt.Sprintf("Crosschecking via %s", ref))
			for i, rr := range results {
				if rr.Result.TimedOut || rr.Result.Error != nil {
					r := client.QueryAt(context.Background(), rr.Result.Domain, qtype, ref)
					results[i].Crosscheck = &report.CrosscheckResult{
						Resolver: ref,
						Result:   r,
						Answers:  extractAnswers(r, qtype),
					}
					if ccBar != nil {
						ccBar.Add(1)
					}
				}
			}
			if ccBar != nil {
				fmt.Fprint(os.Stderr, "\n")
			}
		}
	}

	if Cfg.JSON {
		return report.PrintJSON(os.Stdout, results)
	}
	report.RenderRandomResults(os.Stdout, results, randomAnswers)
	return nil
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
