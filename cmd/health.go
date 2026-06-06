// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package cmd

import (
	"context"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	dnspkg "github.com/thallaa/resolvr/internal/dns"
	domainspkg "github.com/thallaa/resolvr/internal/domains"
	"github.com/thallaa/resolvr/internal/report"

	"github.com/miekg/dns"
	"github.com/spf13/cobra"
)

var healthCmd = &cobra.Command{
	Use:   "health",
	Short: "Quick resolver health check: compares your local resolver against a reference",
	Long: `Queries a sample of real popular domains against two resolvers in parallel:
  1. Your local/system resolver (or the one set with --resolver).
  2. A clean reference resolver (default: 8.8.8.8:53).

For each resolver the command reports success rate, timeout count, and latency
percentiles (p50/p95/p99), then gives a plain-language verdict.

This is the fastest way to answer "is my DNS broken, or is it the internet?":
  • All timeouts on local, zero on reference → local resolver is degraded.
  • Timeouts on both                        → upstream or connectivity problem.
  • Clean results on both                   → resolver looks healthy.`,
	RunE: runHealth,
}

var (
	healthCount     int
	healthReference string
)

func init() {
	healthCmd.Flags().IntVar(&healthCount, "count", 15, "Number of domains to test (drawn from the embedded real-domain list)")
	healthCmd.Flags().StringVar(&healthReference, "reference", "8.8.8.8:53", "Clean reference resolver to compare against")
}

// healthPair holds the local and reference query results for a single domain.
type healthPair struct {
	local dnspkg.QueryResult
	ref   dnspkg.QueryResult
}

func runHealth(cmd *cobra.Command, args []string) error {
	if err := validateCount("--count", healthCount); err != nil {
		return err
	}

	client := dnspkg.NewClient(Cfg.Resolvers, Cfg.Timeout, Cfg.Verbose)
	localResolver, err := client.PrimaryResolver()
	if err != nil {
		return err
	}

	refResolver, err := normalizeResolverAddress(healthReference)
	if err != nil {
		return err
	}

	domains := domainspkg.Random(healthCount)
	n := len(domains)

	if !Cfg.JSON {
		fmt.Fprintf(os.Stderr, "\nTesting %d domains: %s  vs  %s\n\n",
			n, localResolver, refResolver)
	}

	// Snapshot local-host UDP counters around the run so we can tell genuine
	// packet loss (buffer overflow) from a slow or misconfigured resolver.
	hostBefore := captureHostUDP([]string{localResolver, refResolver})

	// Each domain fires both queries simultaneously so the test completes in
	// roughly one timeout window rather than 2×n×timeout in the worst case.
	pairs := make([]healthPair, n)
	bar := newProgressBar(n, "Probing resolvers")

	var wg sync.WaitGroup
	for i, domain := range domains {
		wg.Add(1)
		go func(idx int, d string) {
			defer wg.Done()
			ctx := context.Background()

			localCh := make(chan dnspkg.QueryResult, 1)
			refCh := make(chan dnspkg.QueryResult, 1)
			go func() { localCh <- client.QueryAt(ctx, d, dns.TypeA, localResolver) }()
			go func() { refCh <- client.QueryAt(ctx, d, dns.TypeA, refResolver) }()

			pairs[idx] = healthPair{local: <-localCh, ref: <-refCh}
			if bar != nil {
				bar.Add(1)
			}
		}(i, domain)
	}
	wg.Wait()
	if bar != nil {
		fmt.Fprint(os.Stderr, "\n")
	}

	hostReport := hostUDPReport(hostBefore, captureHostUDP([]string{localResolver, refResolver}))

	localStat := computeHealthStat(localResolver, pairs, func(p healthPair) dnspkg.QueryResult { return p.local })
	refStat := computeHealthStat(refResolver, pairs, func(p healthPair) dnspkg.QueryResult { return p.ref })

	verdict := healthVerdict(localStat, refStat, hostReport)

	r := &report.HealthReport{
		Timestamp: time.Now(),
		Domains:   n,
		Local:     localStat,
		Reference: refStat,
		Host:      hostReport,
		Verdict:   verdict,
	}

	if Cfg.JSON {
		return report.PrintJSON(os.Stdout, r)
	}
	report.RenderHealthReport(os.Stdout, r)
	return nil
}

// computeHealthStat aggregates query outcomes for one resolver.
func computeHealthStat(resolver string, pairs []healthPair, pick func(healthPair) dnspkg.QueryResult) report.HealthResolverStat {
	stat := report.HealthResolverStat{Resolver: resolver}
	var latencies []time.Duration

	for _, p := range pairs {
		r := pick(p)
		switch {
		case r.TimedOut:
			stat.Timeouts++
		case r.Error != nil:
			stat.Errors++
		default:
			stat.Successes++
			latencies = append(latencies, r.Latency)
		}
	}

	if len(pairs) > 0 {
		stat.SuccessRate = float64(stat.Successes) / float64(len(pairs))
	}

	if len(latencies) > 0 {
		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		stat.P50 = latencies[int(float64(len(latencies))*0.50)]
		stat.P95 = latencies[int(float64(len(latencies)-1)*0.95)]
		stat.P99 = latencies[int(float64(len(latencies)-1)*0.99)]
	}

	return stat
}

// healthVerdict produces a plain-language verdict comparing the two resolver
// stats, factoring in local-host packet loss when that data is available.
func healthVerdict(local, ref report.HealthResolverStat, host *report.HostUDPReport) string {
	localPct := local.SuccessRate * 100
	refPct := ref.SuccessRate * 100

	// Strongest signal: the host itself dropped UDP during the run. This is the
	// buffer-overflow fingerprint — packets lost below the resolver, which looks
	// like random timeouts but no amount of DNS reconfiguration will fix.
	if host != nil && host.RcvbufErrors > 0 {
		return fmt.Sprintf(
			"✗ This HOST dropped %d UDP datagrams (%.1f%% of those it received) to socket receive-buffer overflow during the run. "+
				"That is host-level packet loss, not a DNS misconfiguration — a process is flooding UDP or a receive buffer is too small. "+
				"Find the offender with:  ss -uapm  (look for high 'd' drop counts), and watch it live with:  nstat -az; <rerun>; nstat | grep -i Udp",
			host.RcvbufErrors, host.DropRate*100,
		)
	}

	// Shape signal: queries time out, but the ones that DO succeed come back
	// fast → packets are being dropped, not slowly answered. A slow/overloaded
	// resolver would instead show a high p95 on its successes.
	lossLike := local.Timeouts > 0 && local.Successes > 0 && local.P95 > 0 && local.P95 < 250*time.Millisecond
	if lossLike && local.SuccessRate < 0.95 {
		hint := "Rerun this on the resolver host itself so the host UDP check can confirm whether the packets are dropped there."
		if host != nil {
			hint = "The host UDP check found no local drops, so the loss is on the network path to the resolver (Wi-Fi, cabling, or the router in between)."
		}
		return fmt.Sprintf(
			"⚠ Local resolver looks like it is LOSING PACKETS: %d query(ies) timed out, yet the successful ones were fast (p95 %s). "+
				"That points to dropped datagrams rather than a slow or broken resolver. %s",
			local.Timeouts, FormatDuration(local.P95), hint,
		)
	}

	switch {
	case local.SuccessRate >= 0.95:
		return fmt.Sprintf("✓ Local resolver appears healthy (%.0f%% success rate)", localPct)
	case ref.SuccessRate < 0.80:
		// Both are bad
		return fmt.Sprintf(
			"✗ Both resolvers are struggling (local %.0f%%, reference %.0f%%). "+
				"Check your internet connection or try a different network.",
			localPct, refPct,
		)
	case ref.SuccessRate >= local.SuccessRate+0.10:
		// Reference is meaningfully better — fault is at the local resolver
		return fmt.Sprintf(
			"⚠ Local resolver is DEGRADED — %.0f%% success vs %.0f%% on %s. "+
				"Your router or ISP upstream DNS is likely at fault. "+
				"Try: resolvr random --real --retry 2 --crosscheck",
			localPct, refPct, ref.Resolver,
		)
	default:
		return fmt.Sprintf(
			"⚠ Elevated failure rate on local resolver (%.0f%%). "+
				"Run: resolvr random --real --retry 2 --crosscheck for details.",
			localPct,
		)
	}
}
