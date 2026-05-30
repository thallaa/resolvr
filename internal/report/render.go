// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	dnspkg "github.com/thallaa/resolvr/internal/dns"
	"github.com/thallaa/resolvr/internal/email"
	smtppkg "github.com/thallaa/resolvr/internal/smtp"
	tlspkg "github.com/thallaa/resolvr/internal/tls"

	"github.com/fatih/color"
	"github.com/olekukonko/tablewriter"
)

var (
	bold   = color.New(color.Bold)
	cyan   = color.New(color.FgCyan, color.Bold)
	green  = color.New(color.FgGreen)
	red    = color.New(color.FgRed)
	yellow = color.New(color.FgYellow)
	gray   = color.New(color.FgHiBlack)
)

func ok(s string) string    { return green.Sprint(s) }
func bad(s string) string   { return red.Sprint(s) }
func warn(s string) string  { return yellow.Sprint(s) }
func faint(s string) string { return gray.Sprint(s) }

func checkMark(b bool) string {
	if b {
		return ok("✓")
	}
	return bad("✗")
}

func sectionHeader(w io.Writer, title string) {
	fmt.Fprintf(w, "\n%s\n", cyan.Sprintf("┌── %s ", strings.ToUpper(title)))
}

// FormatDuration formats a duration for display.
func FormatDuration(d time.Duration) string {
	if d == 0 {
		return faint("—")
	}
	if d < time.Millisecond {
		return fmt.Sprintf("%dµs", d.Microseconds())
	}
	if d < time.Second {
		return fmt.Sprintf("%.1fms", float64(d.Milliseconds()))
	}
	return fmt.Sprintf("%.2fs", d.Seconds())
}

func colorLatency(d time.Duration) string {
	ms := float64(d.Milliseconds())
	s := FormatDuration(d)
	switch {
	case ms > 500:
		return bad(s)
	case ms > 200:
		return warn(s)
	default:
		return s
	}
}

func colorCount(n int) string {
	if n == 0 {
		return ok("0")
	}
	return bad(fmt.Sprintf("%d", n))
}

func newTable(w io.Writer) *tablewriter.Table {
	t := tablewriter.NewWriter(w)
	t.SetBorder(false)
	t.SetColumnSeparator("  ")
	t.SetHeaderAlignment(tablewriter.ALIGN_LEFT)
	t.SetAlignment(tablewriter.ALIGN_LEFT)
	t.SetAutoWrapText(false)
	return t
}

// RenderRandomResults prints the random-domain test table.
// showAnswers controls whether resolved IPs/values appear as a column.
func RenderRandomResults(w io.Writer, results []RandomResult, showAnswers bool) {
	if len(results) == 0 {
		return
	}
	realMode := results[0].RealMode
	hasRetries := false
	for _, r := range results {
		if r.Attempts > 1 {
			hasRetries = true
			break
		}
	}

	if realMode {
		sectionHeader(w, "Real Domain DNS Probe")
	} else {
		sectionHeader(w, "Random Domain DNS Probe")
	}

	headers := []string{"Domain", "Resolver", "RCode", "Latency"}
	if hasRetries {
		headers = append(headers, "Tries")
	}
	if showAnswers {
		headers = append(headers, "Answers")
	}
	headers = append(headers, "Status")

	table := newTable(w)
	table.SetHeader(headers)

	var successCount, failCount, timeoutCount int
	var latencies []time.Duration

	for _, rr := range results {
		r := rr.Result
		rcode := r.RCodeString()
		latency := FormatDuration(r.Latency)
		var status string

		switch {
		case r.TimedOut && rr.Attempts > 1:
			timeoutCount++
			status = bad(fmt.Sprintf("TIMEOUT ×%d", rr.Attempts))
		case r.TimedOut:
			timeoutCount++
			status = bad("TIMEOUT")
		case r.Error != nil:
			failCount++
			kind := r.ErrorKind
			if kind == "" {
				kind = "ERROR"
			}
			status = bad(kind)
		case realMode && r.RCode == 0:
			successCount++
			latencies = append(latencies, r.Latency)
			if rr.Attempts > 1 {
				status = ok(fmt.Sprintf("OK  ↺%d", rr.Attempts-1))
			} else {
				status = ok("OK")
			}
		case !realMode && r.RCode == 3:
			successCount++
			latencies = append(latencies, r.Latency)
			if rr.Attempts > 1 {
				status = ok(fmt.Sprintf("NXDOMAIN ↺%d", rr.Attempts-1))
			} else {
				status = ok("NXDOMAIN (expected)")
			}
		case r.RCode == 3:
			failCount++
			status = bad("NXDOMAIN")
		default:
			failCount++
			status = warn(rcode)
		}

		row := []string{r.Domain, r.Resolver, rcode, latency}
		if hasRetries {
			row = append(row, fmt.Sprintf("%d", rr.Attempts))
		}
		if showAnswers {
			ans := strings.Join(rr.Answers, ", ")
			if ans == "" {
				ans = faint("—")
			}
			row = append(row, ans)
		}
		row = append(row, status)
		table.Append(row)
	}
	table.Render()

	fmt.Fprintf(w, "\n  Total: %d  |  Success: %s  |  Failures: %s  |  Timeouts: %s\n",
		len(results),
		ok(fmt.Sprintf("%d", successCount)),
		colorCount(failCount),
		colorCount(timeoutCount),
	)

	// Latency summary for successful queries
	if len(latencies) >= 2 {
		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		p50 := latencies[len(latencies)/2]
		p95 := latencies[int(float64(len(latencies))*0.95)]
		p99 := latencies[int(float64(len(latencies))*0.99)]
		var total time.Duration
		for _, l := range latencies {
			total += l
		}
		mean := total / time.Duration(len(latencies))
		fmt.Fprintf(w, "  Latency (successful): min=%s  mean=%s  p50=%s  p95=%s  p99=%s  max=%s\n",
			FormatDuration(latencies[0]),
			FormatDuration(mean),
			FormatDuration(p50),
			colorLatency(p95),
			colorLatency(p99),
			FormatDuration(latencies[len(latencies)-1]),
		)
	}

	// Timeout hint — shown when there are failures but --crosscheck was not used.
	hasCrosscheck := false
	for _, rr := range results {
		if rr.Crosscheck != nil {
			hasCrosscheck = true
			break
		}
	}
	if timeoutCount > 0 && !hasCrosscheck {
		var exampleDomain string
		for _, rr := range results {
			if rr.Result.TimedOut || rr.Result.Error != nil {
				exampleDomain = rr.Result.Domain
				break
			}
		}
		fmt.Fprintf(w, "\n  %s %d %s detected. Add %s to isolate whether your resolver is at fault",
			warn("⚠"), timeoutCount, pluralize(timeoutCount, "timeout"), bold.Sprint("--crosscheck"))
		if exampleDomain != "" {
			fmt.Fprintf(w, ",\n  or run: resolvr compare %s", exampleDomain)
		}
		fmt.Fprintln(w)
	}

	// Crosscheck section — only shown when --crosscheck was used and there are failures
	var crosschecks []RandomResult
	for _, rr := range results {
		if rr.Crosscheck != nil {
			crosschecks = append(crosschecks, rr)
		}
	}
	if len(crosschecks) > 0 {
		crossResolver := crosschecks[0].Crosscheck.Resolver
		sectionHeader(w, fmt.Sprintf("Crosscheck via %s", crossResolver))

		ct := newTable(w)
		ct.SetHeader([]string{"Domain", "Primary", "Crosscheck", "Latency", "Answers"})

		var resolvedOnCrosscheck int
		for _, rr := range crosschecks {
			cx := rr.Crosscheck
			primaryStatus := bad("TIMEOUT")
			if rr.Result.Error != nil && !rr.Result.TimedOut {
				primaryStatus = bad("ERROR")
			}

			var ccStatus string
			switch {
			case cx.Result.TimedOut:
				ccStatus = bad("TIMEOUT")
			case cx.Result.Error != nil:
				ccStatus = bad("ERROR")
			case cx.Result.RCode == 0:
				resolvedOnCrosscheck++
				ccStatus = ok("✓ RESOLVED")
			default:
				ccStatus = warn(cx.Result.RCodeString())
			}

			ans := strings.Join(cx.Answers, ", ")
			if ans == "" {
				ans = faint("—")
			}
			ct.Append([]string{
				rr.Result.Domain,
				primaryStatus,
				ccStatus,
				FormatDuration(cx.Result.Latency),
				ans,
			})
		}
		ct.Render()

		switch {
		case resolvedOnCrosscheck == len(crosschecks):
			fmt.Fprintf(w, "\n  %s All %d %s resolved on %s — %s\n",
				bad("→"),
				resolvedOnCrosscheck,
				pluralize(resolvedOnCrosscheck, "timeout"),
				crossResolver,
				bad("the problem is your local resolver"),
			)
		case resolvedOnCrosscheck > 0:
			fmt.Fprintf(w, "\n  → %d/%d timed-out %s resolved on %s (partial local resolver failure)\n",
				resolvedOnCrosscheck, len(crosschecks),
				pluralize(len(crosschecks), "domain"),
				crossResolver,
			)
		default:
			fmt.Fprintf(w, "\n  → None of the timed-out domains resolved on %s either — domains may be globally unreachable\n",
				crossResolver,
			)
		}
	}
}

func pluralize(n int, word string) string {
	if n == 1 {
		return word
	}
	return word + "s"
}

// RenderResolverBreakdown prints the per-resolver summary table produced when
// two or more --resolver flags are given to the random command.
func RenderResolverBreakdown(w io.Writer, breakdowns []ResolverBreakdown) {
	if len(breakdowns) == 0 {
		return
	}
	sectionHeader(w, fmt.Sprintf("Resolver Breakdown (%d resolvers, %d domains each)", len(breakdowns), breakdowns[0].Total))

	table := newTable(w)
	table.SetHeader([]string{"Resolver", "Success", "Timeouts", "Errors", "Bad RCode", "P50", "P95", "P99", "Score"})

	// Find the best success rate to highlight regressions.
	bestRate := 0.0
	for _, b := range breakdowns {
		if b.SuccessRate > bestRate {
			bestRate = b.SuccessRate
		}
	}

	for _, b := range breakdowns {
		score := fmt.Sprintf("%.0f%%", b.SuccessRate*100)
		var scoreColored string
		switch {
		case b.SuccessRate >= 0.95:
			scoreColored = ok(score)
		case b.SuccessRate >= 0.80:
			scoreColored = warn(score)
		default:
			scoreColored = bad(score)
		}

		// Flag resolvers that are meaningfully worse than the best one.
		isDegraded := bestRate-b.SuccessRate >= 0.10
		resolverLabel := b.Resolver
		if isDegraded {
			resolverLabel = bad(b.Resolver + " ←")
		}

		table.Append([]string{
			resolverLabel,
			fmt.Sprintf("%d/%d", b.Successes, b.Total),
			colorCount(b.Timeouts),
			colorCount(b.Errors),
			colorCount(b.BadRCode),
			FormatDuration(b.P50),
			colorLatency(b.P95),
			colorLatency(b.P99),
			scoreColored,
		})
	}
	table.Render()

	// Identify which resolvers are degraded relative to the best.
	var degraded []string
	for _, b := range breakdowns {
		if bestRate-b.SuccessRate >= 0.10 {
			degraded = append(degraded, b.Resolver)
		}
	}
	if len(degraded) > 0 {
		fmt.Fprintf(w, "\n  %s %s %s significantly worse than the best resolver — fault is at or before that hop.\n",
			bad("→"),
			strings.Join(degraded, ", "),
			pluralize(len(degraded), "is"),
		)
	} else {
		fmt.Fprintf(w, "\n  → All resolvers performed similarly.\n")
	}
}

// RenderHealthReport prints the resolver health check comparison.
func RenderHealthReport(w io.Writer, r *HealthReport) {
	sectionHeader(w, "Resolver Health Check")

	fmt.Fprintf(w, "  Local:     %s\n", bold.Sprint(r.Local.Resolver))
	fmt.Fprintf(w, "  Reference: %s\n", bold.Sprint(r.Reference.Resolver))
	fmt.Fprintf(w, "  Domains:   %d real-world domains tested\n\n", r.Domains)

	table := newTable(w)
	table.SetHeader([]string{"Resolver", "Success", "Timeouts", "Errors", "P50", "P95", "P99", "Score"})

	for _, stat := range []HealthResolverStat{r.Local, r.Reference} {
		score := fmt.Sprintf("%.0f%%", stat.SuccessRate*100)
		switch {
		case stat.SuccessRate >= 0.95:
			score = ok(score)
		case stat.SuccessRate >= 0.80:
			score = warn(score)
		default:
			score = bad(score)
		}
		table.Append([]string{
			stat.Resolver,
			fmt.Sprintf("%d/%d", stat.Successes, r.Domains),
			colorCount(stat.Timeouts),
			colorCount(stat.Errors),
			FormatDuration(stat.P50),
			colorLatency(stat.P95),
			colorLatency(stat.P99),
			score,
		})
	}
	table.Render()

	if r.Host != nil {
		RenderHostUDP(w, r.Host)
	}

	fmt.Fprintf(w, "\n  Verdict: %s\n\n", r.Verdict)
}

// RenderHostUDP prints the local host's UDP packet-loss summary for a test run.
// It is the smoking gun for buffer-overflow problems: datagrams dropped here
// never reach the resolver and show up only as timeouts in the query tables.
func RenderHostUDP(w io.Writer, h *HostUDPReport) {
	fmt.Fprintf(w, "\n  %s  ", bold.Sprint("Local host UDP:"))
	if h.RcvbufErrors == 0 {
		fmt.Fprintf(w, "%s no receive-buffer drops during this run (%d datagrams)\n",
			ok("✓"), h.Datagrams)
		return
	}
	fmt.Fprintf(w, "%s %s datagrams dropped to receive-buffer overflow (%s of %d)\n",
		bad("✗"),
		bad(fmt.Sprintf("%d", h.RcvbufErrors)),
		bad(fmt.Sprintf("%.1f%%", h.DropRate*100)),
		h.Datagrams,
	)
	for port, drops := range h.SocketDrops {
		fmt.Fprintf(w, "             %s socket(s) on port %d dropped %d\n", bad("→"), port, drops)
	}
	fmt.Fprintf(w, "             This is host-level packet loss, not a DNS misconfiguration.\n")
}

// RenderStressSummary prints the final statistics for a stress run.
func RenderStressSummary(w io.Writer, s dnspkg.Summary) {
	sectionHeader(w, "Stress Test Results")

	table := newTable(w)
	successRateFmt := fmt.Sprintf("%.1f%%", s.SuccessRate*100)
	if s.SuccessRate < 0.95 {
		successRateFmt = bad(successRateFmt)
	} else {
		successRateFmt = ok(successRateFmt)
	}

	table.Append([]string{bold.Sprint("Total queries:"), fmt.Sprintf("%d", s.Total)})
	table.Append([]string{bold.Sprint("Successes:"), ok(fmt.Sprintf("%d", s.Successes))})
	table.Append([]string{bold.Sprint("NXDOMAIN:"), fmt.Sprintf("%d", s.NXDomains)})
	table.Append([]string{bold.Sprint("Failures:"), colorCount(s.Failures)})
	table.Append([]string{bold.Sprint("Timeouts:"), colorCount(s.Timeouts)})
	table.Append([]string{bold.Sprint("Success rate:"), successRateFmt})
	table.Render()

	if s.Total > 0 && s.Min > 0 {
		sectionHeader(w, "Latency")
		lat := newTable(w)
		lat.SetHeader([]string{"Min", "Mean", "P50", "P95", "P99", "Max"})
		lat.SetAlignment(tablewriter.ALIGN_RIGHT)
		lat.SetHeaderAlignment(tablewriter.ALIGN_RIGHT)
		lat.Append([]string{
			FormatDuration(s.Min),
			FormatDuration(s.Mean),
			FormatDuration(s.P50),
			colorLatency(s.P95),
			colorLatency(s.P99),
			FormatDuration(s.Max),
		})
		lat.Render()
	}

	if len(s.ByResolver) > 1 {
		sectionHeader(w, "Per-Resolver Breakdown")
		rev := newTable(w)
		rev.SetHeader([]string{"Resolver", "Success", "Failures", "P50", "P95", "P99"})

		resolvers := make([]string, 0, len(s.ByResolver))
		for r := range s.ByResolver {
			resolvers = append(resolvers, r)
		}
		sort.Strings(resolvers)

		for _, r := range resolvers {
			rs := s.ByResolver[r]
			rev.Append([]string{
				r,
				ok(fmt.Sprintf("%d", rs.Successes)),
				colorCount(rs.Failures),
				FormatDuration(rs.P50),
				colorLatency(rs.P95),
				colorLatency(rs.P99),
			})
		}
		rev.Render()
	}
}

// RenderDomainReport prints a full domain analysis report.
func RenderDomainReport(w io.Writer, r *DomainReport) {
	fmt.Fprintln(w)
	bold.Fprintf(w, "Analysis: %s\n", r.Domain)
	fmt.Fprintf(w, "Resolver: %s  |  Time: %s\n",
		r.Resolver, r.Timestamp.Format("2006-01-02 15:04:05"))

	// DNS Records
	sectionHeader(w, "DNS Records")
	dnsTable := newTable(w)
	if len(r.A) > 0 {
		dnsTable.Append([]string{"A", strings.Join(r.A, ", ")})
	}
	if len(r.AAAA) > 0 {
		dnsTable.Append([]string{"AAAA", strings.Join(r.AAAA, ", ")})
	}
	if r.CNAME != "" {
		dnsTable.Append([]string{"CNAME", r.CNAME})
	}
	for _, mx := range r.MX {
		dnsTable.Append([]string{"MX", fmt.Sprintf("(%d) %s", mx.Preference, mx.Host)})
	}
	for _, ns := range r.NS {
		dnsTable.Append([]string{"NS", ns})
	}
	if r.SOA != nil {
		dnsTable.Append([]string{"SOA", fmt.Sprintf("%s  (serial: %d)", r.SOA.MName, r.SOA.Serial)})
	}
	for i, txt := range r.TXT {
		if i >= 5 {
			dnsTable.Append([]string{"TXT", faint(fmt.Sprintf("... (%d more)", len(r.TXT)-5))})
			break
		}
		display := txt
		if len(display) > 80 {
			display = display[:77] + "..."
		}
		dnsTable.Append([]string{"TXT", faint(display)})
	}
	dnsTable.Render()

	// Email Security
	sectionHeader(w, "Email Security")
	renderSPF(w, r.SPF)
	renderDKIM(w, r.DKIM)
	renderDMARC(w, r.DMARC)

	// DNSSEC
	sectionHeader(w, "DNSSEC")
	renderDNSSEC(w, r.DNSSEC)

	// PTR
	if len(r.PTR) > 0 {
		sectionHeader(w, "Reverse DNS (PTR / FCrDNS)")
		renderPTR(w, r.PTR)
	}

	// TLS
	if r.TLS != nil {
		sectionHeader(w, "TLS Certificate")
		renderTLS(w, r.TLS)
	}

	// SMTP
	if len(r.SMTP) > 0 {
		sectionHeader(w, "SMTP Port Probes")
		renderSMTP(w, r.SMTP)
	}

	fmt.Fprintln(w)
}

func renderSPF(w io.Writer, spf *email.SPFResult) {
	if spf == nil {
		fmt.Fprintf(w, "  SPF    %s  No SPF record found\n", bad("✗"))
		return
	}
	icon := checkMark(spf.Valid)
	fmt.Fprintf(w, "  SPF    %s  %s\n", icon, faint(truncate(spf.Raw, 100)))
	t := newTable(w)
	t.Append([]string{"", "All qualifier:", allQualifierLabel(spf.AllQualifier)})
	t.Append([]string{"", "DNS lookups:", fmt.Sprintf("%d / 10", spf.LookupCount)})
	t.Render()
	for _, w2 := range spf.Warnings {
		fmt.Fprintf(w, "  %s %s\n", warn("⚠"), w2)
	}
}

func renderDKIM(w io.Writer, dkim []email.DKIMResult) {
	if len(dkim) == 0 {
		fmt.Fprintf(w, "  DKIM   %s  No selectors found\n", bad("✗"))
		return
	}
	for _, d := range dkim {
		icon := checkMark(d.Found)
		fmt.Fprintf(w, "  DKIM   %s  selector=%s  key-type=%s\n", icon, d.Selector, d.KeyType)
		if d.Notes != "" {
			fmt.Fprintf(w, "             %s %s\n", warn("⚠"), d.Notes)
		}
	}
}

func renderDMARC(w io.Writer, dmarc *email.DMARCResult) {
	if dmarc == nil {
		fmt.Fprintf(w, "  DMARC  %s  No DMARC record found\n", bad("✗"))
		return
	}
	icon := checkMark(dmarc.Valid)
	policyColor := dmarc.Policy
	switch dmarc.Policy {
	case "reject":
		policyColor = ok("reject")
	case "quarantine":
		policyColor = warn("quarantine")
	case "none":
		policyColor = bad("none")
	}
	fmt.Fprintf(w, "  DMARC  %s  policy=%s  pct=%d%%  spf-align=%s  dkim-align=%s\n",
		icon, policyColor, dmarc.Pct, dmarc.SPFAlign, dmarc.DKIMAlign)
	for _, w2 := range dmarc.Warnings {
		fmt.Fprintf(w, "             %s %s\n", warn("⚠"), w2)
	}
}

func renderDNSSEC(w io.Writer, d *dnspkg.DNSSECResult) {
	if d == nil {
		fmt.Fprintf(w, "  %s  Check skipped\n", faint("—"))
		return
	}
	t := newTable(w)
	t.Append([]string{"Signed (RRSIG):", checkMark(d.Signed)})
	t.Append([]string{"DNSKEY present:", checkMark(d.DNSKEYFound)})
	t.Append([]string{"DS at parent:", checkMark(d.DSPresent)})
	if d.Signed && d.DNSKEYFound {
		t.Append([]string{"Signature valid:", checkMark(d.ValidSig)})
	}
	t.Render()
	for _, e := range d.Errors {
		fmt.Fprintf(w, "  %s %s\n", bad("✗"), e)
	}
	for _, ww := range d.Warnings {
		fmt.Fprintf(w, "  %s %s\n", warn("⚠"), ww)
	}
}

func renderPTR(w io.Writer, ptrs []dnspkg.PTRValidation) {
	t := newTable(w)
	t.SetHeader([]string{"IP", "PTR Name(s)", "FCrDNS"})
	for _, p := range ptrs {
		names := strings.Join(p.PTRRecords, ", ")
		if names == "" {
			names = faint("(none)")
		}
		fcrdns := checkMark(p.ForwardMatch)
		if !p.ForwardMatch && len(p.PTRRecords) > 0 {
			fcrdns = bad("✗ no match")
		}
		errNote := ""
		if p.Error != "" {
			errNote = bad(" (err: " + p.Error + ")")
		}
		t.Append([]string{p.IP, names + errNote, fcrdns})
	}
	t.Render()
}

func renderTLS(w io.Writer, c *tlspkg.CertResult) {
	if c.Error != "" {
		fmt.Fprintf(w, "  %s  TLS connection failed: %s\n", bad("✗"), c.Error)
		return
	}
	icon := checkMark(c.Valid)
	expiryStr := c.Expiry.Format("2006-01-02")
	daysStr := fmt.Sprintf("%d days", c.DaysLeft)
	if c.DaysLeft <= 14 {
		daysStr = bad(daysStr)
	} else if c.DaysLeft <= 30 {
		daysStr = warn(daysStr)
	} else {
		daysStr = ok(daysStr)
	}

	t := newTable(w)
	t.Append([]string{icon + "  Subject:", c.Subject})
	t.Append([]string{"   Issuer:", c.Issuer})
	t.Append([]string{"   Expires:", expiryStr + "  (" + daysStr + ")"})
	t.Append([]string{"   Chain depth:", fmt.Sprintf("%d", c.ChainDepth)})
	if len(c.SANs) > 0 {
		sans := strings.Join(c.SANs, ", ")
		if len(sans) > 100 {
			sans = sans[:97] + "..."
		}
		t.Append([]string{"   SANs:", faint(sans)})
	}
	t.Render()
	for _, w2 := range c.Warnings {
		fmt.Fprintf(w, "  %s %s\n", warn("⚠"), w2)
	}
}

func renderSMTP(w io.Writer, probes []smtppkg.PortProbeResult) {
	t := newTable(w)
	t.SetHeader([]string{"Host", "Port", "Open", "Latency", "Banner"})
	for _, p := range probes {
		openStr := checkMark(p.Open)
		banner := faint(truncate(p.Banner, 60))
		if !p.Open && p.Error != "" {
			banner = faint(truncate(p.Error, 60))
		}
		t.Append([]string{
			p.Host,
			fmt.Sprintf("%d", p.Port),
			openStr,
			FormatDuration(p.Latency),
			banner,
		})
	}
	t.Render()
}

// RenderCompareReport prints a multi-resolver comparison.
func RenderCompareReport(w io.Writer, r *CompareReport) {
	fmt.Fprintln(w)
	bold.Fprintf(w, "Comparison: %s  (type: %s)\n", r.Domain, r.Type)
	fmt.Fprintf(w, "Time: %s\n", r.Timestamp.Format("2006-01-02 15:04:05"))

	if r.Mismatch {
		fmt.Fprintf(w, "\n  %s Resolvers returned DIFFERENT answers — possible split-brain or propagation issue!\n", bad("⚠"))
	}

	sectionHeader(w, "Results")
	table := newTable(w)
	table.SetHeader([]string{"Resolver", "Answers", "Avg RTT", "Min", "Max", "Errors", "RCode"})

	resolvers := make([]string, 0, len(r.Results))
	for res := range r.Results {
		resolvers = append(resolvers, res)
	}
	sort.Strings(resolvers)

	for _, res := range resolvers {
		rr := r.Results[res]
		answers := strings.Join(rr.Answers, ", ")
		if answers == "" {
			answers = faint("(none)")
		}
		table.Append([]string{
			res,
			answers,
			FormatDuration(rr.AvgRTT),
			FormatDuration(rr.MinRTT),
			FormatDuration(rr.MaxRTT),
			colorCount(rr.Errors),
			rr.RCode,
		})
	}
	table.Render()

	if len(r.Notes) > 0 {
		fmt.Fprintln(w)
		for _, note := range r.Notes {
			fmt.Fprintf(w, "  %s %s\n", warn("→"), note)
		}
	}
	fmt.Fprintln(w)
}

// RenderPiholeResults prints the Pi-hole blocking detection table.
func RenderPiholeResults(w io.Writer, results []PiholeResult) {
	sectionHeader(w, "Pi-hole Blocking Detection")

	table := newTable(w)
	table.SetHeader([]string{"Domain", "Local", "Reference", "Local RTT", "Ref RTT", "Status"})

	var notBlocked, blocked, unknown int
	for _, r := range results {
		var statusStr string
		switch r.Block {
		case dnspkg.NotBlocked:
			notBlocked++
			statusStr = ok(r.Block.String())
		case dnspkg.Unknown:
			unknown++
			statusStr = faint(r.Block.String())
		default:
			blocked++
			statusStr = bad(r.Block.String())
		}

		localRCode := r.Local.RCodeString()
		refRCode := r.Reference.RCodeString()
		if r.Local.Error != nil {
			localRCode = bad("ERROR")
		}
		if r.Reference.Error != nil {
			refRCode = bad("ERROR")
		}

		table.Append([]string{
			r.Local.Domain,
			localRCode,
			refRCode,
			FormatDuration(r.Local.Latency),
			FormatDuration(r.Reference.Latency),
			statusStr,
		})
	}
	table.Render()

	fmt.Fprintf(w, "\n  Total: %d  |  OK: %s  |  Blocked: %s  |  Unknown: %s\n",
		len(results),
		ok(fmt.Sprintf("%d", notBlocked)),
		colorCount(blocked),
		faint(fmt.Sprintf("%d", unknown)),
	)
}

func allQualifierLabel(q string) string {
	switch q {
	case "-":
		return ok("-all (hard fail — strict)")
	case "~":
		return warn("~all (soft fail — lenient)")
	case "?":
		return warn("?all (neutral)")
	case "+":
		return bad("+all (pass all — insecure!)")
	default:
		return faint("(missing)")
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
