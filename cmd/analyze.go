// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package cmd

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	dnspkg "github.com/thallaa/resolvr/internal/dns"
	"github.com/thallaa/resolvr/internal/email"
	"github.com/thallaa/resolvr/internal/report"
	smtppkg "github.com/thallaa/resolvr/internal/smtp"
	tlspkg "github.com/thallaa/resolvr/internal/tls"

	"github.com/fatih/color"
	"github.com/miekg/dns"
	"github.com/schollz/progressbar/v3"
	"github.com/spf13/cobra"
)

var analyzeCmd = &cobra.Command{
	Use:   "analyze <domain>",
	Short: "Deep analysis of a domain: DNS, SPF, DKIM, DMARC, DNSSEC, TLS, SMTP",
	Long: `Performs a comprehensive inspection of a domain covering:
  • DNS records (A, AAAA, MX, NS, TXT, SOA, CNAME)
  • SPF record parsing and RFC 7208 lookup-count validation
  • DKIM selector discovery (probes common selectors)
  • DMARC policy and alignment settings
  • DNSSEC evidence returned by the configured recursive resolver
  • TLS certificate expiry and chain inspection
  • SMTP port availability on all MX hosts (ports 25, 465, 587)
  • Reverse DNS (PTR) and forward-confirmed reverse DNS (FCrDNS)

Note: TLS and SMTP checks open outbound TCP connections to the target domain and
its MX hosts. Use --skip-tls or --skip-smtp to disable those active probes.`,
	Args: cobra.ExactArgs(1),
	RunE: runAnalyze,
}

var (
	analyzeSkipSMTP   bool
	analyzeSkipTLS    bool
	analyzeSkipDNSSEC bool
	analyzeDKIMSels   []string
)

func init() {
	analyzeCmd.Flags().BoolVar(&analyzeSkipSMTP, "skip-smtp", false, "Skip SMTP port probing")
	analyzeCmd.Flags().BoolVar(&analyzeSkipTLS, "skip-tls", false, "Skip TLS certificate check")
	analyzeCmd.Flags().BoolVar(&analyzeSkipDNSSEC, "skip-dnssec", false, "Skip DNSSEC validation")
	analyzeCmd.Flags().StringSliceVar(&analyzeDKIMSels, "dkim-selectors",
		email.DefaultDKIMSelectors, "DKIM selectors to probe")
}

// statusPrinter serializes progress lines to stderr.
type statusPrinter struct {
	mu       sync.Mutex
	bar      *progressbar.ProgressBar
	total    int
	done     int
	jsonMode bool
}

func newStatusPrinter(total int, jsonMode bool) *statusPrinter {
	sp := &statusPrinter{total: total, jsonMode: jsonMode}
	if !jsonMode {
		sp.bar = progressbar.NewOptions(total,
			progressbar.OptionSetDescription("Analyzing..."),
			progressbar.OptionSetWriter(os.Stderr),
			progressbar.OptionShowCount(),
			progressbar.OptionSetTheme(progressbar.Theme{
				Saucer:        "█",
				SaucerPadding: "░",
				BarStart:      "▕",
				BarEnd:        "▏",
			}),
			progressbar.OptionOnCompletion(func() {
				fmt.Fprint(os.Stderr, "\n")
			}),
		)
	}
	return sp
}

func (sp *statusPrinter) update(name string, success bool, note string) {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	sp.done++
	if sp.jsonMode {
		return
	}

	// Advance the bar description then step it
	desc := ""
	if success {
		desc = color.GreenString("✓") + " " + name
	} else {
		desc = color.YellowString("⚠") + " " + name
	}
	if note != "" {
		desc += "  " + color.New(color.FgHiBlack).Sprint(note)
	}
	sp.bar.Describe(desc)
	sp.bar.Add(1)
}

func runAnalyze(cmd *cobra.Command, args []string) error {
	domain := args[0]
	if err := validateAnalyzeOptions(domain); err != nil {
		return err
	}
	client := dnspkg.NewClient(Cfg.Resolvers, Cfg.Timeout, Cfg.Verbose)

	resolver, err := client.PrimaryResolver()
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	r := &report.DomainReport{
		Domain:    domain,
		Timestamp: time.Now(),
		Resolver:  resolver,
	}

	// Count total steps for the progress bar
	totalSteps := 4 // DNS, SPF, DKIM, DMARC
	if !analyzeSkipDNSSEC {
		totalSteps++
	}
	if !analyzeSkipTLS {
		totalSteps++
	}
	totalSteps += 2 // PTR and SMTP (even if skipped, we count them but skip display)

	if !Cfg.JSON {
		fmt.Fprintf(os.Stderr, "\nAnalyzing %s\n",
			color.New(color.Bold).Sprint(domain))
	}

	sp := newStatusPrinter(totalSteps, Cfg.JSON)

	var wg sync.WaitGroup

	// --- DNS Records ---
	wg.Add(1)
	go func() {
		defer wg.Done()
		qtypes := []uint16{
			dns.TypeA, dns.TypeAAAA, dns.TypeMX, dns.TypeNS,
			dns.TypeTXT, dns.TypeSOA, dns.TypeCNAME,
		}
		results := client.QueryMulti(ctx, domain, qtypes)
		r.A = dnspkg.ExtractA(results)
		r.AAAA = dnspkg.ExtractAAAA(results)
		r.MX = dnspkg.ExtractMX(results)
		r.NS = dnspkg.ExtractNS(results)
		r.TXT = dnspkg.ExtractTXT(results)
		r.SOA = dnspkg.ExtractSOA(results)
		r.CNAME = dnspkg.ExtractCNAME(results)
		note := fmt.Sprintf("A:%d AAAA:%d MX:%d NS:%d TXT:%d",
			len(r.A), len(r.AAAA), len(r.MX), len(r.NS), len(r.TXT))
		sp.update("DNS records", true, note)
	}()

	// --- SPF ---
	wg.Add(1)
	go func() {
		defer wg.Done()
		spf, err := email.FetchSPF(ctx, client, domain)
		if err != nil {
			sp.update("SPF", false, err.Error())
			return
		}
		r.SPF = spf
		sp.update("SPF", spf.Valid, fmt.Sprintf("policy: %s all", spf.AllQualifier))
	}()

	// --- DKIM ---
	wg.Add(1)
	go func() {
		defer wg.Done()
		found := email.ProbeSelectors(ctx, client, domain, analyzeDKIMSels)
		r.DKIM = found
		if len(found) == 0 {
			sp.update("DKIM", false, "no selectors found")
		} else {
			sels := make([]string, len(found))
			for i, d := range found {
				sels[i] = d.Selector
			}
			sp.update("DKIM", true, fmt.Sprintf("found: %v", sels))
		}
	}()

	// --- DMARC ---
	wg.Add(1)
	go func() {
		defer wg.Done()
		dmarc, err := email.FetchDMARC(ctx, client, domain)
		if err != nil {
			sp.update("DMARC", false, err.Error())
			return
		}
		r.DMARC = dmarc
		sp.update("DMARC", dmarc.Valid, fmt.Sprintf("policy=%s", dmarc.Policy))
	}()

	// --- DNSSEC ---
	if !analyzeSkipDNSSEC {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result := client.ValidateDNSSEC(ctx, domain)
			r.DNSSEC = &result
			note := "unsigned"
			ok := false
			if result.Signed && result.DSPresent {
				note = "signed + DS present"
				ok = true
			} else if result.Signed {
				note = "signed (no DS at parent)"
			}
			sp.update("DNSSEC", ok, note)
		}()
	}

	// --- TLS ---
	if !analyzeSkipTLS {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result := tlspkg.CheckCert(ctx, domain, Cfg.Timeout)
			r.TLS = &result
			if result.Error != "" {
				sp.update("TLS", false, result.Error)
			} else {
				sp.update("TLS", result.Valid,
					fmt.Sprintf("expires in %d days", result.DaysLeft))
			}
		}()
	}

	wg.Wait()

	// --- PTR (depends on A/AAAA results) ---
	allIPs := append(r.A, r.AAAA...)
	if len(allIPs) > 0 {
		ptrCh := make(chan dnspkg.PTRValidation, len(allIPs))
		for _, ip := range allIPs {
			go func(i string) {
				ptrCh <- client.ValidatePTR(ctx, i)
			}(ip)
		}
		for range allIPs {
			r.PTR = append(r.PTR, <-ptrCh)
		}
		sp.update("PTR / reverse DNS", true, fmt.Sprintf("%d IPs checked", len(r.PTR)))
	} else {
		sp.update("PTR / reverse DNS", true, "no IPs")
	}

	// --- SMTP (depends on MX results) ---
	if !analyzeSkipSMTP && len(r.MX) > 0 {
		mxHosts := make([]string, len(r.MX))
		for i, mx := range r.MX {
			mxHosts[i] = mx.Host
		}
		r.SMTP = smtppkg.ProbeMXHosts(ctx, mxHosts, Cfg.Timeout)
		openCount := 0
		for _, p := range r.SMTP {
			if p.Open {
				openCount++
			}
		}
		sp.update("SMTP ports", openCount > 0, fmt.Sprintf("%d/%d open", openCount, len(r.SMTP)))
	} else {
		sp.update("SMTP ports", true, "skipped")
	}

	if !Cfg.JSON {
		fmt.Fprintln(os.Stderr)
	}

	if Cfg.JSON {
		return report.PrintJSON(os.Stdout, r)
	}

	report.RenderDomainReport(os.Stdout, r)
	return nil
}
