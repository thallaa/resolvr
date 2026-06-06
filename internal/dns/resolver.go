// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package dns

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// QueryResult holds the outcome of a single DNS query.
type QueryResult struct {
	Domain    string        `json:"domain"`
	Resolver  string        `json:"resolver"`
	Type      uint16        `json:"type"`
	Latency   time.Duration `json:"latency_ms"`
	RCode     int           `json:"rcode"`
	Answers   []dns.RR      `json:"answers,omitempty"`
	Authority []dns.RR      `json:"authority,omitempty"`
	Extra     []dns.RR      `json:"extra,omitempty"`
	Truncated bool          `json:"truncated"`
	TimedOut  bool          `json:"timed_out"`
	Error     error         `json:"error,omitempty"`
	// ErrorKind is a short human-readable label for the error category, e.g.
	// "CONNREFUSED", "CONNRESET", "TIMEOUT". Empty when Error is nil.
	ErrorKind string    `json:"error_kind,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// RCodeString returns the human-readable rcode.
func (r QueryResult) RCodeString() string {
	if r.Error != nil {
		if r.TimedOut {
			return "TIMEOUT"
		}
		return "ERROR"
	}
	return dns.RcodeToString[r.RCode]
}

// Success returns true when the query completed with NOERROR.
func (r QueryResult) Success() bool {
	return r.Error == nil && r.RCode == dns.RcodeSuccess
}

// Client wraps miekg dns.Client with a resolver address.
type Client struct {
	resolvers []string
	timeout   time.Duration
	verbose   bool
}

// NewClient creates a Client. resolvers may contain "system" or "ip:port" strings.
func NewClient(resolvers []string, timeout time.Duration, verbose bool) *Client {
	return &Client{
		resolvers: resolvers,
		timeout:   timeout,
		verbose:   verbose,
	}
}

// Resolvers returns the configured resolver addresses (system expanded to actual IPs).
func (c *Client) Resolvers() ([]string, error) {
	var out []string
	for _, r := range c.resolvers {
		if r == "system" {
			sys, err := SystemResolvers()
			if err != nil {
				return nil, fmt.Errorf("reading system resolvers: %w", err)
			}
			out = append(out, sys...)
		} else {
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no resolvers configured")
	}
	return out, nil
}

// PrimaryResolver returns the first effective resolver address.
func (c *Client) PrimaryResolver() (string, error) {
	addrs, err := c.Resolvers()
	if err != nil {
		return "", err
	}
	return addrs[0], nil
}

// Query sends a single DNS question to the primary resolver.
func (c *Client) Query(ctx context.Context, domain string, qtype uint16) QueryResult {
	resolver, err := c.PrimaryResolver()
	if err != nil {
		return QueryResult{Domain: domain, Type: qtype, Error: err, Timestamp: time.Now()}
	}
	return c.queryOne(ctx, domain, qtype, resolver)
}

// QueryAt sends a DNS question to a specific resolver.
func (c *Client) QueryAt(ctx context.Context, domain string, qtype uint16, resolver string) QueryResult {
	return c.queryOne(ctx, domain, qtype, resolver)
}

// QueryMulti queries multiple record types in parallel against the primary resolver.
func (c *Client) QueryMulti(ctx context.Context, domain string, qtypes []uint16) []QueryResult {
	results := make([]QueryResult, len(qtypes))
	ch := make(chan struct {
		idx int
		res QueryResult
	}, len(qtypes))

	for i, qt := range qtypes {
		go func(idx int, qtype uint16) {
			ch <- struct {
				idx int
				res QueryResult
			}{idx, c.Query(ctx, domain, qtype)}
		}(i, qt)
	}

	for range qtypes {
		r := <-ch
		results[r.idx] = r.res
	}
	return results
}

// queryOne performs a single DNS exchange.
func (c *Client) queryOne(ctx context.Context, domain string, qtype uint16, resolver string) QueryResult {
	result := QueryResult{
		Domain:    domain,
		Resolver:  resolver,
		Type:      qtype,
		Timestamp: time.Now(),
	}

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), qtype)
	m.RecursionDesired = true

	client := &dns.Client{
		Net:     "udp",
		Timeout: c.timeout,
	}

	// Respect context deadline
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			result.Error = context.DeadlineExceeded
			result.TimedOut = true
			return result
		}
		if remaining < client.Timeout {
			client.Timeout = remaining
		}
	}

	r, rtt, err := client.Exchange(m, resolver)
	result.Latency = rtt

	if err != nil {
		result.Error = err
		if isTimeout(err) {
			result.TimedOut = true
			result.ErrorKind = "TIMEOUT"
		} else {
			result.ErrorKind = classifyError(err)
		}
		return result
	}
	if c.verbose {
		fmt.Fprintf(os.Stderr, "\n;; DNS response from %s for %s %s\n%s\n", resolver, dns.Fqdn(domain), TypeName(qtype), r.String())
	}

	if r.Truncated {
		// Retry over TCP
		client.Net = "tcp"
		r, rtt, err = client.Exchange(m, resolver)
		result.Latency = rtt
		if err != nil {
			result.Error = err
			if isTimeout(err) {
				result.TimedOut = true
				result.ErrorKind = "TIMEOUT"
			} else {
				result.ErrorKind = classifyError(err)
			}
			return result
		}
		if c.verbose {
			fmt.Fprintf(os.Stderr, "\n;; DNS TCP response from %s for %s %s\n%s\n", resolver, dns.Fqdn(domain), TypeName(qtype), r.String())
		}
		result.Truncated = true
	}

	result.RCode = r.Rcode
	result.Answers = r.Answer
	result.Authority = r.Ns
	result.Extra = r.Extra
	return result
}

// QueryDNSSEC queries with the DNSSEC OK bit set (DO bit in EDNS0).
func (c *Client) QueryDNSSEC(ctx context.Context, domain string, qtype uint16, resolver string) QueryResult {
	result := QueryResult{
		Domain:    domain,
		Resolver:  resolver,
		Type:      qtype,
		Timestamp: time.Now(),
	}

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), qtype)
	m.RecursionDesired = true
	m.SetEdns0(4096, true) // DNSSEC OK

	client := &dns.Client{
		Net:     "udp",
		Timeout: c.timeout,
	}

	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			result.Error = context.DeadlineExceeded
			result.TimedOut = true
			return result
		}
		if remaining < client.Timeout {
			client.Timeout = remaining
		}
	}

	r, rtt, err := client.Exchange(m, resolver)
	result.Latency = rtt

	if err != nil {
		result.Error = err
		if isTimeout(err) {
			result.TimedOut = true
			result.ErrorKind = "TIMEOUT"
		} else {
			result.ErrorKind = classifyError(err)
		}
		return result
	}
	if c.verbose {
		fmt.Fprintf(os.Stderr, "\n;; DNSSEC response from %s for %s %s\n%s\n", resolver, dns.Fqdn(domain), TypeName(qtype), r.String())
	}

	if r.Truncated {
		client.Net = "tcp"
		r, rtt, err = client.Exchange(m, resolver)
		result.Latency = rtt
		if err != nil {
			result.Error = err
			if isTimeout(err) {
				result.TimedOut = true
				result.ErrorKind = "TIMEOUT"
			} else {
				result.ErrorKind = classifyError(err)
			}
			return result
		}
		if c.verbose {
			fmt.Fprintf(os.Stderr, "\n;; DNSSEC TCP response from %s for %s %s\n%s\n", resolver, dns.Fqdn(domain), TypeName(qtype), r.String())
		}
	}

	result.RCode = r.Rcode
	result.Answers = r.Answer
	result.Authority = r.Ns
	result.Extra = r.Extra
	return result
}

// SystemResolvers parses /etc/resolv.conf and returns resolver addresses with port.
func SystemResolvers() ([]string, error) {
	config, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return nil, err
	}
	var addrs []string
	port := config.Port
	if port == "" {
		port = "53"
	}
	for _, s := range config.Servers {
		addr := net.JoinHostPort(s, port)
		addrs = append(addrs, addr)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no nameservers found in /etc/resolv.conf")
	}
	return addrs, nil
}

// ExtractA returns all A record IPs from query results.
func ExtractA(results []QueryResult) []string {
	var ips []string
	for _, r := range results {
		if r.Type != dns.TypeA {
			continue
		}
		for _, ans := range r.Answers {
			if a, ok := ans.(*dns.A); ok {
				ips = append(ips, a.A.String())
			}
		}
	}
	return ips
}

// ExtractAAAA returns all AAAA record IPs from query results.
func ExtractAAAA(results []QueryResult) []string {
	var ips []string
	for _, r := range results {
		if r.Type != dns.TypeAAAA {
			continue
		}
		for _, ans := range r.Answers {
			if a, ok := ans.(*dns.AAAA); ok {
				ips = append(ips, a.AAAA.String())
			}
		}
	}
	return ips
}

// ExtractMX returns MX records from results.
func ExtractMX(results []QueryResult) []MXRecord {
	var mx []MXRecord
	for _, r := range results {
		if r.Type != dns.TypeMX {
			continue
		}
		for _, ans := range r.Answers {
			if m, ok := ans.(*dns.MX); ok {
				mx = append(mx, MXRecord{
					Host:       strings.TrimSuffix(m.Mx, "."),
					Preference: m.Preference,
				})
			}
		}
	}
	return mx
}

// MXRecord holds an MX entry.
type MXRecord struct {
	Host       string `json:"host"`
	Preference uint16 `json:"preference"`
}

// ExtractNS returns NS records.
func ExtractNS(results []QueryResult) []string {
	var ns []string
	for _, r := range results {
		if r.Type != dns.TypeNS {
			continue
		}
		for _, ans := range r.Answers {
			if n, ok := ans.(*dns.NS); ok {
				ns = append(ns, strings.TrimSuffix(n.Ns, "."))
			}
		}
	}
	return ns
}

// ExtractTXT returns TXT record strings.
func ExtractTXT(results []QueryResult) []string {
	var txts []string
	for _, r := range results {
		if r.Type != dns.TypeTXT {
			continue
		}
		for _, ans := range r.Answers {
			if t, ok := ans.(*dns.TXT); ok {
				txts = append(txts, strings.Join(t.Txt, ""))
			}
		}
	}
	return txts
}

// ExtractCNAME returns the CNAME target if present.
func ExtractCNAME(results []QueryResult) string {
	for _, r := range results {
		if r.Type != dns.TypeCNAME {
			continue
		}
		for _, ans := range r.Answers {
			if c, ok := ans.(*dns.CNAME); ok {
				return strings.TrimSuffix(c.Target, ".")
			}
		}
	}
	return ""
}

// ExtractSOA returns the SOA record if present.
func ExtractSOA(results []QueryResult) *SOARecord {
	for _, r := range results {
		if r.Type != dns.TypeSOA {
			continue
		}
		for _, ans := range r.Answers {
			if s, ok := ans.(*dns.SOA); ok {
				return &SOARecord{
					MName:   strings.TrimSuffix(s.Ns, "."),
					RName:   strings.TrimSuffix(s.Mbox, "."),
					Serial:  s.Serial,
					Refresh: s.Refresh,
					Retry:   s.Retry,
					Expire:  s.Expire,
					MinTTL:  s.Minttl,
				}
			}
		}
	}
	return nil
}

// SOARecord holds SOA data.
type SOARecord struct {
	MName   string `json:"mname"`
	RName   string `json:"rname"`
	Serial  uint32 `json:"serial"`
	Refresh uint32 `json:"refresh"`
	Retry   uint32 `json:"retry"`
	Expire  uint32 `json:"expire"`
	MinTTL  uint32 `json:"min_ttl"`
}

// TypeName returns the string name of a DNS type.
func TypeName(t uint16) string {
	if s, ok := dns.TypeToString[t]; ok {
		return s
	}
	return fmt.Sprintf("TYPE%d", t)
}

func isTimeout(err error) bool {
	if err == nil {
		return false
	}
	netErr, ok := err.(net.Error)
	return ok && netErr.Timeout()
}

// classifyError returns a short, display-ready label for a non-timeout DNS
// error. It inspects the error string because the underlying types (syscall
// errors wrapped inside net.OpError) are platform-specific and opaque to
// type assertions at this layer.
func classifyError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "connection refused"):
		return "CONNREFUSED"
	case strings.Contains(msg, "connection reset"):
		return "CONNRESET"
	case strings.Contains(msg, "no route to host"):
		return "NO ROUTE"
	case strings.Contains(msg, "network is unreachable"):
		return "UNREACHABLE"
	case strings.Contains(msg, "no such host"):
		return "NO HOST"
	case strings.Contains(msg, "i/o timeout"):
		return "TIMEOUT"
	default:
		s := err.Error()
		if len(s) > 40 {
			s = s[:37] + "..."
		}
		return s
	}
}
