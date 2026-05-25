package report

import (
	"time"

	dnspkg "dnstroubleshooter/internal/dns"
	"dnstroubleshooter/internal/email"
	smtppkg "dnstroubleshooter/internal/smtp"
	tlspkg "dnstroubleshooter/internal/tls"
)

// DomainReport is the top-level result for the analyze command.
type DomainReport struct {
	Domain    string    `json:"domain"`
	Timestamp time.Time `json:"timestamp"`
	Resolver  string    `json:"resolver"`

	// DNS records
	A     []string          `json:"a,omitempty"`
	AAAA  []string          `json:"aaaa,omitempty"`
	MX    []dnspkg.MXRecord `json:"mx,omitempty"`
	NS    []string          `json:"ns,omitempty"`
	TXT   []string          `json:"txt,omitempty"`
	SOA   *dnspkg.SOARecord `json:"soa,omitempty"`
	CNAME string            `json:"cname,omitempty"`

	// Email security
	SPF   *email.SPFResult    `json:"spf,omitempty"`
	DKIM  []email.DKIMResult  `json:"dkim,omitempty"`
	DMARC *email.DMARCResult  `json:"dmarc,omitempty"`

	// Infrastructure
	DNSSEC *dnspkg.DNSSECResult      `json:"dnssec,omitempty"`
	PTR    []dnspkg.PTRValidation    `json:"ptr,omitempty"`
	TLS    *tlspkg.CertResult        `json:"tls,omitempty"`
	SMTP   []smtppkg.PortProbeResult `json:"smtp,omitempty"`
}

// CompareReport holds multi-resolver comparison results.
type CompareReport struct {
	Domain    string                       `json:"domain"`
	Type      string                       `json:"type"`
	Timestamp time.Time                    `json:"timestamp"`
	Results   map[string]ResolverResult    `json:"results"`
	Mismatch  bool                         `json:"mismatch"`
	Notes     []string                     `json:"notes,omitempty"`
}

// ResolverResult holds averaged results for one resolver.
type ResolverResult struct {
	Resolver string        `json:"resolver"`
	Answers  []string      `json:"answers"`
	AvgRTT   time.Duration `json:"avg_rtt_ms"`
	MinRTT   time.Duration `json:"min_rtt_ms"`
	MaxRTT   time.Duration `json:"max_rtt_ms"`
	Errors   int           `json:"errors"`
	RCode    string        `json:"rcode"`
}

// PiholeResult pairs a local (Pi-hole) and reference query result for comparison.
type PiholeResult struct {
	Local     dnspkg.QueryResult `json:"local"`
	Reference dnspkg.QueryResult `json:"reference"`
	Block     dnspkg.BlockStatus `json:"block_status"`
}

// RandomResult wraps a single DNS query result with retry metadata and resolved answers.
type RandomResult struct {
	Result     dnspkg.QueryResult `json:"result"`
	Attempts   int                `json:"attempts"`             // 1 = succeeded first try, >1 = retried
	Answers    []string           `json:"answers"`              // resolved IPs or record values
	RealMode   bool               `json:"real_mode"`
	Crosscheck *CrosscheckResult  `json:"crosscheck,omitempty"` // populated when --crosscheck is set
}

// CrosscheckResult holds the outcome of re-querying a failed domain against a reference resolver.
type CrosscheckResult struct {
	Resolver string             `json:"resolver"`
	Result   dnspkg.QueryResult `json:"result"`
	Answers  []string           `json:"answers"`
}

// ResolverBreakdown summarises random-command outcomes for one resolver in a
// multi-resolver run. Used when two or more --resolver flags are given.
type ResolverBreakdown struct {
	Resolver    string        `json:"resolver"`
	Total       int           `json:"total"`
	Successes   int           `json:"successes"`   // NOERROR only
	Timeouts    int           `json:"timeouts"`
	Errors      int           `json:"errors"`      // network-level errors (CONNREFUSED etc.)
	BadRCode    int           `json:"bad_rcode"`   // SERVFAIL, REFUSED, NXDOMAIN-in-real-mode, etc.
	SuccessRate float64       `json:"success_rate"`
	P50         time.Duration `json:"p50_ms"`
	P95         time.Duration `json:"p95_ms"`
	P99         time.Duration `json:"p99_ms"`
}

// HealthReport is the top-level result for the health command.
type HealthReport struct {
	Timestamp time.Time          `json:"timestamp"`
	Domains   int                `json:"domains_tested"`
	Local     HealthResolverStat `json:"local"`
	Reference HealthResolverStat `json:"reference"`
	Verdict   string             `json:"verdict"`
}

// HealthResolverStat summarises query outcomes for one resolver.
type HealthResolverStat struct {
	Resolver    string        `json:"resolver"`
	Successes   int           `json:"successes"`
	Timeouts    int           `json:"timeouts"`
	Errors      int           `json:"errors"`
	SuccessRate float64       `json:"success_rate"`
	P50         time.Duration `json:"p50_ms"`
	P95         time.Duration `json:"p95_ms"`
	P99         time.Duration `json:"p99_ms"`
}
