// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package dns

import (
	"sort"
	"sync"
	"time"
)

// StatsCollector accumulates query results during a stress or random run.
type StatsCollector struct {
	mu      sync.Mutex
	results []QueryResult
}

// NewStatsCollector returns an empty collector.
func NewStatsCollector() *StatsCollector {
	return &StatsCollector{}
}

// Record adds a query result.
func (s *StatsCollector) Record(r QueryResult) {
	s.mu.Lock()
	s.results = append(s.results, r)
	s.mu.Unlock()
}

// Count returns the current number of recorded results.
func (s *StatsCollector) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.results)
}

// LiveStats returns a quick snapshot without full percentile calculation.
func (s *StatsCollector) LiveStats() (total, successes, failures, timeouts int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.results {
		total++
		switch {
		case r.TimedOut:
			timeouts++
			failures++
		case r.Error != nil:
			failures++
		default:
			successes++
		}
	}
	return
}

// Summary computes aggregate statistics over all recorded results.
type Summary struct {
	Total       int     `json:"total"`
	Successes   int     `json:"successes"`
	Failures    int     `json:"failures"`
	Timeouts    int     `json:"timeouts"`
	NXDomains   int     `json:"nxdomains"`
	SuccessRate float64 `json:"success_rate"`

	Min  time.Duration `json:"min_ms"`
	P50  time.Duration `json:"p50_ms"`
	P95  time.Duration `json:"p95_ms"`
	P99  time.Duration `json:"p99_ms"`
	Max  time.Duration `json:"max_ms"`
	Mean time.Duration `json:"mean_ms"`

	ByResolver map[string]*ResolverSummary `json:"by_resolver,omitempty"`
}

// ResolverSummary holds per-resolver breakdown.
type ResolverSummary struct {
	Total     int           `json:"total"`
	Successes int           `json:"successes"`
	Failures  int           `json:"failures"`
	P50       time.Duration `json:"p50_ms"`
	P95       time.Duration `json:"p95_ms"`
	P99       time.Duration `json:"p99_ms"`
}

// Summary computes final statistics from all recorded results.
func (s *StatsCollector) Summary() Summary {
	s.mu.Lock()
	results := make([]QueryResult, len(s.results))
	copy(results, s.results)
	s.mu.Unlock()

	sum := Summary{
		ByResolver: make(map[string]*ResolverSummary),
	}

	var latencies []time.Duration
	byResolver := make(map[string][]time.Duration)

	for _, r := range results {
		sum.Total++

		rs := sum.ByResolver[r.Resolver]
		if rs == nil {
			rs = &ResolverSummary{}
			sum.ByResolver[r.Resolver] = rs
		}
		rs.Total++

		if r.TimedOut {
			sum.Timeouts++
			sum.Failures++
			rs.Failures++
		} else if r.Error != nil {
			sum.Failures++
			rs.Failures++
		} else if r.RCode == 3 { // NXDOMAIN
			sum.NXDomains++
			sum.Successes++
			rs.Successes++
			latencies = append(latencies, r.Latency)
			byResolver[r.Resolver] = append(byResolver[r.Resolver], r.Latency)
		} else {
			sum.Successes++
			rs.Successes++
			latencies = append(latencies, r.Latency)
			byResolver[r.Resolver] = append(byResolver[r.Resolver], r.Latency)
		}
	}

	if sum.Total > 0 {
		sum.SuccessRate = float64(sum.Successes) / float64(sum.Total)
	}

	if len(latencies) > 0 {
		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		sum.Min = latencies[0]
		sum.Max = latencies[len(latencies)-1]
		sum.P50 = percentile(latencies, 0.50)
		sum.P95 = percentile(latencies, 0.95)
		sum.P99 = percentile(latencies, 0.99)
		sum.Mean = mean(latencies)
	}

	for resolver, lats := range byResolver {
		sort.Slice(lats, func(i, j int) bool { return lats[i] < lats[j] })
		rs := sum.ByResolver[resolver]
		rs.P50 = percentile(lats, 0.50)
		rs.P95 = percentile(lats, 0.95)
		rs.P99 = percentile(lats, 0.99)
	}

	return sum
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * p)
	return sorted[idx]
}

func mean(d []time.Duration) time.Duration {
	if len(d) == 0 {
		return 0
	}
	var total time.Duration
	for _, v := range d {
		total += v
	}
	return total / time.Duration(len(d))
}
