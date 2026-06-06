// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package cmd

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

// GlobalConfig holds flags shared across all subcommands.
type GlobalConfig struct {
	Resolvers    []string
	Timeout      time.Duration
	JSON         bool
	NoColor      bool
	Verbose      bool
	NoHostChecks bool
}

var Cfg GlobalConfig

var rootCmd = &cobra.Command{
	Use:   "resolvr",
	Short: "DNS troubleshooting toolkit",
	Long: `resolvr is a CLI tool for diagnosing DNS and email infrastructure issues.

It can fire cache-busting random queries, run long reliability tests, and perform
deep per-domain analysis covering DNS records, SPF/DKIM/DMARC, SMTP, DNSSEC, TLS,
and reverse DNS.`,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		if Cfg.NoColor || Cfg.JSON {
			color.NoColor = true
		}
		if err := validateDuration("--timeout", Cfg.Timeout); err != nil {
			return err
		}
		return normalizeResolvers()
	},
}

func Execute() error {
	return rootCmd.Execute()
}

func init() {
	rootCmd.PersistentFlags().StringSliceVar(&Cfg.Resolvers, "resolver", []string{"system"}, "DNS resolver(s) to use (e.g. 8.8.8.8:53, 1.1.1.1); 'system' uses /etc/resolv.conf")
	rootCmd.PersistentFlags().DurationVar(&Cfg.Timeout, "timeout", 5*time.Second, "Per-query timeout")
	rootCmd.PersistentFlags().BoolVar(&Cfg.JSON, "json", false, "Emit JSON output (suppresses progress bars and color)")
	rootCmd.PersistentFlags().BoolVar(&Cfg.NoColor, "no-color", false, "Disable ANSI color output")
	rootCmd.PersistentFlags().BoolVar(&Cfg.Verbose, "verbose", false, "Print raw DNS responses")
	rootCmd.PersistentFlags().BoolVar(&Cfg.NoHostChecks, "no-host-checks", false, "Skip reading local-host UDP packet-loss counters (Linux-only; reads world-readable /proc, no root needed)")

	rootCmd.AddCommand(randomCmd)
	rootCmd.AddCommand(stressCmd)
	rootCmd.AddCommand(analyzeCmd)
	rootCmd.AddCommand(compareCmd)
	rootCmd.AddCommand(healthCmd)
}

// normalizeResolvers ensures each resolver address has a port.
func normalizeResolvers() error {
	for i, r := range Cfg.Resolvers {
		normalized, err := normalizeResolverAddress(r)
		if err != nil {
			return err
		}
		Cfg.Resolvers[i] = normalized
	}
	return nil
}

func normalizeResolverAddress(raw string) (string, error) {
	r := strings.TrimSpace(raw)
	if r == "" {
		return "", fmt.Errorf("resolver address cannot be empty")
	}
	if r == "system" {
		return r, nil
	}

	if host, port, err := net.SplitHostPort(r); err == nil {
		if host == "" || port == "" {
			return "", fmt.Errorf("invalid resolver address %q", raw)
		}
		if err := validatePort(port); err != nil {
			return "", fmt.Errorf("invalid resolver address %q: %w", raw, err)
		}
		return net.JoinHostPort(host, port), nil
	}

	unbracketed := strings.TrimPrefix(strings.TrimSuffix(r, "]"), "[")
	if addr, err := netip.ParseAddr(unbracketed); err == nil {
		return net.JoinHostPort(addr.String(), "53"), nil
	}

	if strings.Contains(r, ":") {
		return "", fmt.Errorf("invalid resolver address %q; IPv6 addresses must be bare or bracketed with a port, e.g. [2001:4860:4860::8888]:53", raw)
	}
	return net.JoinHostPort(r, "53"), nil
}

func normalizeResolverList(raw []string) ([]string, error) {
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		normalized, err := normalizeResolverAddress(r)
		if err != nil {
			return nil, err
		}
		out = append(out, normalized)
	}
	return out, nil
}

func validatePort(port string) error {
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("port must be 1-65535")
	}
	return nil
}

// ResolverLabel returns a display name for a resolver address.
func ResolverLabel(addr string) string {
	switch addr {
	case "system":
		return "system"
	case "8.8.8.8:53", "8.8.8.8":
		return "Google (8.8.8.8)"
	case "8.8.4.4:53", "8.8.4.4":
		return "Google (8.8.4.4)"
	case "1.1.1.1:53", "1.1.1.1":
		return "Cloudflare (1.1.1.1)"
	case "1.0.0.1:53", "1.0.0.1":
		return "Cloudflare (1.0.0.1)"
	case "9.9.9.9:53", "9.9.9.9":
		return "Quad9 (9.9.9.9)"
	default:
		return addr
	}
}

// FormatDuration formats a time.Duration for display.
func FormatDuration(d time.Duration) string {
	if d == 0 {
		return "—"
	}
	if d < time.Millisecond {
		return fmt.Sprintf("%dµs", d.Microseconds())
	}
	if d < time.Second {
		return fmt.Sprintf("%.1fms", float64(d.Milliseconds()))
	}
	return fmt.Sprintf("%.2fs", d.Seconds())
}

// CheckIcon returns a colored check or cross icon.
func CheckIcon(ok bool) string {
	if ok {
		return color.GreenString("✓")
	}
	return color.RedString("✗")
}

// WarnIcon returns a warning icon.
func WarnIcon() string {
	return color.YellowString("⚠")
}

// HeaderLine prints a bold section header.
func HeaderLine(title string) string {
	return color.New(color.Bold, color.FgCyan).Sprint("── " + strings.ToUpper(title) + " ")
}
