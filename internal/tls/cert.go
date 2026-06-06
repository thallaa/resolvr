// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package tls

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"time"
)

// CertResult holds TLS certificate inspection results.
type CertResult struct {
	Domain     string    `json:"domain"`
	Valid      bool      `json:"valid"`
	Expiry     time.Time `json:"expiry"`
	DaysLeft   int       `json:"days_left"`
	Issuer     string    `json:"issuer"`
	Subject    string    `json:"subject"`
	SANs       []string  `json:"sans,omitempty"`
	ChainDepth int       `json:"chain_depth"`
	Error      string    `json:"error,omitempty"`
	Warnings   []string  `json:"warnings,omitempty"`
}

// CheckCert opens a TLS connection to domain:443 and inspects the certificate chain.
func CheckCert(ctx context.Context, domain string, timeout time.Duration) CertResult {
	result := CertResult{Domain: domain}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config: &tls.Config{
			ServerName: domain,
		},
	}

	conn, err := dialer.DialContext(probeCtx, "tcp", net.JoinHostPort(domain, "443"))
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		result.Error = "unexpected connection type"
		return result
	}

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		result.Error = "no certificates in chain"
		return result
	}

	leaf := state.PeerCertificates[0]
	result.Valid = true
	result.Expiry = leaf.NotAfter
	result.DaysLeft = int(time.Until(leaf.NotAfter).Hours() / 24)
	result.ChainDepth = len(state.PeerCertificates)
	result.SANs = leaf.DNSNames

	// Format issuer
	if leaf.Issuer.Organization != nil && len(leaf.Issuer.Organization) > 0 {
		result.Issuer = leaf.Issuer.Organization[0]
	} else {
		result.Issuer = leaf.Issuer.CommonName
	}
	result.Subject = leaf.Subject.CommonName

	// Warnings
	if result.DaysLeft <= 0 {
		result.Valid = false
		result.Warnings = append(result.Warnings, fmt.Sprintf("Certificate EXPIRED %d days ago", -result.DaysLeft))
	} else if result.DaysLeft <= 14 {
		result.Warnings = append(result.Warnings, fmt.Sprintf("Certificate expires in %d days — renew soon!", result.DaysLeft))
	} else if result.DaysLeft <= 30 {
		result.Warnings = append(result.Warnings, fmt.Sprintf("Certificate expires in %d days", result.DaysLeft))
	}

	return result
}
