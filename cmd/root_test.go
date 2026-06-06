// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package cmd

import "testing"

func TestNormalizeResolverAddress(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "ipv4 without port", in: "1.1.1.1", want: "1.1.1.1:53"},
		{name: "ipv4 with port", in: "1.1.1.1:5353", want: "1.1.1.1:5353"},
		{name: "ipv6 without port", in: "2001:4860:4860::8888", want: "[2001:4860:4860::8888]:53"},
		{name: "ipv6 with port", in: "[2001:4860:4860::8888]:53", want: "[2001:4860:4860::8888]:53"},
		{name: "system", in: "system", want: "system"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := normalizeResolverAddress(tt.in)
			if err != nil {
				t.Fatalf("normalizeResolverAddress() error = %v", err)
			}
			if got != tt.want {
				t.Fatalf("normalizeResolverAddress() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestNormalizeResolverAddressRejectsBadPort(t *testing.T) {
	if _, err := normalizeResolverAddress("1.1.1.1:99999"); err == nil {
		t.Fatal("expected invalid port error")
	}
}

func TestValidateRandomOptionsRejectsUnsafeInputs(t *testing.T) {
	oldCount, oldLabelLen, oldTLD, oldRetries, oldParallel := randomCount, randomLabelLen, randomTLD, randomRetries, randomParallel
	defer func() {
		randomCount, randomLabelLen, randomTLD, randomRetries, randomParallel = oldCount, oldLabelLen, oldTLD, oldRetries, oldParallel
	}()

	randomCount = 1
	randomLabelLen = -1
	randomTLD = "com"
	randomRetries = 0
	randomParallel = 1
	if err := validateRandomOptions(); err == nil {
		t.Fatal("expected invalid label length error")
	}

	randomLabelLen = 16
	randomParallel = maxParallelism + 1
	if err := validateRandomOptions(); err == nil {
		t.Fatal("expected invalid parallelism error")
	}
}
