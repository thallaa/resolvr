// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package domains

import (
	"bufio"
	_ "embed"
	"fmt"
	"math/rand"
	"os"
	"strings"
)

//go:embed list.txt
var embeddedList string

const maxCustomDomainListEntries = 10000

// all holds the parsed lines from the embedded list.
var all []string

func init() {
	scanner := bufio.NewScanner(strings.NewReader(embeddedList))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			all = append(all, line)
		}
	}
}

// Count returns the number of domains in the embedded list.
func Count() int { return len(all) }

// All returns a copy of all embedded domains.
func All() []string {
	out := make([]string, len(all))
	copy(out, all)
	return out
}

// Random returns n unique domains chosen at random from the embedded list.
// If n >= len(list), the full shuffled list is returned.
func Random(n int) []string {
	if n <= 0 {
		return nil
	}
	pool := make([]string, len(all))
	copy(pool, all)
	rand.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })
	if n > len(pool) {
		n = len(pool)
	}
	return pool[:n]
}

// RandomFromFile reads domains from a file and picks n at random.
// Lines starting with # and blank lines are ignored.
func RandomFromFile(path string, n int) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading domain list %s: %w", path, err)
	}
	var lines []string
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
			if len(lines) > maxCustomDomainListEntries {
				return nil, fmt.Errorf("domain list %s has more than %d entries", path, maxCustomDomainListEntries)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading domain list %s: %w", path, err)
	}
	if len(lines) == 0 {
		return nil, fmt.Errorf("no domains found in %s", path)
	}
	rand.Shuffle(len(lines), func(i, j int) { lines[i], lines[j] = lines[j], lines[i] })
	if n > len(lines) {
		n = len(lines)
	}
	return lines[:n], nil
}
