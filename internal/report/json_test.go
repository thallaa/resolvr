// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

type jsonDurationFixture struct {
	Latency time.Duration `json:"latency_ms"`
	Error   error         `json:"error,omitempty"`
}

func TestPrintJSONEncodesDurationsAsMilliseconds(t *testing.T) {
	var buf bytes.Buffer
	if err := PrintJSON(&buf, jsonDurationFixture{Latency: 1500 * time.Millisecond, Error: errors.New("boom")}); err != nil {
		t.Fatalf("PrintJSON() error = %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if got["latency_ms"] != float64(1500) {
		t.Fatalf("latency_ms = %#v, want 1500", got["latency_ms"])
	}
	if got["error"] != "boom" {
		t.Fatalf("error = %#v, want boom", got["error"])
	}
}
