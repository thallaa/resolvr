// Copyright (c) 2026 Tero Halla-aho <https://github.com/thallaa>
// SPDX-License-Identifier: MIT

package report

import (
	"encoding/json"
	"fmt"
	"io"
)

// PrintJSON writes any value as indented JSON to w.
func PrintJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// MustPrintJSON writes JSON and panics on error (for use in main).
func MustPrintJSON(w io.Writer, v any) {
	if err := PrintJSON(w, v); err != nil {
		panic(fmt.Sprintf("json encode error: %v", err))
	}
}
