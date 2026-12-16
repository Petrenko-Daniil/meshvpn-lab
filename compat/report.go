package compat

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// MatrixStatus records the outcome of one core x transport compatibility check.
type MatrixStatus string

// Supported compatibility cell outcomes.
const (
	StatusPass    MatrixStatus = "pass"
	StatusFail    MatrixStatus = "fail"
	StatusSkipped MatrixStatus = "skipped"
)

// MatrixResult is one cell in the client core compatibility matrix.
type MatrixResult struct {
	Core        string       `json:"core"`
	CoreVersion string       `json:"core_version,omitempty"`
	Transport   string       `json:"transport"`
	Format      string       `json:"format"`
	Status      MatrixStatus `json:"status"`
	Reason      string       `json:"reason,omitempty"`
	DurationMS  int64        `json:"duration_ms"`
}

// MatrixReport is the complete JSON compatibility report emitted by TestCompat*.
type MatrixReport struct {
	GeneratedAt string         `json:"generated_at"`
	NodeID      string         `json:"node_id,omitempty"`
	Results     []MatrixResult `json:"results"`
}

// WriteReport serializes report as indented JSON into dir/compat-matrix.json
// and returns the output file path.
func WriteReport(dir string, report MatrixReport) (string, error) {
	if report.GeneratedAt == "" {
		report.GeneratedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", fmt.Errorf("compat: mkdir report dir: %w", err)
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", fmt.Errorf("compat: marshal report: %w", err)
	}
	data = append(data, '\n')
	outPath := filepath.Join(dir, "compat-matrix.json")
	if err := os.WriteFile(outPath, data, 0o600); err != nil {
		return "", fmt.Errorf("compat: write report: %w", err)
	}
	return outPath, nil
}

// FormatReportTable renders a compact human-readable table of matrix results.
func FormatReportTable(report MatrixReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Compatibility Matrix (%s)\n", report.GeneratedAt)
	fmt.Fprintf(&b, "%-12s %-12s %-20s %-14s %-8s %6s  %s\n",
		"CORE", "VERSION", "TRANSPORT", "FORMAT", "STATUS", "MS", "REASON")
	for _, r := range report.Results {
		fmt.Fprintf(&b, "%-12s %-12s %-20s %-14s %-8s %6d  %s\n",
			r.Core, r.CoreVersion, r.Transport, r.Format, r.Status, r.DurationMS, r.Reason)
	}
	return b.String()
}
