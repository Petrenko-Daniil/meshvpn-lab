package meter

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// FailureClass categorizes probe and stream failures.
type FailureClass string

// Failure classes recorded in reports.
const (
	FailureTimeout     FailureClass = "timeout"
	FailureConnRefused FailureClass = "conn_refused"
	FailureReset       FailureClass = "reset"
	FailureOther       FailureClass = "other"
)

// FailureCounts stores failure counts grouped by error class.
type FailureCounts struct {
	Timeout     int `json:"timeout"`
	ConnRefused int `json:"conn_refused"`
	Reset       int `json:"reset"`
	Other       int `json:"other"`
}

// Add increments the counter for the given failure class.
func (f *FailureCounts) Add(class FailureClass) {
	switch class {
	case FailureTimeout:
		f.Timeout++
	case FailureConnRefused:
		f.ConnRefused++
	case FailureReset:
		f.Reset++
	default:
		f.Other++
	}
}

// Total returns the sum of failures across all classes.
func (f FailureCounts) Total() int {
	return f.Timeout + f.ConnRefused + f.Reset + f.Other
}

// StreamReport summarizes probe metrics and detected gaps for one stream type.
type StreamReport struct {
	Enabled       bool          `json:"enabled"`
	Skipped       bool          `json:"skipped,omitempty"`
	SkipReason    string        `json:"skip_reason,omitempty"`
	TotalAttempts int           `json:"total_attempts"`
	Successes     int           `json:"successes"`
	Failures      FailureCounts `json:"failures"`
	Gaps          []Gap         `json:"gaps"`
	GapCount      int           `json:"gap_count"`
	P50GapMS      float64       `json:"p50_gap_ms"`
	P95GapMS      float64       `json:"p95_gap_ms"`
	MaxGapMS      int64         `json:"max_gap_ms"`
	// OpenGapMS (short stream only) is the time from the last success to the
	// end of the run. Gaps only cover outages that ended in a success, so an
	// outage that never recovered is visible only here.
	OpenGapMS       int64         `json:"open_gap_ms,omitempty"`
	AvailabilityPct float64       `json:"availability_pct"`
	Reconnects      *LatencyStats `json:"reconnects,omitempty"`
}

// StreamSetReport groups reports for short, long, and UDP streams.
type StreamSetReport struct {
	Short StreamReport `json:"short"`
	Long  StreamReport `json:"long"`
	UDP   StreamReport `json:"udp"`
}

// Report is the complete output of a meter run.
type Report struct {
	Label      string            `json:"label,omitempty"`
	Target     string            `json:"target"`
	UDPTarget  string            `json:"udp_target,omitempty"`
	Proxy      string            `json:"proxy,omitempty"`
	UDPDirect  bool              `json:"udp_direct,omitempty"`
	StartedAt  time.Time         `json:"started_at"`
	DurationMS int64             `json:"duration_ms"`
	IntervalMS int64             `json:"interval_ms"`
	TimeoutMS  int64             `json:"timeout_ms"`
	StallMS    int64             `json:"stall_ms"`
	Streams    StreamSetReport   `json:"streams"`
	Notes      []string          `json:"notes,omitempty"`
	Events     []json.RawMessage `json:"events,omitempty"`
}

// LoadEvents reads a JSON Lines file and returns each non-empty line as raw JSON.
func LoadEvents(path string) ([]json.RawMessage, error) {
	f, err := os.Open(path) //nolint:gosec // operator-supplied events file path
	if err != nil {
		return nil, fmt.Errorf("open events file %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var events []json.RawMessage
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		trimmed := bytes.TrimSpace(scanner.Bytes())
		if len(trimmed) == 0 {
			continue
		}
		if !json.Valid(trimmed) {
			return nil, fmt.Errorf("events file %s line %d: invalid JSON", path, lineNum)
		}
		cp := make([]byte, len(trimmed))
		copy(cp, trimmed)
		events = append(events, json.RawMessage(cp))
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read events file %s: %w", path, err)
	}
	return events, nil
}

// WriteReportJSON writes r as formatted JSON to path (or stdout when path is "-").
func WriteReportJSON(path string, r Report) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal report: %w", err)
	}
	data = append(data, '\n')

	if path == "-" {
		if _, err := os.Stdout.Write(data); err != nil {
			return fmt.Errorf("write report to stdout: %w", err)
		}
		return nil
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write report file %s: %w", path, err)
	}
	return nil
}

// FormatSummary formats a concise human-readable report summary.
func FormatSummary(r Report) string {
	var b strings.Builder
	label := r.Label
	if label == "" {
		label = "(unlabeled)"
	}
	fmt.Fprintf(&b, "MeshVpn Meter Report [%s]\n", label)
	fmt.Fprintf(&b, "  Target: %s | Duration: %dms | Interval: %dms | Timeout: %dms | Stall: %dms\n",
		r.Target, r.DurationMS, r.IntervalMS, r.TimeoutMS, r.StallMS)
	if r.Proxy != "" {
		fmt.Fprintf(&b, "  Proxy: %s (udp_direct=%t)\n", r.Proxy, r.UDPDirect)
	}
	if r.UDPTarget != "" {
		fmt.Fprintf(&b, "  UDP Target: %s\n", r.UDPTarget)
	}

	writeStreamSummary(&b, "short", r.Streams.Short)
	writeStreamSummary(&b, "long", r.Streams.Long)
	writeStreamSummary(&b, "udp", r.Streams.UDP)

	for _, note := range r.Notes {
		fmt.Fprintf(&b, "  Note: %s\n", note)
	}
	if len(r.Events) > 0 {
		fmt.Fprintf(&b, "  Events attached: %d\n", len(r.Events))
	}
	return b.String()
}

func writeStreamSummary(w io.Writer, name string, s StreamReport) {
	if s.Skipped || !s.Enabled {
		reason := s.SkipReason
		if reason == "" {
			reason = "disabled"
		}
		_, _ = fmt.Fprintf(w, "  %-5s: skipped (%s)\n", name, reason)
		return
	}

	_, _ = fmt.Fprintf(w,
		"  %-5s: avail=%.2f%% attempts=%d ok=%d fail=%d (timeout=%d refused=%d reset=%d other=%d) gaps=%d p50=%.1fms p95=%.1fms max=%dms",
		name, s.AvailabilityPct, s.TotalAttempts, s.Successes, s.Failures.Total(),
		s.Failures.Timeout, s.Failures.ConnRefused, s.Failures.Reset, s.Failures.Other,
		s.GapCount, s.P50GapMS, s.P95GapMS, s.MaxGapMS,
	)
	if s.Reconnects != nil && s.Reconnects.Count > 0 {
		_, _ = fmt.Fprintf(w, " reconnects=%d (p50=%.1fms p95=%.1fms max=%dms)",
			s.Reconnects.Count, s.Reconnects.P50MS, s.Reconnects.P95MS, s.Reconnects.MaxMS)
	}
	_, _ = fmt.Fprintln(w)
}
