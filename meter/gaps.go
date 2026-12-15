package meter

import (
	"math"
	"slices"
	"time"
)

const (
	// DefaultMinShortGapThreshold is the floor for short and UDP gap detection.
	DefaultMinShortGapThreshold = 600 * time.Millisecond
)

// Clock supplies timestamps for probe scheduling and monotonic offset tracking.
type Clock interface {
	Now() time.Time
}

// RealClock implements Clock using time.Now, which carries monotonic readings.
type RealClock struct{}

// Now returns the current time.
func (RealClock) Now() time.Time {
	return time.Now()
}

// Gap represents a single interruption between two consecutive successes.
type Gap struct {
	StartMS     int64  `json:"start_ms"`
	EndMS       int64  `json:"end_ms"`
	DurMS       int64  `json:"dur_ms"`
	ReconnectMS *int64 `json:"reconnect_ms,omitempty"`
}

// GapStats summarizes gap counts and duration percentiles in milliseconds.
type GapStats struct {
	Count int     `json:"gap_count"`
	P50MS float64 `json:"p50_ms"`
	P95MS float64 `json:"p95_ms"`
	MaxMS int64   `json:"max_ms"`
}

// LatencyStats summarizes latency sample distributions in milliseconds.
type LatencyStats struct {
	Count int     `json:"count"`
	P50MS float64 `json:"p50_ms"`
	P95MS float64 `json:"p95_ms"`
	MaxMS int64   `json:"max_ms"`
}

// ReconnectEvent records a stream recovery time relative to run start.
type ReconnectEvent struct {
	OffsetMS  int64
	LatencyMS int64
}

// DefaultShortGapThreshold returns max(3*interval, 600ms).
func DefaultShortGapThreshold(interval time.Duration) time.Duration {
	if d := 3 * interval; d > DefaultMinShortGapThreshold {
		return d
	}
	return DefaultMinShortGapThreshold
}

// ComputeGaps calculates interruptions between consecutive success offsets that
// exceed threshold. It does not mutate successOffsets.
func ComputeGaps(successOffsets []time.Duration, threshold time.Duration) []Gap {
	gaps := make([]Gap, 0)
	if len(successOffsets) < 2 {
		return gaps
	}
	if threshold < 0 {
		threshold = 0
	}

	sorted := slices.Clone(successOffsets)
	slices.Sort(sorted)

	for i := 1; i < len(sorted); i++ {
		dur := sorted[i] - sorted[i-1]
		if dur > threshold {
			gaps = append(gaps, Gap{
				StartMS: sorted[i-1].Milliseconds(),
				EndMS:   sorted[i].Milliseconds(),
				DurMS:   dur.Milliseconds(),
			})
		}
	}
	return gaps
}

// AttachReconnectLatencies annotates gaps with matching reconnect latencies
// whose recovery offset falls within [gap.StartMS, gap.EndMS]. It returns a new
// slice without mutating the input gaps.
func AttachReconnectLatencies(gaps []Gap, reconnects []ReconnectEvent) []Gap {
	out := slices.Clone(gaps)
	if len(out) == 0 || len(reconnects) == 0 {
		return out
	}

	for i := range out {
		for _, rec := range reconnects {
			if rec.OffsetMS >= out[i].StartMS && rec.OffsetMS <= out[i].EndMS {
				lat := rec.LatencyMS
				out[i].ReconnectMS = &lat
				break
			}
		}
	}
	return out
}

// ComputeGapStats computes count, p50, p95, and max over gap durations.
func ComputeGapStats(gaps []Gap) GapStats {
	if len(gaps) == 0 {
		return GapStats{}
	}
	durations := make([]int64, len(gaps))
	for i, g := range gaps {
		durations[i] = g.DurMS
	}
	return GapStats(ComputeLatencyStats(durations))
}

// ComputeLatencyStats computes count, p50, p95, and max over millisecond samples.
func ComputeLatencyStats(samples []int64) LatencyStats {
	if len(samples) == 0 {
		return LatencyStats{}
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	return LatencyStats{
		Count: len(sorted),
		P50MS: percentileSorted(sorted, 50),
		P95MS: percentileSorted(sorted, 95),
		MaxMS: sorted[len(sorted)-1],
	}
}

// Percentile computes the p-th percentile (0..100) using linear interpolation.
// It does not mutate values.
func Percentile(values []int64, p float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	return percentileSorted(sorted, p)
}

func percentileSorted(sorted []int64, p float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n == 1 {
		return float64(sorted[0])
	}
	if p <= 0 {
		return float64(sorted[0])
	}
	if p >= 100 {
		return float64(sorted[n-1])
	}

	pos := (p / 100.0) * float64(n-1)
	lo := int(math.Floor(pos))
	hi := int(math.Ceil(pos))
	if lo == hi {
		return float64(sorted[lo])
	}
	frac := pos - float64(lo)
	return float64(sorted[lo])*(1-frac) + float64(sorted[hi])*frac
}
