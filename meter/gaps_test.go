// Unit tests for deterministic clock usage, gap computation, and percentiles.
package meter

import (
	"math"
	"slices"
	"testing"
	"time"
)

type fakeClock struct {
	now time.Time
}

func (f *fakeClock) Now() time.Time {
	return f.now
}

func (f *fakeClock) Advance(d time.Duration) {
	f.now = f.now.Add(d)
}

func TestDefaultShortGapThreshold(t *testing.T) {
	tests := []struct {
		name     string
		interval time.Duration
		want     time.Duration
	}{
		{name: "zero interval uses floor", interval: 0, want: 600 * time.Millisecond},
		{name: "negative interval uses floor", interval: -100 * time.Millisecond, want: 600 * time.Millisecond},
		{name: "50ms uses 600ms floor", interval: 50 * time.Millisecond, want: 600 * time.Millisecond},
		{name: "200ms equals floor", interval: 200 * time.Millisecond, want: 600 * time.Millisecond},
		{name: "250ms scales to 750ms", interval: 250 * time.Millisecond, want: 750 * time.Millisecond},
		{name: "1s scales to 3s", interval: time.Second, want: 3 * time.Second},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := DefaultShortGapThreshold(tc.interval); got != tc.want {
				t.Fatalf("DefaultShortGapThreshold(%v) = %v, want %v", tc.interval, got, tc.want)
			}
		})
	}
}

func TestComputeGaps(t *testing.T) {
	ms := func(v int64) time.Duration { return time.Duration(v) * time.Millisecond }

	tests := []struct {
		name      string
		offsets   []time.Duration
		threshold time.Duration
		want      []Gap
	}{
		{
			name:      "empty offsets",
			offsets:   nil,
			threshold: ms(600),
			want:      []Gap{},
		},
		{
			name:      "single success",
			offsets:   []time.Duration{ms(100)},
			threshold: ms(600),
			want:      []Gap{},
		},
		{
			name:      "all within or equal to threshold",
			offsets:   []time.Duration{ms(0), ms(200), ms(800), ms(1000)},
			threshold: ms(600),
			want:      []Gap{},
		},
		{
			name:      "single interruption strictly exceeding threshold",
			offsets:   []time.Duration{ms(0), ms(200), ms(801), ms(1000)},
			threshold: ms(600),
			want: []Gap{
				{StartMS: 200, EndMS: 801, DurMS: 601},
			},
		},
		{
			name:      "multiple interruptions from unsorted offsets",
			offsets:   []time.Duration{ms(3500), ms(200), ms(1800), ms(0), ms(2000), ms(400)},
			threshold: ms(600),
			want: []Gap{
				{StartMS: 400, EndMS: 1800, DurMS: 1400},
				{StartMS: 2000, EndMS: 3500, DurMS: 1500},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			orig := slices.Clone(tc.offsets)
			got := ComputeGaps(tc.offsets, tc.threshold)
			if !slices.Equal(tc.offsets, orig) {
				t.Fatalf("ComputeGaps mutated input slice: got %v, want %v", tc.offsets, orig)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("ComputeGaps(...) = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestComputeGapsWithFakeClock(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1700000000, 0)}
	start := clk.Now()

	var offsets []time.Duration
	offsets = append(offsets, clk.Now().Sub(start))
	clk.Advance(200 * time.Millisecond)
	offsets = append(offsets, clk.Now().Sub(start))
	clk.Advance(1200 * time.Millisecond)
	offsets = append(offsets, clk.Now().Sub(start))
	clk.Advance(200 * time.Millisecond)
	offsets = append(offsets, clk.Now().Sub(start))

	gaps := ComputeGaps(offsets, DefaultShortGapThreshold(200*time.Millisecond))
	want := []Gap{{StartMS: 200, EndMS: 1400, DurMS: 1200}}
	if !slices.Equal(gaps, want) {
		t.Fatalf("got %+v, want %+v", gaps, want)
	}
}

func TestAttachReconnectLatencies(t *testing.T) {
	gaps := []Gap{
		{StartMS: 200, EndMS: 700, DurMS: 500},
		{StartMS: 1200, EndMS: 2400, DurMS: 1200},
	}
	recs := []ReconnectEvent{
		{OffsetMS: 2400, LatencyMS: 950},
	}
	got := AttachReconnectLatencies(gaps, recs)
	if gaps[1].ReconnectMS != nil {
		t.Fatalf("input gaps slice was mutated")
	}
	if got[0].ReconnectMS != nil {
		t.Fatalf("expected no reconnect latency on pure stall gap, got %d", *got[0].ReconnectMS)
	}
	if got[1].ReconnectMS == nil || *got[1].ReconnectMS != 950 {
		t.Fatalf("expected reconnect latency 950ms on second gap, got %v", got[1].ReconnectMS)
	}
}

func TestPercentileAndStats(t *testing.T) {
	tests := []struct {
		name    string
		samples []int64
		want    GapStats
	}{
		{
			name:    "empty",
			samples: nil,
			want:    GapStats{},
		},
		{
			name:    "single value",
			samples: []int64{850},
			want:    GapStats{Count: 1, P50MS: 850, P95MS: 850, MaxMS: 850},
		},
		{
			name:    "even count unsorted",
			samples: []int64{400, 100, 300, 200},
			want:    GapStats{Count: 4, P50MS: 250, P95MS: 385, MaxMS: 400},
		},
		{
			name:    "odd count",
			samples: []int64{100, 200, 300},
			want:    GapStats{Count: 3, P50MS: 200, P95MS: 290, MaxMS: 300},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gaps := make([]Gap, len(tc.samples))
			for i, d := range tc.samples {
				gaps[i] = Gap{DurMS: d}
			}
			got := ComputeGapStats(gaps)
			if got.Count != tc.want.Count || got.MaxMS != tc.want.MaxMS {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
			if math.Abs(got.P50MS-tc.want.P50MS) > 1e-9 {
				t.Fatalf("P50MS = %v, want %v", got.P50MS, tc.want.P50MS)
			}
			if math.Abs(got.P95MS-tc.want.P95MS) > 1e-9 {
				t.Fatalf("P95MS = %v, want %v", got.P95MS, tc.want.P95MS)
			}
		})
	}

	if got := Percentile([]int64{10, 20}, -5); got != 10 {
		t.Fatalf("Percentile p<0 = %v, want 10", got)
	}
	if got := Percentile([]int64{10, 20}, 120); got != 20 {
		t.Fatalf("Percentile p>100 = %v, want 20", got)
	}
}

func TestOpenGap(t *testing.T) {
	ms := time.Millisecond
	if got := openGap(nil, 5000*ms); got != 5000*ms {
		t.Fatalf("no successes: got %v", got)
	}
	if got := openGap([]time.Duration{100 * ms, 900 * ms, 400 * ms}, 5000*ms); got != 4100*ms {
		t.Fatalf("got %v, want 4.1s", got)
	}
}
