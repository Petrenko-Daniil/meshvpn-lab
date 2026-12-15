package meter

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	defaultDuration       = 120 * time.Second
	defaultInterval       = 200 * time.Millisecond
	defaultTimeout        = 2 * time.Second
	defaultStallThreshold = 500 * time.Millisecond
	defaultClientHoldSec  = 30
	defaultClientHoldRate = 1024
)

// RunConfig configures an interruption measurement run.
type RunConfig struct {
	Target         string
	UDPTarget      string
	Proxy          string
	UDPDirect      bool
	Duration       time.Duration
	Interval       time.Duration
	Timeout        time.Duration
	StallThreshold time.Duration
	HoldSeconds    int
	HoldRate       int
	// ShortPath and ShortStatus define the short probe (default
	// /generate_204 expecting 204); the lab/e2e sink serves /ping with 200.
	ShortPath   string
	ShortStatus int
	Label       string
	Events      []json.RawMessage
	Clock       Clock
}

func (c *RunConfig) withDefaults() error {
	if c.Target == "" {
		return errors.New("run: target URL is required")
	}
	if c.Duration <= 0 {
		c.Duration = defaultDuration
	}
	if c.Interval <= 0 {
		c.Interval = defaultInterval
	}
	if c.Timeout <= 0 {
		c.Timeout = defaultTimeout
	}
	if c.StallThreshold <= 0 {
		c.StallThreshold = defaultStallThreshold
	}
	if c.HoldSeconds <= 0 {
		c.HoldSeconds = defaultClientHoldSec
	}
	if c.HoldRate <= 0 {
		c.HoldRate = defaultClientHoldRate
	}
	if c.ShortPath == "" {
		c.ShortPath = "/generate_204"
	}
	if !strings.HasPrefix(c.ShortPath, "/") || strings.Contains(c.ShortPath, "..") {
		return fmt.Errorf("run: short path %q must start with / and not contain a dot-dot segment", c.ShortPath)
	}
	if c.ShortStatus == 0 {
		c.ShortStatus = http.StatusNoContent
	}
	if c.Clock == nil {
		c.Clock = RealClock{}
	}
	return nil
}

// Run executes short, long, and optional UDP probes concurrently for cfg.Duration
// and returns the aggregated interruption report.
func Run(ctx context.Context, cfg RunConfig) (Report, error) {
	if err := cfg.withDefaults(); err != nil {
		return Report{}, err
	}

	targetURL, err := url.Parse(cfg.Target)
	if err != nil || (targetURL.Scheme != "http" && targetURL.Scheme != "https") || targetURL.Host == "" {
		return Report{}, fmt.Errorf("run: invalid target URL %q", cfg.Target)
	}

	var proxyFunc func(*http.Request) (*url.URL, error)
	if cfg.Proxy != "" {
		proxyURL, parseErr := url.Parse(cfg.Proxy)
		if parseErr != nil {
			return Report{}, fmt.Errorf("run: invalid proxy URL %q: %w", cfg.Proxy, parseErr)
		}
		switch proxyURL.Scheme {
		case "socks5", "http", "https":
		default:
			return Report{}, fmt.Errorf("run: unsupported proxy scheme %q (expected socks5, http, or https)", proxyURL.Scheme)
		}
		proxyFunc = http.ProxyURL(proxyURL)
	}

	shortTransport := &http.Transport{
		Proxy:             proxyFunc,
		DisableKeepAlives: true,
		DialContext: (&net.Dialer{
			Timeout: cfg.Timeout,
		}).DialContext,
		TLSHandshakeTimeout: cfg.Timeout,
	}
	defer shortTransport.CloseIdleConnections()

	shortClient := &http.Client{
		Transport: shortTransport,
		Timeout:   cfg.Timeout,
	}

	longTransport := &http.Transport{
		Proxy: proxyFunc,
		DialContext: (&net.Dialer{
			Timeout: cfg.Timeout,
		}).DialContext,
		TLSHandshakeTimeout:   cfg.Timeout,
		ResponseHeaderTimeout: cfg.Timeout,
	}
	defer longTransport.CloseIdleConnections()

	longClient := &http.Client{
		Transport: longTransport,
	}

	runStart := cfg.Clock.Now()
	runCtx, cancel := context.WithTimeout(ctx, cfg.Duration)
	defer cancel()

	report := Report{
		Label:      cfg.Label,
		Target:     cfg.Target,
		UDPTarget:  cfg.UDPTarget,
		Proxy:      cfg.Proxy,
		UDPDirect:  cfg.UDPDirect,
		StartedAt:  runStart.UTC(),
		DurationMS: cfg.Duration.Milliseconds(),
		IntervalMS: cfg.Interval.Milliseconds(),
		TimeoutMS:  cfg.Timeout.Milliseconds(),
		StallMS:    cfg.StallThreshold.Milliseconds(),
		Events:     cfg.Events,
	}

	var (
		wg       sync.WaitGroup
		shortRep StreamReport
		longRep  StreamReport
		udpRep   StreamReport
	)

	shortURL := targetURL.JoinPath(cfg.ShortPath).String() //nolint:gosec // operator-supplied probe path, validated in withDefaults
	wg.Add(1)
	go func() {
		defer wg.Done()
		shortRep = runShort(runCtx, shortClient, shortURL, cfg, runStart)
	}()

	holdURL := targetURL.JoinPath("/hold")
	q := holdURL.Query()
	q.Set("seconds", strconv.Itoa(cfg.HoldSeconds))
	q.Set("rate", strconv.Itoa(cfg.HoldRate))
	holdURL.RawQuery = q.Encode()

	wg.Add(1)
	go func() {
		defer wg.Done()
		longRep = runLong(runCtx, longClient, holdURL.String(), cfg, runStart)
	}()

	switch {
	case cfg.UDPTarget == "":
		udpRep = StreamReport{
			Enabled:    false,
			Skipped:    true,
			SkipReason: "no -udp target configured",
			Gaps:       []Gap{},
		}
	case cfg.Proxy != "" && !cfg.UDPDirect:
		reason := "UDP skipped because -proxy is set (use -udp-direct to probe UDP directly)"
		udpRep = StreamReport{
			Enabled:    false,
			Skipped:    true,
			SkipReason: reason,
			Gaps:       []Gap{},
		}
		report.Notes = append(report.Notes, reason)
	default:
		wg.Add(1)
		go func() {
			defer wg.Done()
			udpRep = runUDP(runCtx, cfg, runStart)
		}()
	}

	wg.Wait()

	report.Streams = StreamSetReport{
		Short: shortRep,
		Long:  longRep,
		UDP:   udpRep,
	}
	return report, nil
}

func runShort(ctx context.Context, client *http.Client, targetURL string, cfg RunConfig, runStart time.Time) StreamReport {
	maxInFlight := max(int(cfg.Timeout/cfg.Interval)+4, 16)
	sem := make(chan struct{}, maxInFlight)

	var (
		mu             sync.Mutex
		successes      int
		failures       FailureCounts
		successOffsets []time.Duration
		wg             sync.WaitGroup
	)

	launch := func() {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		wg.Add(1)
		go func() {
			defer func() {
				<-sem
				wg.Done()
			}()

			req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
			if err != nil {
				mu.Lock()
				failures.Add(FailureOther)
				mu.Unlock()
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				if ctx.Err() != nil && errors.Is(err, context.Canceled) {
					return
				}
				class := classifyError(err)
				mu.Lock()
				failures.Add(class)
				mu.Unlock()
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()

			if resp.StatusCode != cfg.ShortStatus {
				mu.Lock()
				failures.Add(FailureOther)
				mu.Unlock()
				return
			}

			offset := cfg.Clock.Now().Sub(runStart)
			mu.Lock()
			successes++
			successOffsets = append(successOffsets, offset)
			mu.Unlock()
		}()
	}

	launch()
	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			rep := buildAttemptStreamReport(successes, failures, successOffsets, DefaultShortGapThreshold(cfg.Interval))
			rep.OpenGapMS = openGap(successOffsets, cfg.Clock.Now().Sub(runStart)).Milliseconds()
			return rep
		case <-ticker.C:
			launch()
		}
	}
}

func runLong(ctx context.Context, client *http.Client, holdURL string, cfg RunConfig, runStart time.Time) StreamReport {
	idleReadTimeout := max(cfg.Timeout, 2*cfg.StallThreshold)
	retryDelay := min(cfg.Interval, 100*time.Millisecond)

	var (
		successes      int
		failures       FailureCounts
		successOffsets []time.Duration
		reconnects     []ReconnectEvent
		healthyDur     time.Duration
		lastByteTime   time.Time
		broken         bool
		breakTime      time.Time
	)

	buf := make([]byte, 16*1024)
	for ctx.Err() == nil {
		reqCtx, cancelReq := context.WithCancel(ctx)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, holdURL, nil)
		if err != nil {
			cancelReq()
			failures.Add(FailureOther)
			break
		}

		streamStart := cfg.Clock.Now()
		resp, err := client.Do(req)
		if err != nil {
			cancelReq()
			if ctx.Err() != nil && errors.Is(err, context.Canceled) {
				break
			}
			failures.Add(classifyError(err))
			if !broken {
				broken = true
				breakTime = cfg.Clock.Now()
			}
			sleepContext(ctx, retryDelay)
			continue
		}

		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			cancelReq()
			failures.Add(FailureOther)
			if !broken {
				broken = true
				breakTime = cfg.Clock.Now()
			}
			sleepContext(ctx, retryDelay)
			continue
		}

		idleTimer := time.AfterFunc(idleReadTimeout, cancelReq)
		cleanEOF := false
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				idleTimer.Reset(idleReadTimeout)
				now := cfg.Clock.Now()
				successes++
				successOffsets = append(successOffsets, now.Sub(runStart))

				if lastByteTime.IsZero() {
					if initial := now.Sub(runStart); initial <= cfg.StallThreshold && initial > 0 {
						healthyDur += initial
					}
				} else if delta := now.Sub(lastByteTime); delta <= cfg.StallThreshold && delta > 0 {
					healthyDur += delta
				}
				lastByteTime = now

				if broken {
					broken = false
					reconnects = append(reconnects, ReconnectEvent{
						OffsetMS:  now.Sub(runStart).Milliseconds(),
						LatencyMS: now.Sub(breakTime).Milliseconds(),
					})
				}
			}

			if rerr != nil {
				idleTimer.Stop()
				cancelReq()
				_ = resp.Body.Close()

				if ctx.Err() != nil {
					break
				}
				// Planned end of a /hold?seconds=S stream returns io.EOF near S.
				if errors.Is(rerr, io.EOF) && cfg.Clock.Now().Sub(streamStart) >= time.Duration(cfg.HoldSeconds)*time.Second-500*time.Millisecond {
					cleanEOF = true
					break
				}

				if reqCtx.Err() != nil && ctx.Err() == nil {
					failures.Add(FailureTimeout)
				} else {
					failures.Add(classifyError(rerr))
				}
				if !broken {
					broken = true
					breakTime = cfg.Clock.Now()
				}
				break
			}
		}
		idleTimer.Stop()
		cancelReq()
		_ = resp.Body.Close()

		if ctx.Err() != nil {
			break
		}
		if !cleanEOF {
			sleepContext(ctx, retryDelay)
		}
	}

	runEnd := runStart.Add(cfg.Duration)
	if !lastByteTime.IsZero() && !broken {
		if tail := runEnd.Sub(lastByteTime); tail > 0 && tail <= cfg.StallThreshold {
			healthyDur += tail
		}
	}

	gaps := ComputeGaps(successOffsets, cfg.StallThreshold)
	gaps = AttachReconnectLatencies(gaps, reconnects)
	gapStats := ComputeGapStats(gaps)

	availPct := 0.0
	if successes > 0 && cfg.Duration > 0 {
		availPct = clampPercent(float64(healthyDur) / float64(cfg.Duration) * 100.0)
	}

	var recStats *LatencyStats
	if len(reconnects) > 0 {
		latencies := make([]int64, len(reconnects))
		for i, rec := range reconnects {
			latencies[i] = rec.LatencyMS
		}
		s := ComputeLatencyStats(latencies)
		recStats = &s
	}

	return StreamReport{
		Enabled:         true,
		TotalAttempts:   successes + failures.Total(),
		Successes:       successes,
		Failures:        failures,
		Gaps:            gaps,
		GapCount:        gapStats.Count,
		P50GapMS:        gapStats.P50MS,
		P95GapMS:        gapStats.P95MS,
		MaxGapMS:        gapStats.MaxMS,
		AvailabilityPct: round2(availPct),
		Reconnects:      recStats,
	}
}

func runUDP(ctx context.Context, cfg RunConfig, runStart time.Time) StreamReport {
	raddr, err := net.ResolveUDPAddr("udp", cfg.UDPTarget)
	if err != nil {
		var f FailureCounts
		f.Add(FailureOther)
		return buildAttemptStreamReport(0, f, nil, DefaultShortGapThreshold(cfg.Interval))
	}

	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		var f FailureCounts
		f.Add(classifyError(err))
		return buildAttemptStreamReport(0, f, nil, DefaultShortGapThreshold(cfg.Interval))
	}
	defer func() { _ = conn.Close() }()

	var (
		mu             sync.Mutex
		pending        = make(map[uint64]chan error)
		successes      int
		failures       FailureCounts
		successOffsets []time.Duration
		nextSeq        uint64
		wg             sync.WaitGroup
	)

	// Close socket on run cancel so the reader goroutine unblocks immediately.
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		rbuf := make([]byte, 2048)
		for {
			n, rerr := conn.Read(rbuf)
			if rerr != nil {
				if ctx.Err() != nil || errors.Is(rerr, net.ErrClosed) {
					return
				}
				mu.Lock()
				var oldestSeq uint64
				var found bool
				for seq := range pending {
					if !found || seq < oldestSeq {
						oldestSeq = seq
						found = true
					}
				}
				if found {
					ch := pending[oldestSeq]
					delete(pending, oldestSeq)
					ch <- rerr
				}
				mu.Unlock()
				continue
			}
			if n < 8 {
				continue
			}
			seq := binary.BigEndian.Uint64(rbuf[:8])
			mu.Lock()
			if ch, ok := pending[seq]; ok {
				delete(pending, seq)
				ch <- nil
			}
			mu.Unlock()
		}
	}()

	maxInFlight := max(int(cfg.Timeout/cfg.Interval)+4, 16)
	sem := make(chan struct{}, maxInFlight)

	launch := func() {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return
		}

		wg.Add(1)
		go func() {
			defer func() {
				<-sem
				wg.Done()
			}()

			mu.Lock()
			nextSeq++
			seq := nextSeq
			ch := make(chan error, 1)
			pending[seq] = ch
			mu.Unlock()

			var pkt [16]byte
			binary.BigEndian.PutUint64(pkt[:8], seq)
			binary.BigEndian.PutUint64(pkt[8:], uint64(cfg.Clock.Now().UnixNano()))

			if _, werr := conn.Write(pkt[:]); werr != nil {
				mu.Lock()
				delete(pending, seq)
				mu.Unlock()
				if ctx.Err() != nil {
					return
				}
				class := classifyError(werr)
				mu.Lock()
				failures.Add(class)
				mu.Unlock()
				return
			}

			timer := time.NewTimer(cfg.Timeout)
			defer timer.Stop()

			select {
			case rerr := <-ch:
				if rerr != nil {
					class := classifyError(rerr)
					mu.Lock()
					failures.Add(class)
					mu.Unlock()
					return
				}
				offset := cfg.Clock.Now().Sub(runStart)
				mu.Lock()
				successes++
				successOffsets = append(successOffsets, offset)
				mu.Unlock()
			case <-timer.C:
				mu.Lock()
				_, stillPending := pending[seq]
				delete(pending, seq)
				if stillPending {
					failures.Add(FailureTimeout)
				}
				mu.Unlock()
			case <-ctx.Done():
				mu.Lock()
				delete(pending, seq)
				mu.Unlock()
			}
		}()
	}

	launch()
	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			rep := buildAttemptStreamReport(successes, failures, successOffsets, DefaultShortGapThreshold(cfg.Interval))
			rep.OpenGapMS = openGap(successOffsets, cfg.Clock.Now().Sub(runStart)).Milliseconds()
			return rep
		case <-ticker.C:
			launch()
		}
	}
}

func buildAttemptStreamReport(successes int, failures FailureCounts, successOffsets []time.Duration, threshold time.Duration) StreamReport {
	gaps := ComputeGaps(successOffsets, threshold)
	gapStats := ComputeGapStats(gaps)
	total := successes + failures.Total()
	avail := 0.0
	if total > 0 {
		avail = clampPercent(float64(successes) / float64(total) * 100.0)
	}
	return StreamReport{
		Enabled:         true,
		TotalAttempts:   total,
		Successes:       successes,
		Failures:        failures,
		Gaps:            gaps,
		GapCount:        gapStats.Count,
		P50GapMS:        gapStats.P50MS,
		P95GapMS:        gapStats.P95MS,
		MaxGapMS:        gapStats.MaxMS,
		AvailabilityPct: round2(avail),
	}
}

func classifyError(err error) FailureClass {
	if err == nil {
		return FailureOther
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return FailureTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return FailureTimeout
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return FailureConnRefused
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return FailureReset
	}

	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded"):
		return FailureTimeout
	case strings.Contains(msg, "connection refused"):
		return FailureConnRefused
	case strings.Contains(msg, "connection reset") || strings.Contains(msg, "broken pipe") || strings.Contains(msg, "unexpected eof"):
		return FailureReset
	default:
		return FailureOther
	}
}

func sleepContext(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func clampPercent(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

// openGap returns the time from the last success (or the run start when there
// was none) to runEnd: an outage still open at the end of the run.
func openGap(successOffsets []time.Duration, runEnd time.Duration) time.Duration {
	last := time.Duration(0)
	for _, o := range successOffsets {
		last = max(last, o)
	}
	return max(runEnd-last, 0)
}
