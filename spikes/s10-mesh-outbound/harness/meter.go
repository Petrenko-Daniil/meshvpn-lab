package harness

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// socksDial opens a TCP connection to target through a SOCKS5 proxy (no auth).
func socksDial(ctx context.Context, proxy, target string) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", proxy)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	fail := func(err error) (net.Conn, error) { c.Close(); return nil, err }
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return fail(err)
	}
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[1] != 0 {
		return fail(fmt.Errorf("socks greeting: %v %v", hdr, err))
	}
	host, portS, _ := net.SplitHostPort(target)
	port, _ := strconv.Atoi(portS)
	ip := net.ParseIP(host).To4()
	if ip == nil {
		return fail(errors.New("ipv4 target only"))
	}
	req := append([]byte{5, 1, 0, 1}, ip...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return fail(fmt.Errorf("socks reply: %w", err))
	}
	if rep[1] != 0 {
		return fail(fmt.Errorf("socks reply code %d", rep[1]))
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// ShortResult is one short request.
type ShortResult struct {
	Start, End time.Time
	OK         bool
	Src        string // source address seen by the target (= path egress)
	Err        string
}

// ChunkMark is a receive event of the long download.
type ChunkMark struct {
	At    time.Time
	Bytes int
	Src   string
	Conn  int // reconnect counter
}

// Meter runs the interruption measurement through a SOCKS5 proxy.
type Meter struct {
	Proxy, Target string
	Every         time.Duration // short request period (200 ms)
	Timeout       time.Duration // short request timeout
	NoShort       bool          // only the long and interactive flows

	mu     sync.Mutex
	shorts []ShortResult
	chunks []ChunkMark
	inter  []time.Time // successes of the interactive (keep-alive) flow
	errs   []string
}

// Run measures until ctx is done.
func (m *Meter) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); m.long(ctx) }()
	go func() { defer wg.Done(); m.interactive(ctx) }()
	t := time.NewTicker(m.Every)
	defer t.Stop()
loop:
	for !m.NoShort {
		wg.Add(1)
		go func() { defer wg.Done(); m.short(ctx) }()
		select {
		case <-ctx.Done():
			break loop
		case <-t.C:
		}
	}
	if m.NoShort {
		<-ctx.Done()
	}
	wg.Wait()
}

func (m *Meter) short(parent context.Context) {
	r := ShortResult{Start: time.Now()}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), m.Timeout)
	defer cancel()
	src, err := func() (string, error) {
		c, err := socksDial(ctx, m.Proxy, m.Target)
		if err != nil {
			return "", err
		}
		defer c.Close()
		dl, _ := ctx.Deadline()
		_ = c.SetDeadline(dl)
		fmt.Fprintf(c, "GET /small HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", m.Target)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return "", err
		}
		line, _, _ := strings.Cut(string(body), "\n")
		return strings.TrimPrefix(line, "src="), nil
	}()
	r.End = time.Now()
	r.OK, r.Src = err == nil, src
	if err != nil {
		r.Err = err.Error()
	}
	m.mu.Lock()
	m.shorts = append(m.shorts, r)
	m.mu.Unlock()
}

func (m *Meter) long(ctx context.Context) {
	for n := 1; ctx.Err() == nil; n++ {
		err := m.download(ctx, n)
		if ctx.Err() != nil {
			return
		}
		m.mu.Lock()
		m.errs = append(m.errs, fmt.Sprintf("%s download #%d ended: %v", time.Now().Format("15:04:05.000"), n, err))
		m.mu.Unlock()
		time.Sleep(50 * time.Millisecond)
	}
}

func (m *Meter) download(ctx context.Context, n int) error {
	dctx, cancel := context.WithTimeout(ctx, m.Timeout)
	c, err := socksDial(dctx, m.Proxy, m.Target)
	cancel()
	if err != nil {
		return err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	fmt.Fprintf(c, "GET /stream HTTP/1.1\r\nHost: %s\r\n\r\n", m.Target)
	br := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(m.Timeout))
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	src := resp.Header.Get("X-Src")
	buf := make([]byte, 32<<10)
	for {
		// A read deadline is the application's own stall timeout; mesh
		// should close a dead path well before it.
		_ = c.SetReadDeadline(time.Now().Add(m.Timeout))
		k, err := resp.Body.Read(buf)
		if k > 0 {
			m.mu.Lock()
			m.chunks = append(m.chunks, ChunkMark{At: time.Now(), Bytes: k, Src: src, Conn: n})
			m.mu.Unlock()
		}
		if err != nil {
			return err
		}
	}
}

// interactive keeps one connection and sends a request on it every Every
// without waiting for the previous reply (pipelined, like chat heartbeats
// or a WebSocket ping). The client therefore has data in flight on the outer
// socket, and a silent drop is visible in its TCP_INFO.
func (m *Meter) interactive(ctx context.Context) {
	for n := 1; ctx.Err() == nil; n++ {
		err := m.keepalive(ctx)
		if ctx.Err() != nil {
			return
		}
		m.mu.Lock()
		m.errs = append(m.errs, fmt.Sprintf("%s interactive #%d ended: %v", time.Now().Format("15:04:05.000"), n, err))
		m.mu.Unlock()
		time.Sleep(50 * time.Millisecond)
	}
}

func (m *Meter) keepalive(ctx context.Context) error {
	dctx, cancel := context.WithTimeout(ctx, m.Timeout)
	c, err := socksDial(dctx, m.Proxy, m.Target)
	cancel()
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel = context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	go func() {
		t := time.NewTicker(m.Every)
		defer t.Stop()
		for {
			_ = c.SetWriteDeadline(time.Now().Add(m.Timeout))
			if _, err := fmt.Fprintf(c, "GET /small HTTP/1.1\r\nHost: %s\r\n\r\n", m.Target); err != nil {
				cancel()
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	br := bufio.NewReader(c)
	for {
		_ = c.SetReadDeadline(time.Now().Add(m.Timeout))
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			return err
		}
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err != nil {
			return err
		}
		m.mu.Lock()
		m.inter = append(m.inter, time.Now())
		m.mu.Unlock()
	}
}

// Results returns copies of the raw records.
func (m *Meter) Results() ([]ShortResult, []ChunkMark, []time.Time, []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]ShortResult(nil), m.shorts...), append([]ChunkMark(nil), m.chunks...),
		append([]time.Time(nil), m.inter...), append([]string(nil), m.errs...)
}

// Gap is one interruption: the interval between a success and the next one.
type Gap struct {
	From, To time.Time
}

// Dur is the gap length.
func (g Gap) Dur() time.Duration { return g.To.Sub(g.From) }

// GapAround returns the longest interval between consecutive success times
// that contains t (success times must be sorted). ok is false if no success
// follows t.
func GapAround(times []time.Time, t time.Time) (Gap, bool) {
	sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
	for i := 1; i < len(times); i++ {
		if !times[i].Before(t) {
			return Gap{From: times[i-1], To: times[i]}, true
		}
	}
	return Gap{}, false
}

// Gaps returns every interval between consecutive success times longer than min.
func Gaps(times []time.Time, minGap time.Duration) []Gap {
	sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
	var out []Gap
	for i := 1; i < len(times); i++ {
		if g := (Gap{From: times[i-1], To: times[i]}); g.Dur() > minGap {
			out = append(out, g)
		}
	}
	return out
}

// Quantile returns the q-quantile (nearest rank) of ds.
func Quantile(ds []time.Duration, q float64) time.Duration {
	if len(ds) == 0 {
		return 0
	}
	s := append([]time.Duration(nil), ds...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	idx := int(q*float64(len(s))+0.999999) - 1
	idx = max(0, min(idx, len(s)-1))
	return s[idx]
}

// Stream is a single long download through SOCKS, for close tests.
type Stream struct {
	done chan error
}

// SOCKSStream starts GET /stream through the proxy and reads it in the background.
func SOCKSStream(ctx context.Context, proxy, target string) (*Stream, error) {
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	c, err := socksDial(dctx, proxy, target)
	cancel()
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(c, "GET /stream HTTP/1.1\r\nHost: %s\r\n\r\n", target)
	s := &Stream{done: make(chan error, 1)}
	go func() {
		defer c.Close()
		buf := make([]byte, 32<<10)
		for {
			if _, err := c.Read(buf); err != nil {
				s.done <- err
				return
			}
		}
	}()
	return s, nil
}

// WaitEnd waits until the download ends and returns the read error.
func (s *Stream) WaitEnd(timeout time.Duration) error {
	select {
	case err := <-s.done:
		return err
	case <-time.After(timeout):
		return fmt.Errorf("still running after %v", timeout)
	}
}
