// Loopback integration tests using httptest and a controllable flaky TCP proxy.
package meter_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/lab/meter"
)

type flakyProxy struct {
	target    string
	listener  net.Listener
	doneCh    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup

	blackhole atomic.Bool

	mu          sync.Mutex
	unblockedCh chan struct{}
	conns       map[net.Conn]struct{}
}

func newFlakyProxy(t *testing.T, target string) *flakyProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen flaky proxy: %v", err)
	}
	ch := make(chan struct{})
	close(ch)

	p := &flakyProxy{
		target:      target,
		listener:    ln,
		doneCh:      make(chan struct{}),
		unblockedCh: ch,
		conns:       make(map[net.Conn]struct{}),
	}
	p.wg.Add(1)
	go p.acceptLoop()
	t.Cleanup(p.Close)
	return p
}

func (p *flakyProxy) Addr() string {
	return p.listener.Addr().String()
}

func (p *flakyProxy) SetBlackhole(on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	was := p.blackhole.Swap(on)
	if on && !was {
		p.unblockedCh = make(chan struct{})
	} else if !on && was {
		close(p.unblockedCh)
	}
}

func (p *flakyProxy) Close() {
	p.closeOnce.Do(func() {
		close(p.doneCh)
		_ = p.listener.Close()
		p.mu.Lock()
		for c := range p.conns {
			_ = c.Close()
		}
		p.mu.Unlock()
		p.wg.Wait()
	})
}

func (p *flakyProxy) waitIfBlackhole() error {
	for {
		if !p.blackhole.Load() {
			return nil
		}
		p.mu.Lock()
		ch := p.unblockedCh
		stillOn := p.blackhole.Load()
		p.mu.Unlock()
		if !stillOn {
			return nil
		}
		select {
		case <-p.doneCh:
			return net.ErrClosed
		case <-ch:
		}
	}
}

func (p *flakyProxy) trackConn(c net.Conn) {
	p.mu.Lock()
	p.conns[c] = struct{}{}
	p.mu.Unlock()
}

func (p *flakyProxy) untrackConn(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
	_ = c.Close()
}

func (p *flakyProxy) acceptLoop() {
	defer p.wg.Done()
	for {
		clientConn, err := p.listener.Accept()
		if err != nil {
			return
		}
		p.wg.Add(1)
		go p.handleConn(clientConn)
	}
}

func (p *flakyProxy) handleConn(clientConn net.Conn) {
	defer p.wg.Done()
	p.trackConn(clientConn)
	defer p.untrackConn(clientConn)

	if err := p.waitIfBlackhole(); err != nil {
		return
	}

	upstreamConn, err := (&net.Dialer{Timeout: time.Second}).Dial("tcp", p.target)
	if err != nil {
		return
	}
	p.trackConn(upstreamConn)
	defer p.untrackConn(upstreamConn)

	var copyWG sync.WaitGroup
	copyWG.Add(2)
	go func() {
		defer copyWG.Done()
		p.pump(upstreamConn, clientConn)
	}()
	go func() {
		defer copyWG.Done()
		p.pump(clientConn, upstreamConn)
	}()
	copyWG.Wait()
}

func (p *flakyProxy) pump(dst, src net.Conn) {
	buf := make([]byte, 32*1024)
	for {
		select {
		case <-p.doneCh:
			return
		default:
		}
		if err := p.waitIfBlackhole(); err != nil {
			return
		}
		_ = src.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
		n, err := src.Read(buf)
		if n > 0 {
			if werr := p.waitIfBlackhole(); werr != nil {
				return
			}
			_ = dst.SetWriteDeadline(time.Now().Add(time.Second))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
	}
}

func TestIntegrationBlackholeOneSecond(t *testing.T) {
	srv := httptest.NewServer(meter.NewHandler())
	t.Cleanup(srv.Close)

	proxy := newFlakyProxy(t, srv.Listener.Addr().String())

	go func() {
		t1 := time.NewTimer(600 * time.Millisecond)
		defer t1.Stop()
		<-t1.C
		proxy.SetBlackhole(true)

		t2 := time.NewTimer(time.Second)
		defer t2.Stop()
		<-t2.C
		proxy.SetBlackhole(false)
	}()

	cfg := meter.RunConfig{
		Target:         "http://" + proxy.Addr(),
		Duration:       2500 * time.Millisecond,
		Interval:       50 * time.Millisecond,
		Timeout:        400 * time.Millisecond,
		StallThreshold: 300 * time.Millisecond,
		HoldSeconds:    5,
		HoldRate:       2048,
		Label:          "blackhole-1s",
		Clock:          meter.RealClock{},
	}

	rep, err := meter.Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("meter.Run failed: %v", err)
	}

	if rep.Streams.Short.Successes == 0 {
		t.Fatalf("expected short successes > 0, got %+v", rep.Streams.Short)
	}
	if rep.Streams.Short.Failures.Timeout == 0 {
		t.Fatalf("expected short timeouts > 0 during blackhole, got %+v", rep.Streams.Short.Failures)
	}
	if rep.Streams.Short.GapCount != 1 {
		t.Fatalf("expected 1 short gap, got %d (%+v)", rep.Streams.Short.GapCount, rep.Streams.Short.Gaps)
	}
	shortGap := rep.Streams.Short.Gaps[0]
	if shortGap.DurMS < 650 || shortGap.DurMS > 1800 {
		t.Fatalf("short gap duration = %dms, want roughly 1000ms [650, 1800]", shortGap.DurMS)
	}

	if rep.Streams.Long.Successes == 0 {
		t.Fatalf("expected long successes > 0, got %+v", rep.Streams.Long)
	}
	if rep.Streams.Long.GapCount != 1 {
		t.Fatalf("expected 1 long gap, got %d (%+v)", rep.Streams.Long.GapCount, rep.Streams.Long.Gaps)
	}
	longGap := rep.Streams.Long.Gaps[0]
	if longGap.DurMS < 650 || longGap.DurMS > 1800 {
		t.Fatalf("long gap duration = %dms, want roughly 1000ms [650, 1800]", longGap.DurMS)
	}

	if !rep.Streams.UDP.Skipped {
		t.Fatalf("expected UDP to be skipped when UDPTarget is empty")
	}
}

func TestIntegrationUDPAndProxySkipNote(t *testing.T) {
	srv := httptest.NewServer(meter.NewHandler())
	t.Cleanup(srv.Close)

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()

	rep, err := meter.Run(context.Background(), meter.RunConfig{
		Target:         srv.URL,
		UDPTarget:      pc.LocalAddr().String(),
		Duration:       300 * time.Millisecond,
		Interval:       50 * time.Millisecond,
		Timeout:        250 * time.Millisecond,
		StallThreshold: 200 * time.Millisecond,
		HoldSeconds:    2,
		HoldRate:       1024,
	})
	if err != nil {
		t.Fatalf("meter.Run UDP failed: %v", err)
	}
	if !rep.Streams.UDP.Enabled || rep.Streams.UDP.Successes == 0 {
		t.Fatalf("expected UDP probes to succeed, got %+v", rep.Streams.UDP)
	}
	if rep.Streams.UDP.GapCount != 0 {
		t.Fatalf("expected 0 UDP gaps on loopback, got %+v", rep.Streams.UDP.Gaps)
	}

	skippedRep, err := meter.Run(context.Background(), meter.RunConfig{
		Target:    srv.URL,
		UDPTarget: pc.LocalAddr().String(),
		Proxy:     "socks5://127.0.0.1:1",
		Duration:  80 * time.Millisecond,
		Interval:  40 * time.Millisecond,
		Timeout:   30 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("meter.Run proxy-skip failed: %v", err)
	}
	if !skippedRep.Streams.UDP.Skipped || len(skippedRep.Notes) == 0 {
		t.Fatalf("expected UDP skipped note when proxy is set, got %+v notes=%v", skippedRep.Streams.UDP, skippedRep.Notes)
	}
}
