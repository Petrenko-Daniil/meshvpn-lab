package mesh

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"meshvpn.local/lab/spikes/s10meshoutbound/pathsel"
)

// trackedConn wraps the connection returned by the last hop. Counters are
// atomics so the data path takes no lock; the monitor loop samples them.
//
// It deliberately does not expose Upstream(): sing's copy loop would unwrap
// it and the counters would stop. The price is that splice/sendfile
// shortcuts are off for mesh connections (to be measured on the router).
type trackedConn struct {
	net.Conn
	id    pathsel.ConnID
	path  *meshPath
	clock Clock
	rec   *dialRecord
	owner *Outbound

	tx, rx       atomic.Uint64
	lastRx       atomic.Int64 // unix nanos
	pendingSince atomic.Int64 // unix nanos of first write not followed by a read
	closeReason  atomic.Pointer[string]
	closeOnce    sync.Once
}

func newTrackedConn(c net.Conn, id pathsel.ConnID, p *meshPath, clock Clock, rec *dialRecord, owner *Outbound) *trackedConn {
	return &trackedConn{Conn: c, id: id, path: p, clock: clock, rec: rec, owner: owner}
}

func (c *trackedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.rx.Add(uint64(n))
		c.lastRx.Store(c.clock.Now().UnixNano())
		c.pendingSince.Store(0)
	}
	return n, err
}

func (c *trackedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.tx.Add(uint64(n))
		c.pendingSince.CompareAndSwap(0, c.clock.Now().UnixNano())
	}
	return n, err
}

func (c *trackedConn) Close() error {
	c.closeOnce.Do(func() { c.owner.connClosed(c) })
	err := c.Conn.Close()
	// Also close the outer sockets opened for this connection: a frozen
	// TLS/Reality close_notify write must not keep the socket alive.
	if c.rec != nil {
		c.rec.mu.Lock()
		socks := append([]*socketConn(nil), c.rec.sockets...)
		c.rec.mu.Unlock()
		for _, s := range socks {
			s.Close()
		}
	}
	return err
}

func (c *trackedConn) sample() pathsel.ConnSample {
	s := pathsel.ConnSample{Conn: c.id, Path: c.path.id, TxBytes: c.tx.Load(), RxBytes: c.rx.Load()}
	if v := c.lastRx.Load(); v != 0 {
		s.LastRx = time.Unix(0, v)
	}
	if v := c.pendingSince.Load(); v != 0 {
		s.PendingSince = time.Unix(0, v)
	}
	return s
}

// httpProbe fetches the probe URL through the dialer and returns the body size.
// The connect phase has its own, shorter limit (the path's hedge delay): a
// probe that cannot even connect within the time a normal dial takes fails
// early.
func httpProbe(ctx context.Context, d N.Dialer, p ProbeOptions, dialTimeout, timeout time.Duration) (int, error) {
	if p.Server == "" {
		return 0, fmt.Errorf("no probe server configured")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dctx, dcancel := context.WithTimeout(ctx, dialTimeout)
	conn, err := dialWithDeadline(dctx, d, N.NetworkTCP, M.ParseSocksaddr(p.Server))
	dcancel()
	if err != nil {
		return 0, fmt.Errorf("probe connect (limit %v): %w", dialTimeout, err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	path := p.Path
	if path == "" {
		path = "/generate_204"
	}
	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, p.Server); err != nil {
		return 0, err
	}
	// No progress for idle fails the probe before the total timeout: a deep
	// probe frozen after N bytes is the freeze signature itself.
	idle := max(dialTimeout/2, 500*time.Millisecond)
	total, _ := ctx.Deadline()
	resp, err := http.ReadResponse(bufio.NewReader(&idleReader{conn: conn, idle: idle, total: total}), nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, resp.Body)
	if err != nil {
		return int(n), err
	}
	if resp.StatusCode/100 != 2 {
		return int(n), fmt.Errorf("status %d", resp.StatusCode)
	}
	return int(n), nil
}

// idleReader extends the read deadline before every read, up to total.
type idleReader struct {
	conn  net.Conn
	idle  time.Duration
	total time.Time
}

func (r *idleReader) Read(b []byte) (int, error) {
	dl := time.Now().Add(r.idle)
	if !r.total.IsZero() && dl.After(r.total) {
		dl = r.total
	}
	_ = r.conn.SetReadDeadline(dl)
	return r.conn.Read(b)
}
