//go:build with_utls && with_quic

package e2e_test

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// chaosPolicy describes the fault injection applied by a local loopback proxy.
type chaosPolicy struct {
	down    bool          // reject new connections / drop all packets immediately
	stall   bool          // keep sockets open but stop forwarding bytes/packets
	latency time.Duration // one-way delay added per dial/chunk (TCP) or packet (UDP)
	dropPct int           // 0..100 probability of dropping a new TCP conn or UDP packet
}

// chaosTCPProxy is a loopback-only TCP proxy that injects latency, connection
// drops, mid-stream stalls, and hard disconnects without netem or iptables.
type chaosTCPProxy struct {
	ln       net.Listener
	upstream string

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu       sync.Mutex
	policy   chaosPolicy
	stallCh  chan struct{} // closed whenever stall is cleared or proxy closes
	conns    map[*chaosTCPConn]struct{}
	rng      *rand.Rand
	closed   bool
	accepted atomic.Int64
	dropped  atomic.Int64
	active   atomic.Int64
	bytesFwd atomic.Int64
}

type chaosTCPConn struct {
	cli net.Conn
	srv net.Conn
}

func (c *chaosTCPConn) close() {
	if c.cli != nil {
		_ = c.cli.Close()
	}
	if c.srv != nil {
		_ = c.srv.Close()
	}
}

func newChaosTCPProxy(t *testing.T, upstream string, seed uint64) *chaosTCPProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("chaos tcp listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &chaosTCPProxy{
		ln:       ln,
		upstream: upstream,
		ctx:      ctx,
		cancel:   cancel,
		stallCh:  make(chan struct{}),
		conns:    make(map[*chaosTCPConn]struct{}),
		rng:      rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)), //nolint:gosec // deterministic chaos injection
	}
	close(p.stallCh) // starts unstalled
	p.wg.Add(1)
	go p.acceptLoop()
	t.Cleanup(p.Close)
	return p
}

func (p *chaosTCPProxy) addr() string { return p.ln.Addr().String() }
func (p *chaosTCPProxy) port() uint16 {
	return uint16(p.ln.Addr().(*net.TCPAddr).Port) //nolint:gosec // OS ephemeral TCP port
}

func (p *chaosTCPProxy) setPolicy(next chaosPolicy, dropExisting bool) {
	p.mu.Lock()
	wasStall := p.policy.stall
	p.policy = next
	if !wasStall && next.stall {
		p.stallCh = make(chan struct{})
	} else if wasStall && !next.stall && !p.closed {
		close(p.stallCh)
	}
	var toClose []*chaosTCPConn
	if dropExisting {
		toClose = make([]*chaosTCPConn, 0, len(p.conns))
		for c := range p.conns {
			toClose = append(toClose, c)
		}
		clear(p.conns)
	}
	p.mu.Unlock()
	for _, c := range toClose {
		c.close()
	}
}

func (p *chaosTCPProxy) snapshotPolicy() (chaosPolicy, <-chan struct{}, bool) {
	p.mu.Lock()
	pol := p.policy
	ch := p.stallCh
	drop := false
	if pol.dropPct > 0 {
		drop = p.rng.IntN(100) < pol.dropPct
	}
	p.mu.Unlock()
	return pol, ch, drop
}

func (p *chaosTCPProxy) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	if p.policy.stall {
		close(p.stallCh)
	}
	toClose := make([]*chaosTCPConn, 0, len(p.conns))
	for c := range p.conns {
		toClose = append(toClose, c)
	}
	clear(p.conns)
	p.mu.Unlock()

	p.cancel()
	_ = p.ln.Close()
	for _, c := range toClose {
		c.close()
	}
	p.wg.Wait()
}

func (p *chaosTCPProxy) acceptLoop() {
	defer p.wg.Done()
	for {
		cli, err := p.ln.Accept()
		if err != nil {
			if p.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		p.accepted.Add(1)
		pol, stallCh, drop := p.snapshotPolicy()
		if pol.down || drop {
			p.dropped.Add(1)
			_ = cli.Close()
			continue
		}
		cc := &chaosTCPConn{cli: cli}
		if !p.track(cc) {
			_ = cli.Close()
			return
		}
		p.wg.Add(1)
		go p.handleConn(cc, pol, stallCh)
	}
}

func (p *chaosTCPProxy) track(cc *chaosTCPConn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.conns[cc] = struct{}{}
	p.active.Add(1)
	return true
}

func (p *chaosTCPProxy) untrack(cc *chaosTCPConn) {
	p.mu.Lock()
	delete(p.conns, cc)
	p.mu.Unlock()
	p.active.Add(-1)
	cc.close()
}

func (p *chaosTCPProxy) handleConn(cc *chaosTCPConn, pol chaosPolicy, stallCh <-chan struct{}) {
	defer p.wg.Done()
	defer p.untrack(cc)

	if pol.stall {
		select {
		case <-stallCh:
		case <-p.ctx.Done():
			return
		}
	}
	if pol.latency > 0 && !sleepContext(p.ctx, pol.latency) {
		return
	}
	polNow, _, drop := p.snapshotPolicy()
	if polNow.down || drop {
		p.dropped.Add(1)
		return
	}

	dialer := net.Dialer{Timeout: 2 * time.Second}
	srv, err := dialer.DialContext(p.ctx, "tcp", p.upstream)
	if err != nil {
		return
	}
	p.mu.Lock()
	if _, ok := p.conns[cc]; !ok || p.closed {
		p.mu.Unlock()
		_ = srv.Close()
		return
	}
	cc.srv = srv
	p.mu.Unlock()

	var pair sync.WaitGroup
	pair.Add(2)
	go func() {
		defer pair.Done()
		p.relay(cc.cli, srv)
		closeWrite(srv)
	}()
	go func() {
		defer pair.Done()
		p.relay(srv, cc.cli)
		closeWrite(cc.cli)
	}()
	pair.Wait()
}

func (p *chaosTCPProxy) relay(src, dst net.Conn) {
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			for {
				pol, stallCh, _ := p.snapshotPolicy()
				if pol.down {
					return
				}
				if !pol.stall {
					if pol.latency > 0 && !sleepContext(p.ctx, pol.latency) {
						return
					}
					break
				}
				select {
				case <-stallCh:
				case <-p.ctx.Done():
					return
				}
			}
			written, wErr := dst.Write(buf[:n])
			p.bytesFwd.Add(int64(written))
			if wErr != nil {
				return
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				return
			}
			return
		}
	}
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// chaosUDPProxy is a loopback-only UDP proxy that injects latency, packet loss,
// blackhole stalls, and session resets without netem or iptables.
type chaosUDPProxy struct {
	front    *net.UDPConn
	upstream *net.UDPAddr

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu        sync.Mutex
	policy    chaosPolicy
	sessions  map[netip.AddrPort]*chaosUDPSession
	queue     []delayedUDPPacket
	wakeCh    chan struct{}
	rng       *rand.Rand
	closed    bool
	rxPackets atomic.Int64
	txPackets atomic.Int64
	dropped   atomic.Int64
}

type chaosUDPSession struct {
	client netip.AddrPort
	upConn *net.UDPConn
	last   atomic.Int64
}

type delayedUDPPacket struct {
	due  time.Time
	send func()
}

const maxChaosUDPQueue = 2048

func newChaosUDPProxy(t *testing.T, upstream string, seed uint64) *chaosUDPProxy {
	t.Helper()
	upAddr, err := net.ResolveUDPAddr("udp", upstream)
	if err != nil {
		t.Fatalf("resolve chaos udp upstream %s: %v", upstream, err)
	}
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("chaos udp listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &chaosUDPProxy{
		front:    front,
		upstream: upAddr,
		ctx:      ctx,
		cancel:   cancel,
		sessions: make(map[netip.AddrPort]*chaosUDPSession),
		wakeCh:   make(chan struct{}, 1),
		rng:      rand.New(rand.NewPCG(seed, seed^0xd6e8feb86659fd93)), //nolint:gosec // deterministic chaos injection
	}
	p.wg.Add(2)
	go p.frontLoop()
	go p.delayLoop()
	t.Cleanup(p.Close)
	return p
}

func (p *chaosUDPProxy) addr() string { return p.front.LocalAddr().String() }
func (p *chaosUDPProxy) port() uint16 {
	return uint16(p.front.LocalAddr().(*net.UDPAddr).Port) //nolint:gosec // OS ephemeral UDP port
}

func (p *chaosUDPProxy) setPolicy(next chaosPolicy, resetSessions bool) {
	p.mu.Lock()
	p.policy = next
	var toClose []*net.UDPConn
	if resetSessions {
		for k, s := range p.sessions {
			toClose = append(toClose, s.upConn)
			delete(p.sessions, k)
		}
		p.queue = nil
	}
	p.mu.Unlock()
	for _, c := range toClose {
		_ = c.Close()
	}
}

func (p *chaosUDPProxy) snapshotPolicy() (chaosPolicy, bool) {
	p.mu.Lock()
	pol := p.policy
	drop := false
	if pol.dropPct > 0 {
		drop = p.rng.IntN(100) < pol.dropPct
	}
	p.mu.Unlock()
	return pol, drop
}

func (p *chaosUDPProxy) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	toClose := make([]*net.UDPConn, 0, len(p.sessions))
	for k, s := range p.sessions {
		toClose = append(toClose, s.upConn)
		delete(p.sessions, k)
	}
	p.queue = nil
	p.mu.Unlock()

	p.cancel()
	_ = p.front.Close()
	for _, c := range toClose {
		_ = c.Close()
	}
	p.wg.Wait()
}

func (p *chaosUDPProxy) frontLoop() {
	defer p.wg.Done()
	buf := make([]byte, 64*1024)
	for {
		n, addrPort, err := p.front.ReadFromUDPAddrPort(buf)
		if err != nil {
			if p.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		p.rxPackets.Add(1)
		pol, drop := p.snapshotPolicy()
		if pol.down || pol.stall || drop {
			p.dropped.Add(1)
			continue
		}
		sess, err := p.getOrCreateSession(addrPort)
		if err != nil {
			continue
		}
		sess.last.Store(time.Now().UnixNano())
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		send := func() {
			if _, wErr := sess.upConn.Write(pkt); wErr == nil {
				p.txPackets.Add(1)
			}
		}
		p.dispatch(pol.latency, send)
	}
}

func (p *chaosUDPProxy) getOrCreateSession(client netip.AddrPort) (*chaosUDPSession, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, net.ErrClosed
	}
	if s, ok := p.sessions[client]; ok {
		p.mu.Unlock()
		return s, nil
	}
	upConn, err := net.DialUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, p.upstream)
	if err != nil {
		p.mu.Unlock()
		return nil, err
	}
	s := &chaosUDPSession{client: client, upConn: upConn}
	s.last.Store(time.Now().UnixNano())
	p.sessions[client] = s
	p.wg.Add(1)
	p.mu.Unlock()

	go p.backLoop(s)
	return s, nil
}

func (p *chaosUDPProxy) backLoop(s *chaosUDPSession) {
	defer p.wg.Done()
	defer func() {
		p.mu.Lock()
		if cur, ok := p.sessions[s.client]; ok && cur == s {
			delete(p.sessions, s.client)
		}
		p.mu.Unlock()
		_ = s.upConn.Close()
	}()
	buf := make([]byte, 64*1024)
	for {
		n, err := s.upConn.Read(buf)
		if err != nil {
			if p.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			return
		}
		p.rxPackets.Add(1)
		pol, drop := p.snapshotPolicy()
		if pol.down || pol.stall || drop {
			p.dropped.Add(1)
			continue
		}
		s.last.Store(time.Now().UnixNano())
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		cli := s.client
		send := func() {
			if _, wErr := p.front.WriteToUDPAddrPort(pkt, cli); wErr == nil {
				p.txPackets.Add(1)
			}
		}
		p.dispatch(pol.latency, send)
	}
}

func (p *chaosUDPProxy) dispatch(delay time.Duration, send func()) {
	if delay <= 0 {
		send()
		return
	}
	p.mu.Lock()
	if p.closed || len(p.queue) >= maxChaosUDPQueue {
		p.mu.Unlock()
		p.dropped.Add(1)
		return
	}
	p.queue = append(p.queue, delayedUDPPacket{due: time.Now().Add(delay), send: send})
	p.mu.Unlock()
	select {
	case p.wakeCh <- struct{}{}:
	default:
	}
}

func (p *chaosUDPProxy) delayLoop() {
	defer p.wg.Done()
	var timer *time.Timer
	stopTimer := func() {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
	}
	defer stopTimer()

	for {
		var ready []delayedUDPPacket
		var wait time.Duration
		now := time.Now()

		p.mu.Lock()
		if len(p.queue) > 0 {
			earliest := p.queue[0].due
			keep := p.queue[:0]
			for _, pkt := range p.queue {
				if !pkt.due.After(now) {
					ready = append(ready, pkt)
				} else {
					keep = append(keep, pkt)
					if len(keep) == 1 || pkt.due.Before(earliest) {
						earliest = pkt.due
					}
				}
			}
			p.queue = keep
			if len(p.queue) > 0 {
				wait = max(time.Until(earliest), time.Millisecond)
			}
		}
		p.mu.Unlock()

		for _, pkt := range ready {
			if p.ctx.Err() != nil {
				return
			}
			pol, drop := p.snapshotPolicy()
			if pol.down || pol.stall || drop {
				p.dropped.Add(1)
				continue
			}
			pkt.send()
		}

		stopTimer()
		var timerCh <-chan time.Time
		if wait > 0 {
			if timer == nil {
				timer = time.NewTimer(wait)
			} else {
				timer.Reset(wait)
			}
			timerCh = timer.C
		}
		select {
		case <-p.ctx.Done():
			return
		case <-p.wakeCh:
		case <-timerCh:
		}
	}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func countOpenFDs() int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(entries)
}

func settleRuntime() (goroutines, fds int) {
	runtime.GC()
	time.Sleep(150 * time.Millisecond)
	runtime.GC()
	return runtime.NumGoroutine(), countOpenFDs()
}
