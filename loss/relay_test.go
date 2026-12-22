//go:build with_utls && with_quic

package loss_test

import (
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// lossRelay is an in-process, loopback-only relay that sits between the client
// engine and a real meshbox node. It is the only fault source in the benchmark.
//
// UDP and TCP modes apply fundamentally different fault models and their
// benchmark rows are NOT comparable:
//
//   - UDP mode drops individual datagrams in both directions with the configured
//     probability. The kernel and QUIC see real packet loss and do their own
//     recovery (though at ~0.1 ms loopback RTT).
//   - TCP mode cannot drop bytes (a hole in a TCP stream breaks TLS/REALITY
//     framing, and the kernel retransmits below any userspace relay). It also
//     deliberately does not fake segment loss with per-MSS relay stalls, which
//     would omit cwnd collapse, SACK coalescing, dupACKs, RTO backoff, and
//     ACK/SYN/FIN loss. Instead it resets a newly accepted connection with the
//     configured probability, measuring dial resets only—not stream loss.
type lossRelay struct {
	t        *testing.T
	udp      bool
	upstream string

	pct     atomic.Int32
	dropped atomic.Int64
	rngMu   sync.Mutex
	rng     *rand.Rand

	// UDP mode.
	front    *net.UDPConn
	sessMu   sync.Mutex
	sessions map[string]*udpSession

	// TCP mode.
	ln net.Listener

	closeOnce sync.Once
	closed    chan struct{}
}

type udpSession struct {
	client *net.UDPAddr
	back   *net.UDPConn
}

func newLossRelay(t *testing.T, udp bool, upstream string, seed uint64) *lossRelay {
	t.Helper()
	r := &lossRelay{
		t:        t,
		udp:      udp,
		upstream: upstream,
		rng:      rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)), //nolint:gosec // deterministic loss injection in a test
		sessions: make(map[string]*udpSession),
		closed:   make(chan struct{}),
	}
	if udp {
		front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("relay listen udp: %v", err)
		}
		r.front = front
		go r.frontLoop()
	} else {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("relay listen tcp: %v", err)
		}
		r.ln = ln
		go r.acceptLoop()
	}
	t.Cleanup(r.Close)
	return r
}

// port returns the local port clients must dial.
func (r *lossRelay) port() uint16 {
	if r.udp {
		return uint16(r.front.LocalAddr().(*net.UDPAddr).Port) //nolint:gosec // loopback ephemeral port
	}
	return uint16(r.ln.Addr().(*net.TCPAddr).Port) //nolint:gosec // loopback ephemeral port
}

func (r *lossRelay) setPct(p int) { r.pct.Store(int32(p)) } //nolint:gosec // loss level is 0..100

// drop reports whether the next packet or connection is lost.
func (r *lossRelay) drop() bool {
	p := int(r.pct.Load())
	if p <= 0 {
		return false
	}
	r.rngMu.Lock()
	hit := r.rng.IntN(100) < p
	r.rngMu.Unlock()
	if hit {
		r.dropped.Add(1)
	}
	return hit
}

func (r *lossRelay) Close() {
	r.closeOnce.Do(func() {
		close(r.closed)
		if r.front != nil {
			_ = r.front.Close()
		}
		if r.ln != nil {
			_ = r.ln.Close()
		}
		r.sessMu.Lock()
		for _, s := range r.sessions {
			_ = s.back.Close()
		}
		r.sessMu.Unlock()
	})
}

func (r *lossRelay) isClosed() bool {
	select {
	case <-r.closed:
		return true
	default:
		return false
	}
}

// frontLoop reads client datagrams, applies loss and forwards survivors upstream.
func (r *lossRelay) frontLoop() {
	buf := make([]byte, 65535)
	for {
		n, from, err := r.front.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if r.drop() {
			continue
		}
		s, err := r.session(from)
		if err != nil {
			continue
		}
		_, _ = s.back.Write(buf[:n])
	}
}

func (r *lossRelay) session(from *net.UDPAddr) (*udpSession, error) {
	key := from.String()
	r.sessMu.Lock()
	defer r.sessMu.Unlock()
	if s, ok := r.sessions[key]; ok {
		return s, nil
	}
	up, err := net.Dial("udp", r.upstream)
	if err != nil {
		return nil, err
	}
	back := up.(*net.UDPConn)
	s := &udpSession{client: from, back: back}
	r.sessions[key] = s
	go r.backLoop(s)
	return s, nil
}

// backLoop reads upstream datagrams, applies loss and returns survivors to the client.
func (r *lossRelay) backLoop(s *udpSession) {
	buf := make([]byte, 65535)
	for {
		n, err := s.back.Read(buf)
		if err != nil {
			return
		}
		if r.drop() {
			continue
		}
		_, _ = r.front.WriteToUDP(buf[:n], s.client)
	}
}

func (r *lossRelay) acceptLoop() {
	for {
		c, err := r.ln.Accept()
		if err != nil {
			if r.isClosed() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if r.drop() {
			// Reset instead of FIN so the client sees a hard failure.
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = c.Close()
			continue
		}
		go r.pipe(c)
	}
}

func (r *lossRelay) pipe(client net.Conn) {
	up, err := net.DialTimeout("tcp", r.upstream, 2*time.Second)
	if err != nil {
		_ = client.Close()
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, client); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, up); done <- struct{}{} }()
	<-done
	_ = client.Close()
	_ = up.Close()
	<-done
}
