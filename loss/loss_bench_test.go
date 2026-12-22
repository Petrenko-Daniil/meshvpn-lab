package loss_test

import (
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Loss-recovery benchmark: loopback-only, in-process lossy relays, no tc, no root.
// Enabled with MESHVPN_LOSS_BENCH=1; see README.md for the model and results.

const (
	envGate = "MESHVPN_LOSS_BENCH"

	udpPacket     = 1200 // bytes per datagram on the wire
	udpHeader     = 8    // big-endian sequence number
	udpData       = udpPacket - udpHeader
	udpWindow     = 64
	udpRTO        = 80 * time.Millisecond
	udpFailover   = 300 * time.Millisecond
	udpTotalBytes = 4 << 20

	tcpSegment      = 1460
	tcpStallPenalty = 200 * time.Millisecond // modelled retransmission timeout per lost segment
	tcpTotalBytes   = 256 << 10

	runTimeout = 90 * time.Second
)

var lossLevels = []int{0, 1, 5, 15}

type result struct {
	transport string
	lossPct   int
	bytes     int
	elapsed   time.Duration
	retx      int
	detect    time.Duration // outage to failover decision
	failover  time.Duration // outage to first new acknowledgement on the backup path
}

func (r result) mbps() float64 {
	return float64(r.bytes) * 8 / r.elapsed.Seconds() / 1e6
}

// dice decides per packet or segment whether it is lost.
type dice struct {
	down atomic.Bool
	mu   sync.Mutex
	rng  *rand.Rand
	pct  int
}

func newDice(seed uint64, pct int) *dice {
	return &dice{
		rng: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)), //nolint:gosec // deterministic loss injection in a test
		pct: pct,
	}
}

func (d *dice) lost() bool {
	if d.down.Load() {
		return true
	}
	if d.pct <= 0 {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.rng.IntN(100) < d.pct
}

// lossyUDP relays datagrams between clients and one upstream, dropping both directions.
type lossyUDP struct {
	conn     *net.UDPConn
	upstream *net.UDPAddr
	dice     *dice
	mu       sync.Mutex
	peers    map[string]*net.UDPConn
}

func newLossyUDP(t *testing.T, upstream *net.UDPAddr, pct int, seed uint64) *lossyUDP {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	r := &lossyUDP{conn: conn, upstream: upstream, dice: newDice(seed, pct), peers: map[string]*net.UDPConn{}}
	t.Cleanup(r.close)
	go r.forward()
	return r
}

func (r *lossyUDP) addr() *net.UDPAddr { return r.conn.LocalAddr().(*net.UDPAddr) }

func (r *lossyUDP) forward() {
	buf := make([]byte, 2048)
	for {
		n, from, err := r.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if r.dice.lost() {
			continue
		}
		up, err := r.peer(from)
		if err != nil {
			continue
		}
		_, _ = up.Write(buf[:n])
	}
}

func (r *lossyUDP) peer(from *net.UDPAddr) (*net.UDPConn, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.peers[from.String()]; ok {
		return c, nil
	}
	c, err := net.DialUDP("udp", nil, r.upstream)
	if err != nil {
		return nil, err
	}
	r.peers[from.String()] = c
	go r.backward(c, from)
	return c, nil
}

func (r *lossyUDP) backward(c *net.UDPConn, to *net.UDPAddr) {
	buf := make([]byte, 2048)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		if r.dice.lost() {
			continue
		}
		if _, err := r.conn.WriteToUDP(buf[:n], to); err != nil {
			return
		}
	}
}

func (r *lossyUDP) close() {
	_ = r.conn.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.peers {
		_ = c.Close()
	}
}

// startUDPSink acknowledges every datagram with the count of in-order packets received.
func startUDPSink(t *testing.T) *net.UDPAddr {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 2048)
		var expected uint64
		var ack [8]byte
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n >= udpHeader && binary.BigEndian.Uint64(buf[:udpHeader]) == expected {
				expected++
			}
			binary.BigEndian.PutUint64(ack[:], expected)
			_, _ = conn.WriteToUDP(ack[:], from)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr)
}

type udpRun struct {
	start, end, switched, firstNew time.Time
	retx                           int
}

// runUDP is a go-back-N sender with fast retransmit (3 duplicate acks) and an
// RTO. After failoverAfter without progress it moves to the next path.
func runUDP(t *testing.T, paths []*lossyUDP, packets uint64, onProgress func(delivered uint64)) udpRun {
	t.Helper()
	var run udpRun
	dial := func(r *lossyUDP) *net.UDPConn {
		c, err := net.DialUDP("udp", nil, r.addr())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	cur := 0
	conn := dial(paths[cur])
	defer func() { _ = conn.Close() }()

	pkt := make([]byte, udpPacket)
	ack := make([]byte, 64)
	var base, next, recoverSeq uint64
	dup := 0
	run.start = time.Now()
	lastProgress := run.start
	rtoRef := run.start

	send := func(seq uint64) {
		binary.BigEndian.PutUint64(pkt[:udpHeader], seq)
		_, _ = conn.Write(pkt)
	}
	for base < packets {
		if time.Since(run.start) > runTimeout {
			t.Fatalf("transfer incomplete after %v: %d/%d packets", runTimeout, base, packets)
		}
		for next < packets && next < base+udpWindow {
			send(next)
			next++
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
		n, err := conn.Read(ack)
		now := time.Now()
		if err == nil && n == 8 {
			v := binary.BigEndian.Uint64(ack[:8])
			switch {
			case v > base:
				base = v
				dup = 0
				lastProgress, rtoRef = now, now
				if !run.switched.IsZero() && run.firstNew.IsZero() {
					run.firstNew = now
				}
				if onProgress != nil {
					onProgress(base)
				}
			case v == base:
				// NewReno-style recovery point: duplicate acks that belong to the
				// window already being recovered must not trigger another go-back.
				dup++
				if dup >= 3 {
					dup = 0
					if base >= recoverSeq {
						recoverSeq = next
						next = base
						run.retx++
					}
				}
			}
		}
		if now.Sub(rtoRef) > udpRTO {
			next = base
			run.retx++
			rtoRef = now
		}
		if now.Sub(lastProgress) > udpFailover && cur+1 < len(paths) {
			cur++
			_ = conn.Close()
			conn = dial(paths[cur])
			next = base
			lastProgress, rtoRef = now, now
			run.switched = now
		}
	}
	run.end = time.Now()
	return run
}

func benchUDP(t *testing.T, lossPct int, seed uint64) result {
	sink := startUDPSink(t)
	relay := newLossyUDP(t, sink, lossPct, seed)
	packets := uint64(udpTotalBytes / udpData)
	run := runUDP(t, []*lossyUDP{relay}, packets, nil)
	return result{
		transport: "udp-arq", lossPct: lossPct, bytes: int(packets) * udpData,
		elapsed: run.end.Sub(run.start), retx: run.retx,
	}
}

func benchFailover(t *testing.T) result {
	sink := startUDPSink(t)
	primary := newLossyUDP(t, sink, 1, 101)
	backup := newLossyUDP(t, sink, 0, 102)
	packets := uint64(udpTotalBytes / udpData)
	var outageAt time.Time
	run := runUDP(t, []*lossyUDP{primary, backup}, packets, func(delivered uint64) {
		if outageAt.IsZero() && delivered >= packets/3 {
			outageAt = time.Now()
			primary.dice.down.Store(true)
		}
	})
	if outageAt.IsZero() || run.switched.IsZero() || run.firstNew.IsZero() {
		t.Fatalf("failover was not exercised")
	}
	return result{
		transport: "udp-failover", lossPct: 1, bytes: int(packets) * udpData,
		elapsed: run.end.Sub(run.start), retx: run.retx,
		detect: run.switched.Sub(outageAt), failover: run.firstNew.Sub(outageAt),
	}
}

// lossyTCP relays a byte stream. TCP recovers loss in the kernel, which a
// userspace relay cannot inject, so each lost segment stalls the stream for
// tcpStallPenalty (head-of-line blocking plus an RTO). This is a model.
type lossyTCP struct {
	ln       net.Listener
	upstream string
	dice     *dice
}

func newLossyTCP(t *testing.T, upstream string, pct int, seed uint64) *lossyTCP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &lossyTCP{ln: ln, upstream: upstream, dice: newDice(seed, pct)}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go r.handle(c)
		}
	}()
	return r
}

func (r *lossyTCP) addr() string { return r.ln.Addr().String() }

func (r *lossyTCP) handle(c net.Conn) {
	defer func() { _ = c.Close() }()
	u, err := net.Dial("tcp", r.upstream)
	if err != nil {
		return
	}
	defer func() { _ = u.Close() }()
	buf := make([]byte, tcpSegment)
	for {
		n, rerr := io.ReadFull(c, buf)
		if n > 0 {
			if r.dice.lost() {
				time.Sleep(tcpStallPenalty)
			}
			if _, werr := u.Write(buf[:n]); werr != nil {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

func startTCPSink(t *testing.T) (string, <-chan int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got := make(chan int64, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		n, _ := io.Copy(io.Discard, c)
		got <- n
	}()
	return ln.Addr().String(), got
}

func benchTCP(t *testing.T, lossPct int, seed uint64) result {
	sinkAddr, got := startTCPSink(t)
	relay := newLossyTCP(t, sinkAddr, lossPct, seed)
	data := make([]byte, tcpTotalBytes)
	c, err := net.Dial("tcp", relay.addr())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := c.Write(data); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	select {
	case n := <-got:
		if n != tcpTotalBytes {
			t.Fatalf("sink received %d of %d bytes", n, tcpTotalBytes)
		}
		return result{transport: "tcp-modelled", lossPct: lossPct, bytes: int(n), elapsed: time.Since(start)}
	case <-time.After(runTimeout):
		t.Fatalf("tcp transfer incomplete after %v", runTimeout)
	}
	return result{}
}

func dur(d time.Duration) string {
	if d == 0 {
		return "-"
	}
	return d.Round(time.Millisecond).String()
}

func TestLossBench(t *testing.T) {
	if os.Getenv(envGate) != "1" {
		t.Skipf("set %s=1 to run the loss-recovery benchmark", envGate)
	}
	var rows []result
	for _, p := range lossLevels {
		t.Run(fmt.Sprintf("udp/loss%d", p), func(t *testing.T) {
			rows = append(rows, benchUDP(t, p, 1000))
		})
		t.Run(fmt.Sprintf("tcp/loss%d", p), func(t *testing.T) {
			rows = append(rows, benchTCP(t, p, 2000))
		})
	}
	t.Run("udp/failover", func(t *testing.T) {
		rows = append(rows, benchFailover(t))
	})
	t.Log("| transport | loss | payload | elapsed | goodput Mbit/s | retransmits | detect | failover |")
	t.Log("|---|---|---|---|---|---|---|---|")
	for _, r := range rows {
		t.Logf("| %s | %d%% | %d KiB | %s | %.2f | %d | %s | %s |",
			r.transport, r.lossPct, r.bytes/1024, dur(r.elapsed), r.mbps(), r.retx, dur(r.detect), dur(r.failover))
	}
}
