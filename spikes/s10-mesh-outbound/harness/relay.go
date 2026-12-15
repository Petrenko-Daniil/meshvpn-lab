package harness

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Mode is the fault the relay injects.
type Mode int

const (
	// Pass forwards everything.
	Pass Mode = iota
	// Blackhole: new connections are accepted and never answered; existing
	// ones stop forwarding silently (models an IP block without RST, or a
	// total freeze). Userspace: the client's kernel still sees ACKs.
	Blackhole
	// FreezeAfter: a connection stops forwarding silently once FreezeBytes
	// went server→client (models "freeze after ~16 KB" censorship).
	FreezeAfter
	// Latency adds Delay before every forwarded chunk.
	Latency
	// Reset closes everything with RST and refuses new connections.
	Reset
)

func (m Mode) String() string {
	return [...]string{"pass", "blackhole", "freeze-after", "latency", "reset"}[m]
}

// Relay is a userspace TCP relay with switchable faults.
type Relay struct {
	Addr     string
	upstream string
	ln       net.Listener

	mode        atomic.Int32
	freezeBytes atomic.Int64
	delay       atomic.Int64

	mu    sync.Mutex
	conns map[*relayConn]struct{}
}

type relayConn struct {
	client, server net.Conn
	down           atomic.Int64
	frozen         atomic.Bool
	once           sync.Once
}

func (c *relayConn) close(rst bool) {
	c.once.Do(func() {
		if rst {
			if tc, ok := c.client.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
		}
		c.client.Close()
		if c.server != nil {
			c.server.Close()
		}
	})
}

// StartRelay listens on listen and forwards to upstream.
func StartRelay(listen, upstream string) (*Relay, error) {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, err
	}
	r := &Relay{Addr: ln.Addr().String(), upstream: upstream, ln: ln, conns: map[*relayConn]struct{}{}}
	r.freezeBytes.Store(16 << 10)
	go r.accept()
	return r, nil
}

// SetMode switches the fault. freezeBytes/delay apply to FreezeAfter/Latency.
func (r *Relay) SetMode(m Mode, freezeBytes int64, delay time.Duration) {
	r.freezeBytes.Store(freezeBytes)
	r.delay.Store(int64(delay))
	r.mode.Store(int32(m))
	r.mu.Lock()
	conns := make([]*relayConn, 0, len(r.conns))
	for c := range r.conns {
		conns = append(conns, c)
	}
	r.mu.Unlock()
	for _, c := range conns {
		switch m {
		case Reset:
			c.close(true)
		case Blackhole:
			c.frozen.Store(true)
		case FreezeAfter:
			if c.down.Load() >= freezeBytes {
				c.frozen.Store(true)
			}
		}
	}
}

// Close stops the relay and all its connections.
func (r *Relay) Close() error {
	err := r.ln.Close()
	r.mu.Lock()
	for c := range r.conns {
		c.close(false)
	}
	r.mu.Unlock()
	return err
}

func (r *Relay) accept() {
	for {
		cc, err := r.ln.Accept()
		if err != nil {
			return
		}
		go r.handle(cc)
	}
}

func (r *Relay) handle(cc net.Conn) {
	c := &relayConn{client: cc}
	switch Mode(r.mode.Load()) {
	case Reset:
		c.close(true)
		return
	case Blackhole:
		// Hold the connection, read and discard until the client gives up.
		_, _ = io.Copy(io.Discard, cc)
		cc.Close()
		return
	}
	sc, err := net.DialTimeout("tcp", r.upstream, 5*time.Second)
	if err != nil {
		c.close(true)
		return
	}
	c.server = sc
	r.mu.Lock()
	r.conns[c] = struct{}{}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.conns, c)
		r.mu.Unlock()
	}()
	done := make(chan struct{}, 2)
	go func() { r.pump(c, cc, sc, false); done <- struct{}{} }()
	go func() { r.pump(c, sc, cc, true); done <- struct{}{} }()
	<-done
	c.close(false)
	<-done
}

// pump copies src→dst chunk by chunk, applying the current fault. Latency
// is a delay line (each chunk leaves Delay after it arrived), so it adds
// latency without capping throughput.
func (r *Relay) pump(c *relayConn, src, dst net.Conn, downstream bool) {
	type item struct {
		due  time.Time
		data []byte
	}
	line := make(chan item, 1024)
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for it := range line {
			if d := time.Until(it.due); d > 0 {
				time.Sleep(d)
			}
			if _, err := dst.Write(it.data); err != nil {
				c.close(false)
				for range line {
				}
				return
			}
		}
	}()
	defer func() { close(line); <-writerDone }()
	for {
		buf := make([]byte, 16<<10)
		n, err := src.Read(buf)
		if n > 0 && !c.frozen.Load() {
			mode := Mode(r.mode.Load())
			due := time.Now()
			if mode == Latency {
				due = due.Add(time.Duration(r.delay.Load()))
			}
			chunk := buf[:n]
			if downstream && mode == FreezeAfter {
				limit := r.freezeBytes.Load()
				already := c.down.Load()
				if already+int64(n) > limit {
					chunk = chunk[:max(0, limit-already)]
					c.frozen.Store(true)
				}
			}
			if downstream {
				c.down.Add(int64(len(chunk)))
			}
			if len(chunk) > 0 {
				line <- item{due: due, data: chunk}
			}
		}
		if err != nil {
			return
		}
		// A frozen connection keeps reading (and discarding) so that a close
		// by either side is still noticed, but forwards nothing.
	}
}
