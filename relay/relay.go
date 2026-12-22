package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultHandshakeTimeout = 5 * time.Second
	defaultDialTimeout      = 5 * time.Second
	defaultMaxConns         = 256
)

// Resolver maps an allowlisted SNI hostname to one or more candidate IP
// addresses. Every returned address is checked to be loopback before dialing.
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

// StaticResolver returns a Resolver backed by an explicit in-memory map,
// performing no DNS queries.
func StaticResolver(hosts map[string]netip.Addr) Resolver {
	cp := make(map[string]netip.Addr, len(hosts))
	for k, v := range hosts {
		norm, err := normalizeHostName(k)
		if err != nil {
			continue
		}
		cp[norm] = v
	}
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		norm, err := normalizeHostName(host)
		if err != nil {
			return nil, err
		}
		addr, ok := cp[norm]
		if !ok {
			return nil, fmt.Errorf("no static address for %q", norm)
		}
		return []netip.Addr{addr}, nil
	}
}

// Config configures a loopback-only transparent SNI relay.
type Config struct {
	// ListenAddr must be a literal loopback IP and port (e.g. "127.0.0.1:0").
	ListenAddr string
	// AllowedDomains lists exact domains or strict "*.domain.tld" wildcards.
	// Must be non-empty.
	AllowedDomains []string
	// AllowedClients lists loopback IP prefixes permitted to connect.
	// Must be non-empty.
	AllowedClients []netip.Prefix
	// UpstreamPort is the TCP port dialed on resolved loopback upstreams.
	UpstreamPort int
	// Resolver maps allowlisted SNI names to loopback IPs. Required so the
	// prototype never falls back to system DNS implicitly.
	Resolver Resolver

	HandshakeTimeout    time.Duration
	DialTimeout         time.Duration
	IdleTimeout         time.Duration
	MaxConns            int
	MaxClientHelloBytes int
}

// Stats exposes atomic counters describing relay activity.
type Stats struct {
	Accepted         atomic.Int64
	RejectedClient   atomic.Int64
	RejectedLimit    atomic.Int64
	RejectedTLS      atomic.Int64
	RejectedDomain   atomic.Int64
	RejectedUpstream atomic.Int64
	DialErrors       atomic.Int64
	ECHSeen          atomic.Int64
	ActiveConns      atomic.Int64
	BytesToUpstream  atomic.Int64
	BytesToClient    atomic.Int64
}

// Relay accepts loopback TCP connections from allowlisted clients, reads the
// TLS ClientHello without terminating TLS, checks the SNI against a strict
// domain allowlist, resolves the SNI to a loopback address via the injected
// Resolver, replays the ClientHello verbatim, and splices both directions.
type Relay struct {
	cfg         Config
	domains     *DomainAllowlist
	clients     *ClientAllowlist
	ln          net.Listener
	dialer      net.Dialer
	stats       Stats
	ctx         context.Context
	cancel      context.CancelFunc
	connsMu     sync.Mutex
	activeConns map[net.Conn]struct{}
	wg          sync.WaitGroup
	closeOnce   sync.Once
	closed      chan struct{}
}

// New validates cfg and starts listening on cfg.ListenAddr (loopback only).
func New(cfg Config) (*Relay, error) {
	ap, err := netip.ParseAddrPort(cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen address %q must be a literal ip:port: %w", cfg.ListenAddr, err)
	}
	if !ap.Addr().Unmap().IsLoopback() {
		return nil, fmt.Errorf("listen address %q must be loopback", cfg.ListenAddr)
	}
	domains, err := NewDomainAllowlist(cfg.AllowedDomains)
	if err != nil {
		return nil, err
	}
	clients, err := NewClientAllowlist(cfg.AllowedClients)
	if err != nil {
		return nil, err
	}
	if cfg.UpstreamPort <= 0 || cfg.UpstreamPort > 65535 {
		return nil, fmt.Errorf("upstream port %d out of range 1..65535", cfg.UpstreamPort)
	}
	if cfg.Resolver == nil {
		return nil, errors.New("resolver must not be nil")
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = defaultHandshakeTimeout
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultDialTimeout
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = defaultMaxConns
	}
	if cfg.MaxClientHelloBytes <= 0 {
		cfg.MaxClientHelloBytes = DefaultMaxClientHelloBytes
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %q: %w", cfg.ListenAddr, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Relay{
		cfg:         cfg,
		domains:     domains,
		clients:     clients,
		ln:          ln,
		dialer:      net.Dialer{Timeout: cfg.DialTimeout},
		ctx:         ctx,
		cancel:      cancel,
		activeConns: make(map[net.Conn]struct{}),
		closed:      make(chan struct{}),
	}, nil
}

// Addr returns the listener address.
func (r *Relay) Addr() net.Addr {
	return r.ln.Addr()
}

// Stats returns a pointer to the relay's live atomic counters.
func (r *Relay) Stats() *Stats {
	return &r.stats
}

// Serve accepts connections until Close is called. It returns nil on clean shutdown.
func (r *Relay) Serve() error {
	for {
		c, err := r.ln.Accept()
		if err != nil {
			select {
			case <-r.closed:
				return nil
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("accept: %w", err)
		}
		r.stats.Accepted.Add(1)
		if !r.tryAcquire(c) {
			_ = c.Close()
			continue
		}
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			defer r.release(c)
			r.handleConn(c)
		}()
	}
}

// Close stops accepting new connections, closes active connections, and waits
// for all connection goroutines to exit.
func (r *Relay) Close() error {
	var lnErr error
	r.closeOnce.Do(func() {
		close(r.closed)
		r.cancel()
		lnErr = r.ln.Close()
		r.connsMu.Lock()
		for c := range r.activeConns {
			_ = c.Close()
		}
		r.connsMu.Unlock()
	})
	r.wg.Wait()
	return lnErr
}

func (r *Relay) tryAcquire(c net.Conn) bool {
	if !r.allowClientConn(c) {
		r.stats.RejectedClient.Add(1)
		return false
	}
	r.connsMu.Lock()
	defer r.connsMu.Unlock()
	select {
	case <-r.closed:
		return false
	default:
	}
	if len(r.activeConns) >= r.cfg.MaxConns {
		r.stats.RejectedLimit.Add(1)
		return false
	}
	r.activeConns[c] = struct{}{}
	r.stats.ActiveConns.Add(1)
	return true
}

func (r *Relay) release(c net.Conn) {
	r.connsMu.Lock()
	delete(r.activeConns, c)
	r.connsMu.Unlock()
	r.stats.ActiveConns.Add(-1)
	_ = c.Close()
}

func (r *Relay) allowClientConn(c net.Conn) bool {
	remote := c.RemoteAddr()
	if remote == nil {
		return false
	}
	tcpAddr, ok := remote.(*net.TCPAddr)
	if !ok {
		return false
	}
	ip, ok := netip.AddrFromSlice(tcpAddr.IP)
	if !ok {
		return false
	}
	return r.clients.Allows(ip)
}

func (r *Relay) handleConn(client net.Conn) {
	if err := client.SetReadDeadline(time.Now().Add(r.cfg.HandshakeTimeout)); err != nil {
		return
	}
	hello, err := ReadClientHello(client, r.cfg.MaxClientHelloBytes)
	if err != nil {
		r.stats.RejectedTLS.Add(1)
		return
	}
	if hello.HasECH {
		r.stats.ECHSeen.Add(1)
	}
	if !r.domains.Allows(hello.ServerName) {
		r.stats.RejectedDomain.Add(1)
		return
	}

	target, err := r.resolveLoopback(hello.ServerName)
	if err != nil {
		r.stats.RejectedUpstream.Add(1)
		return
	}

	if err := client.SetReadDeadline(time.Time{}); err != nil {
		return
	}
	dialCtx, cancel := context.WithTimeout(r.ctx, r.cfg.DialTimeout)
	up, err := r.dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(target.String(), strconv.Itoa(r.cfg.UpstreamPort)))
	cancel()
	if err != nil {
		r.stats.DialErrors.Add(1)
		return
	}
	defer func() { _ = up.Close() }()

	if err := up.SetWriteDeadline(time.Now().Add(r.cfg.HandshakeTimeout)); err != nil {
		return
	}
	if err := writeAll(up, hello.Raw); err != nil {
		return
	}
	if err := up.SetWriteDeadline(time.Time{}); err != nil {
		return
	}

	r.splice(client, up)
}

func (r *Relay) resolveLoopback(host string) (netip.Addr, error) {
	resCtx, cancel := context.WithTimeout(r.ctx, r.cfg.DialTimeout)
	defer cancel()
	addrs, err := r.cfg.Resolver(resCtx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	if len(addrs) == 0 {
		return netip.Addr{}, errors.New("resolver returned no addresses")
	}
	// Fail closed if any resolved address escapes loopback.
	for i := range addrs {
		u := addrs[i].Unmap()
		if !u.IsValid() || !u.IsLoopback() {
			return netip.Addr{}, fmt.Errorf("resolved non-loopback address %q for %q", addrs[i], host)
		}
		addrs[i] = u
	}
	return addrs[0], nil
}

func (r *Relay) splice(client, up net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, _ := r.copyWithIdle(up, client)
		r.stats.BytesToUpstream.Add(n)
		closeWrite(up)
	}()
	go func() {
		defer wg.Done()
		n, _ := r.copyWithIdle(client, up)
		r.stats.BytesToClient.Add(n)
		closeWrite(client)
	}()
	wg.Wait()
}

func (r *Relay) copyWithIdle(dst, src net.Conn) (int64, error) {
	if r.cfg.IdleTimeout <= 0 {
		// Direct io.Copy between *net.TCPConn uses splice(2) on Linux.
		return io.Copy(dst, src)
	}
	buf := make([]byte, 32*1024)
	var total int64
	for {
		_ = src.SetReadDeadline(time.Now().Add(r.cfg.IdleTimeout))
		n, rerr := src.Read(buf)
		if n > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(r.cfg.IdleTimeout))
			wn, werr := dst.Write(buf[:n])
			total += int64(wn)
			if werr != nil {
				return total, werr
			}
			if wn != n {
				return total, io.ErrShortWrite
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
	}
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

func closeWrite(c net.Conn) {
	type halfCloser interface {
		CloseWrite() error
	}
	if hc, ok := c.(halfCloser); ok {
		_ = hc.CloseWrite()
	}
}
