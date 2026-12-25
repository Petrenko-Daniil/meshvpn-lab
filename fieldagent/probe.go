package fieldagent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
)

// UDPMagic prefixes every UDP probe; the collector's echo answers only it.
const UDPMagic = "mvfield1"

// Result is one check outcome. It deliberately carries no free-form error
// text: Go network errors contain local addresses.
type Result struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"` // error class, see classify
	Attempts  int    `json:"attempts"`
	Successes int    `json:"successes"`
	MS        int64  `json:"ms"`                // median of successful attempts
	TTFBMS    int64  `json:"ttfb_ms,omitempty"` // downloads
	Bytes     int64  `json:"bytes,omitempty"`
	Status    int    `json:"status,omitempty"`
	RemoteIP  string `json:"remote_ip,omitempty"`
	TLSVer    string `json:"tls_version,omitempty"`
	CertSHA   string `json:"cert_sha256,omitempty"`
	CertOK    *bool  `json:"cert_valid,omitempty"`

	detail string // for the local log only
}

var (
	errBlocked = errors.New("destination is not a public address")
	errBudget  = errors.New("byte budget exhausted")
)

// Prober runs checks.
type Prober struct {
	// AllowPrivate permits loopback and private destinations. Tests only: the
	// agent must not be usable to scan a tester's home network.
	AllowPrivate bool
	VPN          string
	Bypass       string
	binding      *probeBinding

	mu       sync.Mutex
	statusMu sync.Mutex
	budget   int64
}

func (p *Prober) markBindFailed() {
	p.statusMu.Lock()
	p.Bypass = "failed"
	p.statusMu.Unlock()
}

func (p *Prober) markBindDirect() {
	p.statusMu.Lock()
	if p.Bypass != "failed" {
		p.Bypass = "direct"
	}
	p.statusMu.Unlock()
}

func publicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "198.18.0.0/15", "240.0.0.0/4", "64:ff9b::/96", "2002::/16"} {
		if netip.MustParsePrefix(p).Contains(ip) {
			return false
		}
	}
	return true
}

func (p *Prober) dialer() *net.Dialer { return platformProbeDialer(p) }

// reserve takes up to n bytes from the run budget.
func (p *Prober) reserve(n int64) int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	n = max(min(n, p.budget), 0)
	p.budget -= n
	return n
}

func (p *Prober) refund(n int64) {
	p.mu.Lock()
	p.budget += n
	p.mu.Unlock()
}

// Run executes the checks with bounded concurrency and at most budget
// downloaded bytes, and returns the results in manifest order and the bytes
// used.
func (p *Prober) Run(ctx context.Context, checks []Check, budget int64) ([]Result, int64) {
	p.VPN, p.Bypass, p.binding = safeProbeRoutePlan()
	budget = max(min(budget, MaxRunBytes), 0)
	p.budget = budget
	ctx, cancel := context.WithTimeout(ctx, MaxRunDuration)
	defer cancel()
	if len(checks) > MaxChecks {
		checks = checks[:MaxChecks]
	}
	res := make([]Result, len(checks))
	sem := make(chan struct{}, Concurrency)
	var wg sync.WaitGroup
	for i, c := range checks {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			res[i] = p.one(ctx, c)
		}()
	}
	wg.Wait()
	return res, budget - p.budget
}

func (p *Prober) one(ctx context.Context, c Check) (r Result) {
	r = Result{ID: c.ID, Type: c.Type}
	if c.unsupported {
		r.Error = "unsupported"
		return r
	}
	// A crashing check must not take the agent, and its updater, down with it.
	defer func() {
		if v := recover(); v != nil {
			r.OK, r.Error, r.detail = false, "panic", fmt.Sprint(v)
		}
	}()
	count := min(max(c.Count, 1), MaxAttempts)
	timeout := time.Duration(c.TimeoutMS) * time.Millisecond
	if timeout <= 0 || timeout > MaxCheckTimeout {
		timeout = 10 * time.Second
	}
	var times []int64
	for range count {
		if ctx.Err() != nil {
			break
		}
		actx, cancel := context.WithTimeout(ctx, timeout)
		start := time.Now()
		var err error
		switch c.Type {
		case CheckTCP:
			err = p.tcp(actx, c, &r)
		case CheckTLS:
			err = p.tls(actx, c, &r)
		case CheckUDP:
			err = p.udp(actx, c)
		case CheckQUIC:
			err = p.quic(actx, c, &r)
		case CheckHTTPS:
			err = p.https(actx, c, &r)
		case CheckTunnel:
			err = p.tunnel(actx, c, &r)
		default:
			err = errors.New("unknown check type")
		}
		cancel()
		r.Attempts++
		if err != nil {
			r.Error, r.detail = classify(err), err.Error()
			if errors.Is(err, errBindFailure) {
				r.Error = "probe_bind_failed"
				p.markBindFailed()
			}
			continue
		}
		r.Successes++
		times = append(times, time.Since(start).Milliseconds())
	}
	r.OK = r.Successes > 0
	if r.OK {
		r.MS = median(times)
	}
	return r
}

func (p *Prober) tcp(ctx context.Context, c Check, r *Result) error {
	conn, err := p.dialer().DialContext(ctx, "tcp", c.Addr)
	if err != nil {
		return err
	}
	r.RemoteIP = hostOf(conn.RemoteAddr())
	return conn.Close()
}

func (p *Prober) tls(ctx context.Context, c Check, r *Result) error {
	raw, err := p.dialer().DialContext(ctx, "tcp", c.Addr)
	if err != nil {
		return err
	}
	defer func() { _ = raw.Close() }()
	r.RemoteIP = hostOf(raw.RemoteAddr())
	conn := tls.Client(raw, measureTLS(c))
	if err := conn.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	recordTLS(r, conn.ConnectionState(), c.SNI)
	return nil
}

// measureTLS accepts any certificate: the probe reports it instead of failing,
// so that a substituted certificate is visible in the results.
func measureTLS(c Check) *tls.Config {
	return &tls.Config{ServerName: c.SNI, NextProtos: c.ALPN, InsecureSkipVerify: true} //nolint:gosec // measurement only, no data is sent
}

func recordTLS(r *Result, st tls.ConnectionState, sni string) {
	r.TLSVer = tls.VersionName(st.Version)
	if len(st.PeerCertificates) == 0 {
		return
	}
	leaf := st.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	r.CertSHA = hex.EncodeToString(sum[:])
	inter := x509.NewCertPool()
	for _, c := range st.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: sni, Intermediates: inter})
	ok := err == nil
	r.CertOK = &ok
}

func (p *Prober) udp(ctx context.Context, c Check) error {
	conn, err := p.dialer().DialContext(ctx, "udp", c.Addr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	msg := make([]byte, 32)
	copy(msg, UDPMagic)
	_, _ = rand.Read(msg[len(UDPMagic):])
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	if _, err := conn.Write(msg); err != nil {
		return err
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	if string(buf[:n]) != string(msg) {
		return errors.New("unexpected udp reply")
	}
	return nil
}

func (p *Prober) quic(ctx context.Context, c Check, r *Result) error {
	// Resolve and filter through a UDP "dial", which sends nothing.
	probe, err := p.dialer().DialContext(ctx, "udp", c.Addr)
	if err != nil {
		return err
	}
	raddr, ok := probe.RemoteAddr().(*net.UDPAddr)
	_ = probe.Close()
	if !ok {
		return errors.New("no udp address")
	}
	pc, err := platformListenUDP(p, raddr.IP.To4() != nil)
	if err != nil {
		return err
	}
	defer func() { _ = pc.Close() }()
	conf := measureTLS(c)
	if len(conf.NextProtos) == 0 {
		conf.NextProtos = []string{"h3"}
	}
	r.RemoteIP = raddr.IP.String()
	conn, err := quic.Dial(ctx, pc, raddr, conf, nil)
	if err != nil {
		return err
	}
	recordTLS(r, conn.ConnectionState().TLS, c.SNI)
	return conn.CloseWithError(0, "")
}

func (p *Prober) https(ctx context.Context, c Check, r *Result) error {
	tr := &http.Transport{
		DisableKeepAlives: true,
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{ServerName: c.SNI, InsecureSkipVerify: c.Insecure}, //nolint:gosec // signed per check
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if c.Addr != "" {
				addr = c.Addr
			}
			conn, err := p.dialer().DialContext(ctx, network, addr)
			if err == nil {
				r.RemoteIP = hostOf(conn.RemoteAddr())
			}
			return conn, err
		},
	}
	return p.download(ctx, tr, c, r)
}

// download fetches at most c.MaxBytes of c.URL through tr. r keeps the partial
// byte count on failure: a transfer frozen after some kilobytes is a finding.
func (p *Prober) download(ctx context.Context, tr *http.Transport, c Check, r *Result) error {
	defer tr.CloseIdleConnections()
	limit := p.reserve(min(c.MaxBytes, MaxCheckBytes))
	if limit == 0 {
		return errBudget
	}
	var got int64
	defer func() { p.refund(limit - got) }()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL, nil)
	if err != nil {
		return err
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	r.Status, r.TTFBMS = resp.StatusCode, time.Since(start).Milliseconds()
	got, err = io.Copy(io.Discard, io.LimitReader(resp.Body, limit))
	r.Bytes = got
	return err
}

func hostOf(a net.Addr) string {
	h, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return ""
	}
	return h
}
