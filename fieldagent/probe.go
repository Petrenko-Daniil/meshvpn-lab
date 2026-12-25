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
// text, adapter names, interface indexes, or local addresses.
type Result struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"` // error class, see classify
	Attempts   int    `json:"attempts"`
	Successes  int    `json:"successes"`
	MS         int64  `json:"ms"`                // median of successful attempts
	TTFBMS     int64  `json:"ttfb_ms,omitempty"` // downloads
	Bytes      int64  `json:"bytes,omitempty"`
	Status     int    `json:"status,omitempty"`
	RemoteIP   string `json:"remote_ip,omitempty"`
	TLSVer     string `json:"tls_version,omitempty"`
	CertSHA    string `json:"cert_sha256,omitempty"`
	CertOK     *bool  `json:"cert_valid,omitempty"`
	BindResult string `json:"bind_result,omitempty"` // accepted, failed, or skipped
	ProbePath  string `json:"probe_path,omitempty"`  // local, physical, or unknown

	detail         string // for the local log only
	connectTimes   []int64
	obsLocalIP     netip.Addr
	obsRemoteIP    netip.Addr
	boundLocalAddr bool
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
	RoutePlan    string
	BindResult   string
	ProbePath    string
	Bypass       string
	binding      *probeBinding

	mu     sync.Mutex
	budget int64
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

func (p *Prober) dialContext(ctx context.Context, network, addr string) (net.Conn, attemptDiag, error) {
	diag := attemptDiag{bindResult: bindSkipped, connectMS: -1}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, diag, err
	}
	var ips []netip.Addr
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		ips = []netip.Addr{ip.Unmap()}
	} else {
		resolved, lookupErr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if lookupErr != nil {
			return nil, diag, lookupErr
		}
		if len(resolved) == 0 {
			return nil, diag, errors.New("no addresses")
		}
		ips = orderResolvedIPs(resolved, p.binding)
	}
	var firstErr error
	firstDiag := diag
	for i, ip := range ips {
		if !p.AllowPrivate && !publicAddr(ip) {
			return nil, diag, errBlocked
		}
		conn, d, dialErr := p.dialIP(ctx, network, ip, port)
		if dialErr == nil {
			return conn, d, nil
		}
		if i == 0 {
			firstErr, firstDiag = dialErr, d
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, firstDiag, firstErr
}

func (p *Prober) dialIP(ctx context.Context, network string, ip netip.Addr, port string) (net.Conn, attemptDiag, error) {
	ip = ip.Unmap()
	netFam := familyNetwork(network, ip)
	isTCP := netFam == "tcp4" || netFam == "tcp6" || netFam == "tcp"
	target := net.JoinHostPort(ip.String(), port)
	if p.binding == nil || ip.IsLoopback() {
		return dialPlain(ctx, p, netFam, target, ip, isTCP, bindSkipped)
	}
	return platformDialBound(ctx, p, netFam, target, ip, isTCP)
}

func (p *Prober) resolveUDPAddr(ctx context.Context, addr string) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := net.DefaultResolver.LookupPort(ctx, "udp", portStr)
	if err != nil {
		return nil, err
	}
	var ip netip.Addr
	if parsed, parseErr := netip.ParseAddr(host); parseErr == nil {
		ip = parsed.Unmap()
	} else {
		resolved, lookupErr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if lookupErr != nil {
			return nil, lookupErr
		}
		ordered := orderResolvedIPs(resolved, p.binding)
		if len(ordered) == 0 {
			return nil, errors.New("no udp address")
		}
		ip = ordered[0]
	}
	if !p.AllowPrivate && !publicAddr(ip) {
		return nil, errBlocked
	}
	return &net.UDPAddr{IP: ip.AsSlice(), Port: port}, nil
}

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
	rp := safeProbeRoutePlan()
	p.binding = rp.binding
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
	p.VPN, p.RoutePlan, p.BindResult, p.ProbePath, p.Bypass = finalizeProbeResults(rp, res, safeBestRouteClass)
	return res, budget - p.budget
}

func finalizeProbeResults(rp *routePlan, res []Result, routeCheck func(*routePlan, netip.Addr, netip.Addr, bool) routeClass) (vpn, plan, bindRes, probePath, bypass string) {
	if rp == nil {
		rp = &routePlan{vpn: "unknown", plan: routePlanQueryFailed}
	}
	udpByIP := make(map[netip.Addr]int64)
	minUDPMS := int64(-1)
	for _, r := range res {
		if r.Type != CheckUDP || !r.OK {
			continue
		}
		if minUDPMS < 0 || r.MS < minUDPMS {
			minUDPMS = r.MS
		}
		if r.obsRemoteIP.IsValid() {
			ip := r.obsRemoteIP.Unmap()
			if prev, ok := udpByIP[ip]; !ok || r.MS < prev {
				udpByIP[ip] = r.MS
			}
		}
	}
	for i := range res {
		r := &res[i]
		if r.BindResult == "" {
			r.BindResult = bindSkipped
		}
		if r.Error == "unsupported" || r.Error == "blocked_destination" || r.Attempts == 0 {
			continue
		}
		tcpConnectMS := int64(-1)
		if len(r.connectTimes) > 0 {
			tcpConnectMS = median(r.connectTimes)
		}
		udpRefMS := int64(-1)
		udpSameIP := false
		if r.obsRemoteIP.IsValid() {
			if ms, ok := udpByIP[r.obsRemoteIP.Unmap()]; ok {
				udpRefMS = ms
				udpSameIP = true
			}
		}
		if !udpSameIP && minUDPMS >= 0 {
			udpRefMS = minUDPMS
		}
		srcForRoute := r.obsLocalIP
		if !srcForRoute.IsValid() && r.boundLocalAddr && rp.binding != nil {
			srcForRoute = rp.binding.localNetipFor(r.obsRemoteIP)
		}
		var bestRC routeClass
		if routeCheck != nil && r.obsRemoteIP.IsValid() {
			bestRC = routeCheck(rp, srcForRoute, r.obsRemoteIP, r.BindResult == bindAccepted)
		}
		r.ProbePath = determineProbePath(pathObservation{
			vpn:             rp.vpn,
			routePlan:       rp.plan,
			bindResult:      r.BindResult,
			boundLocalAddr:  r.boundLocalAddr,
			localAddrClass:  rp.classifyAddr(r.obsLocalIP),
			bestRouteClass:  bestRC,
			ifaceBypassRisk: rp.bypassRiskFor(r.obsRemoteIP),
			tcpConnectMS:    tcpConnectMS,
			udpRefMS:        udpRefMS,
			udpSameIP:       udpSameIP,
		})
	}
	vpn = rp.vpn
	plan = rp.plan
	bindRes = aggregateBindResult(plan, res)
	probePath = aggregateProbePath(res)
	bypass = deriveBypass(plan, bindRes, probePath)
	return vpn, plan, bindRes, probePath, bypass
}

func (p *Prober) one(ctx context.Context, c Check) (r Result) {
	r = Result{ID: c.ID, Type: c.Type, BindResult: bindSkipped}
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
		var diag attemptDiag
		var err error
		switch c.Type {
		case CheckTCP:
			diag, err = p.tcp(actx, c, &r)
		case CheckTLS:
			diag, err = p.tls(actx, c, &r)
		case CheckUDP:
			diag, err = p.udp(actx, c, &r)
		case CheckQUIC:
			diag, err = p.quic(actx, c, &r)
		case CheckHTTPS:
			diag, err = p.https(actx, c, &r)
		case CheckTunnel:
			diag, err = p.tunnel(actx, c, &r)
		default:
			diag = attemptDiag{bindResult: bindSkipped, connectMS: -1}
			err = errors.New("unknown check type")
		}
		cancel()
		r.Attempts++
		r.BindResult = mergeBindResult(r.BindResult, diag.bindResult)
		if diag.boundLocalAddr {
			r.boundLocalAddr = true
		}
		if diag.localIP.IsValid() {
			r.obsLocalIP = diag.localIP
		}
		if diag.remoteIP.IsValid() {
			r.obsRemoteIP = diag.remoteIP
		}
		if diag.connectMS >= 0 {
			r.connectTimes = append(r.connectTimes, diag.connectMS)
		}
		if err != nil {
			r.Error, r.detail = classify(err), err.Error()
			if errors.Is(err, errBindFailure) {
				r.Error = "probe_bind_failed"
				r.BindResult = bindFailed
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

func (p *Prober) tcp(ctx context.Context, c Check, r *Result) (attemptDiag, error) {
	conn, diag, err := p.dialContext(ctx, "tcp", c.Addr)
	if err != nil {
		return diag, err
	}
	r.RemoteIP = hostOf(conn.RemoteAddr())
	return diag, conn.Close()
}

func (p *Prober) tls(ctx context.Context, c Check, r *Result) (attemptDiag, error) {
	raw, diag, err := p.dialContext(ctx, "tcp", c.Addr)
	if err != nil {
		return diag, err
	}
	defer func() { _ = raw.Close() }()
	r.RemoteIP = hostOf(raw.RemoteAddr())
	conn := tls.Client(raw, measureTLS(c))
	if err := conn.HandshakeContext(ctx); err != nil {
		return diag, fmt.Errorf("handshake: %w", err)
	}
	recordTLS(r, conn.ConnectionState(), c.SNI)
	return diag, nil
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

func (p *Prober) udp(ctx context.Context, c Check, r *Result) (attemptDiag, error) {
	conn, diag, err := p.dialContext(ctx, "udp", c.Addr)
	if err != nil {
		return diag, err
	}
	defer func() { _ = conn.Close() }()
	r.RemoteIP = hostOf(conn.RemoteAddr())
	msg := make([]byte, 32)
	copy(msg, UDPMagic)
	_, _ = rand.Read(msg[len(UDPMagic):])
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	if _, err := conn.Write(msg); err != nil {
		return diag, err
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		return diag, err
	}
	if string(buf[:n]) != string(msg) {
		return diag, errors.New("unexpected udp reply")
	}
	return diag, nil
}

func (p *Prober) quic(ctx context.Context, c Check, r *Result) (attemptDiag, error) {
	raddr, err := p.resolveUDPAddr(ctx, c.Addr)
	if err != nil {
		return attemptDiag{bindResult: bindSkipped, connectMS: -1}, err
	}
	dst, ok := netip.AddrFromSlice(raddr.IP)
	if !ok {
		return attemptDiag{bindResult: bindSkipped, connectMS: -1}, errors.New("no udp address")
	}
	dst = dst.Unmap()
	pc, diag, err := platformListenUDP(ctx, p, dst)
	if err != nil {
		return diag, err
	}
	defer func() { _ = pc.Close() }()
	conf := measureTLS(c)
	if len(conf.NextProtos) == 0 {
		conf.NextProtos = []string{"h3"}
	}
	r.RemoteIP = dst.String()
	conn, err := quic.Dial(ctx, pc, raddr, conf, nil)
	if err != nil {
		return diag, err
	}
	recordTLS(r, conn.ConnectionState().TLS, c.SNI)
	return diag, conn.CloseWithError(0, "")
}

func (p *Prober) https(ctx context.Context, c Check, r *Result) (attemptDiag, error) {
	var diagMu sync.Mutex
	diag := attemptDiag{bindResult: bindSkipped, connectMS: -1}
	tr := &http.Transport{
		DisableKeepAlives: true,
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{ServerName: c.SNI, InsecureSkipVerify: c.Insecure}, //nolint:gosec // signed per check
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if c.Addr != "" {
				addr = c.Addr
			}
			conn, d, err := p.dialContext(ctx, network, addr)
			diagMu.Lock()
			diag = d
			diagMu.Unlock()
			if err == nil {
				r.RemoteIP = hostOf(conn.RemoteAddr())
			}
			return conn, err
		},
	}
	err := p.download(ctx, tr, c, r)
	diagMu.Lock()
	out := diag
	diagMu.Unlock()
	return out, err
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
