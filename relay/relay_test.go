package relay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func buildClientHelloRecord(sni string, extraExts ...struct {
	typ  uint16
	body []byte
}) []byte {
	var exts []byte
	if sni != "" {
		nameBytes := []byte(sni)
		sniBody := make([]byte, 2+1+2+len(nameBytes))
		binary.BigEndian.PutUint16(sniBody[0:2], uint16(1+2+len(nameBytes))) //nolint:gosec // test hostname < 256 bytes
		sniBody[2] = tlsSNIHostName
		binary.BigEndian.PutUint16(sniBody[3:5], uint16(len(nameBytes))) //nolint:gosec // test hostname < 256 bytes
		copy(sniBody[5:], nameBytes)

		ext := make([]byte, 4+len(sniBody))
		binary.BigEndian.PutUint16(ext[0:2], tlsExtServerName)
		binary.BigEndian.PutUint16(ext[2:4], uint16(len(sniBody))) //nolint:gosec // test extension length
		copy(ext[4:], sniBody)
		exts = append(exts, ext...)
	}
	for _, e := range extraExts {
		ext := make([]byte, 4+len(e.body))
		binary.BigEndian.PutUint16(ext[0:2], e.typ)
		binary.BigEndian.PutUint16(ext[2:4], uint16(len(e.body))) //nolint:gosec // test extension length
		copy(ext[4:], e.body)
		exts = append(exts, ext...)
	}

	var body []byte
	body = append(body, 0x03, 0x03)             // legacy_version
	body = append(body, make([]byte, 32)...)    // random
	body = append(body, 0x00)                   // session_id len
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher_suites: TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00)             // compression_methods: null
	if len(exts) > 0 {
		extLen := make([]byte, 2)
		binary.BigEndian.PutUint16(extLen, uint16(len(exts))) //nolint:gosec // test extension length
		body = append(body, extLen...)
		body = append(body, exts...)
	}

	hs := make([]byte, 4+len(body))
	hs[0] = tlsHandshakeClientHell
	bodyLen := len(body)
	hs[1] = byte((bodyLen >> 16) & 0xff) //nolint:gosec // masked to 8 bits
	hs[2] = byte((bodyLen >> 8) & 0xff)  //nolint:gosec // masked to 8 bits
	hs[3] = byte(bodyLen & 0xff)         //nolint:gosec // masked to 8 bits
	copy(hs[4:], body)

	return wrapTLSRecord(tlsContentTypeHandshk, 0x03, 0x01, hs)
}

func wrapTLSRecord(contentType, major, minor byte, payload []byte) []byte {
	rec := make([]byte, 5+len(payload))
	rec[0] = contentType
	rec[1] = major
	rec[2] = minor
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(payload))) //nolint:gosec // test payload length
	copy(rec[5:], payload)
	return rec
}

type chunkReader struct {
	data  []byte
	chunk int
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), c.chunk, len(c.data))
	copy(p, c.data[:n])
	c.data = c.data[n:]
	return n, nil
}

func TestReadClientHello_GoTLSAndFragmented(t *testing.T) {
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close() }()
	defer func() { _ = c2.Close() }()

	go func() {
		tc := tls.Client(c1, &tls.Config{
			ServerName:         "Allowed.Example.Test",
			InsecureSkipVerify: true, //nolint:gosec // loopback ClientHello capture only
		})
		_ = tc.Handshake()
		_ = tc.Close()
	}()

	info, err := ReadClientHello(c2, DefaultMaxClientHelloBytes)
	if err != nil {
		t.Fatalf("ReadClientHello: %v", err)
	}
	if info.ServerName != "allowed.example.test" {
		t.Fatalf("got SNI %q, want %q", info.ServerName, "allowed.example.test")
	}
	if info.HasECH {
		t.Fatalf("unexpected HasECH=true on standard ClientHello")
	}
	if len(info.Raw) == 0 {
		t.Fatal("empty Raw bytes")
	}

	// Split the same handshake payload across multiple 7-byte TLS records
	// and read it in 3-byte TCP chunks.
	hsPayload := info.Raw[5:]
	var multi []byte
	for len(hsPayload) > 0 {
		n := min(7, len(hsPayload))
		multi = append(multi, wrapTLSRecord(tlsContentTypeHandshk, 0x03, 0x01, hsPayload[:n])...)
		hsPayload = hsPayload[n:]
	}
	fragInfo, err := ReadClientHello(&chunkReader{data: multi, chunk: 3}, DefaultMaxClientHelloBytes)
	if err != nil {
		t.Fatalf("ReadClientHello fragmented: %v", err)
	}
	if fragInfo.ServerName != "allowed.example.test" {
		t.Fatalf("fragmented SNI = %q, want %q", fragInfo.ServerName, "allowed.example.test")
	}
	if !bytes.Equal(fragInfo.Raw, multi) {
		t.Fatal("fragmented Raw bytes did not match verbatim input")
	}
}

func TestReadClientHello_ECHFlag(t *testing.T) {
	raw := buildClientHelloRecord("outer.example.test", struct {
		typ  uint16
		body []byte
	}{typ: tlsExtECH, body: []byte{0x00, 0x01, 0x02}})

	info, err := ReadClientHello(bytes.NewReader(raw), DefaultMaxClientHelloBytes)
	if err != nil {
		t.Fatalf("ReadClientHello with ECH: %v", err)
	}
	if info.ServerName != "outer.example.test" || !info.HasECH {
		t.Fatalf("got (%q, hasECH=%v), want (outer.example.test, true)", info.ServerName, info.HasECH)
	}
}

func TestReadClientHello_Rejections(t *testing.T) {
	dupSNIBody := func() []byte {
		return []byte{
			0x00, 0x0c,
			0x00, 0x00, 0x03, 'a', '.', 'b',
			0x00, 0x00, 0x03, 'c', '.', 'd',
		}
	}

	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"http plaintext", []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), ErrNotTLS},
		{"bad record version", wrapTLSRecord(tlsContentTypeHandshk, 0x02, 0x00, []byte{1, 0, 0, 1, 0}), ErrNotTLS},
		{"server hello", wrapTLSRecord(tlsContentTypeHandshk, 0x03, 0x03, []byte{0x02, 0, 0, 4, 0, 0, 0, 0}), ErrMalformedClientHello},
		{"oversized record", []byte{tlsContentTypeHandshk, 0x03, 0x01, 0x40, 0x01}, ErrRecordTooLarge},
		{"no sni", buildClientHelloRecord(""), ErrNoSNI},
		{"ip literal v4", buildClientHelloRecord("127.0.0.1"), ErrMalformedClientHello},
		{"ip literal v6", buildClientHelloRecord("::1"), ErrMalformedClientHello},
		{"trailing dot", buildClientHelloRecord("example.test."), ErrMalformedClientHello},
		{"invalid char", buildClientHelloRecord("bad host.test"), ErrMalformedClientHello},
		{"duplicate sni ext", buildClientHelloRecord("a.example.test", struct {
			typ  uint16
			body []byte
		}{typ: tlsExtServerName, body: []byte{0x00, 0x04, 0x00, 0x00, 0x01, 'x'}}), ErrMalformedClientHello},
		{"duplicate host_name", buildClientHelloRecord("", struct {
			typ  uint16
			body []byte
		}{typ: tlsExtServerName, body: dupSNIBody()}), ErrMalformedClientHello},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ReadClientHello(bytes.NewReader(tc.data), DefaultMaxClientHelloBytes)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got err=%v, want %v", err, tc.want)
			}
		})
	}
}

func TestAllowlistsAndConfigValidation(t *testing.T) {
	da, err := NewDomainAllowlist([]string{"Exact.Example.Test", "*.wild.example.test"})
	if err != nil {
		t.Fatalf("NewDomainAllowlist: %v", err)
	}
	for _, ok := range []string{"exact.example.test", "EXACT.EXAMPLE.TEST", "a.wild.example.test", "a.b.wild.example.test"} {
		if !da.Allows(ok) {
			t.Errorf("expected %q allowed", ok)
		}
	}
	for _, bad := range []string{"wild.example.test", "notwild.example.test", "other.example.test", "127.0.0.1", "exact.example.test."} {
		if da.Allows(bad) {
			t.Errorf("expected %q rejected", bad)
		}
	}

	for _, badList := range [][]string{nil, {}, {"*"}, {"*."}, {"*.com"}, {".example.test"}, {"127.0.0.1"}, {"bad*.example.test"}} {
		if _, err := NewDomainAllowlist(badList); err == nil {
			t.Errorf("expected error for domain allowlist %v", badList)
		}
	}

	for _, badClients := range [][]netip.Prefix{
		nil,
		{netip.MustParsePrefix("0.0.0.0/0")},
		{netip.MustParsePrefix("::/0")},
		{netip.MustParsePrefix("192.0.2.0/24")},
		{netip.MustParsePrefix("127.0.0.0/7")},
		{netip.MustParsePrefix("::1/64")},
		{netip.MustParsePrefix("::ffff:127.0.0.1/128")},
	} {
		if _, err := NewClientAllowlist(badClients); err == nil {
			t.Errorf("expected error for client allowlist %v", badClients)
		}
	}

	loopbackResolver := StaticResolver(map[string]netip.Addr{"allowed.example.test": netip.MustParseAddr("127.0.0.1")})
	base := Config{
		ListenAddr:     "127.0.0.1:0",
		AllowedDomains: []string{"allowed.example.test"},
		AllowedClients: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		UpstreamPort:   8443,
		Resolver:       loopbackResolver,
	}

	badConfigs := []struct {
		name   string
		mutate func(*Config)
	}{
		{"wildcard listen", func(c *Config) { c.ListenAddr = "0.0.0.0:0" }},
		{"non-loopback listen", func(c *Config) { c.ListenAddr = "192.0.2.1:0" }},
		{"hostname listen", func(c *Config) { c.ListenAddr = "localhost:0" }},
		{"empty domains", func(c *Config) { c.AllowedDomains = nil }},
		{"empty clients", func(c *Config) { c.AllowedClients = nil }},
		{"zero port", func(c *Config) { c.UpstreamPort = 0 }},
		{"nil resolver", func(c *Config) { c.Resolver = nil }},
	}
	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.mutate(&cfg)
			if r, err := New(cfg); err == nil {
				_ = r.Close()
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func makeSelfSignedCert(t *testing.T, dnsNames ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        cert,
	}, pool
}

func startTLSEchoServer(t *testing.T, dnsNames ...string) (int, *x509.CertPool, func()) {
	t.Helper()
	cert, pool := makeSelfSignedCert(t, dnsNames...)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, pool, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func startTestRelay(t *testing.T, cfg Config) *Relay {
	t.Helper()
	r, err := New(cfg)
	if err != nil {
		t.Fatalf("relay.New: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := r.Serve(); err != nil {
			t.Errorf("relay.Serve: %v", err)
		}
	}()
	t.Cleanup(func() {
		_ = r.Close()
		<-done
	})
	return r
}

func TestRelay_EndToEndAndHalfClose(t *testing.T) {
	port, pool, stopSrv := startTLSEchoServer(t, "allowed.example.test", "sub.wild.example.test")
	defer stopSrv()

	loopback := netip.MustParseAddr("127.0.0.1")
	r := startTestRelay(t, Config{
		ListenAddr:     "127.0.0.1:0",
		AllowedDomains: []string{"allowed.example.test", "*.wild.example.test"},
		AllowedClients: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		UpstreamPort:   port,
		Resolver: StaticResolver(map[string]netip.Addr{
			"allowed.example.test":  loopback,
			"sub.wild.example.test": loopback,
		}),
	})

	for _, name := range []string{"allowed.example.test", "sub.wild.example.test"} {
		t.Run(name, func(t *testing.T) {
			conn, err := tls.Dial("tcp", r.Addr().String(), &tls.Config{
				ServerName: name,
				RootCAs:    pool,
				MinVersion: tls.VersionTLS12,
			})
			if err != nil {
				t.Fatalf("tls.Dial via relay: %v", err)
			}
			payload := bytes.Repeat([]byte("meshvpn-sni-relay-"), 64*1024) // ~1.1 MiB
			errCh := make(chan error, 1)
			go func() {
				_, werr := conn.Write(payload)
				if cerr := conn.CloseWrite(); werr == nil {
					werr = cerr
				}
				errCh <- werr
			}()
			got, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if werr := <-errCh; werr != nil {
				t.Fatalf("write: %v", werr)
			}
			_ = conn.Close()
			if !bytes.Equal(got, payload) {
				t.Fatalf("echo mismatch: got %d bytes, want %d", len(got), len(payload))
			}
		})
	}

	if r.Stats().BytesToUpstream.Load() == 0 || r.Stats().BytesToClient.Load() == 0 {
		t.Fatalf("expected non-zero byte counters: up=%d down=%d",
			r.Stats().BytesToUpstream.Load(), r.Stats().BytesToClient.Load())
	}
}

func TestRelay_PolicyRejections(t *testing.T) {
	port, pool, stopSrv := startTLSEchoServer(t, "allowed.example.test", "blocked.example.test")
	defer stopSrv()

	loopback := netip.MustParseAddr("127.0.0.1")
	r := startTestRelay(t, Config{
		ListenAddr:     "127.0.0.1:0",
		AllowedDomains: []string{"allowed.example.test", "escape.example.test"},
		AllowedClients: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		UpstreamPort:   port,
		Resolver: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "escape.example.test" {
				// RFC 5737 documentation IP (non-loopback) must be rejected before dial.
				return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
			}
			return []netip.Addr{loopback}, nil
		},
		HandshakeTimeout: 200 * time.Millisecond,
	})

	// Disallowed domain.
	if c, err := tls.Dial("tcp", r.Addr().String(), &tls.Config{
		ServerName: "blocked.example.test",
		RootCAs:    pool,
		MinVersion: tls.VersionTLS12,
	}); err == nil {
		_ = c.Close()
		t.Fatal("expected disallowed SNI to fail")
	}

	// Non-loopback resolved upstream.
	if c, err := tls.Dial("tcp", r.Addr().String(), &tls.Config{
		ServerName: "escape.example.test",
		RootCAs:    pool,
		MinVersion: tls.VersionTLS12,
	}); err == nil {
		_ = c.Close()
		t.Fatal("expected non-loopback resolved upstream to fail")
	}

	// Non-TLS input.
	raw, err := net.Dial("tcp", r.Addr().String())
	if err != nil {
		t.Fatalf("dial raw: %v", err)
	}
	_, _ = raw.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	_ = raw.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 16)
	_, _ = raw.Read(buf)
	_ = raw.Close()

	// Handshake timeout on idle client.
	idle, err := net.Dial("tcp", r.Addr().String())
	if err != nil {
		t.Fatalf("dial idle: %v", err)
	}
	_ = idle.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = idle.Read(buf)
	_ = idle.Close()

	// Wait briefly for relay goroutines to record counters.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if r.Stats().RejectedDomain.Load() >= 1 &&
			r.Stats().RejectedUpstream.Load() >= 1 &&
			r.Stats().RejectedTLS.Load() >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if r.Stats().RejectedDomain.Load() != 1 {
		t.Errorf("RejectedDomain = %d, want 1", r.Stats().RejectedDomain.Load())
	}
	if r.Stats().RejectedUpstream.Load() != 1 {
		t.Errorf("RejectedUpstream = %d, want 1", r.Stats().RejectedUpstream.Load())
	}
	if r.Stats().RejectedTLS.Load() != 2 {
		t.Errorf("RejectedTLS = %d, want 2", r.Stats().RejectedTLS.Load())
	}
}

func TestRelay_RejectsDisallowedClientIP(t *testing.T) {
	port, _, stopSrv := startTLSEchoServer(t, "allowed.example.test")
	defer stopSrv()

	r := startTestRelay(t, Config{
		ListenAddr:     "127.0.0.1:0",
		AllowedDomains: []string{"allowed.example.test"},
		// Narrow loopback prefix that excludes 127.0.0.1.
		AllowedClients: []netip.Prefix{netip.MustParsePrefix("127.0.0.2/32")},
		UpstreamPort:   port,
		Resolver:       StaticResolver(map[string]netip.Addr{"allowed.example.test": netip.MustParseAddr("127.0.0.1")}),
	})

	c, err := net.Dial("tcp", r.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := c.Read(b[:]); err == nil {
		t.Fatal("expected immediate close for disallowed client IP")
	}
	if r.Stats().RejectedClient.Load() != 1 {
		t.Errorf("RejectedClient = %d, want 1", r.Stats().RejectedClient.Load())
	}
}

func TestRelay_MaxConns(t *testing.T) {
	port, _, stopSrv := startTLSEchoServer(t, "allowed.example.test")
	defer stopSrv()

	r := startTestRelay(t, Config{
		ListenAddr:       "127.0.0.1:0",
		AllowedDomains:   []string{"allowed.example.test"},
		AllowedClients:   []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		UpstreamPort:     port,
		Resolver:         StaticResolver(map[string]netip.Addr{"allowed.example.test": netip.MustParseAddr("127.0.0.1")}),
		MaxConns:         1,
		HandshakeTimeout: 2 * time.Second,
	})

	hold, err := net.Dial("tcp", r.Addr().String())
	if err != nil {
		t.Fatalf("dial hold: %v", err)
	}
	defer func() { _ = hold.Close() }()

	// Wait until the relay has accepted and counted the first connection.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && r.Stats().ActiveConns.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if r.Stats().ActiveConns.Load() != 1 {
		t.Fatalf("ActiveConns = %d, want 1", r.Stats().ActiveConns.Load())
	}

	extra, err := net.Dial("tcp", r.Addr().String())
	if err != nil {
		t.Fatalf("dial extra: %v", err)
	}
	defer func() { _ = extra.Close() }()
	_ = extra.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := extra.Read(b[:]); err == nil {
		t.Fatal("expected second connection to be rejected at MaxConns=1")
	}
	if r.Stats().RejectedLimit.Load() < 1 {
		t.Errorf("RejectedLimit = %d, want >= 1", r.Stats().RejectedLimit.Load())
	}

	if !strings.HasPrefix(r.Addr().String(), "127.0.0.1:") {
		t.Errorf("listener escaped loopback: %s", r.Addr())
	}
}
