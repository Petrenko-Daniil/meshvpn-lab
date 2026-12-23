package fieldagent_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"

	"meshvpn.local/engine/meshbox"
	"meshvpn.local/lab/fieldagent"
	"meshvpn.local/lab/fieldagent/collector"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

func download(n int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, n)) }
}

func TestProbes(t *testing.T) {
	web := httptest.NewTLSServer(download(100_000))
	defer web.Close()
	addr := web.Listener.Addr().String()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = collector.EchoUDP(pc) }()
	defer func() { _ = pc.Close() }()

	ql, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: web.TLS.Certificates, NextProtos: []string{"h3"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ql.Close() }()
	go func() {
		for {
			if _, err := ql.Accept(context.Background()); err != nil {
				return
			}
		}
	}()

	// A shadowsocks server from the engine stands in for a test node.
	port := freePort(t)
	const password = "not-a-real-password"
	raw, err := json.Marshal(map[string]any{
		"log": map[string]any{"disabled": true},
		"inbounds": []any{map[string]any{
			"type": "shadowsocks", "listen": "127.0.0.1", "listen_port": port,
			"method": "aes-128-gcm", "password": password,
		}},
		"outbounds": []any{map[string]any{"type": "direct"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	node, err := meshbox.New(meshbox.Options{RawConfig: raw})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = node.Close() }()

	checks := []fieldagent.Check{
		{ID: "tcp", Type: "tcp", Addr: addr, Count: 3},
		{ID: "tls", Type: "tls", Addr: addr, SNI: "example.com"},
		{ID: "udp", Type: "udp", Addr: pc.LocalAddr().String()},
		{ID: "quic", Type: "quic", Addr: ql.Addr().String(), SNI: "example.com"},
		{ID: "https", Type: "https", URL: web.URL, MaxBytes: 40_000, Insecure: true},
		{
			ID: "tunnel", Type: "tunnel", URL: web.URL, MaxBytes: 50_000, Insecure: true,
			Node: &fieldagent.Node{Protocol: "shadowsocks", Server: "127.0.0.1", Port: uint16(port), Secret: password, Method: "aes-128-gcm"}, //nolint:gosec // test port
		},
		{ID: "refused", Type: "tcp", Addr: "127.0.0.1:" + strconv.Itoa(freePort(t))},
	}
	// Through the node: a redirect is not followed, and a host name in the URL
	// is never resolved there, the node gets addr.
	var followed atomic.Int32
	inner := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Add(1) }))
	defer inner.Close()
	redirect := httptest.NewServer(http.RedirectHandler(inner.URL, http.StatusFound))
	defer redirect.Close()
	through := checks[5]
	through.ID, through.URL = "redirect", redirect.URL
	named := checks[5]
	named.ID, named.URL, named.Addr = "named", "https://no-such-host.invalid/", addr
	checks = append(checks, through, named)

	res, used := (&fieldagent.Prober{AllowPrivate: true}).Run(context.Background(), checks, fieldagent.MaxRunBytes)
	for _, r := range res[:6] {
		if !r.OK {
			t.Errorf("%s: %+v", r.ID, r)
		}
	}
	if res[0].Successes != 3 || res[1].CertSHA == "" || res[3].CertSHA == "" {
		t.Errorf("details: %+v", res)
	}
	if res[4].Bytes != 40_000 || res[5].Bytes != 50_000 {
		t.Errorf("byte limits: https %d tunnel %d used %d", res[4].Bytes, res[5].Bytes, used)
	}
	if res[6].OK || res[6].Error != "refused" {
		t.Errorf("refused: %+v", res[6])
	}
	if !res[7].OK || res[7].Status != http.StatusFound || followed.Load() != 0 {
		t.Errorf("redirect: %+v, followed %d", res[7], followed.Load())
	}
	if !res[8].OK || res[8].Bytes != 50_000 || used != 140_000+res[7].Bytes {
		t.Errorf("named: %+v, used %d", res[8], used)
	}
}

func TestExampleChecksAreValid(t *testing.T) {
	b, err := os.ReadFile("checks.example.json")
	if err != nil {
		t.Fatal(err)
	}
	var m fieldagent.Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m.V, m.Seq, m.Issued, m.Expires = 1, 1, 1, 2
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestRunByteBudget(t *testing.T) {
	web := httptest.NewTLSServer(download(10_000))
	defer web.Close()
	c := fieldagent.Check{ID: "a", Type: "https", URL: web.URL, MaxBytes: 10_000, Insecure: true, Count: 5}
	res, used := (&fieldagent.Prober{AllowPrivate: true}).Run(context.Background(), []fieldagent.Check{c}, 25_000)
	if used != 25_000 || res[0].Successes != 3 || res[0].Error != "budget" {
		t.Fatalf("used %d, %+v", used, res[0])
	}
}

func TestTimeoutAndPartialBytes(t *testing.T) {
	stall := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "16k then silence")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer stall.Close()
	c := fieldagent.Check{ID: "a", Type: "https", URL: stall.URL, MaxBytes: 1000, Insecure: true, TimeoutMS: 500}
	start := time.Now()
	res, _ := (&fieldagent.Prober{AllowPrivate: true}).Run(context.Background(), []fieldagent.Check{c}, 1000)
	if res[0].OK || res[0].Error != "timeout" || res[0].Bytes != 16 || time.Since(start) > 5*time.Second {
		t.Fatalf("%+v", res[0])
	}
}

func TestPrivateDestinationsBlocked(t *testing.T) {
	var checks []fieldagent.Check
	for i, a := range []string{"127.0.0.1:80", "192.168.1.1:80", "10.0.0.1:22", "100.64.0.1:80", "[::1]:80", "[fe80::1]:80", "169.254.169.254:80", "localhost:80"} {
		checks = append(checks, fieldagent.Check{ID: "c" + strconv.Itoa(i), Type: "tcp", Addr: a, TimeoutMS: 1000})
	}
	checks = append(checks,
		fieldagent.Check{ID: "udp", Type: "udp", Addr: "192.168.1.1:53"},
		fieldagent.Check{ID: "quic", Type: "quic", Addr: "192.168.1.1:443"},
		fieldagent.Check{ID: "tun", Type: "tunnel", URL: "http://192.168.1.1/", MaxBytes: 1,
			Node: &fieldagent.Node{Protocol: "trojan", Server: "192.168.1.2", Port: 443, Secret: "x"}},
	)
	// Tunnel targets: names the node would resolve, and internal addresses.
	node := &fieldagent.Node{Protocol: "trojan", Server: "192.0.2.2", Port: 443, Secret: "x"}
	for i, target := range [][2]string{
		{"http://internal.example.com/", ""},
		{"http://localhost/", ""},
		{"http://127.1/", ""},
		{"http://[::ffff:10.0.0.1]/", ""},
		{"https://www.example.com/", "10.0.0.1:443"},
		{"https://www.example.com/", "internal.example.com:443"},
		{"https://192.0.2.1/", "127.0.0.1:443"},
	} {
		checks = append(checks, fieldagent.Check{ID: "t" + strconv.Itoa(i), Type: "tunnel",
			URL: target[0], Addr: target[1], MaxBytes: 1, TimeoutMS: 1000, Node: node})
	}
	res, _ := (&fieldagent.Prober{}).Run(context.Background(), checks, 1000)
	for _, r := range res {
		if r.OK || r.Error != "blocked_destination" {
			t.Errorf("%s: %+v", r.ID, r)
		}
	}
}
