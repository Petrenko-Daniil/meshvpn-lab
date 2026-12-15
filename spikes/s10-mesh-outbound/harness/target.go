// Package harness holds the local test bench of S10: HTTP target, Reality
// camouflage target, fault-injecting relay, Xray launcher and a minimal
// interruption meter. Everything listens on 127.0.0.0/8 and needs no root.
package harness

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Target is the HTTP server at the "exit side". Responses name the source
// address the request came from, which tells the meter which path (which
// Xray egress address) carried it.
type Target struct {
	Addr string
	srv  *http.Server
}

// StartTarget listens on addr (host:port, port may be 0).
func StartTarget(addr string) (*Target, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/generate_204", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/small", func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		fmt.Fprintf(w, "src=%s\n%s", host, strings.Repeat("x", 1024))
	})
	mux.HandleFunc("/bytes", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		w.Header().Set("Content-Length", strconv.Itoa(n))
		buf := make([]byte, 16<<10)
		for n > 0 {
			k := min(n, len(buf))
			if _, err := w.Write(buf[:k]); err != nil {
				return
			}
			n -= k
		}
	})
	// /stream sends rate bytes/s (default 1 MiB/s) in 32 KiB chunks for up to 10 min.
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		rate, _ := strconv.Atoi(r.URL.Query().Get("rate"))
		if rate <= 0 {
			rate = 1 << 20
		}
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		w.Header().Set("X-Src", host)
		fl, _ := w.(http.Flusher)
		chunk := make([]byte, 32<<10)
		interval := time.Duration(float64(time.Second) * float64(len(chunk)) / float64(rate))
		t := time.NewTicker(interval)
		defer t.Stop()
		deadline := time.Now().Add(10 * time.Minute)
		for time.Now().Before(deadline) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
			select {
			case <-r.Context().Done():
				return
			case <-t.C:
			}
		}
	})
	t := &Target{Addr: ln.Addr().String(), srv: &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}}
	go func() { _ = t.srv.Serve(ln) }()
	return t, nil
}

// Close stops the server.
func (t *Target) Close() error { return t.srv.Close() }

// StartTLSTarget runs a TLS 1.3 server with a throwaway self-signed
// certificate. It is the Reality "target" (camouflage site) for local runs.
func StartTLSTarget(addr, serverName string) (string, func(), error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: serverName},
		DNSNames:     []string{serverName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", nil, err
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	ln, err := tls.Listen("tcp", addr, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err != nil {
		return "", nil, err
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "camouflage")
	}), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), func() { srv.Close() }, nil
}
