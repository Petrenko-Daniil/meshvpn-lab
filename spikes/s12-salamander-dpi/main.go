// Command s12-salamander-dpi drives one in-process Hysteria2 server+client
// round trip (plain or salamander-obfuscated) for issue #28: does an
// entropy-based / protocol-whitelist DPI policy (lab/censor RULE=udp-whitelist)
// let salamander's unrecognizable UDP through, or block it, compared to plain
// Hysteria2's recognizable QUIC long-header handshake?
//
// It binds the Hysteria2 server (and the client's outbound) to a real,
// non-loopback address (normally the address lab/censor/local.sh's pasta
// namespace assigns from the host's own default route) so that the
// lab/censor nftables rules, which never see 127.0.0.1 traffic, actually see
// the handshake. The echo target itself stays on loopback: only the outer
// Hysteria2/QUIC UDP datagrams need to cross the censored interface.
//
// Usage:
//
//	s12-salamander-dpi -mode=plain|salamander -bind=<ip> [-port=<n>] [-timeout=5s]
//
// Exits 0 and prints "ROUNDTRIP: ok" on a successful echo through the tunnel,
// exits 1 and prints "ROUNDTRIP: blocked (<reason>)" otherwise.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"strconv"
	"time"

	"meshvpn.local/engine/meshbox"
)

const sni = "hy2.test"

func main() {
	mode := flag.String("mode", "plain", "plain|salamander")
	bindIP := flag.String("bind", "", "non-loopback IPv4 to bind the Hysteria2 server and dial from the client (required)")
	port := flag.Uint("port", 0, "fixed Hysteria2 listen port (0 = auto-pick)")
	timeout := flag.Duration("timeout", 5*time.Second, "round-trip deadline")
	flag.Parse()

	if *bindIP == "" {
		log.Fatal("s12: -bind is required (a real, non-loopback IPv4)")
	}
	if *mode != "plain" && *mode != "salamander" {
		log.Fatalf("s12: -mode must be plain or salamander, got %q", *mode)
	}

	certPEM, keyPEM := generateSelfSignedCertPEM(sni, *bindIP)
	echoAddr := startEchoTCP()

	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		log.Fatalf("s12: NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		log.Fatalf("s12: Server.Start: %v", err)
	}
	defer func() { _ = srv.Close() }()

	const password = "s12-obfs-dpi-test-password" //nolint:gosec // G101: local test fixture, not a real credential
	inbound := meshbox.Hysteria2Inbound{
		Tag:        "hy2-in",
		ListenAddr: *bindIP,
		ListenPort: uint16(*port), //nolint:gosec // G115: a CLI flag this tool's own invoker controls, not attacker input
		Users:      []meshbox.User{{Key: "uid_1:d1", Password: password}},
		TLS: meshbox.TLSServerConfig{
			ServerName:  sni,
			Certificate: []string{certPEM},
			Key:         []string{keyPEM},
		},
		IgnoreClientBandwidth: true,
	}
	if *mode == "salamander" {
		inbound.ObfsType = "salamander"
		inbound.ObfsPassword = "s12-salamander-obfs-password"
	}
	if err := srv.UpsertInbound(inbound); err != nil {
		log.Fatalf("s12: UpsertInbound: %v", err)
	}
	hyPort, err := srv.InboundPort("hy2-in")
	if err != nil {
		log.Fatalf("s12: InboundPort: %v", err)
	}

	outbound := map[string]any{
		"type":        "hysteria2",
		"tag":         "proxy",
		"server":      *bindIP,
		"server_port": hyPort,
		"password":    password,
		"tls": map[string]any{
			"enabled":     true,
			"server_name": sni,
			"insecure":    true,
		},
	}
	if *mode == "salamander" {
		outbound["obfs"] = map[string]any{
			"type":     "salamander",
			"password": "s12-salamander-obfs-password",
		}
	}

	box, socksAddr, err := startClientBox(outbound)
	if err != nil {
		log.Fatalf("s12: startClientBox: %v", err)
	}
	defer func() { _ = box.Close() }()

	start := time.Now()
	conn, err := socks5Dial(socksAddr, echoAddr, *timeout)
	if err != nil {
		fmt.Printf("ROUNDTRIP: blocked (socks5/handshake: %v) mode=%s bind=%s port=%d elapsed=%s\n",
			err, *mode, *bindIP, hyPort, time.Since(start))
		os.Exit(1)
	}
	defer func() { _ = conn.Close() }()

	if err := echoRoundTrip(conn, *timeout); err != nil {
		fmt.Printf("ROUNDTRIP: blocked (echo: %v) mode=%s bind=%s port=%d elapsed=%s\n",
			err, *mode, *bindIP, hyPort, time.Since(start))
		os.Exit(1)
	}
	fmt.Printf("ROUNDTRIP: ok mode=%s bind=%s port=%d elapsed=%s\n", *mode, *bindIP, hyPort, time.Since(start))
}

// --- helpers (adapted from engine/meshbox/helpers_test.go for a standalone binary) ---

func startEchoTCP() string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatalf("s12: startEchoTCP: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

func startClientBox(outbound map[string]any) (*meshbox.Box, string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	socksPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	cfg := map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{
			map[string]any{
				"type":        "mixed",
				"tag":         "in",
				"listen":      "127.0.0.1",
				"listen_port": socksPort,
			},
		},
		"outbounds": []any{outbound},
		"route":     map[string]any{"final": "proxy"},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, "", err
	}
	b, err := meshbox.New(meshbox.Options{RawConfig: raw})
	if err != nil {
		return nil, "", fmt.Errorf("meshbox.New: %w", err)
	}
	if err := b.Start(); err != nil {
		_ = b.Close()
		return nil, "", fmt.Errorf("meshbox.Start: %w", err)
	}
	return b, fmt.Sprintf("127.0.0.1:%d", socksPort), nil
}

func socks5Dial(proxy, target string, timeout time.Duration) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxy, timeout)
	if err != nil {
		return nil, err
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	ip := net.ParseIP(host).To4()
	req := []byte{5, 1, 0, 5, 1, 0, 1}
	req = append(req, ip...)
	req = binary.BigEndian.AppendUint16(req, uint16(port)) //nolint:gosec // port from listener
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write(req); err != nil {
		_ = c.Close()
		return nil, err
	}
	resp := make([]byte, 12)
	if _, err := io.ReadFull(c, resp); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("socks reply: %w", err)
	}
	if resp[3] != 0 {
		_ = c.Close()
		return nil, fmt.Errorf("socks connect failed: %d", resp[3])
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func echoRoundTrip(c net.Conn, timeout time.Duration) error {
	_ = c.SetDeadline(time.Now().Add(timeout))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	msg := []byte("meshbox-s12-ping")
	if _, err := c.Write(msg); err != nil {
		return err
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if !bytes.Equal(got, msg) {
		return fmt.Errorf("echo mismatch: %q", got)
	}
	return nil
}

func generateSelfSignedCertPEM(cn, ip string) (certPEM, keyPEM string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatalf("s12: GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		IPAddresses:  []net.IP{net.ParseIP(ip), net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatalf("s12: CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		log.Fatalf("s12: MarshalECPrivateKey: %v", err)
	}
	cPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(cPEM), string(kPEM)
}
