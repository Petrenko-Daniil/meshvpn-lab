// Command fieldcollector serves the field test (lab/fieldagent/README.md).
//
//	fieldcollector init -dir D -host H [-port 18443]
//	fieldcollector add-tester -dir D -name N
//	fieldcollector serve -dir D [-udp-echo-port 18444]
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"meshvpn.local/lab/fieldagent"
	"meshvpn.local/lab/fieldagent/collector"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: fieldcollector init|add-tester|serve -dir DIR")
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	dir := fs.String("dir", "", "state directory (required)")
	host := fs.String("host", "", "init: public address testers connect to")
	port := fs.Int("port", 18443, "init: TCP port, 18000-18999")
	name := fs.String("name", "", "add-tester: tester name")
	echo := fs.Int("udp-echo-port", 0, "serve: also answer UDP probes on this port, 18000-18999")
	bind := fs.String("bind", "", "serve: listen address; default all interfaces")
	_ = fs.Parse(os.Args[2:])
	if *dir == "" {
		log.Fatal("-dir is required")
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = initDir(*dir, *host, *port)
	case "add-tester":
		err = addTester(*dir, *name)
	case "serve":
		err = serve(*dir, *bind, *echo)
	default:
		err = errors.New("unknown subcommand")
	}
	if err != nil {
		log.Fatal(err)
	}
}

func checkPort(p int) error {
	if p < 18000 || p > 18999 {
		return errors.New("port must be within 18000-18999")
	}
	return nil
}

func random() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func initDir(dir, host string, port int) error {
	if host == "" {
		return errors.New("-host is required")
	}
	if err := checkPort(port); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "cert.pem")); err == nil { //nolint:gosec // operator's own path
		return errors.New("already initialised: a new certificate would cut off every installed agent")
	}
	for _, d := range []string{dir, filepath.Join(dir, "data", "bin"), filepath.Join(dir, "reports")} {
		if err := os.MkdirAll(d, 0o700); err != nil { //nolint:gosec // operator's own path
			return err
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return err
	}
	// Clients pin the exact certificate, so names and dates are not checked.
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(3, 0, 0),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	base := (&url.URL{Scheme: "https", Host: net.JoinHostPort(host, strconv.Itoa(port)), Path: "/" + random() + "/"}).String()
	for name, b := range map[string][]byte{
		"cert.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		"key.pem":  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		"url":      []byte(base + "\n"),
		"testers":  nil,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil { //nolint:gosec // operator's own path
			return err
		}
	}
	fmt.Printf("initialised %s, port %d\n", dir, port)
	return nil
}

func load(dir string) (*url.URL, tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		return nil, cert, err
	}
	b, err := os.ReadFile(filepath.Join(dir, "url")) //nolint:gosec // own directory or operator path
	if err != nil {
		return nil, cert, err
	}
	u, err := url.Parse(strings.TrimSpace(string(b)))
	return u, cert, err
}

func addTester(dir, name string) error {
	if !collector.ValidName(name) {
		return errors.New("-name: 1-32 characters of a-z A-Z 0-9 _ -")
	}
	u, cert, err := load(dir)
	if err != nil {
		return err
	}
	testers := filepath.Join(dir, "testers")
	old, err := os.ReadFile(testers) //nolint:gosec // own directory or operator path
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(old), "\n") {
		if f := strings.Fields(line); len(f) > 0 && f[0] == name {
			return errors.New("tester exists: delete its line in the testers file to reissue")
		}
	}
	token := random()
	sum := sha256.Sum256(cert.Certificate[0])
	b, err := json.MarshalIndent(fieldagent.Config{CollectorURL: u.String(), CertSHA256: hex.EncodeToString(sum[:]), Token: token}, "", "  ")
	if err != nil {
		return err
	}
	out := filepath.Join(dir, "invites", name, "fieldtest.json")
	if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil { //nolint:gosec // operator's own path
		return err
	}
	if err := os.WriteFile(out, b, 0o600); err != nil { //nolint:gosec // operator's own path
		return err
	}
	old = append(old, []byte(name+" "+collector.TokenHash(token)+"\n")...)
	if err := os.WriteFile(testers, old, 0o600); err != nil { //nolint:gosec // operator's own path
		return err
	}
	fmt.Println("tester file:", out, "(send it privately, then delete it here)")
	return nil
}

func serve(dir, bind string, echo int) error {
	u, cert, err := load(dir)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return err
	}
	if err := checkPort(port); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if echo != 0 {
		if err := checkPort(echo); err != nil {
			return err
		}
		pc, err := net.ListenPacket("udp", net.JoinHostPort(bind, strconv.Itoa(echo)))
		if err != nil {
			return err
		}
		defer func() { _ = pc.Close() }()
		go func() { _ = collector.EchoUDP(pc) }()
	}
	srv := collector.HTTPServer(&collector.Server{
		Secret:      strings.Trim(u.Path, "/"),
		TestersFile: filepath.Join(dir, "testers"),
		DataDir:     filepath.Join(dir, "data"),
		ReportDir:   filepath.Join(dir, "reports"),
	})
	srv.Addr = net.JoinHostPort(bind, u.Port())
	srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	log.Printf("serving on port %d", port)
	if err := srv.ListenAndServeTLS("", ""); ctx.Err() == nil {
		return err
	}
	return nil
}
