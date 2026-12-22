//go:build with_utls && with_quic

package e2e_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	tun "github.com/sagernet/sing-tun"
	N "github.com/sagernet/sing/common/network"

	"meshvpn.local/client/engine"
	"meshvpn.local/client/enroll"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/extsub/parse"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/meshctl"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/path"
	"meshvpn.local/core/sync"
	"meshvpn.local/engine/meshbox"
	"meshvpn.local/server/authority"
	"meshvpn.local/server/config"
	srvengine "meshvpn.local/server/engine"
	"meshvpn.local/server/extsub/authfetch"
	"meshvpn.local/server/extsub/fetch"
	"meshvpn.local/server/keys"
	srvnode "meshvpn.local/server/node"
	"meshvpn.local/server/probesink"
)

const (
	// Documentation IP (RFC 5737) intercepted by each fake provider server and
	// redirected to its own loopback exit marker. The gateway's direct egress
	// cannot reach a marker server at this address, so any response proves the
	// traffic crossed that specific provider server.
	extMarkedTargetIP   = "198.51.100.80"
	extMarkedTargetPort = 80
	extMarkedTargetURL  = "http://198.51.100.80/whoami"

	extProviderVLESSHost = "vless.provider.example"
	extProviderHy2Host   = "hy2.provider.example"
	extRealitySNI        = "reality.example"
)

// fakeProvider runs a loopback-only third-party VPN provider: an HTTPS
// subscription endpoint serving a base64 URI list backed by two real meshbox
// servers (VLESS+Reality and Hysteria2), each with its own distinguishable
// exit marker.
type fakeProvider struct {
	subSrv    *httptest.Server
	subRoots  *x509.CertPool
	vlessBox  *meshbox.Box
	hy2Box    *meshbox.Box
	camoLn    net.Listener
	vlessHits atomic.Int64
	hy2Hits   atomic.Int64
	fetchHits atomic.Int64
	vlessPort uint16
	hy2Port   uint16
	vlessRef  []byte
	hy2Ref    []byte
}

func startFakeProvider(t *testing.T) *fakeProvider {
	t.Helper()
	fp := &fakeProvider{}

	vlessMarkerPort := startExitMarker(t, "exit=vless", &fp.vlessHits)
	hy2MarkerPort := startExitMarker(t, "exit=hysteria2", &fp.hy2Hits)

	// Camouflage TLS server for the VLESS+Reality handshake.
	camoCert, _, _ := selfSignedCert(t, extRealitySNI)
	camoLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{camoCert},
	})
	if err != nil {
		t.Fatalf("start reality camouflage listener: %v", err)
	}
	fp.camoLn = camoLn
	t.Cleanup(func() { _ = camoLn.Close() })
	go func() {
		for {
			c, aErr := camoLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()
	camoPort := uint16(camoLn.Addr().(*net.TCPAddr).Port) //nolint:gosec // OS ephemeral TCP port

	// Generate Reality X25519 keypair and Hysteria2 self-signed cert.
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate reality key: %v", err)
	}
	realityPriv := base64.RawURLEncoding.EncodeToString(xPriv.Bytes())
	realityPub := base64.RawURLEncoding.EncodeToString(xPriv.PublicKey().Bytes())
	const shortID = "01020304"

	_, hy2CertPEM, hy2KeyPEM := selfSignedCert(t, extProviderHy2Host)

	fp.vlessPort = extFreeTCPPort(t)
	fp.hy2Port = extFreeUDPPort(t)
	// Generate an ephemeral fake Hysteria2 password with a high Ref byte so a
	// deterministic VLESS UUID reliably sorts strictly before it (urltest
	// failover selects VLESS first and fails over to Hysteria2 when VLESS
	// stops).
	var hy2Pass, hy2URI string
	for range 64 {
		var passBuf [16]byte
		if _, err := rand.Read(passBuf[:]); err != nil {
			t.Fatalf("generate hy2 password: %v", err)
		}
		candPass := hex.EncodeToString(passBuf[:])
		candURI := extShareLink("hysteria2", fmt.Sprintf("%s@%s:%d?sni=%s&insecure=1#prov-hy2",
			candPass, extProviderHy2Host, fp.hy2Port, extProviderHy2Host))
		hy2Parsed, err := parse.Parse([]byte(candURI), parse.Options{AllowInsecureTLS: true})
		if err != nil || len(hy2Parsed.Endpoints) != 1 {
			t.Fatalf("parse hy2 URI: %v (%+v)", err, hy2Parsed)
		}
		ref := parse.External(hy2Parsed.Endpoints[0]).Ref
		if len(ref) > 0 && ref[0] >= 0x80 {
			hy2Pass = candPass
			hy2URI = candURI
			fp.hy2Ref = ref
			break
		}
	}
	if hy2Pass == "" {
		t.Fatal("could not pick a Hysteria2 password with high Ref byte")
	}

	var vlessUUID, vlessURI string
	for i := range 256 {
		candUUID := fmt.Sprintf("00000000-0000-4000-8000-%012x", i+1)
		candURI := extShareLink("vless", fmt.Sprintf("%s@%s:%d?security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&flow=xtls-rprx-vision#prov-vless",
			candUUID, extProviderVLESSHost, fp.vlessPort, extRealitySNI, realityPub, shortID))
		pr, pErr := parse.Parse([]byte(candURI), parse.Options{AllowInsecureTLS: true})
		if pErr != nil || len(pr.Endpoints) != 1 {
			t.Fatalf("parse vless URI: %v", pErr)
		}
		ref := parse.External(pr.Endpoints[0]).Ref
		if bytes.Compare(ref, fp.hy2Ref) < 0 {
			vlessUUID = candUUID
			vlessURI = candURI
			fp.vlessRef = ref
			break
		}
	}
	if vlessUUID == "" {
		t.Fatal("could not pick a VLESS UUID sorting before Hysteria2 Ref")
	}

	// Start VLESS+Reality provider server with marked exit.
	vlessCfg, err := json.Marshal(map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type":        "vless",
			"tag":         "prov-vless-in",
			"listen":      "127.0.0.1",
			"listen_port": fp.vlessPort,
			"users": []any{map[string]any{
				"name": "sub-user",
				"uuid": vlessUUID,
				"flow": "xtls-rprx-vision",
			}},
			"tls": map[string]any{
				"enabled":     true,
				"server_name": extRealitySNI,
				"reality": map[string]any{
					"enabled": true,
					"handshake": map[string]any{
						"server":      "127.0.0.1",
						"server_port": camoPort,
					},
					"private_key": realityPriv,
					"short_id":    []string{shortID},
				},
			},
		}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route": map[string]any{
			"rules": []any{map[string]any{
				"ip_cidr":          []string{extMarkedTargetIP + "/32"},
				"port":             []uint16{extMarkedTargetPort},
				"action":           "route",
				"outbound":         "direct",
				"override_address": "127.0.0.1",
				"override_port":    vlessMarkerPort,
			}},
			"final": "direct",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	fp.vlessBox, err = meshbox.New(meshbox.Options{RawConfig: vlessCfg})
	if err != nil {
		t.Fatalf("new vless provider box: %v", err)
	}
	if err := fp.vlessBox.Start(); err != nil {
		t.Fatalf("start vless provider box: %v", err)
	}
	t.Cleanup(fp.stopVLESS)

	// Start Hysteria2 provider server with marked exit.
	hy2Cfg, err := json.Marshal(map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type":                    "hysteria2",
			"tag":                     "prov-hy2-in",
			"listen":                  "127.0.0.1",
			"listen_port":             fp.hy2Port,
			"ignore_client_bandwidth": true,
			"users": []any{map[string]any{
				"name":     "sub-user",
				"password": hy2Pass,
			}},
			"tls": map[string]any{
				"enabled":     true,
				"certificate": strings.Split(strings.TrimSpace(hy2CertPEM), "\n"),
				"key":         strings.Split(strings.TrimSpace(hy2KeyPEM), "\n"),
			},
		}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route": map[string]any{
			"rules": []any{map[string]any{
				"ip_cidr":          []string{extMarkedTargetIP + "/32"},
				"port":             []uint16{extMarkedTargetPort},
				"action":           "route",
				"outbound":         "direct",
				"override_address": "127.0.0.1",
				"override_port":    hy2MarkerPort,
			}},
			"final": "direct",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	fp.hy2Box, err = meshbox.New(meshbox.Options{RawConfig: hy2Cfg})
	if err != nil {
		t.Fatalf("new hy2 provider box: %v", err)
	}
	if err := fp.hy2Box.Start(); err != nil {
		t.Fatalf("start hy2 provider box: %v", err)
	}
	t.Cleanup(func() { _ = fp.hy2Box.Close() })

	// HTTPS subscription endpoint serving the base64 URI list.
	payload := base64.StdEncoding.EncodeToString([]byte(vlessURI + "\n" + hy2URI + "\n"))
	fp.subSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fp.fetchHits.Add(1)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("ETag", `"sub-v1"`)
		w.Header().Set("Subscription-Userinfo", "upload=1024; download=2048; total=10737418240; expire=4102444800")
		_, _ = io.WriteString(w, payload)
	}))
	t.Cleanup(fp.subSrv.Close)

	fp.subRoots = x509.NewCertPool()
	fp.subRoots.AddCert(fp.subSrv.Certificate())
	return fp
}

func (fp *fakeProvider) stopVLESS() {
	if fp.vlessBox != nil {
		_ = fp.vlessBox.Close()
		fp.vlessBox = nil
	}
}

func startExitMarker(t *testing.T, label string, hits *atomic.Int64) uint16 {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, label)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	p, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	return uint16(p)
}

func selfSignedCert(t *testing.T, dnsName string) (tls.Certificate, string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	tlsCert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	return tlsCert, certPEM, keyPEM
}

func extShareLink(scheme, rest string) string { return scheme + "://" + rest }

type extClock struct {
	ms atomic.Int64
}

func (c *extClock) Now() int64 { return c.ms.Load() }
func (c *extClock) AfterFunc(delay int64, f func()) env.Timer {
	return time.AfterFunc(time.Duration(delay)*time.Millisecond, f)
}

type extTimeClock struct{ c *extClock }

func (t extTimeClock) Now() time.Time { return time.UnixMilli(t.c.Now()).UTC() }

type extRand struct{}

func (extRand) Uint64() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
}

func (r extRand) IntN(n int) int {
	if n <= 0 {
		panic("IntN: non-positive n")
	}
	return int(r.Uint64() % uint64(n)) //nolint:gosec // n > 0 checked above
}

func (extRand) Read(p []byte) (int, error) { return rand.Read(p) }

type extFixedDecider struct{ d path.Decision }

func (f extFixedDecider) Route(path.ConnMeta) path.Decision { return f.d }

func extRunMeshctl(t *testing.T, nowMs int64, args ...string) string {
	t.Helper()
	var out, errBuf bytes.Buffer
	app := &meshctl.App{
		Stdin:  bytes.NewReader(nil),
		Stdout: &out,
		Stderr: &errBuf,
		Now:    func() int64 { return nowMs },
		Rand:   rand.Reader,
	}
	if err := app.Execute(context.Background(), args); err != nil {
		t.Fatalf("meshctl %v failed: %v\nstderr: %s", args, err, errBuf.String())
	}
	return out.String()
}

func extAssertAccepted(t *testing.T, out string) {
	t.Helper()
	var r struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.Status != "accepted" {
		t.Fatalf("meshctl resp = %q (%v), want accepted", out, err)
	}
}

func extFreeTCPPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp ephemeral: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return uint16(port) //nolint:gosec // OS ephemeral port
}

func extFreeUDPPort(t *testing.T) uint16 {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp ephemeral: %v", err)
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	_ = c.Close()
	return uint16(port) //nolint:gosec // OS ephemeral port
}

func extEventually(t *testing.T, timeout time.Duration, fn func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last error
	for time.Now().Before(deadline) {
		if last = fn(); last == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("condition not met within %v: %v", timeout, last)
}

func extHTTPGet(c *http.Client, target string) (int, string, error) {
	resp, err := c.Get(target)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), err
}

func extSubmitOp(ctx context.Context, t *testing.T, authURL string, signKey crypto.PrivateKey, netID chain.Hash, rawOp []byte) {
	t.Helper()
	cert, err := keys.Ed25519LeafCert(signKey, extRand{}, time.Now())
	if err != nil {
		t.Fatalf("admin leaf cert: %v", err)
	}
	hc := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				Certificates:       []tls.Certificate{cert},
				InsecureSkipVerify: true, //nolint:gosec // loopback test authority
			},
		},
	}
	defer hc.CloseIdleConnections()
	reqBytes, err := (&sync.SubmitOpRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: bytes.Clone(netID[:]),
		Op:        rawOp,
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, authURL+sync.PathSubmitOp, bytes.NewReader(reqBytes))
	if err != nil {
		t.Fatal(err)
	}
	httpReq.Header.Set("Content-Type", "application/cbor")
	resp, err := hc.Do(httpReq)
	if err != nil {
		t.Fatalf("SubmitOp: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SubmitOp HTTP %d: %x", resp.StatusCode, body)
	}
	subResp, err := sync.DecodeSubmitOpResponse(body)
	if err != nil || subResp.Status != sync.SubmitAccepted {
		t.Fatalf("SubmitOp resp = (%+v, %v), want accepted", subResp, err)
	}
}

// TestEndToEndExternalSubGateway proves end-to-end third-party subscription
// delivery across real authority, authfetch, gateway node, and client engine:
//  1. A seat holder's traffic leaves through the fake provider (VLESS+Reality).
//  2. With the VLESS endpoint down, traffic fails over inside the seat to Hysteria2.
//  3. A non-holder does not receive the exit in its bundle, and even when
//     dialing the gateway's seat address directly with valid credentials is
//     refused and does not leak out directly or through the provider.
func TestEndToEndExternalSubGateway(t *testing.T) {
	nowMs := time.Now().UnixMilli()
	clk := &extClock{}
	clk.ms.Store(nowMs)
	tick := func(ms int64) { nowMs += ms; clk.ms.Store(nowMs) }
	rnd := extRand{}
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "meshctl")

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 1. Start fake loopback provider (HTTPS sub + VLESS+Reality + Hysteria2).
	prov := startFakeProvider(t)

	// Upstream /generate_204 probe target reachable through the provider servers.
	extProbeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/generate_204" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(extProbeSrv.Close)
	extProbeAddr := netip.MustParseAddrPort(extProbeSrv.Listener.Addr().String())

	// 2. Initialize authority and gateway node keys.
	initKeys := func(name string, auth bool) (*keys.PublicInfo, *keys.KeySet) {
		dir := filepath.Join(tmp, name)
		pub, err := keys.InitKeys(dir, keys.InitOptions{WithAuthority: auth, Rand: rand.Reader, Now: clk.Now})
		if err != nil {
			t.Fatalf("init %s keys: %v", name, err)
		}
		ks, err := keys.LoadKeys(dir)
		if err != nil {
			t.Fatalf("load %s keys: %v", name, err)
		}
		t.Cleanup(ks.Close)
		return pub, ks
	}
	authPub, authKS := initKeys("auth", true)
	gwPub, gwKS := initKeys("gateway", false)

	// 3. Bootstrap network, issuer key, secrets, gateway node, holder and non-holder users.
	extRunMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "init", "--name", "e2e-extsub", "--no-passphrase")
	tick(1000)
	extRunMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"key", "add", "--authority-issuer", "--public-key", authPub.IssuerKey, "--label", "issuer-1")

	w, err := meshctl.OpenWorkspace(stateDir, clk.Now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var netID chain.Hash
	nb, err := hex.DecodeString(w.Config.NetworkID)
	if err != nil || len(nb) != len(netID) {
		t.Fatalf("network_id: %v", err)
	}
	copy(netID[:], nb)

	secretsPath := filepath.Join(tmp, "authority-secrets.json")
	extRunMeshctl(t, nowMs, "--state-dir", stateDir, "authority", "secrets", "export", "--out", secretsPath)
	secGen, cfgSec, err := config.LoadAuthoritySecretsFile(secretsPath, netID)
	if err != nil {
		t.Fatal(err)
	}
	sec := authority.SecretsSnapshot{
		SecretGen:       secGen,
		HasCredSecret:   true,
		HasPseudoSecret: true,
		HasSubSecret:    true,
		HasExtsubSecret: true,
	}
	for dst, h := range map[*[32]byte]string{
		&sec.CredSecret:   cfgSec.CredSecretHex,
		&sec.PseudoSecret: cfgSec.PseudoSecretHex,
		&sec.SubSecret:    cfgSec.SubSecretHex,
		&sec.ExtsubSecret: cfgSec.ExtsubSecretHex,
	} {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 32 {
			t.Fatalf("decode authority secret: %v", err)
		}
		copy(dst[:], b)
	}

	// 4. Start real authority server with authfetch FileStore + StoreSnapshots.
	snapStore, err := authfetch.OpenFileStore(filepath.Join(tmp, "extsub-snaps"), extTimeClock{clk})
	if err != nil {
		t.Fatal(err)
	}
	sinkPort := extFreeTCPPort(t)
	sink := &bundle.ProbeSink{Address: []byte{127, 0, 0, 1}, Port: sinkPort}
	compiler := &authority.DefaultCompiler{Rand: rnd, ProbeSink: sink}
	authPort := extFreeTCPPort(t)
	authURL := "https://127.0.0.1:" + strconv.Itoa(int(authPort))
	authSrv, err := authority.NewServer(authority.ServerConfig{
		Compiler:      compiler,
		NetworkID:     netID,
		AuthorityID:   authKS.NodeID,
		SignKey:       authKS.SignKey,
		IssuerKey:     *authKS.IssuerKey,
		ListenAddr:    "127.0.0.1:" + strconv.Itoa(int(authPort)),
		SyncInterval:  time.Hour,
		Store:         sync.NewMemStore(),
		Clock:         clk,
		Rand:          rnd,
		Secrets:       sec,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	extSecrets := authfetch.SecretsFunc(authSrv.ExtsubSecret)
	compiler.Snapshots = authority.StoreSnapshots{
		Store:     snapStore,
		Secrets:   extSecrets,
		NetworkID: netID[:],
	}
	fetcher, err := authfetch.New(authfetch.Config{
		Self:      authKS.NodeID[:],
		NetworkID: netID[:],
		Clock:     extTimeClock{clk},
		Rand:      rand.Reader,
		Store:     snapStore,
		Secrets:   extSecrets,
		Parser:    authfetch.CoreParser{},
		FetchOptions: fetch.Options{
			AllowPrivate: true,
			TLSConfig:    &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: prov.subRoots},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := authSrv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authSrv.Close() })

	// Push trust chain and initial Network op to authority.
	extRunMeshctl(t, nowMs, "--state-dir", stateDir, "authority", "add",
		"--url", authURL, "--sign-key", authPub.SignKey, "--node-id", authPub.NodeID)
	extRunMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "sync", "push")

	// Provision gateway node (Hysteria2 client inbound) and two users: holder & non-holder.
	tick(1000)
	extAssertAccepted(t, extRunMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"profile", "add", "--id", "hy2-gw", "--protocol", "hysteria2", "--param", "sni="+keys.Hy2ServerName))
	gwHy2Port := extFreeUDPPort(t)
	tick(1000)
	extAssertAccepted(t, extRunMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"node", "add",
		"--sign-key", gwPub.SignKey, "--box-key", gwPub.BoxKey,
		"--role", "entry,exit", "--overlay", "100.64.0.10", "--region", "EU",
		"--endpoint", "ref=hy2-gw1,addr=127.0.0.1,port="+strconv.Itoa(int(gwHy2Port))+",profile=hy2-gw,bucket=default",
		"--hy2-cert-sha256", gwPub.Hy2CertSHA256,
		"--hy2-pubkey", gwPub.Hy2PublicKey))

	addUserAndDevice := func(name, label string) ([]byte, []byte, crypto.BoxPrivateKey) {
		tick(1000)
		uOut := extRunMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "user", "add", "--name", name)
		extAssertAccepted(t, uOut)
		var uResp struct {
			UserID string `json:"user_id"`
		}
		if err := json.Unmarshal([]byte(uOut), &uResp); err != nil {
			t.Fatal(err)
		}
		uID, _ := hex.DecodeString(uResp.UserID)
		boxSK, boxPK, err := crypto.GenerateBoxKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tick(1000)
		dOut := extRunMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
			"device", "add", "--user", uResp.UserID, "--box-key", hex.EncodeToString(boxPK[:]), "--kind", "linux", "--label", label)
		extAssertAccepted(t, dOut)
		var dResp struct {
			DeviceID string `json:"device_id"`
		}
		if err := json.Unmarshal([]byte(dOut), &dResp); err != nil {
			t.Fatal(err)
		}
		dID, _ := hex.DecodeString(dResp.DeviceID)
		return uID, dID, boxSK
	}

	holderUserID, holderDevID, holderBoxSK := addUserAndDevice("Alice", "alice-laptop")
	otherUserID, otherDevID, otherBoxSK := addUserAndDevice("Bob", "bob-laptop")

	// 5. Admin creates an http_url external subscription Resource and assigns seat 0
	//    on the gateway node to Alice (holderUserID).
	w, err = meshctl.OpenWorkspace(stateDir, clk.Now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	adminRec, err := w.ResolveAdminKey("", nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	adminPriv, err := adminRec.PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	adminPub := adminPriv.Public()
	adminKID := chain.KeyIDOf(chain.KeyTypeEd25519, adminPub[:])
	head, ok := authSrv.Store().ChainHead()
	if !ok {
		t.Fatal("authority has no chain head")
	}
	mine := authSrv.Store().OpsByAuthorAfter(adminKID, 0, 0, nil)
	var adminSeq uint64
	var adminPrev []byte
	if len(mine) > 0 {
		last := mine[len(mine)-1]
		adminSeq = last.Seq
		adminPrev = bytes.Clone(last.Hash[:])
	}
	submitAdminPut := func(entType uint8, entID []byte, fields map[uint64]any, deps [][]byte) oplog.Hash {
		tick(1000)
		adminSeq++
		rawFields := make(map[uint64]cbor.RawMessage, len(fields))
		for k, v := range fields {
			b, mErr := cbor.Marshal(v)
			if mErr != nil {
				t.Fatalf("marshal field %d: %v", k, mErr)
			}
			rawFields[k] = cbor.RawMessage(b)
		}
		op := &oplog.Op{
			Version:      1,
			Network:      bytes.Clone(netID[:]),
			Author:       oplog.SignerID{Key: bytes.Clone(adminKID[:])},
			Seq:          adminSeq,
			PrevByAuthor: adminPrev,
			TrustHead:    bytes.Clone(head[:]),
			Time:         hlc.New(clk.Now(), 0).Uint64(),
			Body:         oplog.OpBody{Entity: oplog.EntityRef{Type: entType, ID: bytes.Clone(entID)}, Action: oplog.ActionPut, Fields: rawFields},
			Deps:         deps,
		}
		if err := op.Sign(adminPriv); err != nil {
			t.Fatal(err)
		}
		raw, err := op.Encode()
		if err != nil {
			t.Fatal(err)
		}
		h, err := op.Hash()
		if err != nil {
			t.Fatal(err)
		}
		extSubmitOp(ctx, t, authURL, adminPriv, netID, raw)
		adminPrev = bytes.Clone(h[:])
		return h
	}

	nonce := bytes.Repeat([]byte{0x42}, extsub.ResourceIDSize)
	resID := oplog.CreatorID(oplog.LabelResourceID, adminKID[:], nonce)
	srcSealed, err := extsub.SealItem(rand.Reader, extsub.ItemContext{
		Secret:     sec.ExtsubSecret[:],
		NetworkID:  netID[:],
		ResourceID: resID,
		Gen:        secGen,
		Kind:       extsub.KindSource,
	}, &extsub.ExternalSourcePayload{
		Version: 1,
		URL:     prov.subSrv.URL + "/sub",
	})
	if err != nil {
		t.Fatal(err)
	}
	resOpHash := submitAdminPut(oplog.EntityResource, resID, map[uint64]any{
		oplog.ResourceLabel:            "fake-provider",
		oplog.ResourceProvider:         "fake-provider",
		oplog.ResourceKind:             uint64(1), // ext_sub
		oplog.ResourceSourceKind:       uint64(authfetch.SourceHTTPURL),
		oplog.ResourceSourceSealed:     srcSealed,
		oplog.ResourceSecretGen:        secGen,
		oplog.ResourceSourceGen:        uint64(1),
		oplog.ResourceDelivery:         uint64(1), // gateway
		oplog.ResourceCapacityMode:     uint64(1), // fixed
		oplog.ResourceCapacity:         uint64(2),
		oplog.ResourceCreatorKey:       bytes.Clone(adminKID[:]),
		oplog.ResourceIDNonce:          nonce,
		oplog.ResourceAllowInsecureTLS: true,
		oplog.ResourceStatus:           uint64(authfetch.StatusActive),
	}, nil)

	leaseID := oplog.SeatLeaseID(resID, 0, 1)
	_ = submitAdminPut(oplog.EntitySeatLease, leaseID[:], map[uint64]any{
		oplog.SeatResource:    resID,
		oplog.SeatIdx:         uint64(0),
		oplog.SeatEpoch:       uint64(1),
		oplog.SeatHolderKind:  oplog.HolderNode,
		oplog.SeatHolderID:    bytes.Clone(gwKS.NodeID[:]),
		oplog.SeatState:       uint64(oplog.SeatActive),
		oplog.SeatBeneficiary: bytes.Clone(holderUserID),
		oplog.SeatSourceGen:   uint64(1),
	}, [][]byte{bytes.Clone(resOpHash[:])})

	// 6. Run authority's authfetch tick to fetch the HTTPS subscription and store the snapshot.
	ost, err := authSrv.Store().OplogState(hlc.New(clk.Now(), 0))
	if err != nil {
		t.Fatal(err)
	}
	fetcher.SetOverlay(authfetch.OverlayPrefixesFromState(ost))
	resources := authfetch.ResourcesFromState(ost)
	if len(resources) != 1 {
		t.Fatalf("ResourcesFromState = %d, want 1", len(resources))
	}
	results := fetcher.Tick(ctx, resources, [][]byte{bytes.Clone(authKS.NodeID[:])})
	if len(results) != 1 || results[0].Err != nil || results[0].Health != extsub.HealthActive || len(results[0].Snapshot.Endpoints) != 2 {
		t.Fatalf("authfetch Tick = %+v, want active snapshot with 2 endpoints", results)
	}
	if prov.fetchHits.Load() != 1 {
		t.Fatalf("provider fetch hits = %d, want 1", prov.fetchHits.Load())
	}
	authSrv.InvalidateBundles()

	// 7. Start real gateway node daemon (srvnode.Daemon + srvengine.Adapter).
	sinkAddr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), sinkPort)
	sinkSrv := probesink.NewServer(probesink.NewHandler(nil))
	if err := sinkSrv.Start(sinkAddr.String(), nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sinkSrv.Close() })

	mbSrv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	extResolver := func(_ context.Context, host string) ([]netip.Addr, error) {
		switch strings.ToLower(strings.TrimSuffix(host, ".")) {
		case extProviderVLESSHost, extProviderHy2Host:
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		default:
			return nil, fmt.Errorf("unexpected host lookup %q", host)
		}
	}
	eng, err := srvengine.NewAdapterWithOptions(mbSrv, gwKS, srvengine.Options{
		LogLevel:        "error",
		ProbeSinkTarget: sinkAddr,
		ExtProbeTarget:  extProbeAddr,
		AllowPrivateExt: true,
		ExtResolver:     extResolver,
	})
	if err != nil {
		_ = mbSrv.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })

	nd, err := srvnode.NewDaemon(srvnode.Config{
		NetworkID:   netID,
		NodeID:      gwKS.NodeID,
		SignKey:     gwKS.SignKey,
		BoxKey:      gwKS.BoxKey,
		Authorities: []config.AuthorityPeer{{NodeID: authPub.NodeID, URL: authURL, SignKey: authPub.SignKey}},
		Engine:      eng,
		Compiler:    &srvnode.DefaultCompiler{ProbeSink: sink},
		Clock:       clk,
		Rand:        rnd,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nd.Close() })

	tick(1000)
	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("gateway SyncOnce: %v", err)
	}
	if skipped := eng.ExtSkipped(); len(skipped) != 0 {
		t.Fatalf("gateway skipped provider endpoints: %+v", skipped)
	}
	applied, ok := nd.LastApplied()
	if !ok || len(applied.ExtOutbounds) != 1 || len(applied.ExtOutbounds[0].Endpoints) != 2 {
		t.Fatalf("gateway DesiredNode ExtOutbounds = %+v, want 1 seat with 2 endpoints", applied.ExtOutbounds)
	}
	if applied.ExtOutbounds[0].Endpoints[0].Protocol != "vless" || applied.ExtOutbounds[0].Endpoints[1].Protocol != "hysteria2" {
		t.Fatalf("seat endpoint order = [%s, %s], want [vless, hysteria2]",
			applied.ExtOutbounds[0].Endpoints[0].Protocol, applied.ExtOutbounds[0].Endpoints[1].Protocol)
	}

	// 8. Fetch device bundles for Alice (seat holder) and Bob (non-holder) using real client enroll.AuthorityClient.
	authPin := enroll.Authority{URL: authURL, PinKey: authPub.SignKey, PinID: authPub.NodeID}
	authCli := enroll.NewAuthorityClient()
	fetchDeviceBundle := func(uID, dID []byte, boxSK crypto.BoxPrivateKey) (*bundle.Verified, *pathconf.File) {
		_, tok, err := sync.BundleToken(sec.SubSecret[:], uID, dID)
		if err != nil {
			t.Fatal(err)
		}
		gbResp, err := authCli.GetBundleWithPoP(ctx, authPin, &sync.GetBundleRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: netID[:],
			Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: dID},
		}, tok, boxSK[:])
		if err != nil || gbResp.Status != sync.BundleOK {
			t.Fatalf("device GetBundle = (%+v, %v)", gbResp, err)
		}
		nowHLC := hlc.New(clk.Now(), 0).Uint64()
		vb, err := bundle.Verify(gbResp.Bundle, bundle.Recipient{
			NetworkID: netID[:], Kind: bundle.AudienceDevice, ID: dID, BoxKey: boxSK[:],
		}, nil, nowHLC)
		if err != nil {
			t.Fatalf("bundle.Verify: %v", err)
		}
		pc, err := pathconf.FromBundle(vb.View, vb.Creds, nowHLC)
		if err != nil {
			t.Fatalf("pathconf.FromBundle: %v", err)
		}
		return vb, pc
	}

	_, holderPC := fetchDeviceBundle(holderUserID, holderDevID, holderBoxSK)
	otherVB, otherPC := fetchDeviceBundle(otherUserID, otherDevID, otherBoxSK)

	// Find the holder's gateway seat path.
	extPathSuffix := "@" + hex.EncodeToString(compile.ExtExitPathID(resID, 0))
	var holderSeatEntry *pathconf.Entry
	for i := range holderPC.Paths {
		if strings.HasSuffix(string(holderPC.Paths[i].ID), extPathSuffix) {
			holderSeatEntry = &holderPC.Paths[i]
			break
		}
	}
	if holderSeatEntry == nil {
		t.Fatalf("holder pathconf missing gateway seat path (*%s): %+v", extPathSuffix, holderPC.Paths)
	}

	// Non-holder bundle must contain zero trace of the gateway seat exit.
	extRef := compile.ExtExitRef(resID, 0)
	for _, n := range otherVB.View.Nodes {
		if bytes.Equal(n.Ref, extRef) {
			t.Fatalf("non-holder view leaked gateway exit node %x", extRef)
		}
	}
	for _, p := range otherPC.Paths {
		if len(p.Inner) > 0 || strings.HasSuffix(string(p.ID), extPathSuffix) {
			t.Fatalf("non-holder pathconf contains gateway seat path: %+v", p)
		}
	}

	startClient := func(pc *pathconf.File, targetPath path.PathID) *http.Client {
		var spec path.PathSpec
		for _, c := range pc.Candidates() {
			if c.Spec.ID == targetPath {
				spec = c.Spec
			}
		}
		if spec.ID == "" {
			t.Fatalf("path %q not found in candidates", targetPath)
		}
		cli, err := engine.New(engine.Config{
			Decider:        extFixedDecider{d: path.Decision{Path: spec.ID, Reason: path.ReasonPrimary}},
			Resolver:       pc.MarkedResolver(0),
			ProbeTargetFor: pc.ProbeTargetOf,
			DialTimeout:    5 * time.Second,
			LogLevel:       "error",
		})
		if err != nil {
			t.Fatalf("client engine.New: %v", err)
		}
		go func() {
			for range cli.Events() { //nolint:revive // drain
			}
		}()
		t.Cleanup(func() { _ = cli.Shutdown() })
		if err := cli.EnsurePaths(ctx, []path.PathSpec{spec}); err != nil {
			t.Fatalf("client EnsurePaths: %v", err)
		}
		if err := cli.Start(); err != nil {
			t.Fatalf("client Start: %v", err)
		}
		proxyURL, _ := url.Parse("socks5://" + cli.ProxyAddr())
		return &http.Client{
			Timeout:   8 * time.Second,
			Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		}
	}

	// (1) Seat holder's traffic leaves through the provider (VLESS+Reality first).
	holderHTTP := startClient(holderPC, holderSeatEntry.ID)
	extEventually(t, 10*time.Second, func() error {
		code, body, err := extHTTPGet(holderHTTP, extMarkedTargetURL)
		if err != nil || code != http.StatusOK || body != "exit=vless" {
			return fmt.Errorf("holder GET via VLESS: code=%d body=%q err=%w", code, body, err)
		}
		return nil
	})
	if prov.vlessHits.Load() == 0 {
		t.Fatal("VLESS provider marker received 0 hits")
	}
	if prov.hy2Hits.Load() != 0 {
		t.Fatalf("Hysteria2 provider marker received %d hits while VLESS was healthy", prov.hy2Hits.Load())
	}
	seatTag := compile.ExtOutboundTag(resID, 0)
	extEventually(t, 5*time.Second, func() error {
		if u := eng.SeatUsage()[seatTag]; u.Up == 0 || u.Down == 0 {
			return fmt.Errorf("gateway seat counters did not record traffic: %+v", u)
		}
		return nil
	})

	// (2) Stop the VLESS provider endpoint: traffic must fail over inside the seat to Hysteria2.
	prov.stopVLESS()
	extEventually(t, 15*time.Second, func() error {
		code, body, err := extHTTPGet(holderHTTP, extMarkedTargetURL)
		if err != nil || code != http.StatusOK || body != "exit=hysteria2" {
			return fmt.Errorf("holder GET failover to Hysteria2: code=%d body=%q err=%w", code, body, err)
		}
		return nil
	})
	if prov.hy2Hits.Load() == 0 {
		t.Fatal("Hysteria2 provider marker received 0 hits after VLESS went down")
	}

	// (3) Non-holder is refused on the gateway seat and does NOT leak out directly.
	// First prove the non-holder's own gateway credentials are valid (reaches gateway probe sink).
	otherNativeHTTP := startClient(otherPC, otherPC.Paths[0].ID)
	extEventually(t, 10*time.Second, func() error {
		code, _, err := extHTTPGet(otherNativeHTTP, "http://127.0.0.1:"+strconv.Itoa(int(sinkPort))+"/generate_204")
		if err != nil || code != http.StatusNoContent {
			return fmt.Errorf("non-holder native probe sink: code=%d err=%w", code, err)
		}
		return nil
	})

	// Forge a rogue pathconf for the non-holder combining Bob's valid gateway
	// outer hop with Alice's inner SOCKS5 hop to (ext_addr, 1080).
	roguePC := &pathconf.File{
		Version: pathconf.Version,
		Probe:   otherPC.Probe,
		Paths: []pathconf.Entry{{
			ID:        path.PathID("rogue-seat"),
			Entry:     otherPC.Paths[0].Entry,
			Exit:      holderSeatEntry.Exit,
			Transport: otherPC.Paths[0].Transport,
			PriorMS:   100,
			UDP:       otherPC.Paths[0].UDP,
			Outbound:  otherPC.Paths[0].Outbound,
			Inner:     holderSeatEntry.Inner,
		}},
	}
	if err := roguePC.Validate(); err != nil {
		t.Fatalf("rogue pathconf Validate: %v", err)
	}
	rogueHTTP := startClient(roguePC, "rogue-seat")

	// Attach a router tracker to the gateway to prove the non-holder's rogue
	// seat attempts are rejected before reaching any egress or seat outbound.
	leakTracker := &extGatewayTracker{}
	eng.Server().Box().Router().AppendTracker(leakTracker)

	hy2Before := prov.hy2Hits.Load()
	vlessBefore := prov.vlessHits.Load()
	rogueTargets := []string{
		extMarkedTargetURL,
		"http://127.0.0.1:" + strconv.Itoa(int(sinkPort)) + "/generate_204",
	}
	if directTarget := extStartExternalTarget(t, "exit=direct-leak"); directTarget != "" {
		rogueTargets = append(rogueTargets, directTarget)
	}
	for _, target := range rogueTargets {
		if code, body, err := extHTTPGet(rogueHTTP, target); err == nil {
			t.Fatalf("non-holder rogue seat request to %s unexpectedly succeeded: code=%d body=%q", target, code, body)
		}
	}
	if prov.hy2Hits.Load() != hy2Before || prov.vlessHits.Load() != vlessBefore {
		t.Fatalf("non-holder rogue request reached provider (vless %d->%d, hy2 %d->%d)",
			vlessBefore, prov.vlessHits.Load(), hy2Before, prov.hy2Hits.Load())
	}
	if gotDirect, gotExt := leakTracker.directHits.Load(), leakTracker.extHits.Load(); gotDirect != 0 || gotExt != 0 {
		t.Fatalf("non-holder rogue seat request leaked on gateway router (direct=%d, ext=%d)", gotDirect, gotExt)
	}
}

type extGatewayTracker struct {
	directHits atomic.Int64
	extHits    atomic.Int64
}

func (g *extGatewayTracker) record(out adapter.Outbound) {
	if out == nil {
		return
	}
	tag := out.Tag()
	switch {
	case tag == "direct":
		g.directHits.Add(1)
	case strings.HasPrefix(tag, "ext-") || tag == "__ext_direct":
		g.extHits.Add(1)
	}
}

func (g *extGatewayTracker) RoutedConnection(_ context.Context, conn net.Conn, _ adapter.InboundContext, _ adapter.Rule, out adapter.Outbound) net.Conn {
	g.record(out)
	return conn
}

func (g *extGatewayTracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn, _ adapter.InboundContext, _ adapter.Rule, out adapter.Outbound) N.PacketConn {
	g.record(out)
	return conn
}

func (g *extGatewayTracker) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	return nil
}

func extStartExternalTarget(t *testing.T, body string) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if !ip.Is4() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		l, err := net.Listen("tcp", netip.AddrPortFrom(ip, 0).String())
		if err != nil {
			continue
		}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		}))
		_ = srv.Listener.Close()
		srv.Listener = l
		srv.Start()
		t.Cleanup(srv.Close)
		return srv.URL
	}
	return ""
}
