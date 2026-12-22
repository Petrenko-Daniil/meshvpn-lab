//go:build with_utls && with_quic

// Package loss_test runs the real client engine against a real meshbox node on
// loopback behind an in-process relay. No tc, no netem, no root, no TUN.
//
// UDP (Hysteria2) receives per-datagram drops; TCP (VLESS-REALITY) receives
// new-connection resets only, because TCP segment loss cannot be modeled
// honestly from a userspace loopback relay. Results for the two transports are
// NOT comparable. Enabled with MESHVPN_LOSS_BENCH=1; see README.md.
package loss_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/client/agent"
	"meshvpn.local/client/engine"
	"meshvpn.local/client/enroll"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/meshctl"
	"meshvpn.local/core/path"
	csync "meshvpn.local/core/sync"
	"meshvpn.local/engine/meshbox"
	"meshvpn.local/server/authority"
	"meshvpn.local/server/config"
	srvengine "meshvpn.local/server/engine"
	"meshvpn.local/server/keys"
	srvnode "meshvpn.local/server/node"
)

const (
	envGate = "MESHVPN_LOSS_BENCH"

	lossRealitySNI  = "reality.example"
	lossAttempts    = 10
	lossAttemptWait = 3 * time.Second
	lossBulkWait    = 90 * time.Second
	lossConnectSize = 1024
	lossBulkRuns    = 3
)

var lossLevels = []int{0, 1, 5, 15}

type lossTransport struct {
	name string
	tr   string // pathconf transport id
	udp  bool
	bulk int // bytes for the goodput download
}

var lossTransports = []lossTransport{
	{name: "hysteria2", tr: pathconf.TrHysteria2, udp: true, bulk: 4 << 20},
	{name: "vless-reality", tr: pathconf.TrRealityVision, udp: false, bulk: 4 << 20},
}

// lossRow is one measured cell.
type lossRow struct {
	transport  string
	udp        bool // true: per-datagram drop; false: new-connection reset only
	lossPct    int
	attempts   int
	successes  int
	connectMed time.Duration // median time of successful connects
	bulkBytes  int
	mbpsRuns   []float64
	bulkErr    string
	dropped    int64
}

func (r lossRow) goodput() (med, lo, hi float64) {
	if len(r.mbpsRuns) == 0 {
		return 0, 0, 0
	}
	v := slices.Clone(r.mbpsRuns)
	slices.Sort(v)
	return v[len(v)/2], v[0], v[len(v)-1]
}

// lossNet is the real stack: one meshbox node, its authority, an enrolled device.
type lossNet struct {
	pcFile  *pathconf.File // full bundle for the device
	sinkURL string
	visAddr string
	hy2Addr string
	stopAll func()
}

func TestLossRecovery(t *testing.T) {
	if os.Getenv(envGate) == "" {
		t.Skipf("set %s=1 to run the loss benchmark (real client engine, several minutes)", envGate)
	}

	var rows []lossRow
	for _, tr := range lossTransports {
		t.Run(tr.name, func(t *testing.T) {
			ln := startLossNetwork(t, tr)
			t.Run("direct", func(t *testing.T) {
				row := measureLossLevel(t, ln, tr, 0, false)
				rows = append(rows, row)
				t.Logf("row %s direct connect=%d/%d", tr.name, row.successes, row.attempts)
			})
			for _, pct := range lossLevels {
				t.Run(fmt.Sprintf("loss%d", pct), func(t *testing.T) {
					row := measureLossLevel(t, ln, tr, pct, true)
					rows = append(rows, row)
					med, lo, hi := row.goodput()
					if tr.udp {
						t.Logf("row %s datagram_loss=%d%% connect=%d/%d goodput_med=%.2f min=%.2f max=%.2f runs=%d datagrams_dropped=%d",
							tr.name, pct, row.successes, row.attempts, med, lo, hi, len(row.mbpsRuns), row.dropped)
					} else {
						t.Logf("row %s conn_reset_prob=%d%% connect=%d/%d goodput_med=%.2f min=%.2f max=%.2f runs=%d conns_reset=%d",
							tr.name, pct, row.successes, row.attempts, med, lo, hi, len(row.mbpsRuns), row.dropped)
					}
				})
			}
		})
	}

	printLossTable(os.Stdout, rows)
}

func printLossTable(w io.Writer, rows []lossRow) {
	var udpRows, tcpRows []lossRow
	for _, r := range rows {
		if r.udp {
			udpRows = append(udpRows, r)
		} else {
			tcpRows = append(tcpRows, r)
		}
	}
	if len(udpRows) > 0 && len(tcpRows) > 0 {
		_, _ = fmt.Fprintln(w, "NOTE: UDP and TCP tables use different fault models and are NOT comparable.")
	}
	if len(udpRows) > 0 {
		_, _ = fmt.Fprintln(w, "\n### UDP (per-datagram drop at loopback RTT)")
		printFaultRows(w, udpRows, "datagram loss", "datagrams dropped")
	}
	if len(tcpRows) > 0 {
		_, _ = fmt.Fprintln(w, "\n### TCP (new-connection reset only; NOT stream loss)")
		printFaultRows(w, tcpRows, "conn reset prob", "conns reset")
	}
}

func printFaultRows(w io.Writer, rows []lossRow, rateHeader, countHeader string) {
	_, _ = fmt.Fprintf(w, "| transport | %s | connect ok | connect median | bulk | goodput Mbit/s median (min-max, runs) | bulk error | %s |\n",
		rateHeader, countHeader)
	_, _ = fmt.Fprintln(w, "|---|---|---|---|---|---|---|---|")
	for _, r := range rows {
		med := "-"
		if r.successes > 0 {
			med = r.connectMed.Round(time.Millisecond).String()
		}
		gpMed, lo, hi := r.goodput()
		gp := "-"
		if len(r.mbpsRuns) > 0 {
			gp = fmt.Sprintf("%.2f (%.2f-%.2f, %d runs)", gpMed, lo, hi, len(r.mbpsRuns))
		}
		errs := r.bulkErr
		if errs == "" {
			errs = "-"
		}
		_, _ = fmt.Fprintf(w, "| %s | %d%% | %d/%d | %s | %d KiB | %s | %s | %d |\n",
			r.transport, r.lossPct, r.successes, r.attempts, med, r.bulkBytes>>10, gp, errs, r.dropped)
	}
}

func TestPrintLossTableSeparatesFaultModels(t *testing.T) {
	var buf bytes.Buffer
	printLossTable(&buf, []lossRow{
		{transport: "hysteria2", udp: true, lossPct: 5, attempts: 10, successes: 10, connectMed: 100 * time.Millisecond, bulkBytes: 4 << 20, mbpsRuns: []float64{250}, dropped: 42},
		{transport: "vless-reality", udp: false, lossPct: 5, attempts: 10, successes: 9, connectMed: 200 * time.Millisecond, bulkBytes: 4 << 20, mbpsRuns: []float64{120}, dropped: 1},
	})
	out := buf.Bytes()
	for _, want := range [][]byte{
		[]byte("NOT comparable"),
		[]byte("datagram loss"),
		[]byte("datagrams dropped"),
		[]byte("conn reset prob"),
		[]byte("conns reset"),
	} {
		if !bytes.Contains(out, want) {
			t.Fatalf("table output missing %q:\n%s", want, out)
		}
	}
}

// measureLossLevel runs one client engine through the relay at the given fault
// rate: connect attempts first (fresh connection each), then bulk downloads.
// For UDP the relay drops datagrams; for TCP it resets new connections only.
func measureLossLevel(t *testing.T, ln *lossNet, tr lossTransport, pct int, viaRelay bool) lossRow {
	t.Helper()
	row := lossRow{transport: tr.name, udp: tr.udp, lossPct: pct, attempts: lossAttempts, bulkBytes: tr.bulk}
	if !viaRelay {
		row.transport = tr.name + " (direct control)"
	}

	port := upstreamPort(ln, tr)
	var relay *lossRelay
	if viaRelay {
		relay = newLossRelay(t, tr.udp, upstreamFor(ln, tr), uint64(pct)*7919+1) //nolint:gosec // small non-negative level, seed only
		relay.setPct(pct)
		port = relay.port()
	}

	pc := ln.filtered(t, tr.tr, port)
	kc := lossKernelConfig()
	ag := agent.New(agent.Config{Kernel: &kc, TickInterval: kc.TickInterval}, pc.Candidates())
	cli, err := engine.New(engine.Config{
		Decider:        ag.Decider(),
		Resolver:       pc.Resolve,
		ProbeTargetFor: pc.ProbeTargetOf,
		DialTimeout:    kc.DialTimeout,
		SampleInterval: kc.SampleInterval,
		ProbeConnIdle:  kc.ProbeConnIdle,
		LogLevel:       "error",
	})
	if err != nil {
		t.Fatalf("client engine.New: %v", err)
	}
	if err := cli.Start(); err != nil {
		_ = cli.Shutdown()
		t.Fatalf("client engine.Start: %v", err)
	}
	if err := ag.Start(cli); err != nil {
		_ = cli.Shutdown()
		t.Fatalf("agent.Start: %v", err)
	}
	defer func() {
		ag.Stop()
		_ = cli.Shutdown()
	}()

	proxyURL, _ := url.Parse("socks5://" + cli.ProxyAddr())
	newClient := func(timeout time.Duration) *http.Client {
		return &http.Client{
			Timeout:   timeout,
			Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		}
	}

	// Connect: a fresh proxied connection per attempt, small payload.
	var times []time.Duration
	for range lossAttempts {
		hc := newClient(lossAttemptWait)
		start := time.Now()
		ok := fetchBytes(hc, ln.sinkURL+"?n="+strconv.Itoa(lossConnectSize), lossConnectSize)
		if ok {
			row.successes++
			times = append(times, time.Since(start))
		}
		hc.CloseIdleConnections()
	}
	if len(times) > 0 {
		sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
		row.connectMed = times[len(times)/2]
	}

	// Goodput: one bulk download, measured end to end.
	for range lossBulkRuns {
		hc := newClient(lossBulkWait)
		start := time.Now()
		n, gErr := fetchN(hc, ln.sinkURL+"?n="+strconv.Itoa(tr.bulk))
		elapsed := time.Since(start)
		hc.CloseIdleConnections()
		switch {
		case gErr != nil:
			row.bulkErr = gErr.Error()
		case n != tr.bulk:
			row.bulkErr = fmt.Sprintf("short body %d of %d", n, tr.bulk)
		default:
			row.mbpsRuns = append(row.mbpsRuns, float64(n)*8/elapsed.Seconds()/1e6)
		}
	}
	if relay != nil {
		row.dropped = relay.dropped.Load()
	}
	return row
}

func upstreamPort(ln *lossNet, tr lossTransport) uint16 {
	return uint16(lossPortOf(upstreamFor(ln, tr))) //nolint:gosec // loopback port
}

func upstreamFor(ln *lossNet, tr lossTransport) string {
	if tr.udp {
		return ln.hy2Addr
	}
	return ln.visAddr
}

func fetchBytes(hc *http.Client, target string, want int) bool {
	n, err := fetchN(hc, target)
	return err == nil && n == want
}

func fetchN(hc *http.Client, target string) (int, error) {
	resp, err := hc.Get(target)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	n, err := io.Copy(io.Discard, resp.Body)
	return int(n), err
}

// lossKernelConfig shortens the path timers so a run fits in minutes, as the
// chaos test does, but keeps the real failure detection and hold-down logic.
func lossKernelConfig() path.Config {
	kc := path.DefaultConfig()
	kc.TickInterval = 50 * time.Millisecond
	kc.SampleInterval = 100 * time.Millisecond
	kc.DialTimeout = 800 * time.Millisecond
	kc.HedgeMin = 150 * time.Millisecond
	kc.HedgeMax = 400 * time.Millisecond
	kc.StallTimeout = 600 * time.Millisecond
	kc.RxGapTimeout = 600 * time.Millisecond
	kc.FreezeProbeAfter = 250 * time.Millisecond
	kc.ConfirmMin = 350 * time.Millisecond
	kc.ProbeTimeout = 800 * time.Millisecond
	kc.ProbeInterval = 250 * time.Millisecond
	kc.LatencyReprobe = 400 * time.Millisecond
	kc.ActiveProbeInterval = 800 * time.Millisecond
	kc.FailedBackoffMin = 250 * time.Millisecond
	kc.FailedBackoffMax = 1500 * time.Millisecond
	kc.RecoverWindow = 600 * time.Millisecond
	kc.RecoverWindowMax = 6 * time.Second
	kc.FlapForget = 30 * time.Second
	kc.LatencyMinDelta = 60 * time.Millisecond
	kc.LatencyHold = 500 * time.Millisecond
	kc.UpgradeHold = 10 * time.Second
	kc.MinPrimaryLife = 10 * time.Second
	kc.NewTLSInterval = 150 * time.Millisecond
	kc.ProbeConnIdle = 5 * time.Second
	return kc
}

// filtered returns the pathconf for one transport with its outbound dialing the relay.
func (ln *lossNet) filtered(t *testing.T, transport string, relayPort uint16) *pathconf.File {
	t.Helper()
	out := &pathconf.File{Version: ln.pcFile.Version, Probe: ln.pcFile.Probe}
	for _, entry := range ln.pcFile.Paths {
		if entry.Transport != transport {
			continue
		}
		var ob map[string]any
		if err := json.Unmarshal(entry.Outbound, &ob); err != nil {
			t.Fatalf("unmarshal outbound: %v", err)
		}
		ob["server_port"] = int(relayPort)
		raw, err := json.Marshal(ob)
		if err != nil {
			t.Fatalf("marshal outbound: %v", err)
		}
		entry.Outbound = raw
		out.Paths = append(out.Paths, entry)
	}
	if len(out.Paths) == 0 {
		t.Fatalf("no %s path in the device bundle", transport)
	}
	return out
}

// startLossNetwork brings up the authority, one meshbox node with both
// endpoints, and an enrolled device. It mirrors e2e/chaos_test.go for one node.
func startLossNetwork(t *testing.T, tr lossTransport) *lossNet {
	t.Helper()
	nowMs := time.Now().UnixMilli()
	clk := &lossClock{}
	clk.ms.Store(nowMs)
	tick := func(ms int64) { nowMs += ms; clk.ms.Store(nowMs) }
	rnd := lossRand{}
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "meshctl")
	devDir := filepath.Join(tmp, "client-dev")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)

	sinkPort := lossFreeTCPPort(t)
	sink := &bundle.ProbeSink{Address: []byte{127, 0, 0, 1}, Port: sinkPort}
	camoDest := lossRealityCamouflage(t, lossRealitySNI)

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
	authPub, authKS := initKeys("auth-keys", true)

	lossMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "init", "--name", "loss-bench", "--no-passphrase")
	tick(1000)
	lossMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"key", "add", "--authority-issuer", "--public-key", authPub.IssuerKey, "--label", "issuer-1")

	w, err := meshctl.OpenWorkspace(stateDir, clk.Now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var netID chain.Hash
	nb, err := hex.DecodeString(w.Config.NetworkID)
	if err != nil || len(nb) != len(netID) {
		t.Fatalf("decode network_id: %v", err)
	}
	copy(netID[:], nb)

	secretsPath := filepath.Join(tmp, "authority-secrets.json")
	lossMeshctl(t, nowMs, "--state-dir", stateDir, "authority", "secrets", "export", "--out", secretsPath)
	secGen, cfgSec, err := config.LoadAuthoritySecretsFile(secretsPath, netID)
	if err != nil {
		t.Fatal(err)
	}
	sec := authority.SecretsSnapshot{
		SecretGen:       secGen,
		HasCredSecret:   true,
		HasPseudoSecret: true,
		HasSubSecret:    true,
	}
	for dst, h := range map[*[32]byte]string{
		&sec.CredSecret:   cfgSec.CredSecretHex,
		&sec.PseudoSecret: cfgSec.PseudoSecretHex,
		&sec.SubSecret:    cfgSec.SubSecretHex,
	} {
		b, dErr := hex.DecodeString(h)
		if dErr != nil || len(b) != 32 {
			t.Fatalf("decode authority secret: %v", dErr)
		}
		copy(dst[:], b)
	}

	authAddr := "127.0.0.1:" + strconv.Itoa(int(lossFreeTCPPort(t)))
	authURL := "https://" + authAddr
	authPeer := config.AuthorityPeer{NodeID: authPub.NodeID, URL: authURL, SignKey: authPub.SignKey}
	enrollAuth := enroll.Authority{URL: authURL, PinKey: authPub.SignKey, PinID: authPub.NodeID}

	limits := csync.DefaultRateLimits()
	limits.GetBundle = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
	limits.GetBundleChallenge = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
	limits.GetBundleChallengePreAuth = csync.RateLimitRule{RatePerMin: 600, Burst: 100}

	authSrv, err := authority.NewServer(authority.ServerConfig{
		Compiler:      &authority.DefaultCompiler{Rand: rnd, ProbeSink: sink},
		NetworkID:     netID,
		AuthorityID:   authKS.NodeID,
		SignKey:       authKS.SignKey,
		IssuerKey:     *authKS.IssuerKey,
		ListenAddr:    authAddr,
		SyncInterval:  time.Hour,
		Store:         csync.NewMemStore(),
		Clock:         clk,
		Rand:          rnd,
		RateLimiter:   csync.NewRateLimiter(clk, limits),
		Secrets:       sec,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatalf("authority.NewServer: %v", err)
	}
	if err := authSrv.Start(ctx); err != nil {
		t.Fatalf("authority.Start: %v", err)
	}
	t.Cleanup(func() { _ = authSrv.Close() })

	lossMeshctl(t, nowMs, "--state-dir", stateDir, "authority", "add",
		"--url", authURL, "--sign-key", authPub.SignKey, "--node-id", authPub.NodeID)
	lossMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "sync", "push")

	tick(1000)
	lossAssertAccepted(t, lossMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"profile", "add", "--id", "p-vision", "--protocol", "vless",
		"--param", "security=reality",
		"--param", "sni="+lossRealitySNI,
		"--param", "flow="+compile.DefaultFlow,
		"--param", "dest="+camoDest))
	tick(1000)
	lossAssertAccepted(t, lossMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"profile", "add", "--id", "p-hy2", "--protocol", "hysteria2",
		"--param", "sni="+keys.Hy2ServerName))

	// The node advertises its real loopback ports; clients reach them via the relay.
	pub, ks := initKeys("node1-keys", false)
	_, markerAddr := lossMarker(t)
	visPort := lossFreeTCPPort(t)
	hy2Port := lossFreeUDPPort(t)
	visAddr := "127.0.0.1:" + strconv.Itoa(int(visPort))
	hy2Addr := "127.0.0.1:" + strconv.Itoa(int(hy2Port))

	tick(1000)
	lossAssertAccepted(t, lossMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"node", "add",
		"--sign-key", pub.SignKey, "--box-key", pub.BoxKey,
		"--role", "entry,exit", "--overlay", "100.64.0.10", "--region", "EU",
		"--endpoint", "ref=node1-vis,addr=127.0.0.1,port="+strconv.Itoa(int(visPort))+",profile=p-vision,bucket=default",
		"--endpoint", "ref=node1-hy2,addr=127.0.0.1,port="+strconv.Itoa(int(hy2Port))+",profile=p-hy2,bucket=default",
		"--reality-key", pub.RealityPublic,
		"--reality-short-id", "01020304",
		"--hy2-cert-sha256", pub.Hy2CertSHA256,
		"--hy2-pubkey", pub.Hy2PublicKey))

	mbSrv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatalf("meshbox.NewServer: %v", err)
	}
	eng, err := srvengine.NewAdapterWithOptions(mbSrv, ks, srvengine.Options{
		LogLevel:        "error",
		ProbeSinkTarget: markerAddr,
	})
	if err != nil {
		_ = mbSrv.Close()
		t.Fatalf("srvengine.NewAdapterWithOptions: %v", err)
	}
	nd, err := srvnode.NewDaemon(srvnode.Config{
		NetworkID:    netID,
		NodeID:       ks.NodeID,
		SignKey:      ks.SignKey,
		BoxKey:       ks.BoxKey,
		Authorities:  []config.AuthorityPeer{authPeer},
		PollInterval: time.Hour,
		StateDir:     filepath.Join(tmp, "node1-state"),
		Engine:       eng,
		Compiler:     &srvnode.DefaultCompiler{ProbeSink: sink},
		Clock:        clk,
		Rand:         rnd,
	})
	if err != nil {
		_ = eng.Close()
		t.Fatalf("srvnode.NewDaemon: %v", err)
	}
	runCtx, runCancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- nd.Run(runCtx) }()
	stopAll := func() {
		runCancel()
		<-done //nolint:errcheck // daemon result is not needed on stop
		_ = nd.Close()
		_ = eng.Close()
	}
	t.Cleanup(stopAll)

	lossWaitListening(t, visAddr, hy2Addr)

	userOut := lossMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "user", "add", "--name", "Loss")
	lossAssertAccepted(t, userOut)
	var userResp struct {
		UserID string `json:"user_id"`
	}
	if err := json.Unmarshal([]byte(userOut), &userResp); err != nil {
		t.Fatal(err)
	}
	userID, err := hex.DecodeString(userResp.UserID)
	if err != nil {
		t.Fatal(err)
	}
	devPK, err := enroll.GenerateKey(devDir, false)
	if err != nil {
		t.Fatal(err)
	}
	tick(1000)
	devOut := lossMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"device", "add", "--user", userResp.UserID,
		"--box-key", hex.EncodeToString(devPK[:]),
		"--kind", "linux", "--label", "loss-dev")
	lossAssertAccepted(t, devOut)
	var devResp struct {
		DeviceID string `json:"device_id"`
	}
	if err := json.Unmarshal([]byte(devOut), &devResp); err != nil {
		t.Fatal(err)
	}
	devID, err := hex.DecodeString(devResp.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("node SyncOnce: %v", err)
	}

	_, tok, err := csync.BundleToken(sec.SubSecret[:], userID, devID)
	if err != nil {
		t.Fatal(err)
	}
	mgr := enroll.NewManager(devDir)
	mgr.Store.WithClock(func() time.Time { return time.UnixMilli(clk.Now()) })
	inv := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(netID[:]),
		DeviceID:    devResp.DeviceID,
		BundleToken: tok,
		Authorities: []enroll.Authority{enrollAuth},
	}
	if _, err := mgr.Enroll(ctx, inv, false); err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	active, err := mgr.Store.LoadActiveVerified()
	if err != nil {
		t.Fatalf("LoadActiveVerified: %v", err)
	}
	fullPC, err := pathconf.FromBundle(active.Verified.View, active.Verified.Creds, hlc.New(clk.Now(), 0).Uint64())
	if err != nil {
		t.Fatalf("pathconf.FromBundle: %v", err)
	}
	hasTransport := false
	for _, p := range fullPC.Paths {
		hasTransport = hasTransport || p.Transport == tr.tr
	}
	if !hasTransport {
		t.Fatalf("bundle has no %s path", tr.tr)
	}

	return &lossNet{
		pcFile:  fullPC,
		sinkURL: "http://127.0.0.1:" + strconv.Itoa(int(sinkPort)) + "/bytes",
		visAddr: visAddr,
		hy2Addr: hy2Addr,
		stopAll: stopAll,
	}
}

// lossMarker serves the bulk-download endpoint behind the probe sink.
func lossMarker(t *testing.T) (*httptest.Server, netip.AddrPort) {
	t.Helper()
	chunk := bytes.Repeat([]byte("C"), 32*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/bytes" {
			http.NotFound(w, r)
			return
		}
		n := 65536
		if q := r.URL.Query().Get("n"); q != "" {
			if parsed, err := strconv.Atoi(q); err == nil && parsed > 0 && parsed <= 4<<20 {
				n = parsed
			}
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(n))
		rem := n
		for rem > 0 {
			writeN := min(rem, len(chunk))
			if _, err := w.Write(chunk[:writeN]); err != nil {
				return
			}
			rem -= writeN
		}
	}))
	t.Cleanup(srv.Close)
	return srv, netip.MustParseAddrPort(srv.Listener.Addr().String())
}

// lossRealityCamouflage starts the TLS 1.3 site that REALITY uses as its dest,
// with a certificate for sni. Same construction as e2e/subscription_test.go.
func lossRealityCamouflage(t *testing.T, sni string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: sni},
		DNSNames:     []string{sni},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "camouflage\n")
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

func lossWaitListening(t *testing.T, visAddr, hy2Addr string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", visAddr, 150*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("node VLESS listener %s not ready: %v", visAddr, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	// A bound UDP port cannot be probed by dialing; a second bind attempt failing means it is taken.
	deadline = time.Now().Add(5 * time.Second)
	for {
		probe, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: lossPortOf(hy2Addr)})
		if err != nil {
			break
		}
		_ = probe.Close()
		if time.Now().After(deadline) {
			t.Fatalf("node Hysteria2 listener %s not bound", hy2Addr)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func lossPortOf(addr string) int {
	_, p, _ := net.SplitHostPort(addr)
	n, _ := strconv.Atoi(p)
	return n
}

func lossMeshctl(t *testing.T, nowMs int64, args ...string) string {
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

func lossAssertAccepted(t *testing.T, out string) {
	t.Helper()
	var r struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.Status != "accepted" {
		t.Fatalf("meshctl resp = %q (%v), want accepted", out, err)
	}
}

const (
	// Disjoint from lab/e2e (20000..20999), lab/compat (21000..21999),
	// lab/load (23000..23999), server/ and client/ (24000..29999),
	// engine/meshbox (30000..32000), and below Linux's default ephemeral
	// outbound range (32768..60999).
	testPortMin = 22000
	testPortMax = 23000 // exclusive; covers 22000..22999 inclusive
)

var (
	usedTestPortsMu sync.Mutex
	nextTestPort    uint16 = testPortMin
	usedTestPorts          = map[uint16]bool{}
)

// reserveTestPort reserves a free port from a single pool shared across TCP and
// UDP callers outside the kernel's ephemeral outbound range. Probing both TCP
// and UDP4 prevents concurrent tests or outbound dials from colliding on the
// port before the listener binds. The reservation is released on test cleanup.
func reserveTestPort(t *testing.T) uint16 {
	t.Helper()
	for range testPortMax - testPortMin {
		usedTestPortsMu.Lock()
		p := nextTestPort
		nextTestPort++
		if nextTestPort >= testPortMax {
			nextTestPort = testPortMin
		}
		if usedTestPorts[p] {
			usedTestPortsMu.Unlock()
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			usedTestPortsMu.Unlock()
			continue
		}
		_ = ln.Close()
		pc, err := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", p))
		if err != nil {
			usedTestPortsMu.Unlock()
			continue
		}
		_ = pc.Close()
		usedTestPorts[p] = true
		usedTestPortsMu.Unlock()
		t.Cleanup(func() {
			usedTestPortsMu.Lock()
			delete(usedTestPorts, p)
			usedTestPortsMu.Unlock()
		})
		return p
	}
	t.Fatal("no free test port in reserved range")
	return 0
}

func lossFreeTCPPort(t *testing.T) uint16 {
	t.Helper()
	return reserveTestPort(t)
}

func lossFreeUDPPort(t *testing.T) uint16 {
	t.Helper()
	return reserveTestPort(t)
}

type lossClock struct {
	ms atomic.Int64
}

func (c *lossClock) Now() int64 { return c.ms.Load() }
func (c *lossClock) AfterFunc(delay int64, f func()) env.Timer {
	return time.AfterFunc(time.Duration(delay)*time.Millisecond, f)
}

type lossRand struct{}

func (lossRand) Uint64() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
}

func (r lossRand) IntN(n int) int {
	if n <= 0 {
		panic("IntN: non-positive n")
	}
	return int(r.Uint64() % uint64(n)) //nolint:gosec // n > 0 checked above
}

func (lossRand) Read(p []byte) (int, error) { return rand.Read(p) }
