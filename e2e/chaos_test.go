//go:build with_utls && with_quic

package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"runtime/pprof"
	"strconv"
	"strings"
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
	chaosRealitySNI = "reality.example"
)

type chaosNode struct {
	t         *testing.T
	name      string
	pub       *keys.PublicInfo
	ks        *keys.KeySet
	markerSrv *httptest.Server
	markerHit atomic.Int64
	eng       *srvengine.Adapter
	nd        *srvnode.Daemon
	cancel    context.CancelFunc
	done      chan error
	tcpProxy  *chaosTCPProxy
	udpProxy  *chaosUDPProxy
}

func (n *chaosNode) stop() {
	if n.cancel != nil {
		n.cancel()
		n.cancel = nil
	}
	if n.done != nil {
		if err := <-n.done; err != nil && !errors.Is(err, context.Canceled) {
			n.t.Logf("%s daemon exited with error: %v", n.name, err)
		}
		n.done = nil
	}
	if n.nd != nil {
		_ = n.nd.Close()
		n.nd = nil
	}
	if n.eng != nil {
		_ = n.eng.Close()
		n.eng = nil
	}
	if n.markerSrv != nil {
		n.markerSrv.Close()
		n.markerSrv = nil
	}
}

func startChaosMarker(t *testing.T, name string, hits *atomic.Int64) (*httptest.Server, netip.AddrPort) {
	t.Helper()
	chunk := bytes.Repeat([]byte("C"), 32*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/generate_204":
			w.WriteHeader(http.StatusNoContent)
		case "/bytes":
			n := 65536
			if q := r.URL.Query().Get("n"); q != "" {
				if parsed, err := strconv.Atoi(q); err == nil && parsed > 0 && parsed <= 1<<20 {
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
		case "/whoami":
			hits.Add(1)
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "node="+name+"\n")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, netip.MustParseAddrPort(srv.Listener.Addr().String())
}

// chaosKernelConfig derives a shortened path.Config from path.DefaultConfig()
// so all chaos phases (latency, loss, stall, repeated flapping, recovery, and
// anti-flap checks) complete well under 60 seconds while preserving the real
// failure detection and hold-down damping logic.
func chaosKernelConfig() path.Config {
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

type chaosFaultCtl interface {
	set(p chaosPolicy, dropExisting bool)
	addr() string
}

type tcpFaultCtl struct{ p *chaosTCPProxy }

func (c tcpFaultCtl) set(p chaosPolicy, dropExisting bool) { c.p.setPolicy(p, dropExisting) }
func (c tcpFaultCtl) addr() string                         { return c.p.addr() }

type udpFaultCtl struct{ p *chaosUDPProxy }

func (c udpFaultCtl) set(p chaosPolicy, dropExisting bool) { c.p.setPolicy(p, dropExisting) }
func (c udpFaultCtl) addr() string                         { return c.p.addr() }

// TestEndToEndChaosFailover runs a loopback-only chaos test against two real
// MeshVPN nodes (each serving VLESS+Reality+Vision and Hysteria2), a real
// authority, and a real client (client/agent + client/engine + core/path).
//
// Traffic passes exclusively through local TCP/UDP fault-injecting proxies
// (no netem, iptables, or remote servers). Each subtest injects latency, loss,
// stalls, repeated flapping, and a brief total outage, asserting failover,
// recovery, bounded switching (no endless flapping), and bounded goroutine/FD
// counts.
func TestEndToEndChaosFailover(t *testing.T) {
	nowMs := time.Now().UnixMilli()
	clk := &subE2EClock{}
	clk.ms.Store(nowMs)
	tick := func(ms int64) { nowMs += ms; clk.ms.Store(nowMs) }
	rnd := subE2ERand{}
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "meshctl")
	devDir := filepath.Join(tmp, "client-dev")

	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()

	// Allocate an unbound loopback port for the probe-sink convention; each
	// node redirects connections targeting 127.0.0.1:<sinkPort> to its own
	// local marker listener (compileProbeSink requires a loopback address).
	sinkPort := subE2EFreeTCPPort(t)
	sink := &bundle.ProbeSink{Address: []byte{127, 0, 0, 1}, Port: sinkPort}
	sinkURL := "http://127.0.0.1:" + strconv.Itoa(int(sinkPort)) + "/whoami"
	camoDest := subE2EStartRealityCamouflage(t, chaosRealitySNI)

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

	// Bootstrap network, issuer key, and authority secrets via meshctl.
	subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "init", "--name", "e2e-chaos", "--no-passphrase")
	tick(1000)
	subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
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
	subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "authority", "secrets", "export", "--out", secretsPath)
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

	authPort := subE2EFreeTCPPort(t)
	authAddr := "127.0.0.1:" + strconv.Itoa(int(authPort))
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

	subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "authority", "add",
		"--url", authURL, "--sign-key", authPub.SignKey, "--node-id", authPub.NodeID)
	subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "sync", "push")

	tick(1000)
	subE2EAssertAccepted(t, subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"profile", "add", "--id", "p-vision", "--protocol", "vless",
		"--param", "security=reality",
		"--param", "sni="+chaosRealitySNI,
		"--param", "flow="+compile.DefaultFlow,
		"--param", "dest="+camoDest))
	tick(1000)
	subE2EAssertAccepted(t, subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"profile", "add", "--id", "p-hy2", "--protocol", "hysteria2",
		"--param", "sni="+keys.Hy2ServerName))

	// Create two nodes whose advertised endpoints point to our local TCP/UDP
	// chaos proxies; each node listens on its own upstream ephemeral ports.
	mkNode := func(name, overlay string, seed uint64) *chaosNode {
		pub, ks := initKeys(name+"-keys", false)
		cn := &chaosNode{t: t, name: name, pub: pub, ks: ks}
		var markerAddr netip.AddrPort
		cn.markerSrv, markerAddr = startChaosMarker(t, name, &cn.markerHit)

		visPort := subE2EFreeTCPPort(t)
		hy2Port := subE2EFreeUDPPort(t)
		visAddr := "127.0.0.1:" + strconv.Itoa(int(visPort))
		hy2Addr := "127.0.0.1:" + strconv.Itoa(int(hy2Port))

		cn.tcpProxy = newChaosTCPProxy(t, visAddr, seed)
		cn.udpProxy = newChaosUDPProxy(t, hy2Addr, seed+1)

		tick(1000)
		subE2EAssertAccepted(t, subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
			"node", "add",
			"--sign-key", pub.SignKey, "--box-key", pub.BoxKey,
			"--role", "entry,exit", "--overlay", overlay, "--region", "EU",
			"--endpoint", "ref="+name+"-vis,addr=127.0.0.1,port="+strconv.Itoa(int(visPort))+",profile=p-vision,bucket=default",
			"--endpoint", "ref="+name+"-hy2,addr=127.0.0.1,port="+strconv.Itoa(int(hy2Port))+",profile=p-hy2,bucket=default",
			"--reality-key", pub.RealityPublic,
			"--reality-short-id", "01020304",
			"--hy2-cert-sha256", pub.Hy2CertSHA256,
			"--hy2-pubkey", pub.Hy2PublicKey))

		mbSrv, mErr := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
		if mErr != nil {
			t.Fatalf("%s meshbox.NewServer: %v", name, mErr)
		}
		eng, eErr := srvengine.NewAdapterWithOptions(mbSrv, ks, srvengine.Options{
			LogLevel:        "error",
			ProbeSinkTarget: markerAddr,
		})
		if eErr != nil {
			_ = mbSrv.Close()
			t.Fatalf("%s NewAdapterWithOptions: %v", name, eErr)
		}
		nd, nErr := srvnode.NewDaemon(srvnode.Config{
			NetworkID:    netID,
			NodeID:       ks.NodeID,
			SignKey:      ks.SignKey,
			BoxKey:       ks.BoxKey,
			Authorities:  []config.AuthorityPeer{authPeer},
			PollInterval: time.Hour,
			StateDir:     filepath.Join(tmp, name+"-state"),
			Engine:       eng,
			Compiler:     &srvnode.DefaultCompiler{ProbeSink: sink},
			Clock:        clk,
			Rand:         rnd,
		})
		if nErr != nil {
			_ = eng.Close()
			t.Fatalf("%s NewDaemon: %v", name, nErr)
		}
		runCtx, runCancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() {
			done <- nd.Run(runCtx)
		}()
		cn.eng = eng
		cn.nd = nd
		cn.cancel = runCancel
		cn.done = done
		t.Cleanup(cn.stop)

		// Wait until the node daemon binds its VLESS TCP listener.
		extEventually(t, 10*time.Second, func() error {
			select {
			case err := <-done:
				done <- err
				return fmt.Errorf("%s daemon exited early: %w", name, err)
			default:
			}
			c, dErr := net.DialTimeout("tcp", visAddr, 150*time.Millisecond)
			if dErr != nil {
				return fmt.Errorf("%s listener %s not ready: %w", name, visAddr, dErr)
			}
			_ = c.Close()
			return nil
		})
		// Ensure Hysteria2 UDP socket is also bound.
		extEventually(t, 5*time.Second, func() error {
			probe, dErr := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(hy2Port)})
			if dErr == nil {
				_ = probe.Close()
				return fmt.Errorf("%s UDP listener %s not bound yet", name, hy2Addr)
			}
			return nil
		})
		return cn
	}

	n1 := mkNode("node1", "100.64.0.10", 101)
	n2 := mkNode("node2", "100.64.0.11", 202)

	tick(1000)
	userOut := subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "user", "add", "--name", "Chaos")
	subE2EAssertAccepted(t, userOut)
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
	devOut := subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"device", "add", "--user", userResp.UserID,
		"--box-key", hex.EncodeToString(devPK[:]),
		"--kind", "linux", "--label", "chaos-dev")
	subE2EAssertAccepted(t, devOut)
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

	// Sync both nodes so they hold the newly added device credential.
	for _, cn := range []*chaosNode{n1, n2} {
		if err := cn.nd.SyncOnce(ctx); err != nil {
			t.Fatalf("%s SyncOnce: %v", cn.name, err)
		}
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

	// Rewrite each compiled outbound's server_port to point at our local chaos
	// proxy and keep node1 as the lower-prior primary candidate.
	buildFiltered := func(transport string, p1, p2 uint16) (*pathconf.File, path.PathID, path.PathID) {
		out := &pathconf.File{
			Version: fullPC.Version,
			Probe:   fullPC.Probe,
		}
		var id1, id2 path.PathID
		for _, entry := range fullPC.Paths {
			if entry.Transport != transport {
				continue
			}
			var ob map[string]any
			if err := json.Unmarshal(entry.Outbound, &ob); err != nil {
				t.Fatalf("unmarshal outbound %s: %v", entry.ID, err)
			}
			switch {
			case strings.EqualFold(entry.Entry, n1.pub.NodeID):
				ob["server_port"] = int(p1)
				entry.PriorMS = 50
				id1 = entry.ID
			case strings.EqualFold(entry.Entry, n2.pub.NodeID):
				ob["server_port"] = int(p2)
				entry.PriorMS = 150
				id2 = entry.ID
			default:
				continue
			}
			raw, err := json.Marshal(ob)
			if err != nil {
				t.Fatalf("marshal outbound %s: %v", entry.ID, err)
			}
			entry.Outbound = raw
			out.Paths = append(out.Paths, entry)
		}
		if len(out.Paths) != 2 || id1 == "" || id2 == "" {
			t.Fatalf("expected 2 %s paths (got %d, id1=%q, id2=%q)", transport, len(out.Paths), id1, id2)
		}
		return out, id1, id2
	}

	tcpFile, tcpID1, tcpID2 := buildFiltered(pathconf.TrRealityVision, n1.tcpProxy.port(), n2.tcpProxy.port())
	udpFile, udpID1, udpID2 := buildFiltered(pathconf.TrHysteria2, n1.udpProxy.port(), n2.udpProxy.port())

	t.Run("tcp_vless_reality", func(t *testing.T) {
		runChaosScenario(ctx, t, sinkURL, tcpFile, tcpID1, tcpID2, n1, n2, tcpFaultCtl{n1.tcpProxy}, tcpFaultCtl{n2.tcpProxy}, false)
	})
	t.Run("udp_hysteria2", func(t *testing.T) {
		runChaosScenario(ctx, t, sinkURL, udpFile, udpID1, udpID2, n1, n2, udpFaultCtl{n1.udpProxy}, udpFaultCtl{n2.udpProxy}, true)
	})
}

func runChaosScenario(
	parentCtx context.Context,
	t *testing.T,
	sinkURL string,
	pc *pathconf.File,
	id1, id2 path.PathID,
	n1, n2 *chaosNode,
	ctl1, ctl2 chaosFaultCtl,
	inProcQUIC bool,
) {
	t.Helper()
	t.Cleanup(func() {
		ctl1.set(chaosPolicy{}, true)
		ctl2.set(chaosPolicy{}, true)
	})
	ctl1.set(chaosPolicy{}, true)
	ctl2.set(chaosPolicy{}, true)

	kc := chaosKernelConfig()
	var (
		swMu     sync.Mutex
		switches []path.Switch
	)
	ag := agent.New(agent.Config{
		Kernel:       &kc,
		TickInterval: kc.TickInterval,
		OnSwitch: func(sw path.Switch) {
			swMu.Lock()
			switches = append(switches, sw)
			swMu.Unlock()
			t.Logf("switch key=%s %s -> %s reason=%s", sw.Key, sw.From, sw.To, sw.Reason)
		},
	}, pc.Candidates())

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

	proxyURL, _ := url.Parse("socks5://" + cli.ProxyAddr())
	hc := &http.Client{
		Timeout:   2500 * time.Millisecond,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
	}

	// Ensure cleanup runs before we check post-shutdown leaks.
	stopped := false
	stopClient := func() {
		if stopped {
			return
		}
		stopped = true
		hc.CloseIdleConnections()
		ag.Stop()
		_ = cli.Shutdown()
	}
	t.Cleanup(stopClient)

	nodeNameOf := func(id path.PathID) string {
		if id == id1 {
			return n1.name
		}
		return n2.name
	}
	ctlOf := func(id path.PathID) chaosFaultCtl {
		if id == id1 {
			return ctl1
		}
		return ctl2
	}
	otherOf := func(id path.PathID) path.PathID {
		if id == id1 {
			return id2
		}
		return id1
	}
	getWhoami := func() (string, time.Duration, error) {
		start := time.Now()
		code, body, gErr := extHTTPGet(hc, sinkURL)
		dur := time.Since(start)
		if gErr != nil {
			return "", dur, gErr
		}
		if code != http.StatusOK {
			return "", dur, fmt.Errorf("unexpected HTTP status %d body=%q", code, body)
		}
		return strings.TrimSpace(body), dur, nil
	}
	switchCount := func() int {
		swMu.Lock()
		defer swMu.Unlock()
		return len(switches)
	}

	// Baseline: verify traffic flows through node1 (lower prior).
	extEventually(t, 5*time.Second, func() error {
		who, _, gErr := getWhoami()
		if gErr != nil {
			return gErr
		}
		if who != "node="+n1.name {
			return fmt.Errorf("initial whoami=%q, want node=%s", who, n1.name)
		}
		return nil
	})
	baseG, baseFD := settleRuntime()
	t.Logf("baseline: goroutines=%d fds=%d primary=%s", baseG, baseFD, ag.Primary("tcp"))

	// Phase 1: Latency injection on node1 (180ms one-way => >=360ms RTT overhead).
	ctl1.set(chaosPolicy{latency: 180 * time.Millisecond}, false)
	var latOK int
	var latMax time.Duration
	for range 3 {
		who, dur, gErr := getWhoami()
		if gErr == nil && (who == "node="+n1.name || who == "node="+n2.name) {
			latOK++
			if dur > latMax {
				latMax = dur
			}
		}
	}
	if latOK == 0 {
		t.Fatalf("latency phase: zero successful requests out of 3")
	}
	t.Logf("phase 1 latency: ok=%d/3 max_dur=%v primary=%s", latOK, latMax, ag.Primary("tcp"))
	ctl1.set(chaosPolicy{}, false)

	// Phase 2: Partial packet/connection loss on node1 (75% drop).
	ctl1.set(chaosPolicy{dropPct: 75}, false)
	var lossOK int
	for range 8 {
		if _, _, gErr := getWhoami(); gErr == nil {
			lossOK++
		}
		time.Sleep(80 * time.Millisecond)
	}
	if lossOK == 0 {
		t.Fatalf("loss phase: client delivered zero requests under 75%% loss on node1")
	}
	t.Logf("phase 2 loss: ok=%d/8 primary=%s", lossOK, ag.Primary("tcp"))
	ctl1.set(chaosPolicy{}, false)

	// Phase 3: Stall (blackhole) the current primary while keeping sockets open.
	// Client must detect the stall via freeze/deep-probe and switch to the peer.
	cur := ag.Primary("tcp")
	if cur == "" {
		cur = id1
	}
	backup := otherOf(cur)
	ctlOf(cur).set(chaosPolicy{stall: true}, false)
	t.Logf("phase 3 stall: stalling %s, expecting switch to %s", nodeNameOf(cur), nodeNameOf(backup))

	// Drive requests while primary is stalled so the engine observes stalls
	// and routes subsequent connections to the healthy backup.
	extEventually(t, 8*time.Second, func() error {
		who, _, gErr := getWhoami()
		if gErr != nil {
			return fmt.Errorf("request during stall: %w", gErr)
		}
		if who != "node="+nodeNameOf(backup) {
			return fmt.Errorf("whoami=%q, want backup node=%s", who, nodeNameOf(backup))
		}
		if got := ag.Primary("tcp"); got != backup {
			return fmt.Errorf("primary=%s, want backup %s (hedged backup served request before primary switched)", got, backup)
		}
		return nil
	})
	ctlOf(cur).set(chaosPolicy{}, true)

	// Phase 4: Repeated server flapping on the current primary.
	flapTarget := ag.Primary("tcp")
	flapPeer := otherOf(flapTarget)
	t.Logf("phase 4 flap: flapping %s (peer=%s)", nodeNameOf(flapTarget), nodeNameOf(flapPeer))
	var flapOK int
	for i := range 5 {
		ctlOf(flapTarget).set(chaosPolicy{down: true}, true)
		if _, _, gErr := getWhoami(); gErr == nil {
			flapOK++
		}
		select {
		case <-parentCtx.Done():
			t.Fatal("parent context expired during flapping")
		case <-time.After(220 * time.Millisecond):
		}
		ctlOf(flapTarget).set(chaosPolicy{}, false)
		if _, _, gErr := getWhoami(); gErr == nil {
			flapOK++
		}
		t.Logf("flap cycle %d: primary=%s switches=%d", i+1, ag.Primary("tcp"), switchCount())
		time.Sleep(180 * time.Millisecond)
	}
	if flapOK == 0 {
		t.Fatalf("flap phase: client failed to serve any traffic while healthy peer was up")
	}

	// Verify stabilization: with both nodes healthy, client must not flap endlessly.
	ctl1.set(chaosPolicy{}, false)
	ctl2.set(chaosPolicy{}, false)
	extEventually(t, 4*time.Second, func() error {
		_, _, gErr := getWhoami()
		return gErr
	})
	time.Sleep(1500 * time.Millisecond)
	swSettled := switchCount()
	for range 6 {
		if _, _, gErr := getWhoami(); gErr != nil {
			t.Fatalf("post-flap steady request failed: %v", gErr)
		}
		time.Sleep(250 * time.Millisecond)
	}
	swAfterSteady := switchCount()
	if swAfterSteady != swSettled {
		t.Fatalf("client kept flapping after stabilization: switches %d -> %d", swSettled, swAfterSteady)
	}
	if swAfterSteady > 10 {
		t.Fatalf("excessive switches during chaos scenario: %d (want <= 10)", swAfterSteady)
	}

	// Phase 5: Brief total outage (both nodes down), then recovery.
	ctl1.set(chaosPolicy{down: true}, true)
	ctl2.set(chaosPolicy{down: true}, true)
	if who, _, gErr := getWhoami(); gErr == nil {
		t.Fatalf("total outage: request unexpectedly succeeded (whoami=%q)", who)
	}
	time.Sleep(300 * time.Millisecond)
	ctl1.set(chaosPolicy{}, false)
	ctl2.set(chaosPolicy{}, false)
	extEventually(t, 6*time.Second, func() error {
		who, _, gErr := getWhoami()
		if gErr != nil {
			return gErr
		}
		if who != "node="+n1.name && who != "node="+n2.name {
			return fmt.Errorf("unexpected whoami after recovery: %q", who)
		}
		return nil
	})

	// Phase 6: Check goroutine & file descriptor growth after chaos while running.
	// Note: when running UDP/Hysteria2 nodes in-process, silent packet drops
	// leave server-side quic-go sessions waiting out DefaultMaxIdleTimeout (30s)
	// before closing; we allow bounded headroom for those server sessions while
	// strictly asserting zero leaked client goroutines after shutdown.
	liveGCap, endGCap := 16, 8
	if inProcQUIC {
		liveGCap, endGCap = 48, 48
	}
	afterG, afterFD := settleRuntime()
	t.Logf("after chaos (live): goroutines=%d (base=%d) fds=%d (base=%d) switches=%d",
		afterG, baseG, afterFD, baseFD, switchCount())
	if afterG > baseG+liveGCap {
		t.Errorf("goroutine growth while live: base=%d after=%d (delta=%d > %d)", baseG, afterG, afterG-baseG, liveGCap)
	}
	if baseFD >= 0 && afterFD >= 0 && afterFD > baseFD+16 {
		t.Errorf("fd growth while live: base=%d after=%d (delta=%d > 16)", baseFD, afterFD, afterFD-baseFD)
	}

	snap := ag.Snapshot()
	if len(snap.Switches) == 0 {
		t.Errorf("expected at least one primary switch in snapshot")
	}
	if len(snap.History) == 0 {
		t.Errorf("expected path state transitions in snapshot")
	}
	for _, info := range snap.Paths {
		t.Logf("path=%s state=%s verified=%v flaps=%d rtt=%v cost=%v",
			info.Path, info.State, info.Verified, info.Flaps, info.RTT, info.Cost)
	}
	stopClient()

	// Ensure stopping the client leaves zero client/agent goroutines and
	// returns FDs near baseline (no descriptor leak).
	endG, endFD := settleRuntime()
	clientLeft := countGoroutinesMatching(
		"meshvpn.local/client/",
		"hysteria2.(*Client)",
	)
	t.Logf("after shutdown: goroutines=%d (base=%d) client_goroutines=%d fds=%d (base=%d)",
		endG, baseG, clientLeft, endFD, baseFD)
	if clientLeft != 0 {
		t.Errorf("leaked %d client goroutines after shutdown", clientLeft)
	}
	if endG > baseG+endGCap {
		t.Errorf("goroutine leak after client shutdown: base=%d end=%d (delta=%d > %d)", baseG, endG, endG-baseG, endGCap)
	}
	if baseFD >= 0 && endFD >= 0 && endFD > baseFD+8 {
		t.Errorf("fd leak after client shutdown: base=%d end=%d (delta=%d > 8)", baseFD, endFD, endFD-baseFD)
	}
}

func countGoroutinesMatching(substrs ...string) int {
	var buf bytes.Buffer
	if err := pprof.Lookup("goroutine").WriteTo(&buf, 2); err != nil {
		return -1
	}
	count := 0
	for block := range bytes.SplitSeq(buf.Bytes(), []byte("\n\n")) {
		for _, sub := range substrs {
			if bytes.Contains(block, []byte(sub)) {
				count++
				break
			}
		}
	}
	return count
}
