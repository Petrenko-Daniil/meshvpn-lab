package e2e_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/env"
	"meshvpn.local/core/meshctl"
	"meshvpn.local/core/sync"
	"meshvpn.local/engine/meshbox"
	"meshvpn.local/lab/compat"
	"meshvpn.local/server/authority"
	"meshvpn.local/server/config"
	srvengine "meshvpn.local/server/engine"
	"meshvpn.local/server/keys"
	srvnode "meshvpn.local/server/node"
)

const (
	subE2EPinnedXrayVersion    = "v26.11.9"
	subE2EPinnedSingBoxVersion = "v1.14.9"
	subE2ERealitySNI           = "reality.example"
	subE2ETargetBody           = "sub-e2e-ok\n"
)

// TestEndToEndSubscription verifies third-party subscription delivery from a
// real authority and node to real sing-box and Xray binaries over loopback:
//  1. Bootstrap network, authority, node (VLESS Reality-Vision, Hysteria2, and
//     VLESS XHTTP when compiled), user, and device via meshctl.
//  2. Sync the node daemon from the authority.
//  3. Fetch the device subscription over HTTP(S) in singbox and xray formats.
//  4. Validate the unmodified fetched configs with `sing-box check` and
//     `xray run -test`.
//  5. Adapt only the local inbound/routing for loopback (no TUN, no system
//     network changes), run the real sing-box and Xray binaries, and pass HTTP
//     traffic through each outbound to a local target server via the node.
func TestEndToEndSubscription(t *testing.T) {
	sbBin := subE2EResolveCoreBinary("MESHVPN_SINGBOX", "sing-box-"+subE2EPinnedSingBoxVersion, "sing-box")
	xrayBin := subE2EResolveCoreBinary("MESHVPN_XRAY", "xray-"+subE2EPinnedXrayVersion, "xray")
	if sbBin == "" && xrayBin == "" {
		t.Skip("no cached sing-box or xray binary found (set MESHVPN_SINGBOX/MESHVPN_XRAY or MESHVPN_CACHE)")
	}
	feats := meshbox.CompiledFeatures()
	if !feats.UTLS || !feats.QUIC {
		t.Skipf("requires -tags with_utls,with_quic (got %+v)", feats)
	}

	nowMs := time.Now().UnixMilli()
	clk := &subE2EClock{}
	clk.ms.Store(nowMs)
	tick := func(ms int64) { nowMs += ms; clk.ms.Store(nowMs) }
	rnd := subE2ERand{}
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "meshctl")

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Local HTTP target reachable only through the node's probe-sink redirect
	// rule (server/engine/egress.go blocks arbitrary 127.0.0.0/8 destinations).
	var targetHits atomic.Int64
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		if r.URL.Path == "/generate_204" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = io.WriteString(w, subE2ETargetBody)
	}))
	t.Cleanup(targetSrv.Close)
	targetAddr := netip.MustParseAddrPort(targetSrv.Listener.Addr().String())
	sink := &bundle.ProbeSink{Address: []byte{127, 0, 0, 1}, Port: targetAddr.Port()}

	// Camouflage TLS listener for VLESS+Reality handshakes.
	camoDest := subE2EStartRealityCamouflage(t, subE2ERealitySNI)

	// Initialize authority and node keys.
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
	nodePub, nodeKS := initKeys("node", false)

	// Bootstrap network, issuer key, and authority secrets via meshctl.
	subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "init", "--name", "e2e-sub", "--no-passphrase")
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
		t.Fatalf("network_id: %v", err)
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
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 32 {
			t.Fatalf("decode authority secret: %v", err)
		}
		copy(dst[:], b)
	}

	// Start real authority server on loopback.
	authPort := subE2EFreeTCPPort(t)
	authURL := "https://127.0.0.1:" + strconv.Itoa(int(authPort))
	authSrv, err := authority.NewServer(authority.ServerConfig{
		Compiler:      &authority.DefaultCompiler{Rand: rnd, ProbeSink: sink},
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
	if err := authSrv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authSrv.Close() })

	subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "authority", "add",
		"--url", authURL, "--sign-key", authPub.SignKey, "--node-id", authPub.NodeID)
	subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "sync", "push")

	// Add profiles: Reality-Vision, Hysteria2, and XHTTP (if compiled).
	tick(1000)
	subE2EAssertAccepted(t, subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"profile", "add", "--id", "p-vision", "--protocol", "vless",
		"--param", "security=reality",
		"--param", "sni="+subE2ERealitySNI,
		"--param", "flow="+compile.DefaultFlow,
		"--param", "dest="+camoDest))
	tick(1000)
	subE2EAssertAccepted(t, subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"profile", "add", "--id", "p-hy2", "--protocol", "hysteria2",
		"--param", "sni="+keys.Hy2ServerName))

	visionPort := subE2EFreeTCPPort(t)
	hy2Port := subE2EFreeUDPPort(t)
	nodeArgs := []string{
		"--state-dir", stateDir, "--json",
		"node", "add",
		"--sign-key", nodePub.SignKey, "--box-key", nodePub.BoxKey,
		"--role", "entry,exit", "--overlay", "100.64.0.10", "--region", "EU",
		"--endpoint", "ref=ep-vis,addr=127.0.0.1,port=" + strconv.Itoa(int(visionPort)) + ",profile=p-vision,bucket=default",
		"--endpoint", "ref=ep-hy2,addr=127.0.0.1,port=" + strconv.Itoa(int(hy2Port)) + ",profile=p-hy2,bucket=default",
		"--reality-key", nodePub.RealityPublic,
		"--reality-short-id", "01020304",
		"--hy2-cert-sha256", nodePub.Hy2CertSHA256,
		"--hy2-pubkey", nodePub.Hy2PublicKey,
	}
	wantXrayCount := 2
	if feats.XHTTP {
		tick(1000)
		subE2EAssertAccepted(t, subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
			"profile", "add", "--id", "p-xhttp-su", "--protocol", "vless",
			"--param", "security=reality",
			"--param", "network=xhttp",
			"--param", "sni="+subE2ERealitySNI,
			"--param", "path=/xh-su",
			"--param", "mode=stream-up",
			"--param", "dest="+camoDest))
		tick(1000)
		subE2EAssertAccepted(t, subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
			"profile", "add", "--id", "p-xhttp-pu", "--protocol", "vless",
			"--param", "security=reality",
			"--param", "network=xhttp",
			"--param", "sni="+subE2ERealitySNI,
			"--param", "path=/xh-pu",
			"--param", "mode=packet-up",
			"--param", "dest="+camoDest))
		xhSUPort := subE2EFreeTCPPort(t)
		xhPUPort := subE2EFreeTCPPort(t)
		nodeArgs = append(nodeArgs,
			"--endpoint", "ref=ep-xhsu,addr=127.0.0.1,port="+strconv.Itoa(int(xhSUPort))+",profile=p-xhttp-su,bucket=default",
			"--endpoint", "ref=ep-xhpu,addr=127.0.0.1,port="+strconv.Itoa(int(xhPUPort))+",profile=p-xhttp-pu,bucket=default",
		)
		wantXrayCount = 4
	}
	tick(1000)
	subE2EAssertAccepted(t, subE2ERunMeshctl(t, nowMs, nodeArgs...))

	// Add user and device.
	tick(1000)
	uOut := subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "user", "add", "--name", "Alice")
	subE2EAssertAccepted(t, uOut)
	var uResp struct {
		UserID string `json:"user_id"`
	}
	if err := json.Unmarshal([]byte(uOut), &uResp); err != nil {
		t.Fatal(err)
	}
	userID, err := hex.DecodeString(uResp.UserID)
	if err != nil {
		t.Fatal(err)
	}
	var devPub [32]byte
	if _, err := rand.Read(devPub[:]); err != nil {
		t.Fatal(err)
	}
	tick(1000)
	dOut := subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"device", "add", "--user", uResp.UserID, "--box-key", hex.EncodeToString(devPub[:]), "--kind", "linux", "--label", "alice-sub")
	subE2EAssertAccepted(t, dOut)
	var dResp struct {
		DeviceID string `json:"device_id"`
	}
	if err := json.Unmarshal([]byte(dOut), &dResp); err != nil {
		t.Fatal(err)
	}
	devID, err := hex.DecodeString(dResp.DeviceID)
	if err != nil {
		t.Fatal(err)
	}

	// Start real node daemon backed by meshbox + server/engine, redirecting
	// ProbeSink traffic to our local HTTP target server.
	mbSrv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	eng, err := srvengine.NewAdapterWithOptions(mbSrv, nodeKS, srvengine.Options{
		LogLevel:        "error",
		ProbeSinkTarget: targetAddr,
	})
	if err != nil {
		_ = mbSrv.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })

	nd, err := srvnode.NewDaemon(srvnode.Config{
		NetworkID:   netID,
		NodeID:      nodeKS.NodeID,
		SignKey:     nodeKS.SignKey,
		BoxKey:      nodeKS.BoxKey,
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
		t.Fatalf("node SyncOnce: %v", err)
	}

	// Fetch subscription in singbox and xray formats over HTTP(S).
	_, subTok, err := sync.SubToken(sec.SubSecret[:], userID, devID)
	if err != nil {
		t.Fatal(err)
	}
	authSignPubBytes, err := hex.DecodeString(authPub.SignKey)
	if err != nil || len(authSignPubBytes) != ed25519.PublicKeySize {
		t.Fatalf("decode authority sign key: %v", err)
	}
	httpClient := subE2EPinnedTLSClient(ed25519.PublicKey(authSignPubBytes))
	defer httpClient.CloseIdleConnections()

	fetchSub := func(format string) []byte {
		t.Helper()
		subURL := authURL + sync.PathGetSubscription + "/" + subTok + "?format=" + format
		resp, err := httpClient.Get(subURL)
		if err != nil {
			t.Fatalf("GET subscription (%s): %v", format, err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read subscription (%s): %v", format, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET subscription (%s) status = %d, want 200 (body=%q)", format, resp.StatusCode, string(body))
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/json; charset=utf-8" {
			t.Fatalf("GET subscription (%s) Content-Type = %q, want application/json; charset=utf-8", format, ct)
		}
		return body
	}

	t.Run("singbox", func(t *testing.T) {
		if sbBin == "" {
			t.Skip("sing-box binary unavailable (set MESHVPN_SINGBOX or MESHVPN_CACHE)")
		}
		raw := fetchSub("singbox")

		t.Run("check", func(t *testing.T) {
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "singbox.json")
			if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(sbBin, "check", "-c", cfgPath) //nolint:gosec // test binary
			cmd.Dir = dir
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("sing-box check failed: %v\noutput:\n%s", err, strings.TrimSpace(string(out)))
			}
		})

		obs, err := compat.SingBoxProxyOutbounds(raw)
		if err != nil {
			t.Fatalf("SingBoxProxyOutbounds: %v", err)
		}
		if len(obs) != 2 {
			t.Fatalf("got %d sing-box proxy outbounds, want 2 (vision, hy2): %+v", len(obs), obs)
		}
		for _, ob := range obs {
			t.Run("traffic/"+ob.Transport, func(t *testing.T) {
				socksPort := subE2EFreeTCPPort(t)
				adapted, err := compat.AdaptSingBoxProfile(raw, socksPort, ob.Tag)
				if err != nil {
					t.Fatalf("AdaptSingBoxProfile(%s): %v", ob.Tag, err)
				}
				dir := t.TempDir()
				cfgPath := filepath.Join(dir, "singbox-run.json")
				if err := os.WriteFile(cfgPath, adapted, 0o600); err != nil {
					t.Fatal(err)
				}
				logPath, stop, err := subE2EStartProcess(t, sbBin, dir, "singbox.log", socksPort, "run", "-c", cfgPath)
				if err != nil {
					t.Fatalf("start sing-box (%s): %v", ob.Tag, err)
				}
				defer stop()

				before := targetHits.Load()
				if err := subE2EFetchViaSOCKS5(fmt.Sprintf("127.0.0.1:%d", socksPort), targetSrv.URL+"/hello"); err != nil {
					t.Fatalf("sing-box traffic via %s (%s) failed: %v\nlog:\n%s", ob.Transport, ob.Tag, err, subE2ETailLog(logPath))
				}
				if targetHits.Load() <= before {
					t.Fatalf("local target server received no hits via sing-box %s (%s)", ob.Transport, ob.Tag)
				}
			})
		}
	})

	t.Run("xray", func(t *testing.T) {
		if xrayBin == "" {
			t.Skip("xray binary unavailable (set MESHVPN_XRAY or MESHVPN_CACHE)")
		}
		raw := fetchSub("xray")

		t.Run("test", func(t *testing.T) {
			// The profile routes geoip:private; real clients ship geoip.dat, our fetch script does not.
			if _, err := os.Stat(filepath.Join(filepath.Dir(xrayBin), "geoip.dat")); err != nil {
				t.Skip("geoip.dat not found next to the xray binary")
			}
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "xray.json")
			if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(xrayBin, "run", "-test", "-c", cfgPath) //nolint:gosec // test binary
			cmd.Dir = dir
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("xray run -test on unmodified fetched config failed: %v\noutput:\n%s", err, strings.TrimSpace(string(out)))
			}
		})

		tags, err := subE2EXrayProxyTags(raw)
		if err != nil {
			t.Fatalf("parse xray outbounds: %v", err)
		}
		if len(tags) != wantXrayCount {
			t.Fatalf("got %d xray proxy outbounds, want %d: %+v", len(tags), wantXrayCount, tags)
		}
		for _, ob := range tags {
			t.Run("traffic/"+ob.transport, func(t *testing.T) {
				socksPort := subE2EFreeTCPPort(t)
				adapted, err := subE2EAdaptXrayProfile(raw, socksPort, ob.tag)
				if err != nil {
					t.Fatalf("adapt xray profile (%s): %v", ob.tag, err)
				}
				dir := t.TempDir()
				cfgPath := filepath.Join(dir, "xray-run.json")
				if err := os.WriteFile(cfgPath, adapted, 0o600); err != nil {
					t.Fatal(err)
				}
				logPath, stop, err := subE2EStartProcess(t, xrayBin, dir, "xray.log", socksPort, "run", "-c", cfgPath)
				if err != nil {
					t.Fatalf("start xray (%s): %v", ob.tag, err)
				}
				defer stop()

				before := targetHits.Load()
				if err := subE2EFetchViaSOCKS5(fmt.Sprintf("127.0.0.1:%d", socksPort), targetSrv.URL+"/hello"); err != nil {
					t.Fatalf("xray traffic via %s (%s) failed: %v\nlog:\n%s", ob.transport, ob.tag, err, subE2ETailLog(logPath))
				}
				if targetHits.Load() <= before {
					t.Fatalf("local target server received no hits via xray %s (%s)", ob.transport, ob.tag)
				}
			})
		}
	})
}

type subE2EXrayOutbound struct {
	tag       string
	transport string
}

func subE2EXrayProxyTags(raw []byte) ([]subE2EXrayOutbound, error) {
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var out []subE2EXrayOutbound
	for _, ob := range doc.Outbounds {
		proto, _ := ob["protocol"].(string)
		tag, _ := ob["tag"].(string)
		switch proto {
		case "vless":
			tr := "vless"
			if stream, ok := ob["streamSettings"].(map[string]any); ok {
				netType, _ := stream["network"].(string)
				switch netType {
				case "tcp":
					tr = "reality-vision"
				case "xhttp":
					tr = "xhttp"
					if xh, ok := stream["xhttpSettings"].(map[string]any); ok {
						if mode, _ := xh["mode"].(string); mode != "" {
							tr = "xhttp-" + mode
						}
					}
				}
			}
			out = append(out, subE2EXrayOutbound{tag: tag, transport: tr})
		case "hysteria":
			out = append(out, subE2EXrayOutbound{tag: tag, transport: "hysteria2"})
		}
	}
	return out, nil
}

// subE2EAdaptXrayProfile changes only the local SOCKS inbound port and routing
// rules so loopback test traffic passes through targetTag without touching
// system network settings or requiring geoip.dat.
func subE2EAdaptXrayProfile(raw []byte, socksPort uint16, targetTag string) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	inbounds, _ := doc["inbounds"].([]any)
	if len(inbounds) == 0 {
		return nil, errors.New("xray profile has no inbounds")
	}
	in0, ok := inbounds[0].(map[string]any)
	if !ok {
		return nil, errors.New("xray profile inbounds[0] is not an object")
	}
	in0["listen"] = "127.0.0.1"
	in0["port"] = socksPort

	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{}
	}
	rules, _ := routing["rules"].([]any)
	kept := make([]any, 0, len(rules))
	for _, r := range rules {
		rm, ok := r.(map[string]any)
		if !ok {
			continue
		}
		if ips, ok := rm["ip"].([]any); ok {
			isGeoIP := false
			for _, ip := range ips {
				if s, _ := ip.(string); strings.HasPrefix(s, "geoip:") {
					isGeoIP = true
					break
				}
			}
			if isGeoIP {
				continue
			}
		}
		if targetTag != "" {
			if _, hasInbound := rm["inboundTag"]; hasInbound {
				rm["outboundTag"] = targetTag
			}
		}
		kept = append(kept, rm)
	}
	routing["rules"] = kept
	doc["routing"] = routing
	return json.MarshalIndent(doc, "", "  ")
}

func subE2EResolveCoreBinary(envVar, cacheSubdir, binName string) string {
	if p := os.Getenv(envVar); p != "" {
		if info, err := os.Stat(p); err == nil && !info.IsDir() { //nolint:gosec // test binary path from env
			return p
		}
		return ""
	}
	cache := os.Getenv("MESHVPN_CACHE")
	if cache == "" {
		dir, err := os.UserCacheDir()
		if err != nil {
			return ""
		}
		cache = filepath.Join(dir, "meshvpn")
	}
	bin := filepath.Join(cache, cacheSubdir, binName)
	if info, err := os.Stat(bin); err == nil && !info.IsDir() { //nolint:gosec // test binary path from cache dir
		return bin
	}
	return ""
}

func subE2EStartProcess(t *testing.T, bin, dir, logName string, socksPort uint16, args ...string) (string, func(), error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // test binary
	cmd.Dir = dir
	logPath := filepath.Join(dir, logName)
	logf, err := os.Create(logPath) //nolint:gosec // temp dir
	if err != nil {
		cancel()
		return "", nil, err
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		cancel()
		_ = logf.Close()
		return "", nil, fmt.Errorf("start %s: %w", bin, err)
	}
	var waitErr error
	exited := make(chan struct{})
	go func() {
		waitErr = cmd.Wait()
		close(exited)
	}()
	stop := func() {
		cancel()
		<-exited
		_ = logf.Close()
	}

	addr := fmt.Sprintf("127.0.0.1:%d", socksPort)
	deadline := time.Now().Add(10 * time.Second)
	for {
		select {
		case <-exited:
			cancel()
			_ = logf.Close()
			return logPath, func() {}, fmt.Errorf("%s exited early (%w): %s", filepath.Base(bin), waitErr, subE2ETailLog(logPath))
		default:
		}
		c, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return logPath, stop, nil
		}
		if time.Now().After(deadline) {
			stop()
			return logPath, func() {}, fmt.Errorf("%s port %d did not open within 10s: %s", filepath.Base(bin), socksPort, subE2ETailLog(logPath))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func subE2EFetchViaSOCKS5(proxyAddr, targetURL string) error {
	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" && network != "tcp4" {
			return nil, fmt.Errorf("unsupported network %q", network)
		}
		return subE2ESOCKS5Connect(ctx, proxyAddr, addr)
	}
	client := &http.Client{
		Transport: &http.Transport{
			DialContext:       dialer,
			DisableKeepAlives: true,
		},
		Timeout: 8 * time.Second,
	}
	resp, err := client.Get(targetURL)
	if err != nil {
		return err
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK || string(body) != subE2ETargetBody {
		return fmt.Errorf("unexpected response status=%d body=%q", resp.StatusCode, string(body))
	}
	return nil
}

func subE2ESOCKS5Connect(ctx context.Context, proxyAddr, target string) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		_ = c.Close()
		return nil, fmt.Errorf("expected IP literal target, got %q", host)
	}

	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		_ = c.Close()
		return nil, err
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("socks5 greeting: %w", err)
	}
	if greet[0] != 5 || greet[1] != 0 {
		_ = c.Close()
		return nil, fmt.Errorf("socks5 auth rejected: %v", greet)
	}

	req := []byte{5, 1, 0}
	if ip4 := ip.To4(); ip4 != nil {
		req = append(req, 1)
		req = append(req, ip4...)
	} else {
		req = append(req, 4)
		req = append(req, ip.To16()...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(req); err != nil {
		_ = c.Close()
		return nil, err
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("socks5 reply header: %w", err)
	}
	if hdr[1] != 0 {
		_ = c.Close()
		return nil, fmt.Errorf("socks5 connect error code %d", hdr[1])
	}
	var skipLen int
	switch hdr[3] {
	case 1:
		skipLen = 4 + 2
	case 4:
		skipLen = 16 + 2
	case 3:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(c, lb); err != nil {
			_ = c.Close()
			return nil, err
		}
		skipLen = int(lb[0]) + 2
	default:
		_ = c.Close()
		return nil, fmt.Errorf("unknown socks5 atyp %d", hdr[3])
	}
	if _, err := io.ReadFull(c, make([]byte, skipLen)); err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func subE2EStartRealityCamouflage(t *testing.T, sni string) string {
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
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = err
		}
	}()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

func subE2EPinnedTLSClient(serverSignPub ed25519.PublicKey) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true, //nolint:gosec // pinned via VerifyConnection
				VerifyConnection: func(cs tls.ConnectionState) error {
					if len(cs.PeerCertificates) == 0 {
						return errors.New("missing peer certificate")
					}
					pk, _ := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
					if !bytes.Equal(pk, serverSignPub) {
						return errors.New("peer certificate key mismatch")
					}
					return nil
				},
			},
		},
	}
}

func subE2ERunMeshctl(t *testing.T, nowMs int64, args ...string) string {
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

func subE2EAssertAccepted(t *testing.T, out string) {
	t.Helper()
	var r struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.Status != "accepted" {
		t.Fatalf("meshctl resp = %q (%v), want accepted", out, err)
	}
}

func subE2EFreeTCPPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp ephemeral: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return uint16(port) //nolint:gosec // OS ephemeral TCP port
}

func subE2EFreeUDPPort(t *testing.T) uint16 {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp ephemeral: %v", err)
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	_ = c.Close()
	return uint16(port) //nolint:gosec // OS ephemeral UDP port
}

func subE2ETailLog(path string) string {
	raw, err := os.ReadFile(path) //nolint:gosec // temp log path
	if err != nil {
		return err.Error()
	}
	s := strings.TrimSpace(string(raw))
	if len(s) > 1200 {
		s = s[len(s)-1200:]
	}
	return s
}

type subE2EClock struct {
	ms atomic.Int64
}

func (c *subE2EClock) Now() int64 { return c.ms.Load() }
func (c *subE2EClock) AfterFunc(delay int64, f func()) env.Timer {
	return time.AfterFunc(time.Duration(delay)*time.Millisecond, f)
}

type subE2ERand struct{}

func (subE2ERand) Uint64() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
}

func (r subE2ERand) IntN(n int) int {
	if n <= 0 {
		panic("IntN: non-positive n")
	}
	return int(r.Uint64() % uint64(n)) //nolint:gosec // n > 0 checked above
}

func (subE2ERand) Read(p []byte) (int, error) { return rand.Read(p) }
