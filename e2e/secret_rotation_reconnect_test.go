//go:build with_utls && with_quic

package e2e_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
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
	"strconv"
	gosync "sync"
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
	"meshvpn.local/core/meshctl"
	"meshvpn.local/core/path"
	csync "meshvpn.local/core/sync"
	"meshvpn.local/engine/meshbox"
	"meshvpn.local/server/authority"
	"meshvpn.local/server/config"
	srvengine "meshvpn.local/server/engine"
	"meshvpn.local/server/keys"
	srvnode "meshvpn.local/server/node"
	"meshvpn.local/server/storage"
)

type rotationLiveConfig struct {
	cur atomic.Pointer[pathconf.File]
}

func (l *rotationLiveConfig) resolver(spec path.PathSpec) ([]json.RawMessage, error) {
	return l.cur.Load().MarkedResolver(0)(spec)
}

func (l *rotationLiveConfig) probeTarget(id path.PathID) string {
	return l.cur.Load().ProbeTargetOf(id)
}

func diffPathconfRebuild(prev, next *pathconf.File) []path.PathID {
	old := make(map[path.PathID]pathconf.Entry, len(prev.Paths))
	for _, p := range prev.Paths {
		old[p.ID] = p
	}
	var rebuild []path.PathID
	for _, p := range next.Paths {
		o, ok := old[p.ID]
		if !ok {
			continue
		}
		if o.Entry != p.Entry || o.Exit != p.Exit || o.Transport != p.Transport ||
			o.UDP != p.UDP || o.Warm != p.Warm || !bytes.Equal(o.Outbound, p.Outbound) {
			rebuild = append(rebuild, p.ID)
		}
	}
	return rebuild
}

// TestSecretRotationGraceAndExpiryReconnectLoopback covers MESH-461(c):
// rotating secret generations via `meshctl authority secrets rotate`, exporting
// a new secrets_file, and restarting the authority (with persistent SQLite and
// first_seq.json) while devices reconnect:
//  1. Before rotation (gen 0): two enrolled devices (dev1, dev2) pass VLESS
//     traffic through the node, two further devices (dev3, dev4) hold pre-rotation
//     invites, and dev1's first_seq is warmed (Update returns not_modified).
//  2. Rotate secrets (`--grace-sec 120`), export new secrets_file, and restart
//     the authority with it (oplog unchanged; first_seq resets on restart).
//  3. Inside the grace window:
//     - node syncs both K_N[0] and K_N[1] and continues accepting gen-0 data-plane
//     credentials (dev2 still passes traffic without updating).
//     - old sub_token (gen 0) and new sub_token (gen 1) both resolve (200 OK).
//     - dev1 (already enrolled) reconnects via enroll.Updater + live SetPaths
//     during/after authority restart using its old gen-0 bundle_token,
//     receives gen-1 bundle_token and gen-1 transport credentials without
//     re-issuing its invite, and continues passing traffic.
//     - dev3 (not yet enrolled) enrolls using its pre-rotation gen-0 invite,
//     receives gen-1 bundle_token and credentials, and passes traffic.
//  4. After the grace window expires:
//     - node drops K_N[0], so un-updated dev2's gen-0 VLESS credentials are
//     rejected on the data plane.
//     - old gen-0 bundle_token (dev2 Update and dev4 pre-rotation invite Enroll)
//     is rejected with 401 unauthorized; old gen-0 sub_token returns 404.
//     - dev1 and dev3 (upgraded during grace without invite re-issue) continue
//     updating with gen-1 bundle_token and passing VLESS traffic, both on the
//     live-rebuilt client and across a fresh client engine restart.
//  5. Exporting a post-grace secrets_file drops prev_cred_secret / prev_sub_secret
//     and restarting the authority preserves dev1/dev3 access and dev2/dev4 rejection.
func TestSecretRotationGraceAndExpiryReconnectLoopback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	// Align clock to integer Unix seconds so g_rotated_at_unix and g_grace_sec
	// comparisons match across meshctl, authority, node, and enroll.
	baseSec := time.Now().Unix()
	clk := &subE2EClock{}
	clk.ms.Store(baseSec * 1000)
	tick := func(ms int64) { clk.ms.Add(ms) }
	rnd := subE2ERand{}

	tmp := t.TempDir()
	adminDir := filepath.Join(tmp, "meshctl")
	authDir := filepath.Join(tmp, "authority-data")
	nodeDir := filepath.Join(tmp, "node-state")
	dev1Dir := filepath.Join(tmp, "client-dev1")
	dev2Dir := filepath.Join(tmp, "client-dev2")
	dev3Dir := filepath.Join(tmp, "client-dev3")
	dev4Dir := filepath.Join(tmp, "client-dev4")

	var targetHits atomic.Int64
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		if r.URL.Path == "/generate_204" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = io.WriteString(w, "rotation-e2e-ok\n")
	}))
	t.Cleanup(targetSrv.Close)
	targetAddr := netip.MustParseAddrPort(targetSrv.Listener.Addr().String())
	targetURL := "http://" + targetAddr.String() + "/ping"
	sink := &bundle.ProbeSink{Address: []byte{127, 0, 0, 1}, Port: targetAddr.Port()}

	const realitySNI = "rotation-e2e.example"
	camoDest := subE2EStartRealityCamouflage(t, realitySNI)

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
	nodePub, nodeKS := initKeys("node-keys", false)

	// Bootstrap network, issuer key, and gen-0 secrets_file via meshctl.
	subE2ERunMeshctl(t, clk.Now(), "--state-dir", adminDir, "--json", "init", "--name", "e2e-secret-rotation", "--no-passphrase")
	tick(1000)
	subE2ERunMeshctl(t, clk.Now(), "--state-dir", adminDir, "--json",
		"key", "add", "--authority-issuer", "--public-key", authPub.IssuerKey, "--label", "authority "+authPub.NodeID)

	w, err := meshctl.OpenWorkspace(adminDir, clk.Now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var netID chain.Hash
	nb, err := hex.DecodeString(w.Config.NetworkID)
	if err != nil || len(nb) != len(netID) {
		t.Fatalf("network_id: %v", err)
	}
	copy(netID[:], nb)

	secrets0Path := filepath.Join(tmp, "secrets-gen0.json")
	subE2ERunMeshctl(t, clk.Now(), "--state-dir", adminDir, "authority", "secrets", "export", "--out", secrets0Path)

	authPort := subE2EFreeTCPPort(t)
	authAddr := "127.0.0.1:" + strconv.Itoa(int(authPort))
	authURL := "https://" + authAddr
	authPeer := config.AuthorityPeer{NodeID: authPub.NodeID, URL: authURL, SignKey: authPub.SignKey}

	type authInst struct {
		srv *authority.Server
		db  *storage.SQLite
	}
	stopAuth := func(a *authInst) {
		if a == nil {
			return
		}
		if a.srv != nil {
			_ = a.srv.Close()
			a.srv = nil
		}
		if a.db != nil {
			_ = a.db.Close()
			a.db = nil
		}
	}
	startAuthFromSecretsFile := func(secPath string) (*authInst, config.AuthoritySecrets) {
		secGen, cfgSec, err := config.LoadAuthoritySecretsFile(secPath, netID)
		if err != nil {
			t.Fatalf("LoadAuthoritySecretsFile(%s): %v", secPath, err)
		}
		sec := censorSecretsFromConfig(t, secGen, cfgSec)
		db, err := storage.Open(filepath.Join(authDir, "state.db"))
		if err != nil {
			t.Fatalf("storage.Open: %v", err)
		}
		store, err := csync.OpenStorageStore(db)
		if err != nil {
			_ = db.Close()
			t.Fatalf("OpenStorageStore: %v", err)
		}
		limits := csync.DefaultRateLimits()
		limits.GetBundle = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
		limits.GetBundleChallenge = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
		limits.GetBundleChallengePreAuth = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
		limits.GetSubscription = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
		srv, err := authority.NewServer(authority.ServerConfig{
			Compiler:      &authority.DefaultCompiler{Rand: rnd, ProbeSink: sink},
			NetworkID:     netID,
			AuthorityID:   authKS.NodeID,
			SignKey:       authKS.SignKey,
			IssuerKey:     *authKS.IssuerKey,
			ListenAddr:    authAddr,
			SyncInterval:  time.Hour,
			Store:         store,
			DataDir:       authDir,
			Clock:         clk,
			Rand:          rnd,
			RateLimiter:   csync.NewRateLimiter(clk, limits),
			Secrets:       sec,
			LeaseInterval: -1,
		})
		if err != nil {
			_ = db.Close()
			t.Fatalf("authority.NewServer: %v", err)
		}
		if err := srv.Start(ctx); err != nil {
			_ = srv.Close()
			_ = db.Close()
			t.Fatalf("authority.Start: %v", err)
		}
		inst := &authInst{srv: srv, db: db}
		t.Cleanup(func() { stopAuth(inst) })
		return inst, *cfgSec
	}

	auth, cfgSec0 := startAuthFromSecretsFile(secrets0Path)

	subE2ERunMeshctl(t, clk.Now(), "--state-dir", adminDir, "authority", "add",
		"--url", authURL, "--sign-key", authPub.SignKey, "--node-id", authPub.NodeID)
	subE2ERunMeshctl(t, clk.Now(), "--state-dir", adminDir, "--json", "sync", "push")

	visionPort := subE2EFreeTCPPort(t)
	visionAddr := "127.0.0.1:" + strconv.Itoa(int(visionPort))
	tick(1000)
	subE2ERunMeshctl(t, clk.Now(), "--state-dir", adminDir, "--json",
		"profile", "add", "--id", "p-vision", "--protocol", "vless",
		"--param", "security=reality",
		"--param", "sni="+realitySNI,
		"--param", "flow="+compile.DefaultFlow,
		"--param", "dest="+camoDest)
	tick(1000)
	subE2ERunMeshctl(t, clk.Now(), "--state-dir", adminDir, "--json",
		"node", "add",
		"--sign-key", nodePub.SignKey, "--box-key", nodePub.BoxKey,
		"--role", "entry,exit", "--overlay", "100.64.0.10", "--region", "EU",
		"--endpoint", "ref=ep-vis,addr=127.0.0.1,port="+strconv.Itoa(int(visionPort))+",profile=p-vision,bucket=default",
		"--reality-key", nodePub.RealityPublic,
		"--reality-short-id", "01020304")
	tick(1000)
	userOut := subE2ERunMeshctl(t, clk.Now(), "--state-dir", adminDir, "--json", "user", "add", "--name", "Alice")
	var uResp struct {
		UserID string `json:"user_id"`
	}
	if err := json.Unmarshal([]byte(userOut), &uResp); err != nil {
		t.Fatal(err)
	}
	userIDHex := uResp.UserID
	userID, err := hex.DecodeString(userIDHex)
	if err != nil {
		t.Fatal(err)
	}

	addDeviceAndInvite := func(label, devDir, invName string) (string, []byte, *enroll.Invite) {
		pk, err := enroll.GenerateKey(devDir, false)
		if err != nil {
			t.Fatal(err)
		}
		tick(1000)
		out := subE2ERunMeshctl(t, clk.Now(), "--state-dir", adminDir, "--json",
			"device", "add", "--user", userIDHex, "--box-key", hex.EncodeToString(pk[:]), "--kind", "linux", "--label", label)
		subE2EAssertAccepted(t, out)
		var dResp struct {
			DeviceID string `json:"device_id"`
		}
		if err := json.Unmarshal([]byte(out), &dResp); err != nil {
			t.Fatal(err)
		}
		devID, err := hex.DecodeString(dResp.DeviceID)
		if err != nil {
			t.Fatal(err)
		}
		invPath := filepath.Join(tmp, invName)
		subE2ERunMeshctl(t, clk.Now(), "--state-dir", adminDir, "device", "invite", "--device", dResp.DeviceID, "--out", invPath)
		inv, err := enroll.ParseInvite(invPath)
		if err != nil {
			t.Fatalf("ParseInvite(%s): %v", invPath, err)
		}
		return dResp.DeviceID, devID, inv
	}

	dev1Hex, dev1ID, inv1 := addDeviceAndInvite("dev1-grace-update", dev1Dir, "inv1.json")
	dev2Hex, dev2ID, inv2 := addDeviceAndInvite("dev2-stale-offline", dev2Dir, "inv2.json")
	_, _, inv3 := addDeviceAndInvite("dev3-grace-enroll", dev3Dir, "inv3.json")
	_, _, inv4 := addDeviceAndInvite("dev4-postgrace-enroll", dev4Dir, "inv4.json")
	_ = dev2Hex

	// Start node backed by real meshbox adapter.
	mbSrv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	srvEng, err := srvengine.NewAdapterWithOptions(mbSrv, nodeKS, srvengine.Options{
		LogLevel:        "error",
		ProbeSinkTarget: targetAddr,
	})
	if err != nil {
		_ = mbSrv.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srvEng.Close() })

	nd, err := srvnode.NewDaemon(srvnode.Config{
		NetworkID:    netID,
		NodeID:       nodeKS.NodeID,
		SignKey:      nodeKS.SignKey,
		BoxKey:       nodeKS.BoxKey,
		Authorities:  []config.AuthorityPeer{authPeer},
		PollInterval: time.Hour,
		StateDir:     nodeDir,
		Engine:       srvEng,
		Compiler:     &srvnode.DefaultCompiler{ProbeSink: sink},
		Clock:        clk,
		Rand:         rnd,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nd.Close() })
	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("initial node SyncOnce: %v", err)
	}
	extEventually(t, 10*time.Second, func() error {
		c, err := net.DialTimeout("tcp", visionAddr, 150*time.Millisecond)
		if err != nil {
			return err
		}
		_ = c.Close()
		return nil
	})

	newMgr := func(dir string) *enroll.Manager {
		m := enroll.NewManager(dir)
		m.Store.WithClock(func() time.Time { return time.UnixMilli(clk.Now()) })
		return m
	}

	// Enroll dev1 and dev2 before rotation (gen 0).
	mgr1 := newMgr(dev1Dir)
	en1, err := mgr1.Enroll(ctx, inv1, false)
	if err != nil {
		t.Fatalf("dev1 Enroll: %v", err)
	}
	mgr2 := newMgr(dev2Dir)
	if _, err := mgr2.Enroll(ctx, inv2, false); err != nil {
		t.Fatalf("dev2 Enroll: %v", err)
	}

	// Warm dev1 first_seq check: unchanged oplog returns not_modified before rotation.
	if res, err := mgr1.Update(ctx); err != nil || res.Status != enroll.UpdateNotModified {
		t.Fatalf("pre-rotation dev1 Update = (%+v, %v), want not_modified", res, err)
	}

	// Start live agent + engine for dev1 (supports live SetPaths rebuild on rotation).
	startLiveClient := func(dir string) (*agent.Agent, *engine.Engine, *rotationLiveConfig, *http.Client, func()) {
		mgr := newMgr(dir)
		active, err := mgr.Store.LoadActiveVerified()
		if err != nil {
			t.Fatalf("LoadActiveVerified(%s): %v", dir, err)
		}
		pc, err := pathconf.FromBundle(active.Verified.View, active.Verified.Creds, active.NowHLC)
		if err != nil {
			t.Fatalf("pathconf.FromBundle(%s): %v", dir, err)
		}
		live := &rotationLiveConfig{}
		live.cur.Store(pc)
		kc := path.DefaultConfig()
		ag := agent.New(agent.Config{Kernel: &kc, TickInterval: kc.TickInterval}, pc.Candidates())
		cli, err := engine.New(engine.Config{
			Decider:        ag.Decider(),
			Resolver:       live.resolver,
			ProbeTargetFor: live.probeTarget,
			DialTimeout:    3 * time.Second,
			LogLevel:       "error",
		})
		if err != nil {
			t.Fatalf("engine.New(%s): %v", dir, err)
		}
		if err := cli.Start(); err != nil {
			_ = cli.Shutdown()
			t.Fatalf("engine.Start(%s): %v", dir, err)
		}
		if err := ag.Start(cli); err != nil {
			_ = cli.Shutdown()
			t.Fatalf("agent.Start(%s): %v", dir, err)
		}
		var stopOnce gosync.Once
		stopFn := func() {
			stopOnce.Do(func() {
				ag.Stop()
				_ = cli.Shutdown()
			})
		}
		t.Cleanup(stopFn)
		proxyURL, _ := url.Parse("socks5://" + cli.ProxyAddr())
		hc := &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		}
		return ag, cli, live, hc, stopFn
	}

	startFixedClient := func(dir string) (*http.Client, func()) {
		mgr := newMgr(dir)
		active, err := mgr.Store.LoadActiveVerified()
		if err != nil {
			t.Fatalf("LoadActiveVerified(%s): %v", dir, err)
		}
		pc, err := pathconf.FromBundle(active.Verified.View, active.Verified.Creds, active.NowHLC)
		if err != nil {
			t.Fatalf("pathconf.FromBundle(%s): %v", dir, err)
		}
		cands := pc.Candidates()
		spec := cands[0].Spec
		cli, err := engine.New(engine.Config{
			Decider:        extFixedDecider{d: path.Decision{Path: spec.ID, Reason: path.ReasonPrimary}},
			Resolver:       pc.MarkedResolver(0),
			ProbeTargetFor: pc.ProbeTargetOf,
			DialTimeout:    3 * time.Second,
			LogLevel:       "error",
		})
		if err != nil {
			t.Fatalf("fixed engine.New(%s): %v", dir, err)
		}
		go func() {
			for range cli.Events() { //nolint:revive // drain
			}
		}()
		if err := cli.EnsurePaths(ctx, []path.PathSpec{spec}); err != nil {
			_ = cli.Shutdown()
			t.Fatalf("fixed EnsurePaths(%s): %v", dir, err)
		}
		if err := cli.Start(); err != nil {
			_ = cli.Shutdown()
			t.Fatalf("fixed Start(%s): %v", dir, err)
		}
		var stopOnce gosync.Once
		stopFn := func() {
			stopOnce.Do(func() {
				_ = cli.Shutdown()
			})
		}
		t.Cleanup(stopFn)
		proxyURL, _ := url.Parse("socks5://" + cli.ProxyAddr())
		hc := &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		}
		return hc, stopFn
	}

	assertTrafficOK := func(label string, hc *http.Client) {
		t.Helper()
		before := targetHits.Load()
		extEventually(t, 15*time.Second, func() error {
			code, body, err := extHTTPGet(hc, targetURL)
			if err != nil {
				return fmt.Errorf("%s GET: %w", label, err)
			}
			if code != http.StatusOK || body != "rotation-e2e-ok\n" {
				return fmt.Errorf("%s GET: code=%d body=%q", label, code, body)
			}
			return nil
		})
		if targetHits.Load() <= before {
			t.Fatalf("%s: target hits did not increase", label)
		}
	}

	assertTrafficRejected := func(label string, hc *http.Client) {
		t.Helper()
		before := targetHits.Load()
		if code, body, err := extHTTPGet(hc, targetURL); err == nil {
			t.Fatalf("%s: stale gen-0 traffic unexpectedly succeeded (code=%d body=%q)", label, code, body)
		}
		if targetHits.Load() != before {
			t.Fatalf("%s: rejected traffic reached target (%d -> %d)", label, before, targetHits.Load())
		}
	}

	ag1, _, live1, cli1HTTP, stopCli1 := startLiveClient(dev1Dir)
	cli2HTTP, _ := startFixedClient(dev2Dir)
	assertTrafficOK("pre-rotation dev1", cli1HTTP)
	assertTrafficOK("pre-rotation dev2", cli2HTTP)

	authSignPubBytes, err := hex.DecodeString(authPub.SignKey)
	if err != nil || len(authSignPubBytes) != ed25519.PublicKeySize {
		t.Fatal(err)
	}
	authHTTP := subE2EPinnedTLSClient(ed25519.PublicKey(authSignPubBytes))
	defer authHTTP.CloseIdleConnections()

	subSec0, err := hex.DecodeString(cfgSec0.SubSecretHex)
	if err != nil || len(subSec0) != 32 {
		t.Fatal(err)
	}
	_, subTok0, err := csync.SubToken(subSec0, userID, dev1ID)
	if err != nil {
		t.Fatal(err)
	}
	checkSub := func(tok string, wantStatus int) {
		t.Helper()
		resp, err := authHTTP.Get(authURL + csync.PathGetSubscription + "/" + tok + "?format=links")
		if err != nil {
			t.Fatalf("GET subscription: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != wantStatus {
			t.Fatalf("GET subscription status = %d, want %d (body=%q)", resp.StatusCode, wantStatus, string(body))
		}
	}
	checkSub(subTok0, http.StatusOK)

	dev1StateBefore, err := mgr1.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	gen0CredSecret := bytes.Clone(en1.Verified.Creds.Creds[0].Secret)

	// --- Step 2: Rotate secrets (--grace-sec 120), export new secrets_file, restart authority ---
	tick(1000)
	const graceSec = 120
	rotOut := subE2ERunMeshctl(t, clk.Now(), "--state-dir", adminDir, "--json",
		"authority", "secrets", "rotate", "--grace-sec", strconv.Itoa(graceSec))
	var rotMeta meshctl.SecretRotation
	if err := json.Unmarshal([]byte(rotOut), &rotMeta); err != nil {
		t.Fatalf("parse rotate output: %v\n%s", err, rotOut)
	}
	if rotMeta.SecretGen != 1 || rotMeta.GGrace != graceSec {
		t.Fatalf("unexpected rotation metadata: %+v", rotMeta)
	}
	secrets1Path := filepath.Join(tmp, "secrets-gen1.json")
	subE2ERunMeshctl(t, clk.Now(), "--state-dir", adminDir, "authority", "secrets", "export", "--out", secrets1Path)

	// Start dev1's background Updater right across authority restart (reconnect during rotation).
	dev1AppliedGen1 := make(chan uint64, 8)
	u1 := &enroll.Updater{
		Manager:  newMgr(dev1Dir),
		Applied:  en1.Seq,
		Interval: 200 * time.Millisecond,
		Backoff:  100 * time.Millisecond,
		Jitter:   -1,
		Apply: func(applyCtx context.Context, active *enroll.ActiveBundle) error {
			nextPC, err := pathconf.FromBundle(active.Verified.View, active.Verified.Creds, active.NowHLC)
			if err != nil {
				return err
			}
			prevPC := live1.cur.Load()
			rebuild := diffPathconfRebuild(prevPC, nextPC)
			live1.cur.Store(nextPC)
			if err := ag1.SetPaths(applyCtx, nextPC.Candidates(), rebuild); err != nil {
				live1.cur.Store(prevPC)
				return err
			}
			select {
			case dev1AppliedGen1 <- active.Verified.Bundle.Seq:
			default:
			}
			return nil
		},
	}

	stopAuth(auth)
	updCtx, updCancel := context.WithCancel(ctx)
	updDone := make(chan struct{})
	go func() {
		defer close(updDone)
		u1.Run(updCtx)
	}()
	// Wait long enough for at least one update attempt while authority is restarting.
	time.Sleep(250 * time.Millisecond)

	tick(2000)
	var cfgSec1 config.AuthoritySecrets
	auth, cfgSec1 = startAuthFromSecretsFile(secrets1Path)
	if cfgSec1.PrevCredSecretHex == "" || cfgSec1.PrevSubSecretHex == "" {
		t.Fatalf("secrets1 missing prev secrets during grace window: %+v", cfgSec1)
	}

	// --- Step 3: Inside grace window ---
	// Node syncs gen-1 BundleOK (with K_N[0] + K_N[1] installed for grace).
	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("node SyncOnce during grace: %v", err)
	}

	// Wait for background Updater on dev1 to reconnect using its gen-0 bundle_token,
	// pick up the post-rotation bundle (thanks to first_seq reset), and apply gen-1.
	select {
	case newSeq := <-dev1AppliedGen1:
		if newSeq <= en1.Seq {
			t.Fatalf("dev1 applied seq %d, want > %d", newSeq, en1.Seq)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("dev1 background Updater did not pick up rotated bundle within 15s")
	}
	updCancel()
	<-updDone

	// Verify dev1 received new bundle_token and new VLESS credentials WITHOUT invite re-issue.
	dev1StateGrace, err := mgr1.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if dev1StateGrace.BundleToken == dev1StateBefore.BundleToken {
		t.Fatal("dev1 bundle_token did not rotate after update")
	}
	subSec1, err := hex.DecodeString(cfgSec1.SubSecretHex)
	if err != nil || len(subSec1) != 32 {
		t.Fatal(err)
	}
	_, wantGen1Tok, err := csync.BundleToken(subSec1, userID, dev1ID)
	if err != nil {
		t.Fatal(err)
	}
	if dev1StateGrace.BundleToken != wantGen1Tok {
		t.Fatalf("dev1 bundle_token = %q, want gen-1 token %q", dev1StateGrace.BundleToken, wantGen1Tok)
	}
	active1Grace, err := mgr1.Store.LoadActiveVerified()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(active1Grace.Verified.Creds.Creds[0].Secret, gen0CredSecret) {
		t.Fatal("dev1 transport credential secret did not rotate to gen-1")
	}

	// Both dev1 (now gen-1) and un-updated dev2 (still gen-0) pass traffic during grace!
	assertTrafficOK("during-grace dev1 (gen-1 live rebuilt)", cli1HTTP)
	assertTrafficOK("during-grace dev2 (gen-0)", cli2HTTP)

	// Old gen-0 sub_token AND new gen-1 sub_token both work during grace.
	_, subTok1, err := csync.SubToken(subSec1, userID, dev1ID)
	if err != nil {
		t.Fatal(err)
	}
	checkSub(subTok0, http.StatusOK)
	checkSub(subTok1, http.StatusOK)

	// Pre-rotation invite inv3 (gen-0 bundle_token) still enrolls during grace and
	// receives gen-1 credentials and gen-1 bundle_token without invite re-issue.
	mgr3 := newMgr(dev3Dir)
	en3, err := mgr3.Enroll(ctx, inv3, false)
	if err != nil {
		t.Fatalf("dev3 Enroll with pre-rotation invite during grace: %v", err)
	}
	if !en3.TokenUpdated {
		t.Fatal("expected dev3 TokenUpdated=true when enrolling with gen-0 invite after rotation")
	}
	cli3HTTP, stopCli3 := startFixedClient(dev3Dir)
	assertTrafficOK("during-grace dev3 (enrolled with pre-rotation invite)", cli3HTTP)

	// Old gen-0 bundle_token (still held by un-updated dev2) also still accepted by authority during grace.
	rawCli := enroll.NewAuthorityClient()
	authCfg := enroll.Authority{URL: authURL, PinKey: authPub.SignKey, PinID: authPub.NodeID}
	if _, err := rawCli.GetBundleChallenge(ctx, authCfg, &csync.GetBundleChallengeRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: netID[:],
		DeviceID:  dev2ID,
	}, inv2.BundleToken); err != nil {
		t.Fatalf("dev2 gen-0 bundle_token rejected during grace: %v", err)
	}

	// Verify dev1's next Update uses gen-1 token and returns not_modified (first_seq stabilized).
	res1Check, err := mgr1.Update(ctx)
	if err != nil || res1Check.Status != enroll.UpdateNotModified {
		t.Fatalf("dev1 post-rotation steady-state Update = (%+v, %v), want not_modified", res1Check, err)
	}

	// --- Step 4: Advance clock past grace window expiry ---
	tick(int64(graceSec+10) * 1000)

	// Node recomputes and prunes K_N[0], keeping only K_N[1].
	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("node SyncOnce after grace expiry: %v", err)
	}

	// Old gen-0 data-plane credentials (dev2) are now rejected by the node.
	assertTrafficRejected("after-grace dev2 (stale gen-0 creds)", cli2HTTP)

	// Old gen-0 bundle_token (dev2 Update and pre-rotation inv4 Enroll) are rejected with 401.
	assertUnauthorized := func(label string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s unexpectedly succeeded after grace expiry", label)
		}
		var ae *enroll.AuthorityError
		if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusUnauthorized || ae.Code != csync.CodeUnauthorized {
			t.Fatalf("%s err = %v, want 401 unauthorized", label, err)
		}
	}
	_, err = mgr2.Update(ctx)
	assertUnauthorized("after-grace dev2 Update with gen-0 token", err)
	_, err = newMgr(dev4Dir).Enroll(ctx, inv4, false)
	assertUnauthorized("after-grace dev4 Enroll with gen-0 invite", err)

	// Old gen-0 sub_token returns 404, while new gen-1 sub_token still returns 200.
	checkSub(subTok0, http.StatusNotFound)
	checkSub(subTok1, http.StatusOK)

	// dev1 and dev3 (which received gen-1 data during grace without invite re-issue)
	// keep updating with gen-1 bundle_token and passing VLESS traffic.
	if _, err := mgr1.Update(ctx); err != nil {
		t.Fatalf("after-grace dev1 Update: %v", err)
	}
	if _, err := mgr3.Update(ctx); err != nil {
		t.Fatalf("after-grace dev3 Update: %v", err)
	}
	assertTrafficOK("after-grace dev1 (live-rebuilt)", cli1HTTP)
	assertTrafficOK("after-grace dev3", cli3HTTP)

	// Restart dev1 client from disk (no re-enrollment) and confirm it keeps working.
	stopCli1()
	cli1Restarted, stopCli1Restarted := startFixedClient(dev1Dir)
	assertTrafficOK("after-grace dev1 (restarted client)", cli1Restarted)
	stopCli1Restarted()
	stopCli3()

	// --- Step 5: Post-grace secrets_file export + authority restart ---
	secrets2Path := filepath.Join(tmp, "secrets-postgrace.json")
	subE2ERunMeshctl(t, clk.Now(), "--state-dir", adminDir, "authority", "secrets", "export", "--out", secrets2Path)
	stopAuth(auth)
	var cfgSec2 config.AuthoritySecrets
	auth, cfgSec2 = startAuthFromSecretsFile(secrets2Path)
	if cfgSec2.PrevCredSecretHex != "" || cfgSec2.PrevSubSecretHex != "" {
		t.Fatalf("post-grace export unexpectedly kept prev cred/sub secrets: %+v", cfgSec2)
	}
	_ = auth

	// first_seq reset on post-grace restart too; dev1/dev3 stay valid, dev2/dev4/subTok0 stay rejected.
	if _, err := mgr1.Update(ctx); err != nil {
		t.Fatalf("post-grace-restart dev1 Update: %v", err)
	}
	if _, err := mgr3.Update(ctx); err != nil {
		t.Fatalf("post-grace-restart dev3 Update: %v", err)
	}
	_, err = mgr2.Update(ctx)
	assertUnauthorized("post-grace-restart dev2 Update", err)
	_, err = newMgr(dev4Dir).Enroll(ctx, inv4, false)
	assertUnauthorized("post-grace-restart dev4 Enroll", err)
	checkSub(subTok0, http.StatusNotFound)
	checkSub(subTok1, http.StatusOK)

	cli1Final, _ := startFixedClient(dev1Dir)
	assertTrafficOK("post-grace-restart dev1", cli1Final)

	// Verify dev1 token is encoded properly (sanity check no base64 leakage/truncation).
	if rawTok, err := base64.RawURLEncoding.DecodeString(dev1StateGrace.BundleToken); err != nil || len(rawTok) != bundle.BundleTokenSize {
		t.Fatalf("invalid gen-1 bundle_token encoding: len=%d err=%v", len(rawTok), err)
	}
	_ = dev1Hex
}
