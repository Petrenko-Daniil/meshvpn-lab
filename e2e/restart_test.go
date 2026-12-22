//go:build with_utls && with_quic

package e2e_test

import (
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
	"strconv"
	"sync/atomic"
	"testing"
	"time"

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
	"meshvpn.local/server/storage"
)

const (
	restartE2ERealitySNI = "reality.example"
	restartE2ETargetBody = "restart-e2e-ok\n"
)

type restartAuthInstance struct {
	srv *authority.Server
	db  *storage.SQLite
}

func (a *restartAuthInstance) stop() {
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

type restartNodeInstance struct {
	t      *testing.T
	eng    *srvengine.Adapter
	nd     *srvnode.Daemon
	cancel context.CancelFunc
	done   chan error
}

func (n *restartNodeInstance) stop() {
	if n == nil {
		return
	}
	if n.cancel != nil {
		n.cancel()
		n.cancel = nil
	}
	if n.done != nil {
		if err := <-n.done; err != nil && !errors.Is(err, context.Canceled) {
			n.t.Logf("node daemon exited with error: %v", err)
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
}

type restartClientInstance struct {
	eng  *engine.Engine
	http *http.Client
}

func (c *restartClientInstance) stop() {
	if c == nil {
		return
	}
	if c.eng != nil {
		_ = c.eng.Shutdown()
		c.eng = nil
	}
}

// TestEndToEndRestartRecovery verifies full-stack loopback recovery across
// persistent restarts of the node, the authority, and both together, plus
// persistent rejection of a revoked device:
//  1. Bootstrap a network, authority (SQLite + DataDir), node (StateDir,
//     VLESS+Reality+Vision), user, and two devices (active + revocable).
//  2. Enroll both devices with client/enroll.Manager and verify traffic flows
//     through the node to a loopback target redirected via ProbeSinkTarget.
//  3. Restart only the node; verify traffic drops while down, recovers after
//     restart, and the client updates without re-enrolment.
//  4. Restart only the authority; verify node sync, client update without
//     re-enrolment, and traffic continue working.
//  5. Restart both authority and node; verify the client recovers without
//     re-enrolment and traffic resumes.
//  6. Revoke device 2 via meshctl; verify authority rejects its updates and
//     the node drops its traffic; then restart authority and node again and
//     verify device 2 stays rejected while device 1 still recovers and passes
//     traffic without re-enrolment.
func TestEndToEndRestartRecovery(t *testing.T) {
	nowMs := time.Now().UnixMilli()
	clk := &subE2EClock{}
	clk.ms.Store(nowMs)
	tick := func(ms int64) { nowMs += ms; clk.ms.Store(nowMs) }
	rnd := subE2ERand{}

	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "meshctl")
	authDir := filepath.Join(tmp, "authority-data")
	nodeDir := filepath.Join(tmp, "node-state")
	dev1Dir := filepath.Join(tmp, "client-dev1")
	dev2Dir := filepath.Join(tmp, "client-dev2")

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// Loopback HTTP target redirected via ProbeSinkTarget so server/engine
	// egress rules allow reaching it without any external network.
	var targetHits atomic.Int64
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		if r.URL.Path == "/generate_204" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = io.WriteString(w, restartE2ETargetBody)
	}))
	t.Cleanup(targetSrv.Close)
	targetAddr := netip.MustParseAddrPort(targetSrv.Listener.Addr().String())
	targetURL := "http://" + targetAddr.String() + "/ping"
	sink := &bundle.ProbeSink{Address: []byte{127, 0, 0, 1}, Port: targetAddr.Port()}

	camoDest := subE2EStartRealityCamouflage(t, restartE2ERealitySNI)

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

	// Bootstrap network, issuer key, and authority secrets via meshctl.
	subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "init", "--name", "e2e-restart", "--no-passphrase")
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
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 32 {
			t.Fatalf("decode authority secret: %v", err)
		}
		copy(dst[:], b)
	}

	authPort := subE2EFreeTCPPort(t)
	authAddr := "127.0.0.1:" + strconv.Itoa(int(authPort))
	authURL := "https://" + authAddr
	authPeer := config.AuthorityPeer{NodeID: authPub.NodeID, URL: authURL, SignKey: authPub.SignKey}
	enrollAuth := enroll.Authority{URL: authURL, PinKey: authPub.SignKey, PinID: authPub.NodeID}

	startAuth := func() *restartAuthInstance {
		db, err := storage.Open(filepath.Join(authDir, "state.db"))
		if err != nil {
			t.Fatalf("open authority sqlite: %v", err)
		}
		store, err := csync.OpenStorageStore(db)
		if err != nil {
			_ = db.Close()
			t.Fatalf("open authority storage store: %v", err)
		}
		limits := csync.DefaultRateLimits()
		limits.GetBundle = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
		limits.GetBundleChallenge = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
		limits.GetBundleChallengePreAuth = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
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
		inst := &restartAuthInstance{srv: srv, db: db}
		t.Cleanup(inst.stop)
		return inst
	}

	visionPort := subE2EFreeTCPPort(t)
	visionAddr := "127.0.0.1:" + strconv.Itoa(int(visionPort))

	startNode := func() *restartNodeInstance {
		mbSrv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
		if err != nil {
			t.Fatalf("meshbox.NewServer: %v", err)
		}
		eng, err := srvengine.NewAdapterWithOptions(mbSrv, nodeKS, srvengine.Options{
			LogLevel:        "error",
			ProbeSinkTarget: targetAddr,
		})
		if err != nil {
			_ = mbSrv.Close()
			t.Fatalf("srvengine.NewAdapterWithOptions: %v", err)
		}
		nd, err := srvnode.NewDaemon(srvnode.Config{
			NetworkID:    netID,
			NodeID:       nodeKS.NodeID,
			SignKey:      nodeKS.SignKey,
			BoxKey:       nodeKS.BoxKey,
			Authorities:  []config.AuthorityPeer{authPeer},
			PollInterval: time.Hour,
			StateDir:     nodeDir,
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
		go func() {
			done <- nd.Run(runCtx)
		}()
		inst := &restartNodeInstance{t: t, eng: eng, nd: nd, cancel: runCancel, done: done}
		t.Cleanup(inst.stop)

		// Wait until the daemon has restored or fetched its bundle and bound the VLESS inbound.
		extEventually(t, 10*time.Second, func() error {
			select {
			case err := <-done:
				done <- err
				return fmt.Errorf("node daemon exited early: %w", err)
			default:
			}
			c, err := net.DialTimeout("tcp", visionAddr, 150*time.Millisecond)
			if err != nil {
				return fmt.Errorf("node listener %s not ready: %w", visionAddr, err)
			}
			_ = c.Close()
			return nil
		})
		return inst
	}

	newMgr := func(dir string) *enroll.Manager {
		m := enroll.NewManager(dir)
		m.Store.WithClock(func() time.Time { return time.UnixMilli(clk.Now()) })
		return m
	}

	startClient := func(dir string) *restartClientInstance {
		mgr := newMgr(dir)
		active, err := mgr.Store.LoadActiveVerified()
		if err != nil {
			t.Fatalf("LoadActiveVerified(%s): %v", dir, err)
		}
		nowHLC := hlc.New(clk.Now(), 0).Uint64()
		pc, err := pathconf.FromBundle(active.Verified.View, active.Verified.Creds, nowHLC)
		if err != nil {
			t.Fatalf("pathconf.FromBundle(%s): %v", dir, err)
		}
		cands := pc.Candidates()
		if len(cands) == 0 {
			t.Fatalf("pathconf(%s) has no candidates", dir)
		}
		spec := cands[0].Spec
		cli, err := engine.New(engine.Config{
			Decider:        extFixedDecider{d: path.Decision{Path: spec.ID, Reason: path.ReasonPrimary}},
			Resolver:       pc.MarkedResolver(0),
			ProbeTargetFor: pc.ProbeTargetOf,
			DialTimeout:    3 * time.Second,
			LogLevel:       "error",
		})
		if err != nil {
			t.Fatalf("client engine.New(%s): %v", dir, err)
		}
		go func() {
			for range cli.Events() { //nolint:revive // drain
			}
		}()
		if err := cli.EnsurePaths(ctx, []path.PathSpec{spec}); err != nil {
			_ = cli.Shutdown()
			t.Fatalf("client EnsurePaths(%s): %v", dir, err)
		}
		if err := cli.Start(); err != nil {
			_ = cli.Shutdown()
			t.Fatalf("client Start(%s): %v", dir, err)
		}
		proxyURL, _ := url.Parse("socks5://" + cli.ProxyAddr())
		inst := &restartClientInstance{
			eng: cli,
			http: &http.Client{
				Timeout:   5 * time.Second,
				Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
			},
		}
		t.Cleanup(inst.stop)
		return inst
	}

	assertTrafficOK := func(label string, cli *restartClientInstance) {
		t.Helper()
		before := targetHits.Load()
		extEventually(t, 10*time.Second, func() error {
			code, body, err := extHTTPGet(cli.http, targetURL)
			if err != nil {
				return fmt.Errorf("%s GET: %w", label, err)
			}
			if code != http.StatusOK || body != restartE2ETargetBody {
				return fmt.Errorf("%s GET: code=%d body=%q", label, code, body)
			}
			return nil
		})
		if targetHits.Load() <= before {
			t.Fatalf("%s: targetHits did not increase (before=%d after=%d)", label, before, targetHits.Load())
		}
	}

	assertTrafficRejected := func(label string, cli *restartClientInstance) {
		t.Helper()
		before := targetHits.Load()
		if code, body, err := extHTTPGet(cli.http, targetURL); err == nil {
			t.Fatalf("%s: traffic unexpectedly succeeded (code=%d body=%q)", label, code, body)
		}
		if targetHits.Load() != before {
			t.Fatalf("%s: rejected request reached target (hits %d -> %d)", label, before, targetHits.Load())
		}
	}

	assertUpdateOK := func(label, dir string) {
		t.Helper()
		mgr := newMgr(dir)
		res, err := mgr.Update(ctx)
		if err != nil {
			t.Fatalf("%s: Update without re-enrolment failed: %v", label, err)
		}
		if res.Status != enroll.UpdateUpdated && res.Status != enroll.UpdateNotModified {
			t.Fatalf("%s: unexpected Update status %q", label, res.Status)
		}
	}

	assertRevokedRejected := func(label, dir string) {
		t.Helper()
		mgr := newMgr(dir)
		_, err := mgr.Update(ctx)
		if err == nil {
			t.Fatalf("%s: revoked device Update unexpectedly succeeded", label)
		}
		var ae *enroll.AuthorityError
		if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusUnauthorized || ae.Code != csync.CodeUnauthorized {
			t.Fatalf("%s: revoked device Update err = %v, want 401 unauthorized", label, err)
		}
	}

	// Phase 1: Start authority, provision entities, start node, enroll two devices, verify traffic.
	auth := startAuth()
	subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "authority", "add",
		"--url", authURL, "--sign-key", authPub.SignKey, "--node-id", authPub.NodeID)
	subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "sync", "push")

	tick(1000)
	subE2EAssertAccepted(t, subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"profile", "add", "--id", "p-vision", "--protocol", "vless",
		"--param", "security=reality",
		"--param", "sni="+restartE2ERealitySNI,
		"--param", "flow="+compile.DefaultFlow,
		"--param", "dest="+camoDest))
	tick(1000)
	subE2EAssertAccepted(t, subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"node", "add",
		"--sign-key", nodePub.SignKey, "--box-key", nodePub.BoxKey,
		"--role", "entry,exit", "--overlay", "100.64.0.10", "--region", "EU",
		"--endpoint", "ref=ep-vis,addr=127.0.0.1,port="+strconv.Itoa(int(visionPort))+",profile=p-vision,bucket=default",
		"--reality-key", nodePub.RealityPublic,
		"--reality-short-id", "01020304"))
	tick(1000)
	userOut := subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "user", "add", "--name", "Alice")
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

	dev1PK, err := enroll.GenerateKey(dev1Dir, false)
	if err != nil {
		t.Fatal(err)
	}
	dev2PK, err := enroll.GenerateKey(dev2Dir, false)
	if err != nil {
		t.Fatal(err)
	}
	addDevice := func(label string, pk [32]byte) (string, []byte) {
		tick(1000)
		out := subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
			"device", "add", "--user", userResp.UserID,
			"--box-key", hex.EncodeToString(pk[:]),
			"--kind", "linux", "--label", label)
		subE2EAssertAccepted(t, out)
		var resp struct {
			DeviceID string `json:"device_id"`
		}
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatal(err)
		}
		raw, err := hex.DecodeString(resp.DeviceID)
		if err != nil {
			t.Fatal(err)
		}
		return resp.DeviceID, raw
	}
	dev1Hex, dev1ID := addDevice("alice-dev1", dev1PK)
	dev2Hex, dev2ID := addDevice("alice-dev2", dev2PK)

	node := startNode()

	_, tok1, err := csync.BundleToken(sec.SubSecret[:], userID, dev1ID)
	if err != nil {
		t.Fatal(err)
	}
	_, tok2, err := csync.BundleToken(sec.SubSecret[:], userID, dev2ID)
	if err != nil {
		t.Fatal(err)
	}
	inv1 := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(netID[:]),
		DeviceID:    dev1Hex,
		BundleToken: tok1,
		Authorities: []enroll.Authority{enrollAuth},
	}
	inv2 := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(netID[:]),
		DeviceID:    dev2Hex,
		BundleToken: tok2,
		Authorities: []enroll.Authority{enrollAuth},
	}

	if _, err := newMgr(dev1Dir).Enroll(ctx, inv1, false); err != nil {
		t.Fatalf("dev1 Enroll: %v", err)
	}
	if _, err := newMgr(dev2Dir).Enroll(ctx, inv2, false); err != nil {
		t.Fatalf("dev2 Enroll: %v", err)
	}

	cli1 := startClient(dev1Dir)
	cli2 := startClient(dev2Dir)
	assertTrafficOK("initial dev1", cli1)
	assertTrafficOK("initial dev2", cli2)

	// Phase 2: Restart node only.
	node.stop()
	assertTrafficRejected("node-down dev1", cli1)

	tick(1000)
	node = startNode()
	assertTrafficOK("after-node-restart dev1", cli1)
	assertTrafficOK("after-node-restart dev2", cli2)
	assertUpdateOK("after-node-restart dev1", dev1Dir)

	// Phase 3: Restart authority only.
	auth.stop()
	if _, err := newMgr(dev1Dir).Update(ctx); err == nil {
		t.Fatal("authority-down dev1 Update unexpectedly succeeded")
	}

	tick(1000)
	auth = startAuth()
	if err := node.nd.SyncOnce(ctx); err != nil {
		t.Fatalf("node SyncOnce after authority restart: %v", err)
	}
	assertUpdateOK("after-authority-restart dev1", dev1Dir)
	assertTrafficOK("after-authority-restart dev1", cli1)
	assertTrafficOK("after-authority-restart dev2", cli2)

	// Phase 4: Restart both authority and node.
	node.stop()
	auth.stop()
	assertTrafficRejected("both-down dev1", cli1)

	tick(1000)
	auth = startAuth()
	node = startNode()
	assertUpdateOK("after-both-restart dev1", dev1Dir)
	assertTrafficOK("after-both-restart dev1", cli1)
	assertTrafficOK("after-both-restart dev2", cli2)

	// Phase 5: Revoke device 2; verify rejection before and after restarting authority and node.
	tick(1000)
	subE2EAssertAccepted(t, subE2ERunMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"device", "revoke", "--id", dev2Hex))

	if err := node.nd.SyncOnce(ctx); err != nil {
		t.Fatalf("node SyncOnce after revoke: %v", err)
	}
	assertRevokedRejected("after-revoke dev2", dev2Dir)
	assertTrafficRejected("after-revoke dev2", cli2)
	assertUpdateOK("after-revoke dev1", dev1Dir)
	assertTrafficOK("after-revoke dev1", cli1)

	// Restart authority and node after revocation: device 2 must stay rejected
	// across both control plane and data plane (including with a fresh client
	// engine loaded from its cached pre-revocation bundle).
	node.stop()
	auth.stop()

	tick(1000)
	startAuth()
	startNode()

	assertRevokedRejected("post-restart-revoke dev2", dev2Dir)
	_, err = newMgr(dev2Dir).Enroll(ctx, inv2, true)
	if err == nil {
		t.Fatal("revoked device re-enrol unexpectedly succeeded after restarts")
	}
	var ae *enroll.AuthorityError
	if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusUnauthorized || ae.Code != csync.CodeUnauthorized {
		t.Fatalf("revoked device re-enrol err = %v, want 401 unauthorized", err)
	}
	assertTrafficRejected("post-restart-revoke dev2 (existing client)", cli2)
	cli2.stop()
	cli2Restarted := startClient(dev2Dir)
	assertTrafficRejected("post-restart-revoke dev2 (restarted client)", cli2Restarted)

	// Active device 1 recovers without re-enrolment and resumes passing traffic.
	assertUpdateOK("post-restart-revoke dev1", dev1Dir)
	assertTrafficOK("post-restart-revoke dev1", cli1)
}
