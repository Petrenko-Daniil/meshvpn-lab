//go:build with_utls && with_quic

package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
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
	"os"
	"path/filepath"
	"strconv"
	"strings"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/client/engine"
	"meshvpn.local/client/enroll"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/meshctl"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/path"
	csync "meshvpn.local/core/sync"
	"meshvpn.local/engine/meshbox"
	"meshvpn.local/server/authority"
	"meshvpn.local/server/config"
	srvengine "meshvpn.local/server/engine"
	"meshvpn.local/server/keys"
	srvnode "meshvpn.local/server/node"
)

type censorProxyMode int32

const (
	censorModePass censorProxyMode = iota
	censorModeClose
	censorModeSilentTCP
	censorModeSilentAfterRawTLS
	censorModeSilentAfterTLSHTTP
	censorModeForeignTLS
	censorModePoisonBundle
)

type chanListener struct {
	addr net.Addr
	ch   chan net.Conn
	done chan struct{}
	once gosync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{
		addr: addr,
		ch:   make(chan net.Conn, 64),
		done: make(chan struct{}),
	}
}

func (l *chanListener) enqueue(c net.Conn) bool {
	select {
	case l.ch <- c:
		return true
	case <-l.done:
		return false
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }

// authCensorProxy fronts a real authority.Server on loopback and simulates
// network-level censorship and poisoned-authority responses without root or
// netns changes.
type authCensorProxy struct {
	t           *testing.T
	ln          net.Listener
	upstream    string
	upstreamH   http.Handler
	realTLS     *tls.Config
	foreignTLS  *tls.Config
	httpChanLn  *chanListener
	httpSrv     *http.Server
	ctx         context.Context
	cancel      context.CancelFunc
	wg          gosync.WaitGroup
	mode        atomic.Int32
	stallPath   atomic.Value // string: "" stalls all HTTP requests, non-empty stalls only matching path
	poisonMu    gosync.Mutex
	poisonFn    func(*http.Request, *csync.GetBundleRequest) (*csync.GetBundleResponse, error)
	heldMu      gosync.Mutex
	held        []net.Conn
	closed      bool
	silentTCP   atomic.Int64
	silentRaw   atomic.Int64
	silentHTTP  atomic.Int64
	foreignHits atomic.Int64
	poisonHits  atomic.Int64
}

func newAuthCensorProxy(
	t *testing.T,
	upstreamAddr string,
	upstreamHandler http.Handler,
	realSignKey crypto.PrivateKey,
	now time.Time,
) *authCensorProxy {
	t.Helper()
	port := subE2EFreeTCPPort(t)
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(int(port)))
	if err != nil {
		t.Fatalf("listen auth censor proxy: %v", err)
	}
	realCert, err := keys.Ed25519LeafCert(realSignKey, rand.Reader, now)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("real cert: %v", err)
	}
	foreignKey, err := crypto.GenerateKey(rand.Reader)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("foreign key: %v", err)
	}
	foreignCert, err := keys.Ed25519LeafCert(foreignKey, rand.Reader, now)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("foreign cert: %v", err)
	}
	realTLS := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
		Certificates: []tls.Certificate{realCert},
		ClientAuth:   tls.RequestClientCert,
	}
	foreignTLS := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
		Certificates: []tls.Certificate{foreignCert},
		ClientAuth:   tls.RequestClientCert,
	}

	ctx, cancel := context.WithCancel(context.Background())
	p := &authCensorProxy{
		t:          t,
		ln:         ln,
		upstream:   upstreamAddr,
		upstreamH:  upstreamHandler,
		realTLS:    realTLS,
		foreignTLS: foreignTLS,
		httpChanLn: newChanListener(ln.Addr()),
		ctx:        ctx,
		cancel:     cancel,
	}
	p.stallPath.Store("")

	p.httpSrv = &http.Server{
		Handler:           http.HandlerFunc(p.serveHTTP),
		TLSConfig:         realTLS,
		ReadHeaderTimeout: 5 * time.Second,
	}
	p.wg.Add(2)
	go func() {
		defer p.wg.Done()
		tlsLn := tls.NewListener(p.httpChanLn, realTLS)
		if err := p.httpSrv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			t.Logf("censor proxy http serve: %v", err)
		}
	}()
	go p.acceptLoop()
	t.Cleanup(p.Close)
	return p
}

func (p *authCensorProxy) url() string { return "https://" + p.ln.Addr().String() }

func (p *authCensorProxy) setMode(m censorProxyMode) {
	p.mode.Store(int32(m)) //nolint:gosec // small enum constant
}

func (p *authCensorProxy) setStallPath(path string) {
	p.stallPath.Store(path)
}

func (p *authCensorProxy) setPoisonFn(fn func(*http.Request, *csync.GetBundleRequest) (*csync.GetBundleResponse, error)) {
	p.poisonMu.Lock()
	p.poisonFn = fn
	p.poisonMu.Unlock()
}

func (p *authCensorProxy) trackHeld(c net.Conn) bool {
	p.heldMu.Lock()
	defer p.heldMu.Unlock()
	if p.closed {
		return false
	}
	p.held = append(p.held, c)
	return true
}

func (p *authCensorProxy) Close() {
	p.heldMu.Lock()
	if p.closed {
		p.heldMu.Unlock()
		return
	}
	p.closed = true
	conns := p.held
	p.held = nil
	p.heldMu.Unlock()

	p.cancel()
	_ = p.ln.Close()
	_ = p.httpChanLn.Close()
	_ = p.httpSrv.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	p.wg.Wait()
}

func (p *authCensorProxy) acceptLoop() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			if p.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		switch censorProxyMode(p.mode.Load()) {
		case censorModePass:
			p.wg.Add(1)
			go func(conn net.Conn) {
				defer p.wg.Done()
				p.proxyTCP(conn)
			}(c)
		case censorModeClose:
			_ = c.Close()
		case censorModeSilentTCP:
			p.silentTCP.Add(1)
			if !p.trackHeld(c) {
				_ = c.Close()
			}
		case censorModeSilentAfterRawTLS:
			p.wg.Add(1)
			go func(conn net.Conn) {
				defer p.wg.Done()
				p.handleSilentAfterRawTLS(conn)
			}(c)
		case censorModeForeignTLS:
			p.wg.Add(1)
			go func(conn net.Conn) {
				defer p.wg.Done()
				p.handleForeignTLS(conn)
			}(c)
		case censorModeSilentAfterTLSHTTP, censorModePoisonBundle:
			if !p.httpChanLn.enqueue(c) {
				_ = c.Close()
			}
		default:
			_ = c.Close()
		}
	}
}

func (p *authCensorProxy) proxyTCP(cli net.Conn) {
	defer func() { _ = cli.Close() }()
	var d net.Dialer
	up, err := d.DialContext(p.ctx, "tcp", p.upstream)
	if err != nil {
		return
	}
	defer func() { _ = up.Close() }()

	var pair gosync.WaitGroup
	pair.Add(2)
	go func() {
		defer pair.Done()
		_, _ = io.Copy(up, cli)
		closeWrite(up)
	}()
	go func() {
		defer pair.Done()
		_, _ = io.Copy(cli, up)
		closeWrite(cli)
	}()
	pair.Wait()
}

func (p *authCensorProxy) handleSilentAfterRawTLS(cli net.Conn) {
	tc := tls.Server(cli, p.realTLS)
	if err := tc.HandshakeContext(p.ctx); err != nil {
		_ = tc.Close()
		return
	}
	p.silentRaw.Add(1)
	if !p.trackHeld(tc) {
		_ = tc.Close()
		return
	}
	_, _ = io.Copy(io.Discard, tc)
}

func (p *authCensorProxy) handleForeignTLS(cli net.Conn) {
	p.foreignHits.Add(1)
	tc := tls.Server(cli, p.foreignTLS)
	defer func() { _ = tc.Close() }()
	_ = tc.HandshakeContext(p.ctx)
}

func (p *authCensorProxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	mode := censorProxyMode(p.mode.Load())
	if mode == censorModeSilentAfterTLSHTTP {
		targetPath, _ := p.stallPath.Load().(string)
		if targetPath == "" || r.URL.Path == targetPath {
			p.silentHTTP.Add(1)
			select {
			case <-r.Context().Done():
			case <-p.ctx.Done():
			}
			return
		}
		if p.upstreamH != nil {
			p.upstreamH.ServeHTTP(w, r)
			return
		}
	}
	if mode == censorModePoisonBundle && r.URL.Path == csync.PathGetBundle && r.Method == http.MethodPost {
		raw, err := io.ReadAll(io.LimitReader(r.Body, csync.MaxGetBundleRequestBytes+1))
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		req, err := csync.DecodeGetBundleRequest(raw)
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		p.poisonMu.Lock()
		fn := p.poisonFn
		p.poisonMu.Unlock()
		if fn != nil {
			p.poisonHits.Add(1)
			resp, err := fn(r, req)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if resp != nil {
				out, encErr := resp.Encode()
				if encErr != nil {
					http.Error(w, encErr.Error(), http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "application/cbor")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(out)
				return
			}
		}
	}
	if p.upstreamH != nil {
		p.upstreamH.ServeHTTP(w, r)
		return
	}
	http.NotFound(w, r)
}

type censorFailoverRig struct {
	t         *testing.T
	clk       *subE2EClock
	netID     chain.Hash
	head      chain.Hash
	adminDir  string
	auth1     *authority.Server
	auth2     *authority.Server
	proxy1    *authCensorProxy
	proxy2    *authCensorProxy
	auth1Pub  *keys.PublicInfo
	auth2Pub  *keys.PublicInfo
	auth1KS   *keys.KeySet
	auth2KS   *keys.KeySet
	nodeKS    *keys.KeySet
	nodePub   *keys.PublicInfo
	sec       authority.SecretsSnapshot
	userIDHex string
	userID    []byte
	dev1Dir   string
	dev1Hex   string
	dev1ID    []byte
	dev1Tok   string
	dev1Inv   *enroll.Invite
	nd        *srvnode.Daemon
	nodeDir   string
	srvEng    *srvengine.Adapter
	cliEng    *engine.Engine
	cliHTTP   *http.Client
	targetSrv *httptest.Server
	targetURL string
	targetHit atomic.Int64
	adminPriv crypto.PrivateKey
	lastOpSeq uint64
	prevOpH   []byte
	adminKID  chain.KeyID
}

func setupCensorFailoverRig(ctx context.Context, t *testing.T) *censorFailoverRig {
	t.Helper()
	nowMs := time.Now().UnixMilli()
	clk := &subE2EClock{}
	clk.ms.Store(nowMs)
	rnd := subE2ERand{}
	tmp := t.TempDir()

	rig := &censorFailoverRig{
		t:        t,
		clk:      clk,
		adminDir: filepath.Join(tmp, "meshctl"),
		nodeDir:  filepath.Join(tmp, "node-state"),
		dev1Dir:  filepath.Join(tmp, "client-dev1"),
	}

	rig.targetSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rig.targetHit.Add(1)
		if r.URL.Path == "/generate_204" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = io.WriteString(w, "censor-failover-ok\n")
	}))
	t.Cleanup(rig.targetSrv.Close)
	targetAddr := netip.MustParseAddrPort(rig.targetSrv.Listener.Addr().String())
	rig.targetURL = "http://" + targetAddr.String() + "/ping"
	sink := &bundle.ProbeSink{Address: []byte{127, 0, 0, 1}, Port: targetAddr.Port()}

	const realitySNI = "censor-failover.example"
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
	rig.auth1Pub, rig.auth1KS = initKeys("auth1-keys", true)
	rig.auth2Pub, rig.auth2KS = initKeys("auth2-keys", true)
	rig.nodePub, rig.nodeKS = initKeys("node-keys", false)

	subE2ERunMeshctl(t, clk.Now(), "--state-dir", rig.adminDir, "--json", "init", "--name", "censor-failover", "--no-passphrase")
	clk.ms.Add(1000)
	subE2ERunMeshctl(t, clk.Now(), "--state-dir", rig.adminDir, "--json",
		"key", "add", "--authority-issuer", "--public-key", rig.auth1Pub.IssuerKey, "--label", "authority "+rig.auth1Pub.NodeID)
	clk.ms.Add(1000)
	subE2ERunMeshctl(t, clk.Now(), "--state-dir", rig.adminDir, "--json",
		"key", "add", "--authority-issuer", "--public-key", rig.auth2Pub.IssuerKey, "--label", "authority "+rig.auth2Pub.NodeID)

	w, err := meshctl.OpenWorkspace(rig.adminDir, clk.Now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nb, err := hex.DecodeString(w.Config.NetworkID)
	if err != nil || len(nb) != len(rig.netID) {
		t.Fatalf("network_id: %v", err)
	}
	copy(rig.netID[:], nb)

	secretsPath := filepath.Join(tmp, "authority-secrets.json")
	subE2ERunMeshctl(t, clk.Now(), "--state-dir", rig.adminDir, "authority", "secrets", "export", "--out", secretsPath)
	secGen, cfgSec, err := config.LoadAuthoritySecretsFile(secretsPath, rig.netID)
	if err != nil {
		t.Fatal(err)
	}
	rig.sec = censorSecretsFromConfig(t, secGen, cfgSec)

	limits := csync.DefaultRateLimits()
	limits.GetBundle = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
	limits.GetBundleChallenge = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
	limits.GetBundleChallengePreAuth = csync.RateLimitRule{RatePerMin: 600, Burst: 100}

	startAuth := func(ks *keys.KeySet, peers []config.AuthorityPeer) *authority.Server {
		srv, err := authority.NewServer(authority.ServerConfig{
			Compiler:      &authority.DefaultCompiler{Rand: rnd, ProbeSink: sink},
			NetworkID:     rig.netID,
			AuthorityID:   ks.NodeID,
			SignKey:       ks.SignKey,
			IssuerKey:     *ks.IssuerKey,
			ListenAddr:    "127.0.0.1:" + strconv.Itoa(int(subE2EFreeTCPPort(t))),
			SyncInterval:  time.Hour,
			Peers:         peers,
			Store:         csync.NewMemStore(),
			Clock:         clk,
			Rand:          rnd,
			RateLimiter:   csync.NewRateLimiter(clk, limits),
			Secrets:       rig.sec,
			LeaseInterval: -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = srv.Close() })
		return srv
	}

	rig.auth1 = startAuth(rig.auth1KS, nil)
	rig.auth2 = startAuth(rig.auth2KS, []config.AuthorityPeer{{
		NodeID:  rig.auth1Pub.NodeID,
		URL:     "https://" + rig.auth1.Addr(),
		SignKey: rig.auth1Pub.SignKey,
	}})

	rig.proxy1 = newAuthCensorProxy(t, rig.auth1.Addr(), rig.auth1.Handler(), rig.auth1KS.SignKey, time.UnixMilli(clk.Now()))
	rig.proxy2 = newAuthCensorProxy(t, rig.auth2.Addr(), rig.auth2.Handler(), rig.auth2KS.SignKey, time.UnixMilli(clk.Now()))
	rig.proxy1.setMode(censorModePass)
	// Start proxy2 closed during bootstrap so both client and node deterministically
	// succeed through auth1 (proxy1) on round 1 and pin it as LastAuthority.
	rig.proxy2.setMode(censorModeClose)

	subE2ERunMeshctl(t, clk.Now(), "--state-dir", rig.adminDir, "authority", "add",
		"--url", "https://"+rig.auth1.Addr(), "--sign-key", rig.auth1Pub.SignKey, "--node-id", rig.auth1Pub.NodeID)
	subE2ERunMeshctl(t, clk.Now(), "--state-dir", rig.adminDir, "--json", "sync", "push")

	clk.ms.Add(1000)
	subE2EAssertAccepted(t, subE2ERunMeshctl(t, clk.Now(), "--state-dir", rig.adminDir, "--json",
		"node", "add", "--sign-key", rig.auth1Pub.SignKey, "--box-key", rig.auth1Pub.BoxKey, "--role", "authority"))
	clk.ms.Add(1000)
	subE2EAssertAccepted(t, subE2ERunMeshctl(t, clk.Now(), "--state-dir", rig.adminDir, "--json",
		"node", "add", "--sign-key", rig.auth2Pub.SignKey, "--box-key", rig.auth2Pub.BoxKey, "--role", "authority"))

	visionPort := subE2EFreeTCPPort(t)
	clk.ms.Add(1000)
	subE2EAssertAccepted(t, subE2ERunMeshctl(t, clk.Now(), "--state-dir", rig.adminDir, "--json",
		"profile", "add", "--id", "p-vision", "--protocol", "vless",
		"--param", "security=reality",
		"--param", "sni="+realitySNI,
		"--param", "flow="+compile.DefaultFlow,
		"--param", "dest="+camoDest))
	clk.ms.Add(1000)
	subE2EAssertAccepted(t, subE2ERunMeshctl(t, clk.Now(), "--state-dir", rig.adminDir, "--json",
		"node", "add",
		"--sign-key", rig.nodePub.SignKey, "--box-key", rig.nodePub.BoxKey,
		"--role", "entry,exit", "--overlay", "100.64.0.10", "--region", "EU",
		"--endpoint", "ref=ep-vis,addr=127.0.0.1,port="+strconv.Itoa(int(visionPort))+",profile=p-vision,bucket=default",
		"--reality-key", rig.nodePub.RealityPublic,
		"--reality-short-id", "01020304"))
	clk.ms.Add(1000)
	userOut := subE2ERunMeshctl(t, clk.Now(), "--state-dir", rig.adminDir, "--json", "user", "add", "--name", "Alice")
	subE2EAssertAccepted(t, userOut)
	var uResp struct {
		UserID string `json:"user_id"`
	}
	if err := json.Unmarshal([]byte(userOut), &uResp); err != nil {
		t.Fatal(err)
	}
	rig.userIDHex = uResp.UserID
	rig.userID, err = hex.DecodeString(rig.userIDHex)
	if err != nil {
		t.Fatal(err)
	}

	dev1PK, err := enroll.GenerateKey(rig.dev1Dir, false)
	if err != nil {
		t.Fatal(err)
	}
	clk.ms.Add(1000)
	devOut := subE2ERunMeshctl(t, clk.Now(), "--state-dir", rig.adminDir, "--json",
		"device", "add", "--user", rig.userIDHex, "--box-key", hex.EncodeToString(dev1PK[:]), "--kind", "linux", "--label", "dev1")
	subE2EAssertAccepted(t, devOut)
	var dResp struct {
		DeviceID string `json:"device_id"`
	}
	if err := json.Unmarshal([]byte(devOut), &dResp); err != nil {
		t.Fatal(err)
	}
	rig.dev1Hex = dResp.DeviceID
	rig.dev1ID, err = hex.DecodeString(rig.dev1Hex)
	if err != nil {
		t.Fatal(err)
	}

	// Capture an independent admin key (from the meshctl owner secrets) so tests
	// can also build signed ops/AUMs directly for auth2 when simulating split view.
	rig.head, _ = rig.auth1.Store().ChainHead()
	owner, err := meshctl.LoadOwnerSecrets(rig.adminDir, nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	rig.adminPriv, err = crypto.NewKeyFromSeed(owner.RootSeed)
	if err != nil {
		t.Fatal(err)
	}
	rootPub := rig.adminPriv.Public()
	rig.adminKID = chain.KeyIDOf(chain.KeyTypeEd25519, rootPub[:])
	// Admit a dedicated admin key signed by root for injecting ops on auth2 without touching auth1.
	opAdmin := mustTestEd25519Key(t, 0xee)
	opAdminPub := opAdmin.Public()
	addAdm := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    rig.head[:],
		Key: &chain.KeyDef{
			Type:   chain.KeyTypeEd25519,
			Public: opAdminPub[:],
			Role:   chain.RoleAdmin,
			Weight: 10,
			Scopes: []string{"nodes:write", "users:write"},
		},
		Created: uint64(max(int64(1), clk.Now())), //nolint:gosec // positive clock
	}
	if err := addAdm.Sign(rig.adminPriv); err != nil {
		t.Fatal(err)
	}
	addAdmRaw, err := addAdm.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := rig.auth1.Store().AddAUM(addAdmRaw); err != nil {
		t.Fatal(err)
	}
	rig.head, _ = addAdm.Hash()
	rig.adminPriv = opAdmin
	rig.adminKID = chain.KeyIDOf(chain.KeyTypeEd25519, opAdminPub[:])

	// Reconcile auth2 with auth1 before censoring.
	results := rig.auth2.SyncOnce(ctx)
	if len(results) == 0 || results[0].Err != nil {
		t.Fatalf("initial auth2 sync from auth1 failed: %+v", results)
	}

	// Start node backed by real meshbox adapter.
	mbSrv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	rig.srvEng, err = srvengine.NewAdapterWithOptions(mbSrv, rig.nodeKS, srvengine.Options{
		LogLevel:        "error",
		ProbeSinkTarget: targetAddr,
	})
	if err != nil {
		_ = mbSrv.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rig.srvEng.Close() })

	peers := []config.AuthorityPeer{
		{NodeID: rig.auth1Pub.NodeID, URL: rig.proxy1.url(), SignKey: rig.auth1Pub.SignKey},
		{NodeID: rig.auth2Pub.NodeID, URL: rig.proxy2.url(), SignKey: rig.auth2Pub.SignKey},
	}
	rig.nd, err = srvnode.NewDaemon(srvnode.Config{
		NetworkID:    rig.netID,
		NodeID:       rig.nodeKS.NodeID,
		SignKey:      rig.nodeKS.SignKey,
		BoxKey:       rig.nodeKS.BoxKey,
		Authorities:  peers,
		PollInterval: time.Hour,
		StateDir:     rig.nodeDir,
		Engine:       rig.srvEng,
		Compiler:     &srvnode.DefaultCompiler{ProbeSink: sink},
		Clock:        clk,
		Rand:         rnd,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rig.nd.Close() })

	if err := rig.nd.SyncOnce(ctx); err != nil {
		t.Fatalf("initial node SyncOnce via auth1: %v", err)
	}

	_, rig.dev1Tok, err = csync.BundleToken(rig.sec.SubSecret[:], rig.userID, rig.dev1ID)
	if err != nil {
		t.Fatal(err)
	}
	rig.dev1Inv = &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(rig.netID[:]),
		DeviceID:    rig.dev1Hex,
		BundleToken: rig.dev1Tok,
		Authorities: []enroll.Authority{
			{URL: rig.proxy1.url(), PinKey: rig.auth1Pub.SignKey, PinID: rig.auth1Pub.NodeID},
			{URL: rig.proxy2.url(), PinKey: rig.auth2Pub.SignKey, PinID: rig.auth2Pub.NodeID},
		},
	}

	mgr := rig.newManager()
	enrollRes, err := mgr.Enroll(ctx, rig.dev1Inv, false)
	if err != nil {
		t.Fatalf("initial dev1 Enroll via auth1: %v", err)
	}
	if enrollRes.AuthorityURL != rig.proxy1.url() {
		t.Fatalf("initial Enroll answered by %q, want %q", enrollRes.AuthorityURL, rig.proxy1.url())
	}

	// Enable proxy2 after initial bootstrap so both client and node start with
	// LastAuthority == auth1 (proxy1).
	rig.proxy2.setMode(censorModePass)

	// Start real client engine using dev1's bundle and verify initial VLESS traffic.
	rig.startClientEngine(ctx)
	rig.assertTrafficOK("initial")

	return rig
}

func (r *censorFailoverRig) newManager() *enroll.Manager {
	m := enroll.NewManager(r.dev1Dir)
	m.Store.WithClock(func() time.Time { return time.UnixMilli(r.clk.Now()) })
	return m
}

func (r *censorFailoverRig) startClientEngine(ctx context.Context) {
	r.t.Helper()
	mgr := r.newManager()
	active, err := mgr.Store.LoadActiveVerified()
	if err != nil {
		r.t.Fatalf("LoadActiveVerified: %v", err)
	}
	nowHLC := hlc.New(r.clk.Now(), 0).Uint64()
	pc, err := pathconf.FromBundle(active.Verified.View, active.Verified.Creds, nowHLC)
	if err != nil {
		r.t.Fatalf("pathconf.FromBundle: %v", err)
	}
	cands := pc.Candidates()
	if len(cands) == 0 {
		r.t.Fatal("no path candidates")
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
		r.t.Fatalf("client engine.New: %v", err)
	}
	go func() {
		for range cli.Events() { //nolint:revive // drain
		}
	}()
	if err := cli.EnsurePaths(ctx, []path.PathSpec{spec}); err != nil {
		_ = cli.Shutdown()
		r.t.Fatalf("client EnsurePaths: %v", err)
	}
	if err := cli.Start(); err != nil {
		_ = cli.Shutdown()
		r.t.Fatalf("client Start: %v", err)
	}
	r.t.Cleanup(func() { _ = cli.Shutdown() })
	proxyURL, _ := url.Parse("socks5://" + cli.ProxyAddr())
	r.cliEng = cli
	r.cliHTTP = &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
	}
}

func (r *censorFailoverRig) assertTrafficOK(label string) {
	r.t.Helper()
	before := r.targetHit.Load()
	extEventually(r.t, 15*time.Second, func() error {
		code, body, err := extHTTPGet(r.cliHTTP, r.targetURL)
		if err != nil {
			return fmt.Errorf("%s GET: %w", label, err)
		}
		if code != http.StatusOK || body != "censor-failover-ok\n" {
			return fmt.Errorf("%s GET: code=%d body=%q", label, code, body)
		}
		return nil
	})
	if r.targetHit.Load() <= before {
		r.t.Fatalf("%s: target hits did not advance", label)
	}
}

func (r *censorFailoverRig) addUserTo(t *testing.T, srv *authority.Server, tag string) {
	t.Helper()
	uid := bytes.Repeat([]byte{byte(len(tag) + 0x50)}, 16) //nolint:gosec // small test byte
	devID := []byte("dev-" + tag)
	var boxPK crypto.BoxPublicKey
	copy(boxPK[:], bytes.Repeat([]byte{byte(len(tag) + 0x60)}, 32)) //nolint:gosec // small test byte

	ingest := func(entType uint8, entID []byte, fields map[uint64]any) {
		r.lastOpSeq++
		f := make(map[uint64]cbor.RawMessage, len(fields))
		for k, v := range fields {
			b, err := cbor.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			f[k] = b
		}
		r.clk.ms.Add(1000)
		op := &oplog.Op{
			Version:      1,
			Network:      r.netID[:],
			Author:       oplog.SignerID{Key: r.adminKID[:], Incarnation: 1},
			Seq:          r.lastOpSeq,
			PrevByAuthor: r.prevOpH,
			TrustHead:    r.head[:],
			Time:         hlc.New(r.clk.Now(), 0).Uint64(),
			Body: oplog.OpBody{
				Entity: oplog.EntityRef{Type: entType, ID: entID},
				Action: oplog.ActionPut,
				Fields: f,
			},
		}
		if err := op.Sign(r.adminPriv); err != nil {
			t.Fatal(err)
		}
		raw, err := op.Encode()
		if err != nil {
			t.Fatal(err)
		}
		h, _ := op.Hash()
		r.prevOpH = h[:]
		if res, err := srv.Store().IngestOp(r.netID, raw); err != nil || res.RejectReason != "" {
			t.Fatalf("IngestOp(%s): res=%+v err=%v", tag, res, err)
		}
	}

	ingest(oplog.EntityUser, uid, map[uint64]any{
		oplog.UserStatus:  uint64(1),
		oplog.UserCredGen: uint64(0),
	})
	ingest(oplog.EntityDevice, devID, map[uint64]any{
		oplog.DeviceUser:    uid,
		oplog.DeviceBoxKey:  boxPK[:],
		oplog.DeviceKind:    uint64(3),
		oplog.DeviceSlot:    uint64(0),
		oplog.DeviceSlotGen: uint64(0),
	})
	srv.InvalidateBundles()
}

func censorSecretsFromConfig(t *testing.T, gen uint64, cfg *config.AuthoritySecrets) authority.SecretsSnapshot {
	t.Helper()
	var out authority.SecretsSnapshot
	out.SecretGen = gen
	if cfg == nil {
		return out
	}
	out.GRotatedAtUnix = cfg.GRotatedAtUnixSec
	out.GGraceSec = cfg.GGraceSec
	copyHex := func(dst *[32]byte, hexStr string) bool {
		if hexStr == "" {
			return false
		}
		b, err := hex.DecodeString(hexStr)
		if err != nil || len(b) != 32 {
			t.Fatalf("invalid secret hex len=%d err=%v", len(b), err)
		}
		copy(dst[:], b)
		return true
	}
	out.HasCredSecret = copyHex(&out.CredSecret, cfg.CredSecretHex)
	if cfg.PrevCredSecretHex != "" {
		var prev [32]byte
		copyHex(&prev, cfg.PrevCredSecretHex)
		out.PrevCredSecret = &prev
	}
	out.HasPseudoSecret = copyHex(&out.PseudoSecret, cfg.PseudoSecretHex)
	out.HasSubSecret = copyHex(&out.SubSecret, cfg.SubSecretHex)
	if cfg.PrevSubSecretHex != "" {
		var prev [32]byte
		copyHex(&prev, cfg.PrevSubSecretHex)
		out.PrevSubSecret = &prev
	}
	out.HasExtsubSecret = copyHex(&out.ExtsubSecret, cfg.ExtsubSecretHex)
	if cfg.PrevExtsubSecretHex != "" {
		var prev [32]byte
		copyHex(&prev, cfg.PrevExtsubSecretHex)
		out.PrevExtsubSecret = &prev
	}
	return out
}

// TestCensorAuthoritySilentFailoverClientAndNode covers MESH-461(a):
// when the currently selected first authority accepts TCP and stays silent
// (both before TLS and separately after completing TLS), both the client
// (enroll.Manager / enroll.Updater) and the node (server/node.Daemon) switch
// over to the second authority within a bounded time under production default
// timeouts and continue syncing/serving traffic.
func TestCensorAuthoritySilentFailoverClientAndNode(t *testing.T) {
	t.Run("silent_tcp_before_tls", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()

		rig := setupCensorFailoverRig(ctx, t)
		rig.addUserTo(t, rig.auth2, "extra-tcp")
		rig.proxy1.setMode(censorModeSilentTCP)

		const bound = 25 * time.Second

		// Node fails over from silent-TCP auth1 to auth2 within bounded time.
		beforeSilent := rig.proxy1.silentTCP.Load()
		start := time.Now()
		if err := rig.nd.SyncOnce(ctx); err != nil {
			t.Fatalf("node SyncOnce failed over silent-TCP auth1: %v", err)
		}
		nodeElapsed := time.Since(start)
		if rig.proxy1.silentTCP.Load() <= beforeSilent {
			t.Fatal("node did not dial silent-TCP auth1 first")
		}
		if nodeElapsed > bound {
			t.Fatalf("node silent-TCP failover took %s, want <= %s", nodeElapsed, bound)
		}
		last, ok := rig.nd.LastApplied()
		if !ok || len(last.Inbounds) == 0 || len(last.Inbounds[0].Users) < 2 {
			t.Fatalf("node did not pick up extra user from auth2: ok=%v desired=%+v", ok, last)
		}
		t.Logf("MEASURED node silent-TCP failover: %s", nodeElapsed)

		// Client fails over from silent-TCP auth1 to auth2 within bounded time.
		mgr := rig.newManager()
		beforeSilent = rig.proxy1.silentTCP.Load()
		start = time.Now()
		res, err := mgr.Update(ctx)
		cliElapsed := time.Since(start)
		if err != nil {
			t.Fatalf("client Update failed over silent-TCP auth1: %v", err)
		}
		if rig.proxy1.silentTCP.Load() <= beforeSilent {
			t.Fatal("client did not dial silent-TCP auth1 first")
		}
		if cliElapsed > bound {
			t.Fatalf("client silent-TCP failover took %s, want <= %s", cliElapsed, bound)
		}
		if res.AuthorityURL != rig.proxy2.url() {
			t.Fatalf("client Update answered by %q, want %q", res.AuthorityURL, rig.proxy2.url())
		}
		t.Logf("MEASURED client silent-TCP failover: %s", cliElapsed)

		// Second round uses remembered auth2 directly without hitting silent auth1.
		beforeSecond := rig.proxy1.silentTCP.Load()
		if err := rig.nd.SyncOnce(ctx); err != nil {
			t.Fatalf("second node SyncOnce: %v", err)
		}
		if _, err := mgr.Update(ctx); err != nil {
			t.Fatalf("second client Update: %v", err)
		}
		if rig.proxy1.silentTCP.Load() != beforeSecond {
			t.Fatalf("second round dialed silent auth1 again (%d -> %d)", beforeSecond, rig.proxy1.silentTCP.Load())
		}

		// Fresh device enrollment with silent auth1 + live auth2 also succeeds in bounded time.
		freshDir := t.TempDir()
		freshPK, err := enroll.GenerateKey(freshDir, false)
		if err != nil {
			t.Fatal(err)
		}
		freshDevID := []byte("dev-fresh-silent-tcp")
		_, freshTok, err := csync.BundleToken(rig.sec.SubSecret[:], rig.userID, freshDevID)
		if err != nil {
			t.Fatal(err)
		}
		// Register fresh device on auth2 only (auth1 is censored anyway).
		rig.lastOpSeq++
		f := map[uint64]cbor.RawMessage{}
		for k, v := range map[uint64]any{
			oplog.DeviceUser:    rig.userID,
			oplog.DeviceBoxKey:  freshPK[:],
			oplog.DeviceKind:    uint64(3),
			oplog.DeviceSlot:    uint64(1),
			oplog.DeviceSlotGen: uint64(0),
		} {
			b, err := cbor.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			f[k] = b
		}
		rig.clk.ms.Add(1000)
		op := &oplog.Op{
			Version: 1, Network: rig.netID[:],
			Author: oplog.SignerID{Key: rig.adminKID[:], Incarnation: 1},
			Seq:    rig.lastOpSeq, PrevByAuthor: rig.prevOpH, TrustHead: rig.head[:],
			Time: hlc.New(rig.clk.Now(), 0).Uint64(),
			Body: oplog.OpBody{Entity: oplog.EntityRef{Type: oplog.EntityDevice, ID: freshDevID}, Action: oplog.ActionPut, Fields: f},
		}
		if err := op.Sign(rig.adminPriv); err != nil {
			t.Fatal(err)
		}
		opRaw, _ := op.Encode()
		if res, err := rig.auth2.Store().IngestOp(rig.netID, opRaw); err != nil || res.RejectReason != "" {
			t.Fatalf("IngestOp(fresh): res=%+v err=%v", res, err)
		}
		rig.auth2.InvalidateBundles()

		freshMgr := enroll.NewManager(freshDir)
		freshMgr.Store.WithClock(func() time.Time { return time.UnixMilli(rig.clk.Now()) })
		freshInv := &enroll.Invite{
			Version:     enroll.InviteVersion,
			NetworkID:   hex.EncodeToString(rig.netID[:]),
			DeviceID:    hex.EncodeToString(freshDevID),
			BundleToken: freshTok,
			Authorities: rig.dev1Inv.Authorities,
		}
		start = time.Now()
		fRes, err := freshMgr.Enroll(ctx, freshInv, false)
		if err != nil {
			t.Fatalf("fresh Enroll failed: %v", err)
		}
		if elapsed := time.Since(start); elapsed > bound {
			t.Fatalf("fresh Enroll took %s, want <= %s", elapsed, bound)
		}
		if fRes.AuthorityURL != rig.proxy2.url() {
			t.Fatalf("fresh Enroll answered by %q, want %q", fRes.AuthorityURL, rig.proxy2.url())
		}

		rig.assertTrafficOK("after silent-TCP failover")
	})

	t.Run("silent_after_raw_tls_handshake", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()

		rig := setupCensorFailoverRig(ctx, t)
		rig.addUserTo(t, rig.auth2, "extra-raw-tls")
		rig.proxy1.setMode(censorModeSilentAfterRawTLS)

		const bound = 45 * time.Second

		// Node completes TLS 1.3 handshake with auth1's real Ed25519 cert, then
		// receives zero HTTP bytes; ResponseHeaderTimeout must fail over to auth2.
		before := rig.proxy1.silentRaw.Load()
		start := time.Now()
		if err := rig.nd.SyncOnce(ctx); err != nil {
			t.Fatalf("node SyncOnce failed over silent-after-TLS auth1: %v", err)
		}
		nodeElapsed := time.Since(start)
		if rig.proxy1.silentRaw.Load() <= before {
			t.Fatal("node did not complete TLS handshake with silent-after-TLS auth1")
		}
		if nodeElapsed > bound {
			t.Fatalf("node silent-after-TLS failover took %s, want <= %s", nodeElapsed, bound)
		}
		last, ok := rig.nd.LastApplied()
		if !ok || len(last.Inbounds) == 0 || len(last.Inbounds[0].Users) < 2 {
			t.Fatalf("node did not pick up extra user from auth2: ok=%v desired=%+v", ok, last)
		}
		t.Logf("MEASURED node silent-after-raw-TLS failover: %s", nodeElapsed)

		// Client (Updater.Once) completes TLS 1.3 handshake (pin verified) with auth1,
		// then receives zero bytes (no HTTP/2 SETTINGS or HTTP headers), and fails over.
		mgr := rig.newManager()
		var appliedSeq uint64
		u := &enroll.Updater{
			Manager: mgr,
			Applied: 1,
			Apply: func(_ context.Context, b *enroll.ActiveBundle) error {
				appliedSeq = b.Verified.Bundle.Seq
				return nil
			},
		}
		before = rig.proxy1.silentRaw.Load()
		start = time.Now()
		if err := u.Once(ctx); err != nil {
			t.Fatalf("Updater.Once failed over silent-after-TLS auth1: %v", err)
		}
		cliElapsed := time.Since(start)
		if rig.proxy1.silentRaw.Load() <= before {
			t.Fatal("client did not complete TLS handshake with silent-after-TLS auth1")
		}
		if cliElapsed > bound {
			t.Fatalf("client silent-after-TLS failover took %s, want <= %s", cliElapsed, bound)
		}
		if appliedSeq <= 1 {
			t.Fatalf("expected Updater to apply bundle seq > 1 from auth2, got %d", appliedSeq)
		}
		t.Logf("MEASURED client silent-after-raw-TLS failover: %s", cliElapsed)

		rig.assertTrafficOK("after silent-after-raw-TLS failover")
	})

	t.Run("silent_after_tls_http_headers_stall_on_bundle", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()

		rig := setupCensorFailoverRig(ctx, t)
		rig.addUserTo(t, rig.auth2, "extra-http-tls")
		// Allow GetBundleChallenge through to real auth1, then stall silently
		// after TLS + HTTP request parsing specifically on POST /v1/bundle.
		rig.proxy1.setStallPath(csync.PathGetBundle)
		rig.proxy1.setMode(censorModeSilentAfterTLSHTTP)

		const bound = 45 * time.Second

		before := rig.proxy1.silentHTTP.Load()
		start := time.Now()
		if err := rig.nd.SyncOnce(ctx); err != nil {
			t.Fatalf("node SyncOnce failed when auth1 stalled on /v1/bundle headers: %v", err)
		}
		nodeElapsed := time.Since(start)
		if rig.proxy1.silentHTTP.Load() <= before {
			t.Fatal("node /v1/bundle request did not reach stalled auth1")
		}
		if nodeElapsed > bound {
			t.Fatalf("node HTTP-header-stall failover took %s, want <= %s", nodeElapsed, bound)
		}
		t.Logf("MEASURED node silent-after-TLS-HTTP-headers failover: %s", nodeElapsed)

		mgr := rig.newManager()
		before = rig.proxy1.silentHTTP.Load()
		start = time.Now()
		res, err := mgr.Update(ctx)
		cliElapsed := time.Since(start)
		if err != nil {
			t.Fatalf("client Update failed when auth1 stalled on /v1/bundle headers: %v", err)
		}
		if rig.proxy1.silentHTTP.Load() <= before {
			t.Fatal("client /v1/bundle request did not reach stalled auth1 after GetBundleChallenge")
		}
		if cliElapsed > bound {
			t.Fatalf("client HTTP-header-stall failover took %s, want <= %s", cliElapsed, bound)
		}
		if res.AuthorityURL != rig.proxy2.url() {
			t.Fatalf("client Update answered by %q, want %q", res.AuthorityURL, rig.proxy2.url())
		}
		t.Logf("MEASURED client silent-after-TLS-HTTP-headers failover: %s", cliElapsed)

		rig.assertTrafficOK("after silent-after-TLS-HTTP failover")
	})
}

// TestCensorPoisonedAuthorityRejectedClientAndNode covers MESH-461(b):
// a poisoned first authority — presenting a foreign TLS key, serving a bundle
// signed by a foreign/untrusted key or with a bad signature, replaying an older
// seq (rollback), or serving an older trust chain (stale_chain) — is rejected
// by both the client and the node, local state is preserved, and the next
// healthy authority is selected.
func TestCensorPoisonedAuthorityRejectedClientAndNode(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	rig := setupCensorFailoverRig(ctx, t)
	mgr := rig.newManager()

	// Capture genuine seq=1 bundles for both device and node before advancing to seq=2.
	seq1DevBundle, err := mgr.Store.LoadActiveBundleRaw()
	if err != nil {
		t.Fatalf("load seq=1 device bundle: %v", err)
	}
	seq1NodeBundle := mustReadNodePersistedBundle(t, rig.nodeDir)
	seq1DevVer, err := bundle.DecodeBundle(seq1DevBundle)
	if err != nil {
		t.Fatal(err)
	}
	seq1NodeVer, err := bundle.DecodeBundle(seq1NodeBundle)
	if err != nil {
		t.Fatal(err)
	}
	if seq1DevVer.Seq != 1 || seq1NodeVer.Seq != 1 {
		t.Fatalf("expected captured seq=1 bundles, got dev=%d node=%d", seq1DevVer.Seq, seq1NodeVer.Seq)
	}

	// Advance both auth1 and auth2 via a new user op so node and dev1 reach seq=2
	// while still pinned to auth1 (proxy2 closed briefly during this sync).
	rig.proxy2.setMode(censorModeClose)
	rig.addUserTo(t, rig.auth1, "adv-seq2")
	results := rig.auth2.SyncOnce(ctx)
	if len(results) == 0 || results[0].Err != nil {
		t.Fatalf("auth2 sync seq2: %+v", results)
	}
	if err := rig.nd.SyncOnce(ctx); err != nil {
		t.Fatalf("node SyncOnce seq2: %v", err)
	}
	up2, err := mgr.Update(ctx)
	if err != nil {
		t.Fatalf("dev1 Update seq2: %v", err)
	}
	if up2.Seq < 2 || up2.AuthorityURL != rig.proxy1.url() {
		t.Fatalf("expected dev1 seq>=2 from auth1, got %+v", up2)
	}
	rig.proxy2.setMode(censorModePass)

	seq2DevBundle, err := mgr.Store.LoadActiveBundleRaw()
	if err != nil {
		t.Fatal(err)
	}
	seq2NodeBundle := mustReadNodePersistedBundle(t, rig.nodeDir)

	// Helper to ensure both node and client point back to auth1 before each poisoning check.
	resetPreferAuth1 := func(t *testing.T) {
		t.Helper()
		rig.proxy1.setMode(censorModePass)
		rig.proxy2.setMode(censorModeClose)
		rig.auth1.InvalidateBundles()
		if err := rig.nd.SyncOnce(ctx); err != nil {
			t.Fatalf("resetPreferAuth1 node SyncOnce: %v", err)
		}
		res, err := mgr.Update(ctx)
		if err != nil {
			t.Fatalf("resetPreferAuth1 client Update: %v", err)
		}
		if res.AuthorityURL != rig.proxy1.url() {
			t.Fatalf("resetPreferAuth1 answered by %q, want %q", res.AuthorityURL, rig.proxy1.url())
		}
		rig.proxy2.setMode(censorModePass)
	}

	makeSignedBundleCopy := func(t *testing.T, baseRaw []byte, signer *crypto.PrivateKey, corruptSig bool) []byte {
		t.Helper()
		nb, err := bundle.DecodeBundle(baseRaw)
		if err != nil {
			t.Fatal(err)
		}
		if signer != nil {
			nb.Signatures = nil
			if err := nb.Sign(*signer); err != nil {
				t.Fatal(err)
			}
		} else if corruptSig && len(nb.Signatures) > 0 && len(nb.Signatures[0].Sig) > 0 {
			nb.Signatures[0].Sig[0] ^= 0xff
		}
		out, err := nb.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	foreignIssuer := mustTestEd25519Key(t, 0xfa)
	foreignDevBundle := makeSignedBundleCopy(t, seq2DevBundle, &foreignIssuer, false)
	foreignNodeBundle := makeSignedBundleCopy(t, seq2NodeBundle, &foreignIssuer, false)
	badSigDevBundle := makeSignedBundleCopy(t, seq2DevBundle, nil, true)
	badSigNodeBundle := makeSignedBundleCopy(t, seq2NodeBundle, nil, true)

	// 1. Foreign TLS key (pin mismatch) rejected by both client and node, then failover to auth2.
	t.Run("foreign_tls_key", func(t *testing.T) {
		resetPreferAuth1(t)
		rig.addUserTo(t, rig.auth2, "p-tls")
		rig.proxy1.setMode(censorModeForeignTLS)

		// Verify isolation rejection when auth2 is unavailable.
		rig.proxy2.setMode(censorModeClose)
		if err := rig.nd.SyncOnce(ctx); err == nil {
			t.Fatal("node unexpectedly accepted foreign TLS key")
		}
		if _, err := mgr.Update(ctx); err == nil {
			t.Fatal("client unexpectedly accepted foreign TLS key")
		}
		rig.proxy2.setMode(censorModePass)

		before := rig.proxy1.foreignHits.Load()
		if err := rig.nd.SyncOnce(ctx); err != nil {
			t.Fatalf("node failover past foreign TLS key: %v", err)
		}
		if rig.proxy1.foreignHits.Load() <= before {
			t.Fatal("node did not attempt foreign-TLS auth1 first")
		}
		before = rig.proxy1.foreignHits.Load()
		res, err := mgr.Update(ctx)
		if err != nil {
			t.Fatalf("client failover past foreign TLS key: %v", err)
		}
		if rig.proxy1.foreignHits.Load() <= before {
			t.Fatal("client did not attempt foreign-TLS auth1 first")
		}
		if res.AuthorityURL != rig.proxy2.url() {
			t.Fatalf("client Update answered by %q, want %q", res.AuthorityURL, rig.proxy2.url())
		}
		rig.assertTrafficOK("after foreign_tls_key failover")
	})

	// 2. Foreign bundle issuer signature and corrupted signature (over valid TLS pin).
	for _, tc := range []struct {
		name       string
		devBundle  []byte
		nodeBundle []byte
		wantCode   string
		tag        string
	}{
		{
			name:       "foreign_issuer_key",
			devBundle:  foreignDevBundle,
			nodeBundle: foreignNodeBundle,
			wantCode:   bundle.CodeUnauthorizedIssuer,
			tag:        "p-iss",
		},
		{
			name:       "corrupted_bundle_signature",
			devBundle:  badSigDevBundle,
			nodeBundle: badSigNodeBundle,
			wantCode:   bundle.CodeBadSignature,
			tag:        "p-sig",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetPreferAuth1(t)
			rig.addUserTo(t, rig.auth2, tc.tag)
			rig.proxy1.setPoisonFn(func(_ *http.Request, req *csync.GetBundleRequest) (*csync.GetBundleResponse, error) {
				b := tc.devBundle
				if req.Audience.Kind == csync.AudienceNode {
					b = tc.nodeBundle
				}
				nb, err := bundle.DecodeBundle(b)
				if err != nil {
					return nil, err
				}
				return &csync.GetBundleResponse{
					Version:   csync.ProtocolVersion,
					Status:    csync.BundleOK,
					ChainHead: bytes.Clone(nb.ChainHead),
					OpsDigest: bytes.Repeat([]byte{0x44}, 32),
					Bundle:    b,
					Seq:       nb.Seq,
				}, nil
			})
			rig.proxy1.setMode(censorModePoisonBundle)

			// Verify explicit rejection with the expected bundle error code.
			rig.proxy2.setMode(censorModeClose)
			nErr := rig.nd.SyncOnce(ctx)
			if nErr == nil || !strings.Contains(nErr.Error(), tc.wantCode) {
				t.Fatalf("node SyncOnce err = %v, want %q", nErr, tc.wantCode)
			}
			_, cErr := mgr.Update(ctx)
			if cErr == nil || !strings.Contains(cErr.Error(), tc.wantCode) {
				t.Fatalf("client Update err = %v, want %q", cErr, tc.wantCode)
			}
			rig.proxy2.setMode(censorModePass)

			// Now fail over to healthy auth2.
			before := rig.proxy1.poisonHits.Load()
			if err := rig.nd.SyncOnce(ctx); err != nil {
				t.Fatalf("node failover past %s: %v", tc.name, err)
			}
			if rig.proxy1.poisonHits.Load() <= before {
				t.Fatalf("node did not try poisoned auth1 (%s)", tc.name)
			}
			before = rig.proxy1.poisonHits.Load()
			res, err := mgr.Update(ctx)
			if err != nil {
				t.Fatalf("client failover past %s: %v", tc.name, err)
			}
			if rig.proxy1.poisonHits.Load() <= before {
				t.Fatalf("client did not try poisoned auth1 (%s)", tc.name)
			}
			if res.AuthorityURL != rig.proxy2.url() {
				t.Fatalf("client Update answered by %q, want %q", res.AuthorityURL, rig.proxy2.url())
			}
			rig.assertTrafficOK("after " + tc.name + " failover")
		})
	}

	// 3. Old seq replay (rollback) with a genuine issuer1-signed seq=1 bundle.
	t.Run("rollback_old_seq", func(t *testing.T) {
		resetPreferAuth1(t)
		rig.addUserTo(t, rig.auth2, "p-rb")

		devStateBefore, err := mgr.Store.LoadState()
		if err != nil {
			t.Fatal(err)
		}
		if devStateBefore.Bundle == nil || devStateBefore.Bundle.Seq <= 1 {
			t.Fatalf("expected dev1 local seq > 1 before rollback test, got %+v", devStateBefore.Bundle)
		}

		rig.proxy1.setPoisonFn(func(_ *http.Request, req *csync.GetBundleRequest) (*csync.GetBundleResponse, error) {
			b := seq1DevBundle
			if req.Audience.Kind == csync.AudienceNode {
				b = seq1NodeBundle
			}
			nb, err := bundle.DecodeBundle(b)
			if err != nil {
				return nil, err
			}
			return &csync.GetBundleResponse{
				Version:   csync.ProtocolVersion,
				Status:    csync.BundleOK,
				ChainHead: bytes.Clone(nb.ChainHead),
				OpsDigest: bytes.Repeat([]byte{0x11}, 32),
				Bundle:    b,
				Seq:       nb.Seq,
			}, nil
		})
		rig.proxy1.setMode(censorModePoisonBundle)

		// Confirm isolated rejection produces CodeRollback and leaves active seq intact.
		rig.proxy2.setMode(censorModeClose)
		nErr := rig.nd.SyncOnce(ctx)
		if nErr == nil || !strings.Contains(nErr.Error(), bundle.CodeRollback) {
			t.Fatalf("node rollback err = %v, want %q", nErr, bundle.CodeRollback)
		}
		_, cErr := mgr.Update(ctx)
		if cErr == nil || !strings.Contains(cErr.Error(), bundle.CodeRollback) {
			t.Fatalf("client rollback err = %v, want %q", cErr, bundle.CodeRollback)
		}
		devStateAfterReject, err := mgr.Store.LoadState()
		if err != nil {
			t.Fatal(err)
		}
		if devStateAfterReject.Bundle.Seq != devStateBefore.Bundle.Seq {
			t.Fatalf("rollback modified local seq %d -> %d", devStateBefore.Bundle.Seq, devStateAfterReject.Bundle.Seq)
		}
		rig.proxy2.setMode(censorModePass)

		// With auth2 reachable, both node and client reject rollback and take auth2.
		before := rig.proxy1.poisonHits.Load()
		if err := rig.nd.SyncOnce(ctx); err != nil {
			t.Fatalf("node failover past rollback: %v", err)
		}
		if rig.proxy1.poisonHits.Load() <= before {
			t.Fatal("node did not try rollback auth1 first")
		}
		before = rig.proxy1.poisonHits.Load()
		res, err := mgr.Update(ctx)
		if err != nil {
			t.Fatalf("client failover past rollback: %v", err)
		}
		if rig.proxy1.poisonHits.Load() <= before {
			t.Fatal("client did not try rollback auth1 first")
		}
		if res.AuthorityURL != rig.proxy2.url() {
			t.Fatalf("client Update answered by %q, want %q", res.AuthorityURL, rig.proxy2.url())
		}
		if res.Seq < devStateBefore.Bundle.Seq {
			t.Fatalf("client seq regressed to %d < %d", res.Seq, devStateBefore.Bundle.Seq)
		}
		rig.assertTrafficOK("after rollback_old_seq failover")
	})

	// 4. Stale trust chain (even with an older genuinely signed bundle) is rejected
	// as stale_chain once auth2 has advanced the chain, and both switch to auth2.
	t.Run("stale_chain_rollback", func(t *testing.T) {
		// Ensure both are currently at rig.head via auth1 before advancing chain on auth2.
		resetPreferAuth1(t)

		// Advance trust chain on auth2 ONLY.
		owner, err := meshctl.LoadOwnerSecrets(rig.adminDir, nil, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		rootPriv, err := crypto.NewKeyFromSeed(owner.RootSeed)
		if err != nil {
			t.Fatal(err)
		}
		extraSvc := mustTestEd25519Key(t, 0xef)
		extraPub := extraSvc.Public()
		nextAUM := &chain.AUM{
			Version: 1,
			Kind:    chain.KindAddKey,
			Prev:    rig.head[:],
			Key: &chain.KeyDef{
				Type:   chain.KeyTypeEd25519,
				Public: extraPub[:],
				Role:   chain.RoleService,
				Weight: 0,
				Scopes: []string{"awg:lease"},
				Label:  "extra-svc",
			},
			Created: uint64(max(int64(1), rig.clk.Now())), //nolint:gosec // positive clock
		}
		if err := nextAUM.Sign(rootPriv); err != nil {
			t.Fatal(err)
		}
		nextAUMRaw, err := nextAUM.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := rig.auth2.Store().AddAUM(nextAUMRaw); err != nil {
			t.Fatal(err)
		}
		rig.auth2.InvalidateBundles()

		// Pull the newer chain from auth2 onto node and dev1.
		rig.proxy1.setMode(censorModeClose)
		if err := rig.nd.SyncOnce(ctx); err != nil {
			t.Fatalf("node sync newer chain from auth2: %v", err)
		}
		if _, err := mgr.Update(ctx); err != nil {
			t.Fatalf("client sync newer chain from auth2: %v", err)
		}

		// Force LastAuthority back to auth1? We can test auth1 directly via
		// reset-like state manipulation only for LastAuthority so auth1 is tried first,
		// while keeping local newer chain intact.
		rig.proxy1.setPoisonFn(func(_ *http.Request, req *csync.GetBundleRequest) (*csync.GetBundleResponse, error) {
			b := seq1DevBundle
			if req.Audience.Kind == csync.AudienceNode {
				b = seq1NodeBundle
			}
			nb, err := bundle.DecodeBundle(b)
			if err != nil {
				return nil, err
			}
			return &csync.GetBundleResponse{
				Version:   csync.ProtocolVersion,
				Status:    csync.BundleOK,
				ChainHead: bytes.Clone(nb.ChainHead),
				OpsDigest: bytes.Repeat([]byte{0x22}, 32),
				Bundle:    b,
				Seq:       nb.Seq,
			}, nil
		})
		rig.proxy1.setMode(censorModePoisonBundle)

		st, err := mgr.Store.LoadState()
		if err != nil {
			t.Fatal(err)
		}
		st.LastAuthority = rig.proxy1.url()
		st.RotatedAt = rig.clk.Now() / 1000
		if err := mgr.Store.SaveState(st); err != nil {
			t.Fatal(err)
		}

		rig.proxy2.setMode(censorModeClose)
		nErr := rig.nd.SyncOnce(ctx)
		if nErr == nil || !strings.Contains(nErr.Error(), bundle.CodeStaleChain) {
			t.Fatalf("node stale_chain err = %v, want %q", nErr, bundle.CodeStaleChain)
		}
		_, cErr := mgr.Update(ctx)
		if cErr == nil || !strings.Contains(cErr.Error(), bundle.CodeStaleChain) {
			t.Fatalf("client stale_chain err = %v, want %q", cErr, bundle.CodeStaleChain)
		}
		rig.proxy2.setMode(censorModePass)
		before := rig.proxy1.poisonHits.Load()
		if err := rig.nd.SyncOnce(ctx); err != nil {
			t.Fatalf("node failover past stale_chain: %v", err)
		}
		res, err := mgr.Update(ctx)
		if err != nil {
			t.Fatalf("client failover past stale_chain: %v", err)
		}
		if rig.proxy1.poisonHits.Load() <= before {
			t.Fatal("client did not try stale_chain auth1 first")
		}
		if res.AuthorityURL != rig.proxy2.url() {
			t.Fatalf("client Update answered by %q, want %q", res.AuthorityURL, rig.proxy2.url())
		}
		rig.assertTrafficOK("after stale_chain_rollback failover")
	})
}

func mustReadNodePersistedBundle(t *testing.T, nodeDir string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(nodeDir, "state.json")) //nolint:gosec // test TempDir path
	if err != nil {
		t.Fatalf("read node state.json: %v", err)
	}
	var st struct {
		Bundle []byte `json:"bundle"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("decode node state.json: %v", err)
	}
	if len(st.Bundle) == 0 {
		t.Fatal("node state.json has empty bundle")
	}
	return st.Bundle
}
