package load_test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	corenode "meshvpn.local/core/node"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/pop"
	csync "meshvpn.local/core/sync"
	"meshvpn.local/server/authority"
	"meshvpn.local/server/config"
	"meshvpn.local/server/keys"
	srvnode "meshvpn.local/server/node"
)

const (
	envLoadTest        = "MESHVPN_LOAD_TEST"
	envLoadDevices     = "MESHVPN_LOAD_DEVICES"
	envLoadConcurrency = "MESHVPN_LOAD_CONCURRENCY"
	envLoadSubReqs     = "MESHVPN_LOAD_SUB_REQS"
	envLoadBundleReqs  = "MESHVPN_LOAD_BUNDLE_REQS"
	envLoadSubFormat   = "MESHVPN_LOAD_SUB_FORMAT"

	defaultDevices     = 10_000
	defaultConcurrency = 4
	maxConcurrency     = 16
	defaultSubReqs     = 40
	defaultBundleReqs  = 20
	defaultSubFormat   = "singbox"
)

type loadClock struct {
	ms atomic.Int64
}

func (c *loadClock) Now() int64 { return c.ms.Load() }

func (c *loadClock) AfterFunc(delay int64, f func()) env.Timer {
	return time.AfterFunc(time.Duration(delay)*time.Millisecond, f)
}

type loadRand struct{}

func (loadRand) Uint64() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return binary.LittleEndian.Uint64(b[:])
}

func (r loadRand) IntN(n int) int {
	if n <= 0 {
		panic("IntN: non-positive n")
	}
	return int(r.Uint64() % uint64(n)) //nolint:gosec // n > 0 checked above
}

func (loadRand) Read(p []byte) (int, error) { return rand.Read(p) }

type latencyStats struct {
	count int
	p50   time.Duration
	p95   time.Duration
	p99   time.Duration
	max   time.Duration
	mean  time.Duration
}

func computePercentiles(samples []time.Duration) latencyStats {
	if len(samples) == 0 {
		return latencyStats{}
	}
	s := slices.Clone(samples)
	slices.SortFunc(s, cmp.Compare)
	var sum time.Duration
	for _, d := range s {
		sum += d
	}
	rank := func(pct int) time.Duration {
		idx := (len(s)*pct + 99) / 100
		idx = max(1, min(idx, len(s)))
		return s[idx-1]
	}
	return latencyStats{
		count: len(s),
		p50:   rank(50),
		p95:   rank(95),
		p99:   rank(99),
		max:   s[len(s)-1],
		mean:  sum / time.Duration(len(s)),
	}
}

func (st latencyStats) String() string {
	return fmt.Sprintf("n=%d mean=%s p50=%s p95=%s p99=%s max=%s",
		st.count, st.mean.Round(time.Microsecond), st.p50.Round(time.Microsecond),
		st.p95.Round(time.Microsecond), st.p99.Round(time.Microsecond), st.max.Round(time.Microsecond))
}

func TestPercentiles(t *testing.T) {
	samples := make([]time.Duration, 100)
	for i := range samples {
		samples[i] = time.Duration(100-i) * time.Millisecond
	}
	got := computePercentiles(samples)
	if got.count != 100 {
		t.Fatalf("count = %d, want 100", got.count)
	}
	if got.p50 != 50*time.Millisecond || got.p95 != 95*time.Millisecond || got.p99 != 99*time.Millisecond || got.max != 100*time.Millisecond {
		t.Fatalf("unexpected percentiles: %s", got)
	}
	if got := computePercentiles(nil); got.count != 0 {
		t.Fatalf("empty count = %d, want 0", got.count)
	}
}

type memSnapshot struct {
	allocMB      float64
	heapInuseMB  float64
	totalAllocMB float64
	sysMB        float64
	numGC        uint32
	goroutines   int
}

func takeMemSnapshot(runGC bool) memSnapshot {
	if runGC {
		runtime.GC()
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	const mib = 1024 * 1024
	return memSnapshot{
		allocMB:      float64(ms.HeapAlloc) / mib,
		heapInuseMB:  float64(ms.HeapInuse) / mib,
		totalAllocMB: float64(ms.TotalAlloc) / mib,
		sysMB:        float64(ms.Sys) / mib,
		numGC:        ms.NumGC,
		goroutines:   runtime.NumGoroutine(),
	}
}

func (m memSnapshot) String() string {
	return fmt.Sprintf("heapAlloc=%.1fMiB heapInuse=%.1fMiB totalAlloc=%.1fMiB sys=%.1fMiB gc=%d goroutines=%d",
		m.allocMB, m.heapInuseMB, m.totalAllocMB, m.sysMB, m.numGC, m.goroutines)
}

type loadDevice struct {
	userID      []byte
	devID       []byte
	boxSK       crypto.BoxPrivateKey
	boxPK       crypto.BoxPublicKey
	bundleToken string
	subToken    string
	userKey     string
}

type recordingEngine struct {
	mu      sync.Mutex
	applies int
	last    corenode.DesiredNode
	hasLast bool
	users   map[string]struct{}
	closed  bool
}

func newRecordingEngine() *recordingEngine {
	return &recordingEngine{users: make(map[string]struct{})}
}

func (e *recordingEngine) Apply(_ context.Context, desired corenode.DesiredNode) error {
	users := make(map[string]struct{})
	for _, in := range desired.Inbounds {
		for _, u := range in.Users {
			users[u.Key] = struct{}{}
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return corenode.ErrEngineClosed
	}
	e.applies++
	e.last = desired.Clone()
	e.hasLast = true
	e.users = users
	return nil
}

func (e *recordingEngine) KillSessions(context.Context, string) (int, error) { return 0, nil }
func (e *recordingEngine) Sessions(context.Context) ([]corenode.SessionInfo, error) {
	return nil, nil
}
func (e *recordingEngine) Close() error {
	e.mu.Lock()
	e.closed = true
	e.mu.Unlock()
	return nil
}

func (e *recordingEngine) snapshot() (applies int, gen uint64, userCount int, inboundCreds int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, in := range e.last.Inbounds {
		inboundCreds += len(in.Users)
	}
	return e.applies, e.last.Generation, len(e.users), inboundCreds
}

func (e *recordingEngine) hasUser(userKey string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.users[userKey]
	return ok
}

func envInt(t *testing.T, name string, def, minVal, maxVal int) int {
	t.Helper()
	raw := os.Getenv(name)
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		t.Fatalf("invalid %s=%q: %v", name, raw, err)
	}
	if v < minVal || (maxVal > 0 && v > maxVal) {
		t.Fatalf("%s=%d out of range [%d,%d]", name, v, minVal, maxVal)
	}
	return v
}

func mustKey(t *testing.T, seed byte) crypto.PrivateKey {
	t.Helper()
	k, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{seed}, crypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustNodeID(t *testing.T, k crypto.PrivateKey) [32]byte {
	t.Helper()
	p := k.Public()
	raw, err := creds.NodeID(p[:])
	if err != nil {
		t.Fatal(err)
	}
	var out [32]byte
	copy(out[:], raw)
	return out
}

const (
	// Disjoint from lab/e2e (20000..20999), lab/compat (21000..21999),
	// lab/loss (22000..22999), server/ and client/ (24000..29999),
	// engine/meshbox (30000..32000), and below Linux's default ephemeral
	// outbound range (32768..60999).
	testPortMin = 23000
	testPortMax = 24000 // exclusive; covers 23000..23999 inclusive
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

func mustFreeTCPPort(t *testing.T) uint16 {
	t.Helper()
	return reserveTestPort(t)
}

func newPinnedClient(serverSignPub ed25519.PublicKey, clientCert *tls.Certificate, maxConns int) *http.Client {
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // pinned via VerifyConnection to authority Ed25519 key
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 || len(cs.PeerCertificates) == 0 {
				return errors.New("authority must present TLS 1.3 leaf cert")
			}
			pk, _ := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
			if !bytes.Equal(pk, serverSignPub) {
				return errors.New("authority peer certificate key mismatch")
			}
			return nil
		},
	}
	if clientCert != nil {
		tlsCfg.Certificates = []tls.Certificate{*clientCert}
	}
	return &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:     tlsCfg,
			MaxIdleConns:        maxConns,
			MaxIdleConnsPerHost: maxConns,
			MaxConnsPerHost:     maxConns,
		},
	}
}

func buildTestOp(t *testing.T, netID, head chain.Hash, admin crypto.PrivateKey, adminKID [32]byte, seq uint64, prev []byte, tsMs int64, entType uint8, entID []byte, action uint8, fields map[uint64]any) ([]byte, []byte) {
	t.Helper()
	var f map[uint64]cbor.RawMessage
	if action == oplog.ActionPut {
		f = make(map[uint64]cbor.RawMessage, len(fields))
		for k, v := range fields {
			b, err := cbor.Marshal(v)
			if err != nil {
				t.Fatalf("marshal field %d: %v", k, err)
			}
			f[k] = b
		}
	}
	op := &oplog.Op{
		Version:      1,
		Network:      netID[:],
		Author:       oplog.SignerID{Key: adminKID[:], Incarnation: 1},
		Seq:          seq,
		PrevByAuthor: prev,
		TrustHead:    head[:],
		Time:         hlc.New(tsMs, 0).Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: entType, ID: entID},
			Action: action,
			Fields: f,
		},
	}
	if err := op.Sign(admin); err != nil {
		t.Fatalf("sign op seq=%d: %v", seq, err)
	}
	raw, err := op.Encode()
	if err != nil {
		t.Fatalf("encode op seq=%d: %v", seq, err)
	}
	h, err := op.Hash()
	if err != nil {
		t.Fatalf("hash op seq=%d: %v", seq, err)
	}
	return raw, h[:]
}

func cborPost(ctx context.Context, client *http.Client, url string, payload []byte, bearer string, maxResp int) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/cbor")
	req.Header.Set("Accept", "application/cbor")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxResp)+1))
	if err != nil {
		return 0, nil, err
	}
	if len(body) > maxResp {
		return 0, nil, fmt.Errorf("response exceeded %d bytes", maxResp)
	}
	return resp.StatusCode, body, nil
}

func fetchDeviceBundlePoP(ctx context.Context, client *http.Client, authURL string, netID chain.Hash, dev loadDevice, nowHLC uint64) (chalLat, getLat time.Duration, respBytes int, err error) {
	chalReq, err := (&csync.GetBundleChallengeRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: netID[:],
		DeviceID:  dev.devID,
	}).Encode()
	if err != nil {
		return 0, 0, 0, err
	}

	t0 := time.Now()
	status, body, err := cborPost(ctx, client, authURL+csync.PathGetBundleChallenge, chalReq, dev.bundleToken, csync.MaxGetBundleChallengeResponseBytes)
	chalLat = time.Since(t0)
	if err != nil {
		return chalLat, 0, 0, fmt.Errorf("challenge POST: %w", err)
	}
	if status != http.StatusOK {
		return chalLat, 0, 0, fmt.Errorf("challenge HTTP %d", status)
	}
	chalResp, err := csync.DecodeGetBundleChallengeResponse(body)
	if err != nil {
		return chalLat, 0, 0, fmt.Errorf("decode challenge: %w", err)
	}

	binding := pop.RequestBinding{
		NetworkID:    netID[:],
		AudienceKind: csync.AudienceDevice,
		AudienceID:   dev.devID,
	}
	proof, err := pop.BuildProof(dev.boxSK[:], chalResp.Box, chalResp.ChallengeID, chalResp.ExpiresAt, binding)
	if err != nil {
		return chalLat, 0, 0, fmt.Errorf("pop.BuildProof: %w", err)
	}

	getReq, err := (&csync.GetBundleRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: netID[:],
		Audience:  csync.Audience{Kind: csync.AudienceDevice, ID: dev.devID},
		Pop: &csync.BundlePop{
			ChallengeID: chalResp.ChallengeID,
			Proof:       proof[:],
		},
	}).Encode()
	if err != nil {
		return chalLat, 0, 0, err
	}

	t1 := time.Now()
	status, body, err = cborPost(ctx, client, authURL+csync.PathGetBundle, getReq, dev.bundleToken, csync.MaxGetBundleResponseBytes)
	getLat = time.Since(t1)
	if err != nil {
		return chalLat, getLat, 0, fmt.Errorf("bundle POST: %w", err)
	}
	if status != http.StatusOK {
		return chalLat, getLat, 0, fmt.Errorf("bundle HTTP %d", status)
	}
	getResp, err := csync.DecodeGetBundleResponse(body)
	if err != nil {
		return chalLat, getLat, len(body), fmt.Errorf("decode bundle resp: %w", err)
	}
	if getResp.Status != csync.BundleOK {
		return chalLat, getLat, len(body), fmt.Errorf("bundle status=%d, want BundleOK", getResp.Status)
	}
	ver, err := bundle.Verify(getResp.Bundle, bundle.Recipient{
		NetworkID: netID[:],
		Kind:      bundle.AudienceDevice,
		ID:        dev.devID,
		BoxKey:    dev.boxSK[:],
	}, nil, nowHLC)
	if err != nil {
		return chalLat, getLat, len(body), fmt.Errorf("bundle.Verify: %w", err)
	}
	if ver.View == nil || ver.Creds == nil || len(ver.View.Entries) != 2 {
		return chalLat, getLat, len(body), fmt.Errorf("verified bundle unexpected View/Creds (entries=%d)", func() int {
			if ver.View == nil {
				return 0
			}
			return len(ver.View.Entries)
		}())
	}
	return chalLat, getLat, len(body), nil
}

// TestLoopbackLoad exercises a real server/authority HTTPS server and a real
// server/node Daemon at 10k-device scale over loopback TLS 1.3:
//  1. Populate an authority store with N users and N devices (default 10,000).
//  2. Warm the cold snapshot and perform the initial node SyncOnce.
//  3. Run concurrent subscription (GET /v1/sub) and full PoP bundle
//     (POST /v1/bundle/challenge + POST /v1/bundle) fetches with bounded
//     parallelism, measuring latency percentiles, memory, and goroutines.
//  4. Revoke one device via POST /v1/ops (mTLS admin), verify immediate
//     authority rejection, propagate to the node via SyncOnce, and confirm
//     the revoked user key disappears from DesiredNode while control users stay
//     authorized.
//
// Skipped unless MESHVPN_LOAD_TEST=1 is set.
func TestLoopbackLoad(t *testing.T) {
	if os.Getenv(envLoadTest) != "1" {
		t.Skipf("set %s=1 to run loopback load test", envLoadTest)
	}

	numDevices := envInt(t, envLoadDevices, defaultDevices, 2, 10_000)
	concurrency := envInt(t, envLoadConcurrency, defaultConcurrency, 1, maxConcurrency)
	subReqs := envInt(t, envLoadSubReqs, defaultSubReqs, 1, 5_000)
	bundleReqs := envInt(t, envLoadBundleReqs, defaultBundleReqs, 1, 5_000)
	subFormat := os.Getenv(envLoadSubFormat)
	if subFormat == "" {
		subFormat = defaultSubFormat
	}

	testStart := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()

	baseMs := time.Now().UnixMilli()
	clk := &loadClock{}
	clk.ms.Store(baseMs)
	rnd := loadRand{}

	root := mustKey(t, 0x11)
	admin := mustKey(t, 0x12)
	issuer := mustKey(t, 0x13)
	authSign := mustKey(t, 0x14)
	nodeSign := mustKey(t, 0x15)
	nodeBoxSK, nodeBoxPK, err := crypto.GenerateBoxKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	authID := mustNodeID(t, authSign)
	nodeID := mustNodeID(t, nodeSign)

	mkDef := func(k crypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		p := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: p[:], Role: role, Weight: weight, Scopes: scopes}
	}

	gen := &chain.AUM{
		Version: 1, Kind: chain.KindGenesis,
		Key:     mkDef(root, chain.RoleRoot, 100, chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "load-loopback", ChainThreshold: 100},
		Created: uint64(baseMs - 10_000), //nolint:gosec // current epoch ms > 0
	}
	if err := gen.Sign(root); err != nil {
		t.Fatal(err)
	}
	genRaw, err := gen.Encode()
	if err != nil {
		t.Fatal(err)
	}
	netID, err := gen.Hash()
	if err != nil {
		t.Fatal(err)
	}

	addAdmin := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: netID[:],
		Key:     mkDef(admin, chain.RoleAdmin, 10, "network:write", "nodes:revoke", "nodes:write", "users:write"),
		Created: uint64(baseMs - 9_000), //nolint:gosec // current epoch ms > 0
	}
	if err := addAdmin.Sign(root); err != nil {
		t.Fatal(err)
	}
	addAdminRaw, err := addAdmin.Encode()
	if err != nil {
		t.Fatal(err)
	}
	adminAUMHash, err := addAdmin.Hash()
	if err != nil {
		t.Fatal(err)
	}

	addIssuer := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: adminAUMHash[:],
		Key:     mkDef(issuer, chain.RoleService, 0, "awg:lease", "bundle:issue"),
		Created: uint64(baseMs - 8_000), //nolint:gosec // current epoch ms > 0
	}
	if err := addIssuer.Sign(root); err != nil {
		t.Fatal(err)
	}
	addIssuerRaw, err := addIssuer.Encode()
	if err != nil {
		t.Fatal(err)
	}
	head, err := addIssuer.Hash()
	if err != nil {
		t.Fatal(err)
	}

	master := bytes.Repeat([]byte{0x5A}, 32)
	credSec, err := creds.CredSecret(master, netID[:], 1)
	if err != nil {
		t.Fatal(err)
	}
	pseudoSec, err := creds.PseudoSecret(master, netID[:])
	if err != nil {
		t.Fatal(err)
	}
	subSec, err := creds.SubSecret(master, netID[:], 1)
	if err != nil {
		t.Fatal(err)
	}
	sec := authority.SecretsSnapshot{
		SecretGen:       1,
		HasCredSecret:   true,
		HasPseudoSecret: true,
		HasSubSecret:    true,
	}
	copy(sec.CredSecret[:], credSec)
	copy(sec.PseudoSecret[:], pseudoSec)
	copy(sec.SubSecret[:], subSec)

	tSetup := time.Now()
	store := csync.NewMemStore()
	for _, aum := range [][]byte{genRaw, addAdminRaw, addIssuerRaw} {
		if _, _, err := store.AddAUM(aum); err != nil {
			t.Fatalf("AddAUM: %v", err)
		}
	}

	adminPub := admin.Public()
	adminKID := chain.KeyIDOf(chain.KeyTypeEd25519, adminPub[:])
	var seq uint64
	var prev []byte
	opMs := baseMs - 5_000
	putOp := func(entType uint8, entID []byte, fields map[uint64]any) {
		seq++
		opMs++
		raw, h := buildTestOp(t, netID, head, admin, adminKID, seq, prev, opMs, entType, entID, oplog.ActionPut, fields)
		if _, _, err := store.PutOp(raw); err != nil {
			t.Fatalf("PutOp seq=%d: %v", seq, err)
		}
		prev = h
	}

	authPub := authSign.Public()
	nodePub := nodeSign.Public()
	putOp(oplog.EntityNode, authID[:], map[uint64]any{
		oplog.NodeSignKey: authPub[:],
		oplog.NodeRoles:   []string{config.RoleAuthority},
	})
	putOp(oplog.EntityTransportProfile, []byte("p-vision"), map[uint64]any{
		oplog.ProfileProtocol: "vless",
		oplog.ProfileParams: map[string]any{
			"security": "reality",
			"sni":      "reality.example",
			"flow":     "xtls-rprx-vision",
		},
	})
	putOp(oplog.EntityTransportProfile, []byte("p-hy2"), map[uint64]any{
		oplog.ProfileProtocol: "hysteria2",
		oplog.ProfileParams: map[string]any{
			"sni": keys.Hy2ServerName,
		},
	})
	putOp(oplog.EntityNode, nodeID[:], map[uint64]any{
		oplog.NodeSignKey: nodePub[:],
		oplog.NodeBoxKey:  nodeBoxPK[:],
		oplog.NodeRoles:   []string{"entry", "exit"},
		oplog.NodeOverlay: []byte{100, 64, 0, 10},
		oplog.NodeReality: map[uint64]any{
			1: bytes.Repeat([]byte{0x33}, 32),
			2: [][]byte{{0x01, 0x02, 0x03, 0x04}},
		},
		oplog.NodeHysteria2: map[uint64]any{
			1: bytes.Repeat([]byte{0x44}, 32),
			2: bytes.Repeat([]byte{0x30}, 44),
		},
		oplog.NodeEndpoints: []map[uint64]any{
			{
				1: []byte("ep-hy2"),
				2: []byte{198, 51, 100, 10},
				3: uint64(8443),
				4: []byte("p-hy2"),
				5: []byte("default"),
			},
			{
				1: []byte("ep-vis"),
				2: []byte{198, 51, 100, 10},
				3: uint64(443),
				4: []byte("p-vision"),
				5: []byte("default"),
			},
		},
	})

	devices := make([]loadDevice, numDevices)
	for i := range numDevices {
		userID := make([]byte, creds.UserIDSize)
		binary.BigEndian.PutUint64(userID[8:], uint64(i+1)) //nolint:gosec // i >= 0
		devID := fmt.Appendf(nil, "dev-%08d", i)
		boxSK, boxPK, err := crypto.GenerateBoxKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateBoxKey[%d]: %v", i, err)
		}
		putOp(oplog.EntityUser, userID, map[uint64]any{
			oplog.UserStatus:  uint64(1),
			oplog.UserCredGen: uint64(0),
		})
		putOp(oplog.EntityDevice, devID, map[uint64]any{
			oplog.DeviceUser:    userID,
			oplog.DeviceBoxKey:  boxPK[:],
			oplog.DeviceKind:    uint64(1),
			oplog.DeviceSlot:    uint64(0),
			oplog.DeviceSlotGen: uint64(0),
		})
		_, bTok, err := csync.BundleToken(sec.SubSecret[:], userID, devID)
		if err != nil {
			t.Fatal(err)
		}
		_, sTok, err := csync.SubToken(sec.SubSecret[:], userID, devID)
		if err != nil {
			t.Fatal(err)
		}
		uid, err := creds.UID(sec.PseudoSecret[:], nodeID[:], userID)
		if err != nil {
			t.Fatal(err)
		}
		var u16 [16]byte
		copy(u16[:], uid)
		devices[i] = loadDevice{
			userID:      userID,
			devID:       devID,
			boxSK:       boxSK,
			boxPK:       boxPK,
			bundleToken: bTok,
			subToken:    sTok,
			userKey:     corenode.FormatUserKey(u16, 0),
		}
	}
	populateDur := time.Since(tSetup)

	// Start authority on loopback with high rate limits so all 127.0.0.1 workers
	// measure server behavior rather than artificial single-IP 429 throttling.
	authPort := mustFreeTCPPort(t)
	authAddr := "127.0.0.1:" + strconv.Itoa(int(authPort))
	authURL := "https://" + authAddr

	highLimit := csync.RateLimitRule{RatePerMin: 600_000, Burst: 100_000}
	limits := csync.RateLimits{
		SubmitOpAdmin:             highLimit,
		SubmitOpPeer:              highLimit,
		SyncDigest:                highLimit,
		SyncOps:                   highLimit,
		GetBundle:                 highLimit,
		GetBundleChallenge:        highLimit,
		GetBundleChallengePreAuth: highLimit,
		GetSubscription:           highLimit,
		Health:                    highLimit,
	}

	authSrv, err := authority.NewServer(authority.ServerConfig{
		NetworkID:     netID,
		AuthorityID:   authID,
		SignKey:       authSign,
		IssuerKey:     issuer,
		ListenAddr:    authAddr,
		SyncInterval:  time.Hour,
		Store:         store,
		Clock:         clk,
		Rand:          rnd,
		RateLimiter:   csync.NewRateLimiter(clk, limits),
		Compiler:      &authority.DefaultCompiler{Rand: rnd},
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

	t.Logf("setup: devices=%d ops=%d concurrency=%d subReqs=%d bundleReqs=%d format=%s populate=%s mem=[%s]",
		numDevices, store.OpCount(), concurrency, subReqs, bundleReqs, subFormat, populateDur.Round(time.Millisecond), takeMemSnapshot(true))

	subClient := newPinnedClient(ed25519.PublicKey(authPub[:]), nil, max(concurrency, 4))
	bundleClient := newPinnedClient(ed25519.PublicKey(authPub[:]), nil, max(concurrency, 4))
	adminCert, err := keys.Ed25519LeafCert(admin, rnd, time.UnixMilli(clk.Now()))
	if err != nil {
		t.Fatalf("admin leaf cert: %v", err)
	}
	adminClient := newPinnedClient(ed25519.PublicKey(authPub[:]), &adminCert, 2)
	defer subClient.CloseIdleConnections()
	defer bundleClient.CloseIdleConnections()
	defer adminClient.CloseIdleConnections()

	fetchSub := func(tok string) (time.Duration, int, int, error) {
		url := authURL + csync.PathGetSubscription + "/" + tok + "?format=" + subFormat
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil) //nolint:gosec // G704: loopback authority URL
		if err != nil {
			return 0, 0, 0, err
		}
		t0 := time.Now()
		resp, err := subClient.Do(req) //nolint:gosec // G704: loopback authority URL
		if err != nil {
			return time.Since(t0), 0, 0, err
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		lat := time.Since(t0)
		return lat, resp.StatusCode, len(body), err
	}

	// Cold subscription warm-up triggers buildAuthoritySnapshot + BundleCompiler cache build.
	coldLat, coldCode, coldBytes, err := fetchSub(devices[0].subToken)
	if err != nil || coldCode != http.StatusOK || coldBytes == 0 {
		t.Fatalf("cold subscription failed: code=%d bytes=%d err=%v", coldCode, coldBytes, err)
	}
	t.Logf("cold-sub: status=%d bytes=%d latency=%s mem=[%s]",
		coldCode, coldBytes, coldLat.Round(time.Microsecond), takeMemSnapshot(false))

	// Cold device bundle warm-up (single request) to observe size before concurrency.
	coldChalLat, coldGetLat, coldBundleBytes, err := fetchDeviceBundlePoP(ctx, bundleClient, authURL, netID, devices[0], hlc.New(clk.Now(), 0).Uint64())
	if err != nil {
		t.Fatalf("cold device bundle failed: %v", err)
	}
	t.Logf("cold-bundle: bytes=%d challenge=%s get=%s total=%s mem=[%s]",
		coldBundleBytes, coldChalLat.Round(time.Microsecond), coldGetLat.Round(time.Microsecond), (coldChalLat + coldGetLat).Round(time.Microsecond), takeMemSnapshot(false))

	// Start real node daemon with recording ServerEngine and measure initial SyncOnce.
	recEng := newRecordingEngine()
	nd, err := srvnode.NewDaemon(srvnode.Config{
		NetworkID:    netID,
		NodeID:       nodeID,
		SignKey:      nodeSign,
		BoxKey:       nodeBoxSK,
		Authorities:  []config.AuthorityPeer{{NodeID: hex.EncodeToString(authID[:]), URL: authURL, SignKey: hex.EncodeToString(authPub[:])}},
		PollInterval: time.Hour,
		Engine:       recEng,
		Compiler:     &srvnode.DefaultCompiler{},
		Clock:        clk,
		Rand:         rnd,
	})
	if err != nil {
		t.Fatalf("srvnode.NewDaemon: %v", err)
	}
	t.Cleanup(func() { _ = nd.Close() })

	tNodeInit := time.Now()
	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("initial node SyncOnce: %v", err)
	}
	nodeInitDur := time.Since(tNodeInit)
	applies, genNum, userCount, inboundCreds := recEng.snapshot()
	t.Logf("node-init: sync=%s applies=%d gen=%d uniqueUsers=%d inboundCreds=%d mem=[%s]",
		nodeInitDur.Round(time.Microsecond), applies, genNum, userCount, inboundCreds, takeMemSnapshot(false))

	revIdx := numDevices / 2
	ctrlIdx := 0
	if !recEng.hasUser(devices[revIdx].userKey) {
		t.Fatalf("target device[%d] userKey %s missing from initial DesiredNode", revIdx, devices[revIdx].userKey)
	}
	if !recEng.hasUser(devices[ctrlIdx].userKey) {
		t.Fatalf("control device[%d] userKey %s missing from initial DesiredNode", ctrlIdx, devices[ctrlIdx].userKey)
	}

	// Concurrent mixed load: subscription fetches and full PoP device bundle fetches.
	subWorkers := max(1, concurrency/2)
	bundleWorkers := max(1, concurrency-subWorkers)
	if concurrency == 1 {
		bundleWorkers = 1
	}

	subLats := make([]time.Duration, 0, subReqs)
	chalLats := make([]time.Duration, 0, bundleReqs)
	getLats := make([]time.Duration, 0, bundleReqs)
	bundleTotalLats := make([]time.Duration, 0, bundleReqs)
	var subMu, bundleMu sync.Mutex
	var subBytesTotal, bundleBytesTotal atomic.Int64
	var loadErrMu sync.Mutex
	var loadErrs []error
	recordErr := func(err error) {
		loadErrMu.Lock()
		loadErrs = append(loadErrs, err)
		loadErrMu.Unlock()
	}

	memBefore := takeMemSnapshot(false)
	var subIdx, bundleIdx atomic.Int64
	loadStart := time.Now()
	var wg sync.WaitGroup
	var subWall, bundleWall atomic.Int64

	wg.Add(1)
	go func() {
		defer wg.Done()
		sStart := time.Now()
		var swg sync.WaitGroup
		for range subWorkers {
			swg.Add(1)
			go func() {
				defer swg.Done()
				for {
					i := int(subIdx.Add(1) - 1)
					if i >= subReqs {
						return
					}
					dev := devices[(i*7+1)%numDevices]
					lat, code, nbytes, err := fetchSub(dev.subToken)
					if err != nil {
						recordErr(fmt.Errorf("sub[%d]: %w", i, err))
						return
					}
					if code != http.StatusOK || nbytes == 0 {
						recordErr(fmt.Errorf("sub[%d]: code=%d bytes=%d", i, code, nbytes))
						return
					}
					subBytesTotal.Add(int64(nbytes))
					subMu.Lock()
					subLats = append(subLats, lat)
					subMu.Unlock()
				}
			}()
		}
		swg.Wait()
		subWall.Store(time.Since(sStart).Nanoseconds())
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		bStart := time.Now()
		var bwg sync.WaitGroup
		nowHLC := hlc.New(clk.Now(), 0).Uint64()
		for range bundleWorkers {
			bwg.Add(1)
			go func() {
				defer bwg.Done()
				for {
					i := int(bundleIdx.Add(1) - 1)
					if i >= bundleReqs {
						return
					}
					dev := devices[(i*13+2)%numDevices]
					cLat, gLat, nbytes, err := fetchDeviceBundlePoP(ctx, bundleClient, authURL, netID, dev, nowHLC)
					if err != nil {
						recordErr(fmt.Errorf("bundle[%d]: %w", i, err))
						return
					}
					bundleBytesTotal.Add(int64(nbytes))
					bundleMu.Lock()
					chalLats = append(chalLats, cLat)
					getLats = append(getLats, gLat)
					bundleTotalLats = append(bundleTotalLats, cLat+gLat)
					bundleMu.Unlock()
				}
			}()
		}
		bwg.Wait()
		bundleWall.Store(time.Since(bStart).Nanoseconds())
	}()

	wg.Wait()
	loadWall := time.Since(loadStart)
	memAfter := takeMemSnapshot(false)

	if len(loadErrs) > 0 {
		t.Fatalf("concurrent load errors (%d): first=%v", len(loadErrs), loadErrs[0])
	}

	subRPS := float64(len(subLats)) / time.Duration(subWall.Load()).Seconds()
	bundleRPS := float64(len(bundleTotalLats)) / time.Duration(bundleWall.Load()).Seconds()
	t.Logf("load-wall=%s memBefore=[%s] memAfter=[%s]", loadWall.Round(time.Millisecond), memBefore, memAfter)
	t.Logf("sub(workers=%d wall=%s rps=%.2f avgBytes=%d): %s",
		subWorkers, time.Duration(subWall.Load()).Round(time.Millisecond), subRPS,
		subBytesTotal.Load()/int64(len(subLats)), computePercentiles(subLats))
	t.Logf("bundle-challenge(workers=%d wall=%s): %s",
		bundleWorkers, time.Duration(bundleWall.Load()).Round(time.Millisecond), computePercentiles(chalLats))
	t.Logf("bundle-get(workers=%d rps=%.2f avgBytes=%d): %s",
		bundleWorkers, bundleRPS, bundleBytesTotal.Load()/int64(len(bundleTotalLats)), computePercentiles(getLats))
	t.Logf("bundle-total(workers=%d): %s",
		bundleWorkers, computePercentiles(bundleTotalLats))

	// Revocation propagation: revoke devices[revIdx] via POST /v1/ops, verify
	// immediate authority rejection (subscription 404 + challenge 401), then
	// sync the node and confirm DesiredNode drops revIdx while keeping ctrlIdx.
	clk.ms.Add(1000)
	seq++
	revOpRaw, _ := buildTestOp(t, netID, head, admin, adminKID, seq, prev, clk.Now(), oplog.EntityDevice, devices[revIdx].devID, oplog.ActionRevoke, nil)
	submitReqRaw, err := (&csync.SubmitOpRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: netID[:],
		Op:        revOpRaw,
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}

	tRev := time.Now()
	status, body, err := cborPost(ctx, adminClient, authURL+csync.PathSubmitOp, submitReqRaw, "", csync.MaxSubmitOpRequestBytes)
	submitLat := time.Since(tRev)
	if err != nil {
		t.Fatalf("submit revoke op: %v", err)
	}
	if status != http.StatusOK {
		t.Fatalf("submit revoke HTTP %d", status)
	}
	subResp, err := csync.DecodeSubmitOpResponse(body)
	if err != nil {
		t.Fatalf("decode submit response: %v", err)
	}
	if subResp.Status != csync.SubmitAccepted {
		t.Fatalf("submit revoke status=%d, want SubmitAccepted", subResp.Status)
	}

	revSubLat, revSubCode, _, err := fetchSub(devices[revIdx].subToken)
	if err != nil {
		t.Fatalf("post-revoke sub check: %v", err)
	}
	if revSubCode != http.StatusNotFound {
		t.Fatalf("revoked device sub HTTP %d, want 404", revSubCode)
	}

	chalReq, err := (&csync.GetBundleChallengeRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: netID[:],
		DeviceID:  devices[revIdx].devID,
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	revChalStatus, _, err := cborPost(ctx, bundleClient, authURL+csync.PathGetBundleChallenge, chalReq, devices[revIdx].bundleToken, csync.MaxGetBundleChallengeResponseBytes)
	if err != nil {
		t.Fatalf("post-revoke challenge check: %v", err)
	}
	if revChalStatus != http.StatusUnauthorized {
		t.Fatalf("revoked device challenge HTTP %d, want 401", revChalStatus)
	}

	tNodeRev := time.Now()
	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("post-revoke node SyncOnce: %v", err)
	}
	nodeRevLat := time.Since(tNodeRev)
	totalRevProp := time.Since(tRev)

	if recEng.hasUser(devices[revIdx].userKey) {
		t.Fatalf("revoked device userKey %s still present in DesiredNode after SyncOnce", devices[revIdx].userKey)
	}
	if !recEng.hasUser(devices[ctrlIdx].userKey) {
		t.Fatalf("control device userKey %s missing from DesiredNode after revoke", devices[ctrlIdx].userKey)
	}
	ctrlLat, ctrlCode, ctrlBytes, err := fetchSub(devices[ctrlIdx].subToken)
	if err != nil || ctrlCode != http.StatusOK || ctrlBytes == 0 {
		t.Fatalf("control device sub after revoke: code=%d bytes=%d err=%v", ctrlCode, ctrlBytes, err)
	}

	applies2, genNum2, userCount2, inboundCreds2 := recEng.snapshot()
	subClient.CloseIdleConnections()
	bundleClient.CloseIdleConnections()
	adminClient.CloseIdleConnections()
	memFinal := takeMemSnapshot(true)

	t.Logf("revoke: submit=%s authRebuildSub404=%s nodeSync=%s totalProp=%s applies=%d->%d gen=%d->%d uniqueUsers=%d->%d inboundCreds=%d->%d ctrlSub=%s",
		submitLat.Round(time.Microsecond), revSubLat.Round(time.Microsecond),
		nodeRevLat.Round(time.Microsecond), totalRevProp.Round(time.Microsecond),
		applies, applies2, genNum, genNum2, userCount, userCount2, inboundCreds, inboundCreds2,
		ctrlLat.Round(time.Microsecond))
	t.Logf("done: totalElapsed=%s memFinal=[%s]", time.Since(testStart).Round(time.Millisecond), memFinal)
}
