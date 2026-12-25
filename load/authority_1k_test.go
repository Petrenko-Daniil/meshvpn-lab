//go:build loadtest

package load_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/client/enroll"
	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	corenode "meshvpn.local/core/node"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/pop"
	csync "meshvpn.local/core/sync"
	"meshvpn.local/server/authority"
	"meshvpn.local/server/config"
	"meshvpn.local/server/keys"
	"meshvpn.local/server/storage"
)

const (
	load1kDevices   = 1000
	load1kNodeCount = 4
)

type load1kNode struct {
	id     [32]byte
	sign   crypto.PrivateKey
	signPK crypto.PublicKey
	boxSK  crypto.BoxPrivateKey
	boxPK  crypto.BoxPublicKey
}

type load1kFixture struct {
	netID    chain.Hash
	head     chain.Hash
	root     crypto.PrivateKey
	admin    crypto.PrivateKey
	adminKID [32]byte
	issuer   crypto.PrivateKey
	authSign crypto.PrivateKey
	authPub  crypto.PublicKey
	authID   [32]byte
	nodes    []load1kNode
	aums     [][]byte
	secrets  authority.SecretsSnapshot
	clk      *loadClock
	rnd      loadRand
	seq      uint64
	prevOp   []byte
	opMs     int64
}

func newLoad1kFixture(t *testing.T, nodeCount int) *load1kFixture {
	t.Helper()
	baseMs := time.Now().UnixMilli()
	clk := &loadClock{}
	clk.ms.Store(baseMs)

	root := mustKey(t, 0x21)
	admin := mustKey(t, 0x22)
	issuer := mustKey(t, 0x23)
	authSign := mustKey(t, 0x24)
	authID := mustNodeID(t, authSign)

	mkDef := func(k crypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		p := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: p[:], Role: role, Weight: weight, Scopes: scopes}
	}

	gen := &chain.AUM{
		Version: 1, Kind: chain.KindGenesis,
		Key:     mkDef(root, chain.RoleRoot, 100, chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "load-1k", ChainThreshold: 100},
		Created: uint64(baseMs - 60_000), //nolint:gosec // current epoch ms > 0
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
		Key:     mkDef(admin, chain.RoleAdmin, 10, "awg:lease", "network:write", "nodes:revoke", "nodes:write", "users:write"),
		Created: uint64(baseMs - 59_000), //nolint:gosec // current epoch ms > 0
	}
	if err := addAdmin.Sign(root); err != nil {
		t.Fatal(err)
	}
	addAdminRaw, err := addAdmin.Encode()
	if err != nil {
		t.Fatal(err)
	}
	h1, err := addAdmin.Hash()
	if err != nil {
		t.Fatal(err)
	}

	addIssuer := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: h1[:],
		Key:     mkDef(issuer, chain.RoleService, 0, "awg:lease", "bundle:issue"),
		Created: uint64(baseMs - 58_000), //nolint:gosec // current epoch ms > 0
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

	master := bytes.Repeat([]byte{0x6B}, 32)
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

	nodes := make([]load1kNode, nodeCount)
	for i := range nodeCount {
		nk := mustKey(t, byte(0x30+i))
		bsk, bpk, err := crypto.GenerateBoxKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		nodes[i] = load1kNode{
			id:     mustNodeID(t, nk),
			sign:   nk,
			signPK: nk.Public(),
			boxSK:  bsk,
			boxPK:  bpk,
		}
	}

	adminPub := admin.Public()
	return &load1kFixture{
		netID:    netID,
		head:     head,
		root:     root,
		admin:    admin,
		adminKID: chain.KeyIDOf(chain.KeyTypeEd25519, adminPub[:]),
		issuer:   issuer,
		authSign: authSign,
		authPub:  authSign.Public(),
		authID:   authID,
		nodes:    nodes,
		aums:     [][]byte{genRaw, addAdminRaw, addIssuerRaw},
		secrets:  sec,
		clk:      clk,
		opMs:     baseMs - 30_000,
	}
}

func (f *load1kFixture) nextOp(t *testing.T, entType uint8, entID []byte, action uint8, fields map[uint64]any) []byte {
	t.Helper()
	f.seq++
	f.opMs++
	raw, h := buildTestOp(t, f.netID, f.head, f.admin, f.adminKID, f.seq, f.prevOp, f.opMs, entType, entID, action, fields)
	f.prevOp = h
	return raw
}

func (f *load1kFixture) nextOpWithDeps(t *testing.T, entType uint8, entID []byte, action uint8, fields map[uint64]any, deps [][]byte) ([]byte, []byte) {
	t.Helper()
	f.seq++
	f.opMs++
	var fm map[uint64]cbor.RawMessage
	if action == oplog.ActionPut {
		fm = make(map[uint64]cbor.RawMessage, len(fields))
		for k, v := range fields {
			b, err := cbor.Marshal(v)
			if err != nil {
				t.Fatalf("marshal field %d: %v", k, err)
			}
			fm[k] = b
		}
	}
	op := &oplog.Op{
		Version:      1,
		Network:      f.netID[:],
		Author:       oplog.SignerID{Key: f.adminKID[:], Incarnation: 1},
		Seq:          f.seq,
		PrevByAuthor: f.prevOp,
		Deps:         deps,
		TrustHead:    f.head[:],
		Time:         hlc.New(f.opMs, 0).Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: entType, ID: entID},
			Action: action,
			Fields: fm,
		},
	}
	if err := op.Sign(f.admin); err != nil {
		t.Fatalf("sign op seq=%d: %v", f.seq, err)
	}
	raw, err := op.Encode()
	if err != nil {
		t.Fatalf("encode op seq=%d: %v", f.seq, err)
	}
	h, err := op.Hash()
	if err != nil {
		t.Fatalf("hash op seq=%d: %v", f.seq, err)
	}
	f.prevOp = h[:]
	return raw, h[:]
}

func (f *load1kFixture) seedTopology(t *testing.T, st csync.Store, withAWG bool) (node0OpHash []byte) {
	t.Helper()
	for _, aum := range f.aums {
		if _, _, err := st.AddAUM(aum); err != nil {
			t.Fatalf("AddAUM: %v", err)
		}
	}
	put := func(entType uint8, entID []byte, fields map[uint64]any) []byte {
		raw, h := f.nextOpWithDeps(t, entType, entID, oplog.ActionPut, fields, nil)
		if _, _, err := st.PutOp(raw); err != nil {
			t.Fatalf("PutOp: %v", err)
		}
		return h
	}
	put(oplog.EntityNode, f.authID[:], map[uint64]any{
		oplog.NodeSignKey: f.authPub[:],
		oplog.NodeRoles:   []string{config.RoleAuthority},
	})
	put(oplog.EntityTransportProfile, []byte("p-vision"), map[uint64]any{
		oplog.ProfileProtocol: "vless",
		oplog.ProfileParams: map[string]any{
			"security": "reality",
			"sni":      "reality.example",
			"flow":     "xtls-rprx-vision",
		},
	})
	put(oplog.EntityTransportProfile, []byte("p-hy2"), map[uint64]any{
		oplog.ProfileProtocol: "hysteria2",
		oplog.ProfileParams: map[string]any{
			"sni": keys.Hy2ServerName,
		},
	})
	if withAWG {
		put(oplog.EntityTransportProfile, []byte("p-awg"), map[uint64]any{
			oplog.ProfileProtocol: "awg",
			oplog.ProfileParams: map[string]any{
				"mtu": uint64(1380),
			},
		})
	}
	for i, n := range f.nodes {
		var eps []map[uint64]any
		if withAWG {
			eps = append(eps, map[uint64]any{
				1: fmt.Appendf(nil, "ep-awg-%d", i),
				2: []byte{198, 51, 100, byte(10 + i)},
				3: uint64(51820),
				4: []byte("p-awg"),
				5: []byte("default"),
			})
		}
		eps = append(eps,
			map[uint64]any{
				1: fmt.Appendf(nil, "ep-hy2-%d", i),
				2: []byte{198, 51, 100, byte(10 + i)},
				3: uint64(8443),
				4: []byte("p-hy2"),
				5: []byte("default"),
			},
			map[uint64]any{
				1: fmt.Appendf(nil, "ep-vis-%d", i),
				2: []byte{198, 51, 100, byte(10 + i)},
				3: uint64(443),
				4: []byte("p-vision"),
				5: []byte("default"),
			},
		)
		fields := map[uint64]any{
			oplog.NodeSignKey: n.signPK[:],
			oplog.NodeBoxKey:  n.boxPK[:],
			oplog.NodeRoles:   []string{"entry", "exit"},
			oplog.NodeOverlay: []byte{100, 64, 0, byte(10 + i)},
			oplog.NodeRegion:  "EU",
			oplog.NodeReality: map[uint64]any{
				1: bytes.Repeat([]byte{byte(0x33 + i)}, 32),
				2: [][]byte{{0x01, 0x02, 0x03, byte(i)}},
			},
			oplog.NodeHysteria2: map[uint64]any{
				1: bytes.Repeat([]byte{byte(0x44 + i)}, 32),
				2: bytes.Repeat([]byte{0x30}, 44),
			},
		}
		if withAWG {
			fields[oplog.NodeAWG] = map[uint64]any{
				1: bytes.Repeat([]byte{byte(0x55 + i)}, 32),
				2: fmt.Sprintf("10.%d.0.0/16", 100+i),
				4: map[string]any{
					"Jc": uint64(4), "Jmin": uint64(40), "Jmax": uint64(70),
					"S1": uint64(15), "S2": uint64(30),
					"H1": uint64(11), "H2": uint64(22), "H3": uint64(33), "H4": uint64(44),
				},
			}
		}
		fields[oplog.NodeEndpoints] = eps
		h := put(oplog.EntityNode, n.id[:], fields)
		if i == 0 {
			node0OpHash = h
		}
	}
	return node0OpHash
}

func (f *load1kFixture) makeDevices(t *testing.T, count int) []loadDevice {
	t.Helper()
	devs := make([]loadDevice, count)
	for i := range count {
		userID := make([]byte, creds.UserIDSize)
		binary.BigEndian.PutUint64(userID[8:], uint64(i+1)) //nolint:gosec // i >= 0
		devID := fmt.Appendf(nil, "dev-%06d", i)
		boxSK, boxPK, err := crypto.GenerateBoxKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateBoxKey[%d]: %v", i, err)
		}
		_, bTok, err := csync.BundleToken(f.secrets.SubSecret[:], userID, devID)
		if err != nil {
			t.Fatal(err)
		}
		_, sTok, err := csync.SubToken(f.secrets.SubSecret[:], userID, devID)
		if err != nil {
			t.Fatal(err)
		}
		uid, err := creds.UID(f.secrets.PseudoSecret[:], f.nodes[0].id[:], userID)
		if err != nil {
			t.Fatal(err)
		}
		var u16 [16]byte
		copy(u16[:], uid)
		devs[i] = loadDevice{
			userID:      userID,
			devID:       devID,
			boxSK:       boxSK,
			boxPK:       boxPK,
			bundleToken: bTok,
			subToken:    sTok,
			userKey:     corenode.FormatUserKey(u16, 0),
		}
	}
	return devs
}

func (f *load1kFixture) putDevicesIntoStore(t *testing.T, st csync.Store, devs []loadDevice, awgNode0OpHash []byte) {
	t.Helper()
	for i, d := range devs {
		uRaw := f.nextOp(t, oplog.EntityUser, d.userID, oplog.ActionPut, map[uint64]any{
			oplog.UserStatus:  uint64(1),
			oplog.UserCredGen: uint64(0),
		})
		if _, _, err := st.PutOp(uRaw); err != nil {
			t.Fatalf("PutOp user[%d]: %v", i, err)
		}
		dRaw := f.nextOp(t, oplog.EntityDevice, d.devID, oplog.ActionPut, map[uint64]any{
			oplog.DeviceUser:    d.userID,
			oplog.DeviceBoxKey:  d.boxPK[:],
			oplog.DeviceKind:    uint64(1),
			oplog.DeviceSlot:    uint64(0),
			oplog.DeviceSlotGen: uint64(0),
		})
		if _, _, err := st.PutOp(dRaw); err != nil {
			t.Fatalf("PutOp device[%d]: %v", i, err)
		}
		if len(awgNode0OpHash) == crypto.HashSize {
			uid, err := creds.UID(f.secrets.PseudoSecret[:], f.nodes[0].id[:], d.userID)
			if err != nil {
				t.Fatal(err)
			}
			leaseID := oplog.AwgLeaseID(f.nodes[0].id[:], uid, 0, 0)
			host := uint16(i + 2) //nolint:gosec // i < 1000
			lRaw, _ := f.nextOpWithDeps(t, oplog.EntityAwgLease, leaseID[:], oplog.ActionPut, map[uint64]any{
				oplog.AwgLeaseNode:    f.nodes[0].id[:],
				oplog.AwgLeaseUID:     uid,
				oplog.AwgLeaseSlot:    uint64(0),
				oplog.AwgLeaseSlotGen: uint64(0),
				oplog.AwgLeaseIPv4:    []byte{10, 100, byte(host >> 8), byte(host)},
			}, [][]byte{awgNode0OpHash})
			if _, _, err := st.PutOp(lRaw); err != nil {
				t.Fatalf("PutOp lease[%d]: %v", i, err)
			}
		}
	}
}

func highRateLimits() csync.RateLimits {
	high := csync.RateLimitRule{RatePerMin: 6_000_000, Burst: 1_000_000}
	return csync.RateLimits{
		SubmitOpAdmin:             high,
		SubmitOpPeer:              high,
		SyncDigest:                high,
		SyncOps:                   high,
		GetBundle:                 high,
		GetBundleChallenge:        high,
		GetBundleChallengePreAuth: high,
		GetSubscription:           high,
		Health:                    high,
	}
}

func (f *load1kFixture) startAuthority(ctx context.Context, t *testing.T, st csync.Store, limits csync.RateLimits, dataDir string) (*authority.Server, string) {
	t.Helper()
	srv, err := authority.NewServer(authority.ServerConfig{
		NetworkID:     f.netID,
		AuthorityID:   f.authID,
		SignKey:       f.authSign,
		IssuerKey:     f.issuer,
		ListenAddr:    "127.0.0.1:0",
		SyncInterval:  time.Hour,
		Store:         st,
		Clock:         f.clk,
		Rand:          f.rnd,
		RateLimiter:   csync.NewRateLimiter(f.clk, limits),
		Compiler:      &authority.DefaultCompiler{Rand: f.rnd},
		Secrets:       f.secrets,
		DataDir:       dataDir,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatalf("authority.NewServer: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("authority.Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv, "https://" + srv.Addr()
}

type popFetchResult struct {
	chalStatus int
	getStatus  int
	chalLat    time.Duration
	getLat     time.Duration
	respBytes  int
	seq        uint64
	chainHead  []byte
	opsDigest  []byte
	bundleHash []byte
	retryAfter int
	bundleStat uint8
	err        error
}

func fetchBundleDetailed(
	ctx context.Context,
	client *http.Client,
	authURL string,
	netID chain.Hash,
	dev loadDevice,
	knownSeq uint64,
	knownHead, knownOpsDig, knownBundleHash []byte,
	nowHLC uint64,
	verify bool,
) popFetchResult {
	var res popFetchResult
	chalReq, err := (&csync.GetBundleChallengeRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: netID[:],
		DeviceID:  dev.devID,
	}).Encode()
	if err != nil {
		res.err = err
		return res
	}

	t0 := time.Now()
	status, body, retry, err := cborPostWithRetry(ctx, client, authURL+csync.PathGetBundleChallenge, chalReq, dev.bundleToken, csync.MaxGetBundleChallengeResponseBytes)
	res.chalLat = time.Since(t0)
	res.chalStatus = status
	res.retryAfter = retry
	if err != nil {
		res.err = fmt.Errorf("challenge POST: %w", err)
		return res
	}
	if status != http.StatusOK {
		return res
	}
	chalResp, err := csync.DecodeGetBundleChallengeResponse(body)
	if err != nil {
		res.err = fmt.Errorf("decode challenge: %w", err)
		return res
	}

	binding := pop.RequestBinding{
		NetworkID:       netID[:],
		AudienceKind:    csync.AudienceDevice,
		AudienceID:      dev.devID,
		KnownSeq:        knownSeq,
		KnownBundleHash: knownBundleHash,
		KnownChainHead:  knownHead,
		KnownOpsDigest:  knownOpsDig,
	}
	proof, err := pop.BuildProof(dev.boxSK[:], chalResp.Box, chalResp.ChallengeID, chalResp.ExpiresAt, binding)
	if err != nil {
		res.err = fmt.Errorf("pop.BuildProof: %w", err)
		return res
	}

	getReq, err := (&csync.GetBundleRequest{
		Version:         csync.ProtocolVersion,
		NetworkID:       netID[:],
		Audience:        csync.Audience{Kind: csync.AudienceDevice, ID: dev.devID},
		KnownSeq:        knownSeq,
		KnownBundleHash: knownBundleHash,
		KnownChainHead:  knownHead,
		KnownOpsDigest:  knownOpsDig,
		Pop: &csync.BundlePop{
			ChallengeID: chalResp.ChallengeID,
			Proof:       proof[:],
		},
	}).Encode()
	if err != nil {
		res.err = err
		return res
	}

	t1 := time.Now()
	status, body, retry, err = cborPostWithRetry(ctx, client, authURL+csync.PathGetBundle, getReq, dev.bundleToken, csync.MaxGetBundleResponseBytes)
	res.getLat = time.Since(t1)
	res.getStatus = status
	res.respBytes = len(body)
	if retry > 0 {
		res.retryAfter = retry
	}
	if err != nil {
		res.err = fmt.Errorf("bundle POST: %w", err)
		return res
	}
	if status != http.StatusOK {
		return res
	}
	getResp, err := csync.DecodeGetBundleResponse(body)
	if err != nil {
		res.err = fmt.Errorf("decode bundle resp: %w", err)
		return res
	}
	res.bundleStat = getResp.Status
	res.seq = getResp.Seq
	res.chainHead = getResp.ChainHead
	res.opsDigest = getResp.OpsDigest
	if getResp.Status == csync.BundleOK && verify {
		ver, err := bundle.Verify(getResp.Bundle, bundle.Recipient{
			NetworkID: netID[:],
			Kind:      bundle.AudienceDevice,
			ID:        dev.devID,
			BoxKey:    dev.boxSK[:],
		}, nil, nowHLC)
		if err != nil {
			res.err = fmt.Errorf("bundle.Verify: %w", err)
			return res
		}
		if ver.View == nil || ver.Creds == nil || len(ver.View.Entries) == 0 || len(ver.Creds.Creds) == 0 {
			res.err = fmt.Errorf("verified bundle has empty entries/creds")
			return res
		}
		res.bundleHash = bytes.Clone(ver.BundleHash[:])
	}
	return res
}

func cborPostWithRetry(ctx context.Context, client *http.Client, url string, payload []byte, bearer string, maxResp int) (int, []byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, 0, err
	}
	req.Header.Set("Content-Type", "application/cbor")
	req.Header.Set("Accept", "application/cbor")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	retry := 0
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		if v, convErr := strconv.Atoi(ra); convErr == nil {
			retry = v
		}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxResp)+1))
	if err != nil {
		return 0, nil, retry, err
	}
	if len(body) > maxResp {
		return 0, nil, retry, fmt.Errorf("response exceeded %d bytes", maxResp)
	}
	return resp.StatusCode, body, retry, nil
}

func submitOpHTTP(ctx context.Context, client *http.Client, authURL string, netID chain.Hash, rawOp []byte) (int, uint8, int, time.Duration, error) {
	reqRaw, err := (&csync.SubmitOpRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: netID[:],
		Op:        rawOp,
	}).Encode()
	if err != nil {
		return 0, 0, 0, 0, err
	}
	t0 := time.Now()
	status, body, retry, err := cborPostWithRetry(ctx, client, authURL+csync.PathSubmitOp, reqRaw, "", csync.MaxSubmitOpRequestBytes)
	lat := time.Since(t0)
	if err != nil {
		return status, 0, retry, lat, err
	}
	if status != http.StatusOK {
		return status, 0, retry, lat, nil
	}
	resp, err := csync.DecodeSubmitOpResponse(body)
	if err != nil {
		return status, 0, retry, lat, err
	}
	return status, resp.Status, retry, lat, nil
}

// TestAuthority1kLoad runs in-process loopback load benchmarks for one
// authority serving 1000 devices across enrollment, bundle size and build time,
// bundle fetch concurrency, memory, and NAT (single source IP) rate limiting.
func TestAuthority1kLoad(t *testing.T) {
	t.Run("Enrollment", testAuthority1kEnrollment)
	t.Run("BundleSizeAndBuildTime", testAuthority1kBundleSizeAndBuildTime)
	t.Run("BundleFetchConcurrency", testAuthority1kBundleFetchConcurrency)
	t.Run("Memory", testAuthority1kMemory)
	t.Run("RateLimiterNAT", testAuthority1kRateLimiterNAT)
}

func testAuthority1kEnrollment(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	// 1A. Admin provisioning: submit 1000 users + 1000 devices = 2000 ops over
	// loopback mTLS POST /v1/ops against MemStore.
	f := newLoad1kFixture(t, load1kNodeCount)
	st := csync.NewMemStore()
	f.seedTopology(t, st, false)
	_, authURL := f.startAuthority(ctx, t, st, highRateLimits(), "")

	adminCert, err := keys.Ed25519LeafCert(f.admin, f.rnd, time.UnixMilli(f.clk.Now()))
	if err != nil {
		t.Fatal(err)
	}
	adminClient := newPinnedClient(ed25519.PublicKey(f.authPub[:]), &adminCert, 4)
	defer adminClient.CloseIdleConnections()

	devs := f.makeDevices(t, load1kDevices)
	userOps := make([][]byte, load1kDevices)
	devOps := make([][]byte, load1kDevices)
	for i, d := range devs {
		userOps[i] = f.nextOp(t, oplog.EntityUser, d.userID, oplog.ActionPut, map[uint64]any{
			oplog.UserStatus:  uint64(1),
			oplog.UserCredGen: uint64(0),
		})
		devOps[i] = f.nextOp(t, oplog.EntityDevice, d.devID, oplog.ActionPut, map[uint64]any{
			oplog.DeviceUser:    d.userID,
			oplog.DeviceBoxKey:  d.boxPK[:],
			oplog.DeviceKind:    uint64(1),
			oplog.DeviceSlot:    uint64(0),
			oplog.DeviceSlotGen: uint64(0),
		})
	}

	opLats := make([]time.Duration, 0, 2*load1kDevices)
	tProv := time.Now()
	for i := range load1kDevices {
		for _, rawOp := range [][]byte{userOps[i], devOps[i]} {
			code, subStat, _, lat, err := submitOpHTTP(ctx, adminClient, authURL, f.netID, rawOp)
			if err != nil || code != http.StatusOK || subStat != csync.SubmitAccepted {
				t.Fatalf("submit op[%d]: code=%d subStat=%d err=%v", len(opLats), code, subStat, err)
			}
			opLats = append(opLats, lat)
		}
	}
	provWall := time.Since(tProv)
	t.Logf("enroll-1A-submitop-memstore: ops=%d wall=%s rps=%.1f all=[%s] first200=[%s] last200=[%s]",
		len(opLats), provWall.Round(time.Millisecond), float64(len(opLats))/provWall.Seconds(),
		computePercentiles(opLats), computePercentiles(opLats[:200]), computePercentiles(opLats[len(opLats)-200:]))

	// 1A-SQLite: measure SQLite WAL synchronous=FULL SubmitOp cost for 100
	// devices (200 ops) to capture real production durability cost.
	fSQL := newLoad1kFixture(t, 1)
	sqlDBPath := filepath.Join(t.TempDir(), "authority.db")
	sqlBackend, err := storage.Open(sqlDBPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	t.Cleanup(func() { _ = sqlBackend.Close() })
	sqlStore, err := csync.OpenStorageStore(sqlBackend)
	if err != nil {
		t.Fatalf("OpenStorageStore: %v", err)
	}
	fSQL.seedTopology(t, sqlStore, false)
	_, sqlAuthURL := fSQL.startAuthority(ctx, t, sqlStore, highRateLimits(), "")
	sqlAdminCert, err := keys.Ed25519LeafCert(fSQL.admin, fSQL.rnd, time.UnixMilli(fSQL.clk.Now()))
	if err != nil {
		t.Fatal(err)
	}
	sqlAdminClient := newPinnedClient(ed25519.PublicKey(fSQL.authPub[:]), &sqlAdminCert, 2)
	defer sqlAdminClient.CloseIdleConnections()

	const sqlDevices = 100
	sqlDevs := fSQL.makeDevices(t, sqlDevices)
	sqlLats := make([]time.Duration, 0, 2*sqlDevices)
	tSQL := time.Now()
	for i, d := range sqlDevs {
		uRaw := fSQL.nextOp(t, oplog.EntityUser, d.userID, oplog.ActionPut, map[uint64]any{
			oplog.UserStatus: uint64(1), oplog.UserCredGen: uint64(0),
		})
		dRaw := fSQL.nextOp(t, oplog.EntityDevice, d.devID, oplog.ActionPut, map[uint64]any{
			oplog.DeviceUser: d.userID, oplog.DeviceBoxKey: d.boxPK[:],
			oplog.DeviceKind: uint64(1), oplog.DeviceSlot: uint64(0), oplog.DeviceSlotGen: uint64(0),
		})
		for _, rawOp := range [][]byte{uRaw, dRaw} {
			code, subStat, _, lat, err := submitOpHTTP(ctx, sqlAdminClient, sqlAuthURL, fSQL.netID, rawOp)
			if err != nil || code != http.StatusOK || subStat != csync.SubmitAccepted {
				t.Fatalf("sqlite submit op[%d]: code=%d subStat=%d err=%v", i, code, subStat, err)
			}
			sqlLats = append(sqlLats, lat)
		}
	}
	sqlWall := time.Since(tSQL)
	t.Logf("enroll-1A-submitop-sqlite: devices=%d ops=%d wall=%s rps=%.1f stats=[%s]",
		sqlDevices, len(sqlLats), sqlWall.Round(time.Millisecond), float64(len(sqlLats))/sqlWall.Seconds(),
		computePercentiles(sqlLats))

	// 1B-i: Client-side enrollment of all 1000 devices via real
	// client/enroll.AuthorityClient.GetBundleWithPoP (fresh TLS 1.3 handshake
	// per device) + bundle.Verify, with authority DataDir="" (in-memory).
	authPeer := enroll.Authority{
		URL:    authURL,
		PinKey: hex.EncodeToString(f.authPub[:]),
	}
	const enrollWorkers = 16
	enrollClient := enroll.NewAuthorityClient()
	enrollLats := make([]time.Duration, load1kDevices)
	nowHLC := hlc.New(f.clk.Now(), 0).Uint64()

	var idx atomic.Int64
	var errMu sync.Mutex
	var firstErr error
	var wg sync.WaitGroup

	tEnrollMem := time.Now()
	for range enrollWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(idx.Add(1) - 1)
				if i >= load1kDevices {
					return
				}
				d := devs[i]
				req := &csync.GetBundleRequest{
					Version:   csync.ProtocolVersion,
					NetworkID: f.netID[:],
					Audience:  csync.Audience{Kind: csync.AudienceDevice, ID: d.devID},
				}
				t0 := time.Now()
				resp, err := enrollClient.GetBundleWithPoP(ctx, authPeer, req, d.bundleToken, d.boxSK[:])
				if err == nil && resp.Status == csync.BundleOK {
					_, err = bundle.Verify(resp.Bundle, bundle.Recipient{
						NetworkID: f.netID[:],
						Kind:      bundle.AudienceDevice,
						ID:        d.devID,
						BoxKey:    d.boxSK[:],
					}, nil, nowHLC)
				} else if err == nil {
					err = fmt.Errorf("unexpected bundle status %d", resp.Status)
				}
				enrollLats[i] = time.Since(t0)
				if err != nil {
					errMu.Lock()
					if firstErr == nil {
						firstErr = fmt.Errorf("device[%d]: %w", i, err)
					}
					errMu.Unlock()
					return
				}
			}
		}()
	}
	wg.Wait()
	enrollMemWall := time.Since(tEnrollMem)
	if firstErr != nil {
		t.Fatalf("enroll-1B-mem failed: %v", firstErr)
	}
	t.Logf("enroll-1B-freshTLS-noDataDir: devices=%d workers=%d wall=%s rps=%.1f stats=[%s]",
		load1kDevices, enrollWorkers, enrollMemWall.Round(time.Millisecond),
		float64(load1kDevices)/enrollMemWall.Seconds(), computePercentiles(enrollLats))

	// 1B-ii: Production DataDir != "" (triggers persistFirstSeq atomic
	// full-map JSON marshal + fsync + SyncDir on every new device's first
	// bundle!). Enroll all 1000 devices concurrently and compare early vs late.
	dataDir := t.TempDir()
	_, ddAuthURL := f.startAuthority(ctx, t, st, highRateLimits(), dataDir)
	ddClient := newPinnedClient(ed25519.PublicKey(f.authPub[:]), nil, enrollWorkers)
	defer ddClient.CloseIdleConnections()

	ddLats := make([]time.Duration, load1kDevices)
	idx.Store(0)
	firstErr = nil
	tDD := time.Now()
	for range enrollWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(idx.Add(1) - 1)
				if i >= load1kDevices {
					return
				}
				t0 := time.Now()
				res := fetchBundleDetailed(ctx, ddClient, ddAuthURL, f.netID, devs[i], 0, nil, nil, nil, nowHLC, false)
				ddLats[i] = time.Since(t0)
				if res.err != nil || res.getStatus != http.StatusOK || res.bundleStat != csync.BundleOK {
					errMu.Lock()
					if firstErr == nil {
						firstErr = fmt.Errorf("datadir device[%d]: chal=%d get=%d stat=%d err=%w", i, res.chalStatus, res.getStatus, res.bundleStat, res.err)
					}
					errMu.Unlock()
					return
				}
			}
		}()
	}
	wg.Wait()
	ddWall := time.Since(tDD)
	if firstErr != nil {
		t.Fatalf("enroll-1B-datadir failed: %v", firstErr)
	}
	var firstSeqSize int64
	if fi, statErr := os.Stat(filepath.Join(dataDir, "first_seq.json")); statErr == nil {
		firstSeqSize = fi.Size()
	}
	t.Logf("enroll-1B-withDataDir-persistFirstSeq: devices=%d workers=%d wall=%s rps=%.1f firstSeqBytes=%d all=[%s] first100=[%s] last100=[%s]",
		load1kDevices, enrollWorkers, ddWall.Round(time.Millisecond),
		float64(load1kDevices)/ddWall.Seconds(), firstSeqSize,
		computePercentiles(ddLats), computePercentiles(ddLats[:100]), computePercentiles(ddLats[load1kDevices-100:]))

	// 1B-iii: Full client/enroll.Manager.Enroll (keygen + invite + PoP + disk
	// state install) for 50 devices.
	const mgrDevices = 50
	mgrRoot := t.TempDir()
	mgrLats := make([]time.Duration, mgrDevices)
	tMgr := time.Now()
	for i := range mgrDevices {
		devDir := filepath.Join(mgrRoot, fmt.Sprintf("dev-%04d", i))
		pk, err := enroll.GenerateKey(devDir, false)
		if err != nil {
			t.Fatal(err)
		}
		devID := fmt.Appendf(nil, "mgr-dev-%04d", i)
		uID := make([]byte, creds.UserIDSize)
		uID[0] = 0xAA
		binary.BigEndian.PutUint64(uID[8:], uint64(i+1)) //nolint:gosec // i >= 0
		uRaw := f.nextOp(t, oplog.EntityUser, uID, oplog.ActionPut, map[uint64]any{
			oplog.UserStatus: uint64(1), oplog.UserCredGen: uint64(0),
		})
		dRaw := f.nextOp(t, oplog.EntityDevice, devID, oplog.ActionPut, map[uint64]any{
			oplog.DeviceUser: uID, oplog.DeviceBoxKey: pk[:],
			oplog.DeviceKind: uint64(3), oplog.DeviceSlot: uint64(0), oplog.DeviceSlotGen: uint64(0),
		})
		if _, _, err := st.PutOp(uRaw); err != nil {
			t.Fatal(err)
		}
		if _, _, err := st.PutOp(dRaw); err != nil {
			t.Fatal(err)
		}
		_, bTok, err := csync.BundleToken(f.secrets.SubSecret[:], uID, devID)
		if err != nil {
			t.Fatal(err)
		}
		inv := &enroll.Invite{
			Version:     enroll.InviteVersion,
			NetworkID:   hex.EncodeToString(f.netID[:]),
			DeviceID:    hex.EncodeToString(devID),
			BundleToken: bTok,
			Authorities: []enroll.Authority{authPeer},
		}
		mgr := enroll.NewManager(devDir)
		t0 := time.Now()
		res, err := mgr.Enroll(ctx, inv, false)
		mgrLats[i] = time.Since(t0)
		if err != nil || res.Status != enroll.UpdateUpdated {
			t.Fatalf("Manager.Enroll[%d]: res=%+v err=%v", i, res, err)
		}
	}
	mgrWall := time.Since(tMgr)
	t.Logf("enroll-1B-fullManager-interleavedWrite: devices=%d wall=%s rps=%.1f stats=[%s]",
		mgrDevices, mgrWall.Round(time.Millisecond), float64(mgrDevices)/mgrWall.Seconds(),
		computePercentiles(mgrLats))
}

func testAuthority1kBundleSizeAndBuildTime(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	measureTopology := func(label string, nodeCount int, withAWG bool) {
		f := newLoad1kFixture(t, nodeCount)
		st := csync.NewMemStore()
		node0Hash := f.seedTopology(t, st, withAWG)
		devs := f.makeDevices(t, load1kDevices)
		var awgHash []byte
		if withAWG {
			awgHash = node0Hash
		}
		tPut := time.Now()
		f.putDevicesIntoStore(t, st, devs, awgHash)
		putDur := time.Since(tPut)

		nowMs := f.clk.Now()
		nowHLC := hlc.New(nowMs, 0)

		// Cold OplogStateSnapshot (full oplog.NewReplay).
		t0 := time.Now()
		ost, err := st.OplogStateSnapshot(nowHLC)
		if err != nil {
			t.Fatal(err)
		}
		coldReplayDur := time.Since(t0)

		// Cold StateDigest (oplog.State.Encode + BLAKE2b).
		t0 = time.Now()
		if _, err := st.StateDigest(nowHLC); err != nil {
			t.Fatal(err)
		}
		stateDigestDur := time.Since(t0)

		// Cold OpsDigest (refreshOpsCacheLocked).
		t0 = time.Now()
		if _, err := st.OpsDigest(); err != nil {
			t.Fatal(err)
		}
		opsDigestDur := time.Since(t0)

		// Cold compile.FromOplog + compile.NewBundleCompiler.
		t0 = time.Now()
		cst, err := compile.FromOplog(ost, compile.MetaFromOplog(ost))
		if err != nil {
			t.Fatal(err)
		}
		fromOplogDur := time.Since(t0)

		t0 = time.Now()
		vin := compile.ViewInput{
			Variant: bundle.VariantLogical,
			Bucket:  []byte("default"),
			Tactics: bundle.Tactics{
				SoftExpiryMs: 72 * 3600 * 1000,
				Probe: bundle.ProbeBudget{
					HandshakesPerHour: 12,
					BytesPerHour:      10 << 20,
					ParallelTLSPerSNI: 2,
					StaggerMs:         250,
					NewTLSIntervalMs:  60_000,
				},
				Switching: bundle.Switching{
					UpgradeGainPPM: 150_000,
					UpgradeHoldMs:  300_000,
					MinPathLifeMs:  600_000,
					FreezeMs:       15_000,
					MaxHops:        3,
				},
			},
		}
		issSec := compile.IssuerSecrets{
			PseudoSecret: f.secrets.PseudoSecret[:],
			CredSecrets:  map[uint64][]byte{f.secrets.SecretGen: f.secrets.CredSecret[:]},
			SecretGen:    f.secrets.SecretGen,
		}
		bc, err := compile.NewBundleCompiler(cst, issSec, vin, nowMs/1000)
		if err != nil {
			t.Fatal(err)
		}
		newBCDur := time.Since(t0)

		// Measure 100 warm cached BundleCompiler.Compile vs 20 uncached
		// compile.DeviceBundle calls.
		const cachedSamples = 100
		cachedLats := make([]time.Duration, cachedSamples)
		for i := range cachedSamples {
			t0 = time.Now()
			if _, _, err := bc.Compile(devs[i].devID); err != nil {
				t.Fatal(err)
			}
			cachedLats[i] = time.Since(t0)
		}
		const uncachedSamples = 20
		uncachedLats := make([]time.Duration, uncachedSamples)
		for i := range uncachedSamples {
			t0 = time.Now()
			if _, _, err := compile.DeviceBundle(cst, issSec, devs[i].devID, vin, nowMs/1000); err != nil {
				t.Fatal(err)
			}
			uncachedLats[i] = time.Since(t0)
		}

		// Start real authority to measure end-to-end device & node bundle wire
		// sizes and build times (including snapshot rebuild on 1 write).
		srv, authURL := f.startAuthority(ctx, t, st, highRateLimits(), "")
		devClient := newPinnedClient(ed25519.PublicKey(f.authPub[:]), nil, 4)
		defer devClient.CloseIdleConnections()

		// Cold first request builds authoritySnapshot (compile.FromOplog + 3000 HMAC tokens)
		// + cachedBundleCompiler.
		t0 = time.Now()
		coldRes := fetchBundleDetailed(ctx, devClient, authURL, f.netID, devs[0], 0, nil, nil, nil, nowHLC.Uint64(), true)
		coldHTTPDur := time.Since(t0)
		if coldRes.err != nil || coldRes.getStatus != http.StatusOK || coldRes.bundleStat != csync.BundleOK {
			t.Fatalf("cold device bundle[%s]: %+v", label, coldRes)
		}

		// Measure device bundle exact component sizes via DefaultCompiler.
		dc := &authority.DefaultCompiler{Rand: f.rnd}
		chainPath, err := st.ChainPath(f.head)
		if err != nil {
			t.Fatal(err)
		}
		devBundleReq := authority.BundleRequest{
			NetworkID:     f.netID,
			Audience:      bundle.Audience{Kind: bundle.AudienceDevice, ID: devs[0].devID},
			Seq:           1,
			NowHLC:        nowHLC.Uint64(),
			NotAfter:      hlc.New(nowMs+int64(authority.DefaultBundleTTL/time.Millisecond), 0).Uint64(),
			Chain:         chainPath,
			ChainHead:     f.head,
			OplogState:    ost,
			CompiledState: cst,
			Secrets:       f.secrets,
		}
		// Warm dc's internal cachedBundleCompiler first.
		if _, err := dc.CompileBundle(ctx, devBundleReq); err != nil {
			t.Fatal(err)
		}
		var devCompileLats, devSignEncLats []time.Duration
		var devBundleRaw []byte
		var devBundleObj *bundle.NetworkBundle
		for i := range 50 {
			devBundleReq.Audience.ID = devs[i].devID
			t0 = time.Now()
			b, err := dc.CompileBundle(ctx, devBundleReq)
			devCompileLats = append(devCompileLats, time.Since(t0))
			if err != nil {
				t.Fatal(err)
			}
			t1 := time.Now()
			if err := b.Sign(f.issuer); err != nil {
				t.Fatal(err)
			}
			raw, err := b.Encode()
			devSignEncLats = append(devSignEncLats, time.Since(t1))
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				devBundleObj = b
				devBundleRaw = raw
			}
		}
		var chainBytes int
		for _, a := range devBundleObj.Chain {
			chainBytes += len(a)
		}

		// Measure Node bundle build time and wire size over loopback mTLS
		// AND directly via DefaultCompiler.
		nodeCert, err := keys.Ed25519LeafCert(f.nodes[0].sign, f.rnd, time.UnixMilli(nowMs))
		if err != nil {
			t.Fatal(err)
		}
		nodeClient := newPinnedClient(ed25519.PublicKey(f.authPub[:]), &nodeCert, 2)
		defer nodeClient.CloseIdleConnections()

		nodeGetReq, err := (&csync.GetBundleRequest{
			Version:   csync.ProtocolVersion,
			NetworkID: f.netID[:],
			Audience:  csync.Audience{Kind: csync.AudienceNode, ID: f.nodes[0].id[:]},
		}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		t0 = time.Now()
		nCode, nBody, _, err := cborPostWithRetry(ctx, nodeClient, authURL+csync.PathGetBundle, nodeGetReq, "", csync.MaxGetBundleResponseBytes)
		nodeColdHTTPDur := time.Since(t0)
		if err != nil || nCode != http.StatusOK {
			t.Fatalf("node cold GetBundle[%s]: code=%d err=%v", label, nCode, err)
		}
		nResp, err := csync.DecodeGetBundleResponse(nBody)
		if err != nil || nResp.Status != csync.BundleOK {
			t.Fatalf("node decode[%s]: stat=%v err=%v", label, nResp, err)
		}
		nodeBundleDec, err := bundle.DecodeBundle(nResp.Bundle)
		if err != nil {
			t.Fatal(err)
		}
		nodeSlotsRaw, err := cbor.Marshal(nodeBundleDec.NodeSlots)
		if err != nil {
			t.Fatal(err)
		}
		var nodeOpsBytes int
		for _, opRaw := range nodeBundleDec.Ops {
			nodeOpsBytes += len(opRaw)
		}

		nodeWarmLats := make([]time.Duration, 10)
		for i := range nodeWarmLats {
			t0 = time.Now()
			code, _, _, err := cborPostWithRetry(ctx, nodeClient, authURL+csync.PathGetBundle, nodeGetReq, "", csync.MaxGetBundleResponseBytes)
			nodeWarmLats[i] = time.Since(t0)
			if err != nil || code != http.StatusOK {
				t.Fatalf("node warm GetBundle[%s][%d]: code=%d err=%v", label, i, code, err)
			}
		}

		// Measure incremental invalidation cost after 1 new op:
		// Replay.Update + refreshOpsCacheLocked + StateDigest + full authoritySnapshot rebuild.
		extraUID := make([]byte, creds.UserIDSize)
		extraUID[0] = 0xEE
		extraOp := f.nextOp(t, oplog.EntityUser, extraUID, oplog.ActionPut, map[uint64]any{
			oplog.UserStatus: uint64(1), oplog.UserCredGen: uint64(0),
		})
		if _, _, err := st.PutOp(extraOp); err != nil {
			t.Fatal(err)
		}
		t0 = time.Now()
		if _, err := st.OplogStateSnapshot(nowHLC); err != nil {
			t.Fatal(err)
		}
		incrReplayDur := time.Since(t0)
		t0 = time.Now()
		if _, err := st.OpsDigest(); err != nil {
			t.Fatal(err)
		}
		incrOpsDigDur := time.Since(t0)
		t0 = time.Now()
		if _, err := st.StateDigest(nowHLC); err != nil {
			t.Fatal(err)
		}
		incrStateDigDur := time.Since(t0)
		t0 = time.Now()
		rebuildRes := fetchBundleDetailed(ctx, devClient, authURL, f.netID, devs[1], 0, nil, nil, nil, nowHLC.Uint64(), false)
		incrHTTPRebuildDur := time.Since(t0)
		if rebuildRes.err != nil || rebuildRes.getStatus != http.StatusOK {
			t.Fatalf("post-write rebuild[%s]: %+v", label, rebuildRes)
		}

		// Measure subscription sizes for singbox, xray, links.
		subSizes := make(map[string]int, 3)
		for _, fm := range []string{"singbox", "xray", "links"} {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, authURL+csync.PathGetSubscription+"/"+devs[0].subToken+"?format="+fm, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := devClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("sub %s: code=%d err=%v", fm, resp.StatusCode, err)
			}
			subSizes[fm] = len(b)
		}

		_ = srv
		t.Logf("[%s] store: ops=%d putAll=%s coldReplay=%s incrReplay=%s opsDigest=%s(incr=%s) stateDigest=%s(incr=%s) fromOplog=%s newBundleCompiler=%s",
			label, st.OpCount(), putDur.Round(time.Millisecond),
			coldReplayDur.Round(time.Microsecond), incrReplayDur.Round(time.Microsecond),
			opsDigestDur.Round(time.Microsecond), incrOpsDigDur.Round(time.Microsecond),
			stateDigestDur.Round(time.Microsecond), incrStateDigDur.Round(time.Microsecond),
			fromOplogDur.Round(time.Microsecond), newBCDur.Round(time.Microsecond))
		t.Logf("[%s] device-bundle: respBytes=%d bundleBytes=%d sealedView=%d sealedCreds=%d chain=%d | coldHTTP=%s postWriteRebuildHTTP=%s",
			label, coldRes.respBytes, len(devBundleRaw), len(devBundleObj.SealedView), len(devBundleObj.DeviceCreds), chainBytes,
			coldHTTPDur.Round(time.Microsecond), incrHTTPRebuildDur.Round(time.Microsecond))
		t.Logf("[%s] device-build: bc.Compile=[%s] uncachedDeviceBundle=[%s] DefaultCompiler.CompileBundle=[%s] sign+encode=[%s]",
			label, computePercentiles(cachedLats), computePercentiles(uncachedLats),
			computePercentiles(devCompileLats), computePercentiles(devSignEncLats))
		t.Logf("[%s] node-bundle: respBytes=%d bundleBytes=%d nodeSlotsBytes=%d(slots=%d,bytesPerSlot=%.1f) nodeOpsBytes=%d(ops=%d) | coldHTTP=%s warmHTTP=[%s]",
			label, len(nBody), len(nResp.Bundle), len(nodeSlotsRaw), len(nodeBundleDec.NodeSlots.Slots),
			float64(len(nodeSlotsRaw))/float64(len(nodeBundleDec.NodeSlots.Slots)),
			nodeOpsBytes, len(nodeBundleDec.Ops),
			nodeColdHTTPDur.Round(time.Microsecond), computePercentiles(nodeWarmLats))
		t.Logf("[%s] sub-sizes: singbox=%d xray=%d links=%d", label, subSizes["singbox"], subSizes["xray"], subSizes["links"])
	}

	measureTopology("1node-noAWG", 1, false)
	measureTopology("4nodes-noAWG", load1kNodeCount, false)
	measureTopology("4nodes-withAWG", load1kNodeCount, true)
}

func testAuthority1kBundleFetchConcurrency(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	f := newLoad1kFixture(t, load1kNodeCount)
	st := csync.NewMemStore()
	f.seedTopology(t, st, false)
	devs := f.makeDevices(t, load1kDevices)
	f.putDevicesIntoStore(t, st, devs, nil)
	_, authURL := f.startAuthority(ctx, t, st, highRateLimits(), "")

	nowHLC := hlc.New(f.clk.Now(), 0).Uint64()

	// Warm snapshot + cachedBundleCompiler + record each device's initial
	// (seq, chainHead, opsDigest, bundleHash) for BundleNotModified polling.
	type knownState struct {
		seq        uint64
		chainHead  []byte
		opsDigest  []byte
		bundleHash []byte
	}
	known := make([]knownState, load1kDevices)

	runFetchSweep := func(mode string, concurrency int, notModified bool) {
		client := newPinnedClient(ed25519.PublicKey(f.authPub[:]), nil, max(concurrency, 8))
		defer client.CloseIdleConnections()

		chalLats := make([]time.Duration, load1kDevices)
		getLats := make([]time.Duration, load1kDevices)
		totLats := make([]time.Duration, load1kDevices)
		var idx atomic.Int64
		var errMu sync.Mutex
		var firstErr error
		var wg sync.WaitGroup

		t0 := time.Now()
		for range concurrency {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					i := int(idx.Add(1) - 1)
					if i >= load1kDevices {
						return
					}
					var kSeq uint64
					var kHead, kOps, kHash []byte
					if notModified {
						kSeq = known[i].seq
						kHead = known[i].chainHead
						kOps = known[i].opsDigest
						kHash = known[i].bundleHash
					}
					res := fetchBundleDetailed(ctx, client, authURL, f.netID, devs[i], kSeq, kHead, kOps, kHash, nowHLC, !notModified)
					chalLats[i] = res.chalLat
					getLats[i] = res.getLat
					totLats[i] = res.chalLat + res.getLat
					wantStat := csync.BundleOK
					if notModified {
						wantStat = csync.BundleNotModified
					}
					if res.err != nil || res.chalStatus != http.StatusOK || res.getStatus != http.StatusOK || res.bundleStat != wantStat {
						errMu.Lock()
						if firstErr == nil {
							firstErr = fmt.Errorf("%s c=%d dev[%d]: chal=%d get=%d stat=%d(want %d) err=%w",
								mode, concurrency, i, res.chalStatus, res.getStatus, res.bundleStat, wantStat, res.err)
						}
						errMu.Unlock()
						return
					}
					if !notModified && known[i].seq == 0 {
						known[i] = knownState{
							seq:        res.seq,
							chainHead:  res.chainHead,
							opsDigest:  res.opsDigest,
							bundleHash: res.bundleHash,
						}
					}
				}
			}()
		}
		wg.Wait()
		wall := time.Since(t0)
		if firstErr != nil {
			t.Fatalf("%v", firstErr)
		}
		t.Logf("concurrency-%s c=%2d: n=%d wall=%s rps=%.1f | chal=[%s] get=[%s] total=[%s]",
			mode, concurrency, load1kDevices, wall.Round(time.Millisecond),
			float64(load1kDevices)/wall.Seconds(),
			computePercentiles(chalLats), computePercentiles(getLats), computePercentiles(totLats))
	}

	// Warm single request before concurrency sweep.
	warmClient := newPinnedClient(ed25519.PublicKey(f.authPub[:]), nil, 4)
	if res := fetchBundleDetailed(ctx, warmClient, authURL, f.netID, devs[0], 0, nil, nil, nil, nowHLC, true); res.err != nil || res.getStatus != http.StatusOK {
		t.Fatalf("warm fetch failed: %+v", res)
	}
	warmClient.CloseIdleConnections()

	for _, c := range []int{1, 4, 16, 64} {
		runFetchSweep("BundleOK", c, false)
	}
	for _, c := range []int{1, 4, 16, 64} {
		runFetchSweep("NotModified", c, true)
	}

	// Thundering herd after 1 state mutation (snapshot + BundleCompiler rebuild).
	adminCert, err := keys.Ed25519LeafCert(f.admin, f.rnd, time.UnixMilli(f.clk.Now()))
	if err != nil {
		t.Fatal(err)
	}
	adminClient := newPinnedClient(ed25519.PublicKey(f.authPub[:]), &adminCert, 2)
	defer adminClient.CloseIdleConnections()

	mutUID := make([]byte, creds.UserIDSize)
	mutUID[0] = 0xFD
	mutOp := f.nextOp(t, oplog.EntityUser, mutUID, oplog.ActionPut, map[uint64]any{
		oplog.UserStatus: uint64(1), oplog.UserCredGen: uint64(0),
	})
	code, subStat, _, mutLat, err := submitOpHTTP(ctx, adminClient, authURL, f.netID, mutOp)
	if err != nil || code != http.StatusOK || subStat != csync.SubmitAccepted {
		t.Fatalf("mutation SubmitOp: code=%d stat=%d err=%v", code, subStat, err)
	}

	const herdSize = 64
	herdClient := newPinnedClient(ed25519.PublicKey(f.authPub[:]), nil, herdSize)
	defer herdClient.CloseIdleConnections()
	herdChal := make([]time.Duration, herdSize)
	herdGet := make([]time.Duration, herdSize)
	herdTot := make([]time.Duration, herdSize)
	var readyWg, startWg, doneWg sync.WaitGroup
	readyWg.Add(herdSize)
	startWg.Add(1)
	doneWg.Add(herdSize)
	var herdErrMu sync.Mutex
	var herdErr error
	for i := range herdSize {
		go func(i int) {
			defer doneWg.Done()
			readyWg.Done()
			startWg.Wait()
			res := fetchBundleDetailed(ctx, herdClient, authURL, f.netID, devs[i], 0, nil, nil, nil, nowHLC, true)
			herdChal[i] = res.chalLat
			herdGet[i] = res.getLat
			herdTot[i] = res.chalLat + res.getLat
			if res.err != nil || res.getStatus != http.StatusOK || res.bundleStat != csync.BundleOK {
				herdErrMu.Lock()
				if herdErr == nil {
					herdErr = fmt.Errorf("herd[%d]: chal=%d get=%d stat=%d err=%w", i, res.chalStatus, res.getStatus, res.bundleStat, res.err)
				}
				herdErrMu.Unlock()
			}
		}(i)
	}
	readyWg.Wait()
	tHerd := time.Now()
	startWg.Done()
	doneWg.Wait()
	herdWall := time.Since(tHerd)
	if herdErr != nil {
		t.Fatalf("herd failed: %v", herdErr)
	}
	t.Logf("thundering-herd-after-write: submitOp=%s herd=%d wall=%s | chal=[%s] get=[%s] total=[%s]",
		mutLat.Round(time.Microsecond), herdSize, herdWall.Round(time.Millisecond),
		computePercentiles(herdChal), computePercentiles(herdGet), computePercentiles(herdTot))

	// Subscription fetch concurrency (singbox format) across 1000 devices.
	for _, c := range []int{1, 4, 16} {
		subClient := newPinnedClient(ed25519.PublicKey(f.authPub[:]), nil, max(c, 8))
		subLats := make([]time.Duration, load1kDevices)
		var idx atomic.Int64
		var errMu sync.Mutex
		var subErr error
		var wg sync.WaitGroup
		t0 := time.Now()
		for range c {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					i := int(idx.Add(1) - 1)
					if i >= load1kDevices {
						return
					}
					req, err := http.NewRequestWithContext(ctx, http.MethodGet, authURL+csync.PathGetSubscription+"/"+devs[i].subToken+"?format=singbox", nil)
					if err != nil {
						errMu.Lock()
						if subErr == nil {
							subErr = err
						}
						errMu.Unlock()
						return
					}
					ts := time.Now()
					resp, err := subClient.Do(req)
					if err == nil {
						_, err = io.Copy(io.Discard, resp.Body)
						_ = resp.Body.Close()
						if err == nil && resp.StatusCode != http.StatusOK {
							err = fmt.Errorf("HTTP %d", resp.StatusCode)
						}
					}
					subLats[i] = time.Since(ts)
					if err != nil {
						errMu.Lock()
						if subErr == nil {
							subErr = fmt.Errorf("sub[%d]: %w", i, err)
						}
						errMu.Unlock()
						return
					}
				}
			}()
		}
		wg.Wait()
		wall := time.Since(t0)
		subClient.CloseIdleConnections()
		if subErr != nil {
			t.Fatalf("sub concurrency c=%d: %v", c, subErr)
		}
		t.Logf("concurrency-SubSingbox c=%2d: n=%d wall=%s rps=%.1f stats=[%s]",
			c, load1kDevices, wall.Round(time.Millisecond), float64(load1kDevices)/wall.Seconds(),
			computePercentiles(subLats))
	}

	// BundleOK concurrency with AWG enabled (4 nodes with AWG endpoints,
	// 1000 leases on node 0) to observe cachedBundleCompiler.mu serialization
	// when AWGKeyPair X25519 runs inside the mutex.
	fAWG := newLoad1kFixture(t, load1kNodeCount)
	stAWG := csync.NewMemStore()
	n0Hash := fAWG.seedTopology(t, stAWG, true)
	devsAWG := fAWG.makeDevices(t, load1kDevices)
	fAWG.putDevicesIntoStore(t, stAWG, devsAWG, n0Hash)
	_, awgURL := fAWG.startAuthority(ctx, t, stAWG, highRateLimits(), "")
	awgNowHLC := hlc.New(fAWG.clk.Now(), 0).Uint64()
	warmAWG := newPinnedClient(ed25519.PublicKey(fAWG.authPub[:]), nil, 4)
	if res := fetchBundleDetailed(ctx, warmAWG, awgURL, fAWG.netID, devsAWG[0], 0, nil, nil, nil, awgNowHLC, true); res.err != nil || res.getStatus != http.StatusOK {
		t.Fatalf("warm AWG fetch failed: %+v", res)
	}
	warmAWG.CloseIdleConnections()

	for _, c := range []int{1, 4, 16} {
		awgClient := newPinnedClient(ed25519.PublicKey(fAWG.authPub[:]), nil, max(c, 8))
		chalLats := make([]time.Duration, load1kDevices)
		getLats := make([]time.Duration, load1kDevices)
		totLats := make([]time.Duration, load1kDevices)
		var idx atomic.Int64
		var errMu sync.Mutex
		var awgErr error
		var wg sync.WaitGroup
		t0 := time.Now()
		for range c {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					i := int(idx.Add(1) - 1)
					if i >= load1kDevices {
						return
					}
					res := fetchBundleDetailed(ctx, awgClient, awgURL, fAWG.netID, devsAWG[i], 0, nil, nil, nil, awgNowHLC, true)
					chalLats[i] = res.chalLat
					getLats[i] = res.getLat
					totLats[i] = res.chalLat + res.getLat
					if res.err != nil || res.getStatus != http.StatusOK || res.bundleStat != csync.BundleOK {
						errMu.Lock()
						if awgErr == nil {
							awgErr = fmt.Errorf("awg c=%d dev[%d]: chal=%d get=%d stat=%d err=%w", c, i, res.chalStatus, res.getStatus, res.bundleStat, res.err)
						}
						errMu.Unlock()
						return
					}
				}
			}()
		}
		wg.Wait()
		wall := time.Since(t0)
		awgClient.CloseIdleConnections()
		if awgErr != nil {
			t.Fatalf("%v", awgErr)
		}
		t.Logf("concurrency-BundleOK-withAWG c=%2d: n=%d wall=%s rps=%.1f | chal=[%s] get=[%s] total=[%s]",
			c, load1kDevices, wall.Round(time.Millisecond), float64(load1kDevices)/wall.Seconds(),
			computePercentiles(chalLats), computePercentiles(getLats), computePercentiles(totLats))
	}
}

func testAuthority1kMemory(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	snapMem := func(label string, runGC bool) (memSnapshot, uint64) {
		if runGC {
			runtime.GC()
			runtime.GC()
		}
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		const mib = 1024 * 1024
		s := memSnapshot{
			allocMB:      float64(ms.HeapAlloc) / mib,
			heapInuseMB:  float64(ms.HeapInuse) / mib,
			totalAllocMB: float64(ms.TotalAlloc) / mib,
			sysMB:        float64(ms.Sys) / mib,
			numGC:        ms.NumGC,
			goroutines:   runtime.NumGoroutine(),
		}
		t.Logf("mem[%s]: %s heapObjs=%d", label, s, ms.HeapObjects)
		return s, ms.TotalAlloc
	}

	snapMem("0-baseline", true)

	f := newLoad1kFixture(t, load1kNodeCount)
	st := csync.NewMemStore()
	node0Hash := f.seedTopology(t, st, true)
	devs := f.makeDevices(t, load1kDevices)
	snapMem("1-after-device-structs", true)

	f.putDevicesIntoStore(t, st, devs, node0Hash)
	snapMem("2-after-MemStore-1k-users-devs-leases", true)

	nowHLC := hlc.New(f.clk.Now(), 0)
	if _, err := st.OplogStateSnapshot(nowHLC); err != nil {
		t.Fatal(err)
	}
	if _, err := st.StateDigest(nowHLC); err != nil {
		t.Fatal(err)
	}
	if _, err := st.OpsDigest(); err != nil {
		t.Fatal(err)
	}
	snapMem("3-after-OplogStateSnapshot+Digests", true)

	srv, authURL := f.startAuthority(ctx, t, st, highRateLimits(), "")
	devClient := newPinnedClient(ed25519.PublicKey(f.authPub[:]), nil, 16)

	// Trigger authoritySnapshot (compile.State + 3000 token entries) and
	// cachedBundleCompiler via 1 device bundle fetch.
	if res := fetchBundleDetailed(ctx, devClient, authURL, f.netID, devs[0], 0, nil, nil, nil, nowHLC.Uint64(), true); res.err != nil || res.getStatus != http.StatusOK {
		t.Fatalf("first device bundle failed: %+v", res)
	}
	snapMem("4-after-authoritySnapshot+BundleCompiler", true)

	// Trigger nodeOpCache via 1 node bundle fetch.
	nodeCert, err := keys.Ed25519LeafCert(f.nodes[0].sign, f.rnd, time.UnixMilli(f.clk.Now()))
	if err != nil {
		t.Fatal(err)
	}
	nodeClient := newPinnedClient(ed25519.PublicKey(f.authPub[:]), &nodeCert, 2)
	nodeReq, err := (&csync.GetBundleRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: f.netID[:],
		Audience:  csync.Audience{Kind: csync.AudienceNode, ID: f.nodes[0].id[:]},
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if code, _, _, err := cborPostWithRetry(ctx, nodeClient, authURL+csync.PathGetBundle, nodeReq, "", csync.MaxGetBundleResponseBytes); err != nil || code != http.StatusOK {
		t.Fatalf("node bundle failed: code=%d err=%v", code, err)
	}
	nodeClient.CloseIdleConnections()
	snapMem("5-after-nodeBundle+nodeOpCache", true)

	// Measure allocation churn during 1000 concurrent PoP bundle fetches.
	_, totalBefore := snapMem("6-before-1k-fetches", true)
	var idx atomic.Int64
	var wg sync.WaitGroup
	var errMu sync.Mutex
	var fetchErr error
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(idx.Add(1) - 1)
				if i >= load1kDevices {
					return
				}
				res := fetchBundleDetailed(ctx, devClient, authURL, f.netID, devs[i], 0, nil, nil, nil, nowHLC.Uint64(), true)
				if res.err != nil || res.getStatus != http.StatusOK {
					errMu.Lock()
					if fetchErr == nil {
						fetchErr = fmt.Errorf("dev[%d]: status=%d err=%w", i, res.getStatus, res.err)
					}
					errMu.Unlock()
					return
				}
			}
		}()
	}
	wg.Wait()
	if fetchErr != nil {
		t.Fatalf("1k fetches failed: %v", fetchErr)
	}
	_, totalAfterNoGC := snapMem("7-after-1k-fetches-preGC", false)
	snapMem("8-after-1k-fetches-postGC", true)
	t.Logf("mem-churn-1k-PoP-fetches: totalAllocDelta=%.1fMiB perFetch=%.1fKiB popPending=%d",
		float64(totalAfterNoGC-totalBefore)/(1024*1024),
		float64(totalAfterNoGC-totalBefore)/float64(load1kDevices)/1024,
		srv.PopStore().Len())

	// Hold 1000 pending challenges simultaneously (all devices fetched
	// challenge, none redeemed yet) to measure pop.Store footprint.
	for i := range load1kDevices {
		chalReq, err := (&csync.GetBundleChallengeRequest{
			Version:   csync.ProtocolVersion,
			NetworkID: f.netID[:],
			DeviceID:  devs[i].devID,
		}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		code, _, _, err := cborPostWithRetry(ctx, devClient, authURL+csync.PathGetBundleChallenge, chalReq, devs[i].bundleToken, csync.MaxGetBundleChallengeResponseBytes)
		if err != nil || code != http.StatusOK {
			t.Fatalf("pending challenge[%d]: code=%d err=%v", i, code, err)
		}
	}
	snapMem("9-with-1k-pending-PoP-challenges", true)
	t.Logf("pop-store-pending=%d", srv.PopStore().Len())

	// Expire and purge pending challenges, close clients & server, check goroutines.
	f.clk.ms.Add(120_000)
	purged := srv.PopStore().PurgeExpired()
	devClient.CloseIdleConnections()
	_ = srv.Close()
	time.Sleep(50 * time.Millisecond)
	snapMem("10-after-purge-and-close", true)
	t.Logf("pop-store-purged=%d remaining=%d", purged, srv.PopStore().Len())

	// Keep references alive until final snapshot measurements complete.
	runtime.KeepAlive(st)
	runtime.KeepAlive(devs)
}

func testAuthority1kRateLimiterNAT(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	// Helper builds a fresh authority with UNMODIFIED csync.DefaultRateLimits().
	newDefaultAuth := func() (*load1kFixture, *csync.MemStore, []loadDevice, string) {
		f := newLoad1kFixture(t, 1)
		st := csync.NewMemStore()
		f.seedTopology(t, st, false)
		devs := f.makeDevices(t, load1kDevices)
		f.putDevicesIntoStore(t, st, devs, nil)
		_, authURL := f.startAuthority(ctx, t, st, csync.DefaultRateLimits(), "")
		return f, st, devs, authURL
	}

	// 5A: Simultaneous burst of 1000 distinct authenticated devices behind ONE
	// source IP (127.0.0.1) hitting POST /v1/bundle/challenge -> POST /v1/bundle.
	{
		f, _, devs, authURL := newDefaultAuth()
		client := newPinnedClient(ed25519.PublicKey(f.authPub[:]), nil, 32)
		defer client.CloseIdleConnections()
		nowHLC := hlc.New(f.clk.Now(), 0).Uint64()

		var chalOK, chal429, getOK, get429, otherErr atomic.Int64
		var maxRetry atomic.Int64
		var idx atomic.Int64
		var wg sync.WaitGroup
		for range 32 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					i := int(idx.Add(1) - 1)
					if i >= load1kDevices {
						return
					}
					res := fetchBundleDetailed(ctx, client, authURL, f.netID, devs[i], 0, nil, nil, nil, nowHLC, false)
					if res.err != nil {
						otherErr.Add(1)
						continue
					}
					if res.retryAfter > int(maxRetry.Load()) {
						maxRetry.Store(int64(res.retryAfter))
					}
					switch res.chalStatus {
					case http.StatusOK:
						chalOK.Add(1)
						switch res.getStatus {
						case http.StatusOK:
							getOK.Add(1)
						case http.StatusTooManyRequests:
							get429.Add(1)
						default:
							otherErr.Add(1)
						}
					case http.StatusTooManyRequests:
						chal429.Add(1)
					default:
						otherErr.Add(1)
					}
				}
			}()
		}
		wg.Wait()
		t.Logf("nat-5A-burst-1000-devices-default-limits: chal200=%d chal429=%d get200=%d get429=%d otherErr=%d maxRetryAfter=%ds",
			chalOK.Load(), chal429.Load(), getOK.Load(), get429.Load(), otherErr.Load(), maxRetry.Load())
		if otherErr.Load() != 0 {
			t.Fatalf("unexpected non-429 errors: %d", otherErr.Load())
		}
		if chalOK.Load() != 30 || chal429.Load() != 970 || getOK.Load() != 30 {
			t.Fatalf("expected exactly 30 burst passes and 970 429s under DefaultRateLimits (Burst=30), got chal200=%d chal429=%d get200=%d",
				chalOK.Load(), chal429.Load(), getOK.Load())
		}
	}

	// 5B: Simulated-clock drain of 1000 devices behind ONE NAT IP under
	// DefaultRateLimits (GetBundleChallengePreAuth: 120/min = 2/s, Burst=30).
	// Case (i): Polite queue (no wasted retries).
	{
		f, _, devs, authURL := newDefaultAuth()
		client := newPinnedClient(ed25519.PublicKey(f.authPub[:]), nil, 4)
		defer client.CloseIdleConnections()

		completed := 0
		total429 := 0
		simSec := 0
		for completed < load1kDevices {
			nowHLC := hlc.New(f.clk.Now(), 0).Uint64()
			res := fetchBundleDetailed(ctx, client, authURL, f.netID, devs[completed], 0, nil, nil, nil, nowHLC, false)
			if res.err != nil {
				t.Fatalf("polite drain dev[%d]: %v", completed, res.err)
			}
			if res.chalStatus == http.StatusOK && res.getStatus == http.StatusOK {
				completed++
				continue
			}
			if res.chalStatus == http.StatusTooManyRequests || res.getStatus == http.StatusTooManyRequests {
				total429++
				f.clk.ms.Add(1000)
				simSec++
				continue
			}
			t.Fatalf("polite drain unexpected status chal=%d get=%d", res.chalStatus, res.getStatus)
		}
		t.Logf("nat-5B-i-polite-drain-1000-devices: completed=%d simSeconds=%d (%.2fmin) retries429=%d effectiveRate=%.2f/s",
			completed, simSec, float64(simSec)/60.0, total429, float64(completed)/float64(simSec))
	}

	// Case (ii): 100 devices retrying concurrently every 1 simulated second
	// (respecting Retry-After: 1s) to observe 429 amplification and per-device
	// completion tail under contention behind NAT.
	{
		f, _, devs, authURL := newDefaultAuth()
		client := newPinnedClient(ed25519.PublicKey(f.authPub[:]), nil, 32)
		defer client.CloseIdleConnections()

		const waveSize = 100
		done := make([]bool, waveSize)
		doneAtSec := make([]int, waveSize)
		doneCount := 0
		var chal429, get429, attempts int
		simSec := 0
		for doneCount < waveSize && simSec < 600 {
			nowHLC := hlc.New(f.clk.Now(), 0).Uint64()
			var waveMu sync.Mutex
			var wg sync.WaitGroup
			// Launch all remaining unfinished devices concurrently at this tick.
			for i := range waveSize {
				if done[i] {
					continue
				}
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					res := fetchBundleDetailed(ctx, client, authURL, f.netID, devs[i], 0, nil, nil, nil, nowHLC, false)
					waveMu.Lock()
					defer waveMu.Unlock()
					attempts++
					if res.chalStatus == http.StatusOK && res.getStatus == http.StatusOK {
						done[i] = true
						doneAtSec[i] = simSec
						doneCount++
					} else if res.chalStatus == http.StatusTooManyRequests {
						chal429++
					} else if res.getStatus == http.StatusTooManyRequests {
						get429++
					}
				}(i)
			}
			wg.Wait()
			if doneCount < waveSize {
				f.clk.ms.Add(1000)
				simSec++
			}
		}
		durs := make([]time.Duration, waveSize)
		for i, s := range doneAtSec {
			durs[i] = time.Duration(s) * time.Second
		}
		t.Logf("nat-5B-ii-retry-storm-100-devices: completed=%d/%d simSeconds=%d attempts=%d chal429=%d get429=%d amplification=%.1fx completionSimTime=[%s]",
			doneCount, waveSize, simSec, attempts, chal429, get429,
			float64(attempts)/float64(max(doneCount, 1)), computePercentiles(durs))
	}

	// 5C: Single noisy/unauthenticated client behind the same NAT IP sending
	// 3 bad requests/sec (180/min > 120/min) while honest devices try to fetch
	// bundles over 30 simulated seconds.
	{
		f, _, devs, authURL := newDefaultAuth()
		client := newPinnedClient(ed25519.PublicKey(f.authPub[:]), nil, 8)
		defer client.CloseIdleConnections()

		// Exhaust initial 30-token burst with bad tokens from noisy neighbor.
		badBody, _ := (&csync.GetBundleChallengeRequest{
			Version:   csync.ProtocolVersion,
			NetworkID: f.netID[:],
			DeviceID:  []byte("bogus-device"),
		}).Encode()
		for range 30 {
			_, _, _, _ = cborPostWithRetry(ctx, client, authURL+csync.PathGetBundleChallenge, badBody, "invalid-token-000000000000000000", csync.MaxGetBundleChallengeResponseBytes)
		}

		honestOK, honest429 := 0, 0
		for sec := range 30 {
			f.clk.ms.Add(1000)
			// Noisy neighbor sends 3 unauth requests at start of each second.
			for range 3 {
				_, _, _, _ = cborPostWithRetry(ctx, client, authURL+csync.PathGetBundleChallenge, badBody, "invalid-token-000000000000000000", csync.MaxGetBundleChallengeResponseBytes)
			}
			// Honest authenticated device tries to fetch its bundle.
			nowHLC := hlc.New(f.clk.Now(), 0).Uint64()
			res := fetchBundleDetailed(ctx, client, authURL, f.netID, devs[sec], 0, nil, nil, nil, nowHLC, false)
			if res.chalStatus == http.StatusOK && res.getStatus == http.StatusOK {
				honestOK++
			} else if res.chalStatus == http.StatusTooManyRequests || res.getStatus == http.StatusTooManyRequests {
				honest429++
			}
		}
		t.Logf("nat-5C-noisy-neighbor-bundle: honest200=%d honest429=%d (over 30 sim seconds with 1 noisy neighbor at 3 req/s)",
			honestOK, honest429)
		if honestOK != 0 || honest429 != 30 {
			t.Fatalf("expected 100%% honest starvation under noisy neighbor, got ok=%d 429=%d", honestOK, honest429)
		}
	}

	// 5D: Contrast with GET /v1/sub/{token} under identical 1000-device NAT
	// burst + noisy neighbor with UNMODIFIED DefaultRateLimits().
	{
		f, _, devs, authURL := newDefaultAuth()
		client := newPinnedClient(ed25519.PublicKey(f.authPub[:]), nil, 32)
		defer client.CloseIdleConnections()

		// First flood invalid sub tokens to completely exhaust ip: bucket on /v1/sub.
		badSub429 := 0
		for range 20 {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, authURL+csync.PathGetSubscription+"/invalidtoken00000000000000000000", nil)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusTooManyRequests {
				badSub429++
			}
		}

		// Now fire all 1000 distinct authenticated devices simultaneously from
		// the exact same NAT IP (127.0.0.1).
		var sub200, sub429, subOther atomic.Int64
		var idx atomic.Int64
		var wg sync.WaitGroup
		for range 32 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					i := int(idx.Add(1) - 1)
					if i >= load1kDevices {
						return
					}
					req, _ := http.NewRequestWithContext(ctx, http.MethodGet, authURL+csync.PathGetSubscription+"/"+devs[i].subToken+"?format=links", nil)
					resp, err := client.Do(req)
					if err != nil {
						subOther.Add(1)
						continue
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					switch resp.StatusCode {
					case http.StatusOK:
						sub200.Add(1)
					case http.StatusTooManyRequests:
						sub429.Add(1)
					default:
						subOther.Add(1)
					}
				}
			}()
		}
		wg.Wait()
		t.Logf("nat-5D-contrast-subscription-1000-devices: badFlood429=%d/20 honestSub200=%d honestSub429=%d other=%d",
			badSub429, sub200.Load(), sub429.Load(), subOther.Load())
		if sub200.Load() != load1kDevices || sub429.Load() != 0 {
			t.Fatalf("expected 1000/1000 honest subscriptions even after IP flood, got 200=%d 429=%d", sub200.Load(), sub429.Load())
		}
	}

	// 5E: Node mTLS GetBundle behind the same NAT IP gets blocked by pre-auth
	// "bundle-ip:" check before mTLS cert authentication runs.
	{
		f, _, devs, authURL := newDefaultAuth()
		devClient := newPinnedClient(ed25519.PublicKey(f.authPub[:]), nil, 8)
		defer devClient.CloseIdleConnections()
		nodeCert, err := keys.Ed25519LeafCert(f.nodes[0].sign, f.rnd, time.UnixMilli(f.clk.Now()))
		if err != nil {
			t.Fatal(err)
		}
		nodeClient := newPinnedClient(ed25519.PublicKey(f.authPub[:]), &nodeCert, 2)
		defer nodeClient.CloseIdleConnections()

		// 30 devices fetch bundles, exhausting "bundle-ip:127.0.0.1" (Burst=30).
		nowHLC := hlc.New(f.clk.Now(), 0).Uint64()
		for i := range 30 {
			res := fetchBundleDetailed(ctx, devClient, authURL, f.netID, devs[i], 0, nil, nil, nil, nowHLC, false)
			if res.getStatus != http.StatusOK {
				t.Fatalf("setup dev[%d] failed: get=%d", i, res.getStatus)
			}
		}

		// Now authenticated mTLS node tries to sync its bundle from same IP.
		nodeReq, _ := (&csync.GetBundleRequest{
			Version:   csync.ProtocolVersion,
			NetworkID: f.netID[:],
			Audience:  csync.Audience{Kind: csync.AudienceNode, ID: f.nodes[0].id[:]},
		}).Encode()
		nCode, _, nRetry, err := cborPostWithRetry(ctx, nodeClient, authURL+csync.PathGetBundle, nodeReq, "", csync.MaxGetBundleResponseBytes)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("nat-5E-node-mtls-same-IP-after-30-devices: nodeGetBundleHTTP=%d retryAfter=%ds", nCode, nRetry)
		if nCode != http.StatusTooManyRequests {
			t.Fatalf("expected node mTLS GetBundle to hit 429 on shared IP, got %d", nCode)
		}
	}

	// 5F: Admin SubmitOp bulk enrollment under DefaultRateLimits (60/min, Burst=20).
	{
		f, _, _, authURL := newDefaultAuth()
		adminCert, err := keys.Ed25519LeafCert(f.admin, f.rnd, time.UnixMilli(f.clk.Now()))
		if err != nil {
			t.Fatal(err)
		}
		adminClient := newPinnedClient(ed25519.PublicKey(f.authPub[:]), &adminCert, 2)
		defer adminClient.CloseIdleConnections()

		okCnt, rlCnt := 0, 0
		for i := range 50 {
			uid := make([]byte, creds.UserIDSize)
			uid[0] = 0xCC
			binary.BigEndian.PutUint64(uid[8:], uint64(i+1)) //nolint:gosec // i >= 0
			opRaw := f.nextOp(t, oplog.EntityUser, uid, oplog.ActionPut, map[uint64]any{
				oplog.UserStatus: uint64(1), oplog.UserCredGen: uint64(0),
			})
			code, _, _, _, err := submitOpHTTP(ctx, adminClient, authURL, f.netID, opRaw)
			if err != nil {
				t.Fatal(err)
			}
			switch code {
			case http.StatusOK:
				okCnt++
			case http.StatusTooManyRequests:
				rlCnt++
			default:
				t.Fatalf("unexpected admin SubmitOp HTTP %d", code)
			}
		}
		t.Logf("nat-5F-admin-submitop-default-limits: first50Ops ok=%d rateLimited429=%d (2000 ops = ~33min at 60/min)",
			okCnt, rlCnt)
		if okCnt != 20 || rlCnt != 30 {
			t.Fatalf("expected 20 ok + 30 429 for SubmitOpAdmin Burst=20, got ok=%d 429=%d", okCnt, rlCnt)
		}
	}
}
