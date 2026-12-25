//go:build loadtest

package load_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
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
	envLoadUsers    = "MESHVPN_LOAD_USERS"
	load1kUsers     = 1000
	load1kDevices   = 1000
	load1kNodeCount = 4
)

func load1kCounts(t *testing.T) (users, devices int) {
	t.Helper()
	devices = envInt(t, envLoadDevices, load1kDevices, 1, 50_000)
	usersDef := load1kUsers
	if os.Getenv(envLoadDevices) != "" && os.Getenv(envLoadUsers) == "" {
		usersDef = devices
	}
	users = envInt(t, envLoadUsers, usersDef, 1, 50_000)
	return users, devices
}

func newPinnedClientFromIP(serverSignPub ed25519.PublicKey, clientCert *tls.Certificate, localIP string, maxConns int) *http.Client {
	if localIP == "" {
		return newPinnedClient(serverSignPub, clientCert, maxConns)
	}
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
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		LocalAddr: &net.TCPAddr{IP: net.ParseIP(localIP)},
	}
	return &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:     tlsCfg,
			DialContext:         dialer.DialContext,
			MaxIdleConns:        maxConns,
			MaxIdleConnsPerHost: maxConns,
			MaxConnsPerHost:     maxConns,
		},
	}
}

func gcCPUTime() time.Duration {
	s := []metrics.Sample{{Name: "/cpu/classes/gc/total:cpu-seconds"}}
	metrics.Read(s)
	if s[0].Value.Kind() == metrics.KindFloat64 {
		return time.Duration(s[0].Value.Float64() * float64(time.Second))
	}
	return 0
}

func bogusValidLenToken(salt, seq uint64) string {
	var raw [24]byte
	binary.BigEndian.PutUint64(raw[0:8], 0xdeadbeefcafebabe)
	binary.BigEndian.PutUint64(raw[8:16], salt)
	binary.BigEndian.PutUint64(raw[16:24], seq)
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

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

type load1kDevice struct {
	loadDevice
	slot uint64
}

func (f *load1kFixture) makeUsersAndDevices(t *testing.T, userCount, devCount int) ([][]byte, []load1kDevice) {
	t.Helper()
	users := make([][]byte, userCount)
	for u := range userCount {
		userID := make([]byte, creds.UserIDSize)
		binary.BigEndian.PutUint64(userID[8:], uint64(u+1)) //nolint:gosec // u >= 0
		users[u] = userID
	}
	devs := make([]load1kDevice, devCount)
	for i := range devCount {
		userID := users[i%userCount]
		slot := uint64(i / userCount) //nolint:gosec // i >= 0, userCount > 0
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
		devs[i] = load1kDevice{
			loadDevice: loadDevice{
				userID:      userID,
				devID:       devID,
				boxSK:       boxSK,
				boxPK:       boxPK,
				bundleToken: bTok,
				subToken:    sTok,
				userKey:     corenode.FormatUserKey(u16, slot),
			},
			slot: slot,
		}
	}
	return users, devs
}

func (f *load1kFixture) putDevicesIntoStore(t *testing.T, st csync.Store, users [][]byte, devs []load1kDevice, awgNode0OpHash []byte) {
	t.Helper()
	for u, userID := range users {
		uRaw := f.nextOp(t, oplog.EntityUser, userID, oplog.ActionPut, map[uint64]any{
			oplog.UserStatus:  uint64(1),
			oplog.UserCredGen: uint64(0),
		})
		if _, _, err := st.PutOp(uRaw); err != nil {
			t.Fatalf("PutOp user[%d]: %v", u, err)
		}
	}
	for i, d := range devs {
		dRaw := f.nextOp(t, oplog.EntityDevice, d.devID, oplog.ActionPut, map[uint64]any{
			oplog.DeviceUser:    d.userID,
			oplog.DeviceBoxKey:  d.boxPK[:],
			oplog.DeviceKind:    uint64(1),
			oplog.DeviceSlot:    d.slot,
			oplog.DeviceSlotGen: uint64(0),
		})
		if _, _, err := st.PutOp(dRaw); err != nil {
			t.Fatalf("PutOp device[%d]: %v", i, err)
		}
		if len(awgNode0OpHash) == crypto.HashSize {
			if i+2 >= 65535 {
				t.Fatalf("device count %d exceeds /16 AWG lease pool", len(devs))
			}
			uid, err := creds.UID(f.secrets.PseudoSecret[:], f.nodes[0].id[:], d.userID)
			if err != nil {
				t.Fatal(err)
			}
			leaseID := oplog.AwgLeaseID(f.nodes[0].id[:], uid, d.slot, 0)
			host := uint16(i + 2) //nolint:gosec // bounded above by < 65535
			lRaw, _ := f.nextOpWithDeps(t, oplog.EntityAwgLease, leaseID[:], oplog.ActionPut, map[uint64]any{
				oplog.AwgLeaseNode:    f.nodes[0].id[:],
				oplog.AwgLeaseUID:     uid,
				oplog.AwgLeaseSlot:    d.slot,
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
	dev load1kDevice,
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
// authority serving configurable user and device counts (default 1000 users /
// 1000 devices via MESHVPN_LOAD_USERS / MESHVPN_LOAD_DEVICES) across
// enrollment, bundle size and build time, bundle fetch concurrency, memory,
// NAT and non-NAT rate limiting, and an invalid-token flood.
func TestAuthority1kLoad(t *testing.T) {
	users, devices := load1kCounts(t)
	t.Logf("load-config: users=%d devices=%d (env %s=%q %s=%q)",
		users, devices, envLoadUsers, os.Getenv(envLoadUsers), envLoadDevices, os.Getenv(envLoadDevices))
	t.Run("Enrollment", testAuthority1kEnrollment)
	t.Run("BundleSizeAndBuildTime", testAuthority1kBundleSizeAndBuildTime)
	t.Run("BundleFetchConcurrency", testAuthority1kBundleFetchConcurrency)
	t.Run("Memory", testAuthority1kMemory)
	t.Run("RateLimiterNAT", testAuthority1kRateLimiterNAT)
	t.Run("RateLimiterNonNAT", testAuthority1kRateLimiterNonNAT)
	t.Run("InvalidTokenFlood", testAuthority1kInvalidTokenFlood)
}

func testAuthority1kEnrollment(t *testing.T) {
	userCount, devCount := load1kCounts(t)
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	// 1A. Admin provisioning: submit userCount users + devCount devices ops
	// over loopback mTLS POST /v1/ops against MemStore.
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

	users, devs := f.makeUsersAndDevices(t, userCount, devCount)
	allOps := make([][]byte, 0, userCount+devCount)
	for _, userID := range users {
		allOps = append(allOps, f.nextOp(t, oplog.EntityUser, userID, oplog.ActionPut, map[uint64]any{
			oplog.UserStatus:  uint64(1),
			oplog.UserCredGen: uint64(0),
		}))
	}
	for _, d := range devs {
		allOps = append(allOps, f.nextOp(t, oplog.EntityDevice, d.devID, oplog.ActionPut, map[uint64]any{
			oplog.DeviceUser:    d.userID,
			oplog.DeviceBoxKey:  d.boxPK[:],
			oplog.DeviceKind:    uint64(1),
			oplog.DeviceSlot:    d.slot,
			oplog.DeviceSlotGen: uint64(0),
		}))
	}

	opLats := make([]time.Duration, 0, len(allOps))
	tProv := time.Now()
	for _, rawOp := range allOps {
		code, subStat, _, lat, err := submitOpHTTP(ctx, adminClient, authURL, f.netID, rawOp)
		if err != nil || code != http.StatusOK || subStat != csync.SubmitAccepted {
			t.Fatalf("submit op[%d]: code=%d subStat=%d err=%v", len(opLats), code, subStat, err)
		}
		opLats = append(opLats, lat)
	}
	provWall := time.Since(tProv)
	edge := min(200, len(opLats))
	t.Logf("enroll-1A-submitop-memstore: users=%d devices=%d ops=%d wall=%s rps=%.1f all=[%s] first%d=[%s] last%d=[%s]",
		userCount, devCount, len(opLats), provWall.Round(time.Millisecond), float64(len(opLats))/provWall.Seconds(),
		computePercentiles(opLats), edge, computePercentiles(opLats[:edge]), edge, computePercentiles(opLats[len(opLats)-edge:]))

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
	_, sqlDevs := fSQL.makeUsersAndDevices(t, sqlDevices, sqlDevices)
	sqlLats := make([]time.Duration, 0, 2*sqlDevices)
	tSQL := time.Now()
	for i, d := range sqlDevs {
		uRaw := fSQL.nextOp(t, oplog.EntityUser, d.userID, oplog.ActionPut, map[uint64]any{
			oplog.UserStatus: uint64(1), oplog.UserCredGen: uint64(0),
		})
		dRaw := fSQL.nextOp(t, oplog.EntityDevice, d.devID, oplog.ActionPut, map[uint64]any{
			oplog.DeviceUser: d.userID, oplog.DeviceBoxKey: d.boxPK[:],
			oplog.DeviceKind: uint64(1), oplog.DeviceSlot: d.slot, oplog.DeviceSlotGen: uint64(0),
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

	// 1B-i: Client-side enrollment of all devCount devices via real
	// client/enroll.AuthorityClient.GetBundleWithPoP (fresh TLS 1.3 handshake
	// per device) + bundle.Verify, with authority DataDir="" (in-memory).
	authPeer := enroll.Authority{
		URL:    authURL,
		PinKey: hex.EncodeToString(f.authPub[:]),
	}
	const enrollWorkers = 16
	enrollClient := enroll.NewAuthorityClient()
	enrollLats := make([]time.Duration, devCount)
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
				if i >= devCount {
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
	t.Logf("enroll-1B-freshTLS-noDataDir: users=%d devices=%d workers=%d wall=%s rps=%.1f stats=[%s]",
		userCount, devCount, enrollWorkers, enrollMemWall.Round(time.Millisecond),
		float64(devCount)/enrollMemWall.Seconds(), computePercentiles(enrollLats))

	// 1B-ii: Production DataDir != "" (triggers persistFirstSeq atomic
	// group-committed write on every new device's first bundle). Enroll all
	// devCount devices concurrently and compare early vs late.
	dataDir := t.TempDir()
	_, ddAuthURL := f.startAuthority(ctx, t, st, highRateLimits(), dataDir)
	ddClient := newPinnedClient(ed25519.PublicKey(f.authPub[:]), nil, enrollWorkers)
	defer ddClient.CloseIdleConnections()

	ddLats := make([]time.Duration, devCount)
	idx.Store(0)
	firstErr = nil
	tDD := time.Now()
	for range enrollWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(idx.Add(1) - 1)
				if i >= devCount {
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
	ddEdge := min(100, devCount)
	t.Logf("enroll-1B-withDataDir-persistFirstSeq: users=%d devices=%d workers=%d wall=%s rps=%.1f firstSeqBytes=%d all=[%s] first%d=[%s] last%d=[%s]",
		userCount, devCount, enrollWorkers, ddWall.Round(time.Millisecond),
		float64(devCount)/ddWall.Seconds(), firstSeqSize,
		computePercentiles(ddLats), ddEdge, computePercentiles(ddLats[:ddEdge]), ddEdge, computePercentiles(ddLats[devCount-ddEdge:]))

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
	userCount, devCount := load1kCounts(t)
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	measureTopology := func(label string, nodeCount int, withAWG bool) {
		f := newLoad1kFixture(t, nodeCount)
		st := csync.NewMemStore()
		node0Hash := f.seedTopology(t, st, withAWG)
		users, devs := f.makeUsersAndDevices(t, userCount, devCount)
		var awgHash []byte
		if withAWG {
			awgHash = node0Hash
		}
		tPut := time.Now()
		f.putDevicesIntoStore(t, st, users, devs, awgHash)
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

		// Measure up to 100 warm cached BundleCompiler.Compile vs up to 20
		// uncached compile.DeviceBundle calls.
		cachedSamples := min(100, devCount)
		cachedLats := make([]time.Duration, cachedSamples)
		for i := range cachedSamples {
			t0 = time.Now()
			if _, _, err := bc.Compile(devs[i].devID); err != nil {
				t.Fatal(err)
			}
			cachedLats[i] = time.Since(t0)
		}
		uncachedSamples := min(20, devCount)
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
		for i := range min(50, devCount) {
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
		rebuildRes := fetchBundleDetailed(ctx, devClient, authURL, f.netID, devs[min(1, devCount-1)], 0, nil, nil, nil, nowHLC.Uint64(), false)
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
		t.Logf("[%s] store: users=%d devices=%d ops=%d putAll=%s coldReplay=%s incrReplay=%s opsDigest=%s(incr=%s) stateDigest=%s(incr=%s) fromOplog=%s newBundleCompiler=%s",
			label, userCount, devCount, st.OpCount(), putDur.Round(time.Millisecond),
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
	userCount, devCount := load1kCounts(t)
	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()

	f := newLoad1kFixture(t, load1kNodeCount)
	st := csync.NewMemStore()
	f.seedTopology(t, st, false)
	users, devs := f.makeUsersAndDevices(t, userCount, devCount)
	f.putDevicesIntoStore(t, st, users, devs, nil)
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
	known := make([]knownState, devCount)

	runFetchSweep := func(mode string, concurrency int, notModified bool) {
		client := newPinnedClient(ed25519.PublicKey(f.authPub[:]), nil, max(concurrency, 8))
		defer client.CloseIdleConnections()

		chalLats := make([]time.Duration, devCount)
		getLats := make([]time.Duration, devCount)
		totLats := make([]time.Duration, devCount)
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
					if i >= devCount {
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
		t.Logf("concurrency-%s c=%2d: users=%d n=%d wall=%s rps=%.1f | chal=[%s] get=[%s] total=[%s]",
			mode, concurrency, userCount, devCount, wall.Round(time.Millisecond),
			float64(devCount)/wall.Seconds(),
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

	herdSize := min(64, devCount)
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

	// Subscription fetch concurrency (singbox format) across all devCount devices.
	for _, c := range []int{1, 4, 16} {
		subClient := newPinnedClient(ed25519.PublicKey(f.authPub[:]), nil, max(c, 8))
		subLats := make([]time.Duration, devCount)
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
					if i >= devCount {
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
		t.Logf("concurrency-SubSingbox c=%2d: users=%d n=%d wall=%s rps=%.1f stats=[%s]",
			c, userCount, devCount, wall.Round(time.Millisecond), float64(devCount)/wall.Seconds(),
			computePercentiles(subLats))
	}

	// BundleOK concurrency with AWG enabled (4 nodes with AWG endpoints,
	// devCount leases on node 0).
	fAWG := newLoad1kFixture(t, load1kNodeCount)
	stAWG := csync.NewMemStore()
	n0Hash := fAWG.seedTopology(t, stAWG, true)
	usersAWG, devsAWG := fAWG.makeUsersAndDevices(t, userCount, devCount)
	fAWG.putDevicesIntoStore(t, stAWG, usersAWG, devsAWG, n0Hash)
	_, awgURL := fAWG.startAuthority(ctx, t, stAWG, highRateLimits(), "")
	awgNowHLC := hlc.New(fAWG.clk.Now(), 0).Uint64()
	warmAWG := newPinnedClient(ed25519.PublicKey(fAWG.authPub[:]), nil, 4)
	if res := fetchBundleDetailed(ctx, warmAWG, awgURL, fAWG.netID, devsAWG[0], 0, nil, nil, nil, awgNowHLC, true); res.err != nil || res.getStatus != http.StatusOK {
		t.Fatalf("warm AWG fetch failed: %+v", res)
	}
	warmAWG.CloseIdleConnections()

	for _, c := range []int{1, 4, 16} {
		awgClient := newPinnedClient(ed25519.PublicKey(fAWG.authPub[:]), nil, max(c, 8))
		chalLats := make([]time.Duration, devCount)
		getLats := make([]time.Duration, devCount)
		totLats := make([]time.Duration, devCount)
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
					if i >= devCount {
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
		t.Logf("concurrency-BundleOK-withAWG c=%2d: users=%d n=%d wall=%s rps=%.1f | chal=[%s] get=[%s] total=[%s]",
			c, userCount, devCount, wall.Round(time.Millisecond), float64(devCount)/wall.Seconds(),
			computePercentiles(chalLats), computePercentiles(getLats), computePercentiles(totLats))
	}
}

func testAuthority1kMemory(t *testing.T) {
	userCount, devCount := load1kCounts(t)
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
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
	users, devs := f.makeUsersAndDevices(t, userCount, devCount)
	snapMem("1-after-device-structs", true)

	f.putDevicesIntoStore(t, st, users, devs, node0Hash)
	snapMem(fmt.Sprintf("2-after-MemStore-%du-%dd-leases", userCount, devCount), true)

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

	// Trigger authoritySnapshot (compile.State + token entries) and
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

	// Measure allocation churn during devCount concurrent PoP bundle fetches.
	_, totalBefore := snapMem("6-before-fetches", true)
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
				if i >= devCount {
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
		t.Fatalf("fetches failed: %v", fetchErr)
	}
	_, totalAfterNoGC := snapMem("7-after-fetches-preGC", false)
	snapMem("8-after-fetches-postGC", true)
	t.Logf("mem-churn-PoP-fetches: users=%d devices=%d totalAllocDelta=%.1fMiB perFetch=%.1fKiB popPending=%d",
		userCount, devCount,
		float64(totalAfterNoGC-totalBefore)/(1024*1024),
		float64(totalAfterNoGC-totalBefore)/float64(devCount)/1024,
		srv.PopStore().Len())

	// Hold devCount pending challenges simultaneously (all devices fetched
	// challenge, none redeemed yet) to measure pop.Store footprint.
	for i := range devCount {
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
	snapMem("9-with-pending-PoP-challenges", true)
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
	userCount, devCount := load1kCounts(t)
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	// Helper builds a fresh authority with UNMODIFIED csync.DefaultRateLimits().
	newDefaultAuth := func() (*load1kFixture, *csync.MemStore, []load1kDevice, *authority.Server, string) {
		f := newLoad1kFixture(t, 1)
		st := csync.NewMemStore()
		f.seedTopology(t, st, false)
		users, devs := f.makeUsersAndDevices(t, userCount, devCount)
		f.putDevicesIntoStore(t, st, users, devs, nil)
		srv, authURL := f.startAuthority(ctx, t, st, csync.DefaultRateLimits(), "")
		return f, st, devs, srv, authURL
	}

	// 5A: Simultaneous burst of all devCount distinct authenticated devices
	// behind ONE NAT IP (127.0.0.1) hitting POST /v1/bundle/challenge ->
	// POST /v1/bundle + bundle.Verify. Known active devices are keyed per
	// device_id and exempt from the failed-auth IP/subnet budget.
	{
		f, _, devs, _, authURL := newDefaultAuth()
		client := newPinnedClientFromIP(ed25519.PublicKey(f.authPub[:]), nil, "127.0.0.1", 32)
		defer client.CloseIdleConnections()
		nowHLC := hlc.New(f.clk.Now(), 0).Uint64()

		var chalOK, chal429, getOK, get429, otherErr atomic.Int64
		var idx atomic.Int64
		var wg sync.WaitGroup
		t0 := time.Now()
		for range 32 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					i := int(idx.Add(1) - 1)
					if i >= devCount {
						return
					}
					res := fetchBundleDetailed(ctx, client, authURL, f.netID, devs[i], 0, nil, nil, nil, nowHLC, true)
					if res.err != nil {
						otherErr.Add(1)
						continue
					}
					switch res.chalStatus {
					case http.StatusOK:
						chalOK.Add(1)
						switch res.getStatus {
						case http.StatusOK:
							if res.bundleStat == csync.BundleOK {
								getOK.Add(1)
							} else {
								otherErr.Add(1)
							}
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
		wall := time.Since(t0)
		t.Logf("nat-5A-burst-devices-default-limits: users=%d devices=%d wall=%s chal200=%d chal429=%d get200=%d get429=%d otherErr=%d",
			userCount, devCount, wall.Round(time.Millisecond), chalOK.Load(), chal429.Load(), getOK.Load(), get429.Load(), otherErr.Load())
		if otherErr.Load() != 0 || chal429.Load() != 0 || get429.Load() != 0 || chalOK.Load() != int64(devCount) || getOK.Load() != int64(devCount) {
			t.Fatalf("NAT burst under DefaultRateLimits failed: chal200=%d chal429=%d get200=%d get429=%d otherErr=%d (want %d/%d 200, 0 errors)",
				chalOK.Load(), chal429.Load(), getOK.Load(), get429.Load(), otherErr.Load(), devCount, devCount)
		}
	}

	// 5B: Single noisy/unauthenticated neighbor behind the SAME NAT IP
	// (127.0.0.1) flooding invalid bearer tokens (initial 40-req burst + 3 bad
	// req/s > 120/min over 30 sim seconds on both challenge and bundle) while
	// honest devices behind the exact same NAT IP fetch verified bundles.
	{
		f, _, devs, srv, authURL := newDefaultAuth()
		client := newPinnedClientFromIP(ed25519.PublicKey(f.authPub[:]), nil, "127.0.0.1", 8)
		defer client.CloseIdleConnections()

		badChalBody, _ := (&csync.GetBundleChallengeRequest{
			Version:   csync.ProtocolVersion,
			NetworkID: f.netID[:],
			DeviceID:  []byte("bogus-device"),
		}).Encode()
		badGetBody, _ := (&csync.GetBundleRequest{
			Version:   csync.ProtocolVersion,
			NetworkID: f.netID[:],
			Audience:  csync.Audience{Kind: csync.AudienceDevice, ID: devs[0].devID},
		}).Encode()

		var burstChal401, burstChal429, burstGet401, burstGet429, burstOther int
		for i := range 40 {
			tok := bogusValidLenToken(0x5B01, uint64(i))
			cCode, _, _, err := cborPostWithRetry(ctx, client, authURL+csync.PathGetBundleChallenge, badChalBody, tok, csync.MaxGetBundleChallengeResponseBytes)
			if err != nil {
				t.Fatalf("noisy burst challenge[%d]: %v", i, err)
			}
			switch cCode {
			case http.StatusUnauthorized:
				burstChal401++
			case http.StatusTooManyRequests:
				burstChal429++
			default:
				burstOther++
			}
			gCode, _, _, err := cborPostWithRetry(ctx, client, authURL+csync.PathGetBundle, badGetBody, tok, csync.MaxGetBundleResponseBytes)
			if err != nil {
				t.Fatalf("noisy burst bundle[%d]: %v", i, err)
			}
			switch gCode {
			case http.StatusUnauthorized:
				burstGet401++
			case http.StatusTooManyRequests:
				burstGet429++
			default:
				burstOther++
			}
		}
		if burstChal401 != 30 || burstChal429 != 10 || burstGet401 != 30 || burstGet429 != 10 || burstOther != 0 {
			t.Fatalf("noisy NAT burst unexpected counts: chal(401=%d 429=%d) get(401=%d 429=%d) other=%d; want 30/10 each",
				burstChal401, burstChal429, burstGet401, burstGet429, burstOther)
		}

		honestOK, honest429, honestErr := 0, 0, 0
		sustained401, sustained429, sustainedOther := 0, 0, 0
		honestN := min(30, devCount)
		for sec := range honestN {
			f.clk.ms.Add(1000)
			for k := range 3 {
				tok := bogusValidLenToken(0x5B02, uint64(sec*10+k))
				cCode, _, _, err := cborPostWithRetry(ctx, client, authURL+csync.PathGetBundleChallenge, badChalBody, tok, csync.MaxGetBundleChallengeResponseBytes)
				if err != nil {
					t.Fatalf("noisy sustained challenge: %v", err)
				}
				switch cCode {
				case http.StatusUnauthorized:
					sustained401++
				case http.StatusTooManyRequests:
					sustained429++
				default:
					sustainedOther++
				}
			}
			nowHLC := hlc.New(f.clk.Now(), 0).Uint64()
			res := fetchBundleDetailed(ctx, client, authURL, f.netID, devs[sec], 0, nil, nil, nil, nowHLC, true)
			if res.err != nil {
				honestErr++
			} else if res.chalStatus == http.StatusOK && res.getStatus == http.StatusOK && res.bundleStat == csync.BundleOK {
				honestOK++
			} else if res.chalStatus == http.StatusTooManyRequests || res.getStatus == http.StatusTooManyRequests {
				honest429++
			} else {
				honestErr++
			}
		}
		popPending := srv.PopStore().Len()
		t.Logf("nat-5B-noisy-neighbor-same-IP: burstChal(401=%d 429=%d) burstGet(401=%d 429=%d) sustainedBad(401=%d 429=%d) honest200=%d/%d honest429=%d honestErr=%d popPending=%d",
			burstChal401, burstChal429, burstGet401, burstGet429, sustained401, sustained429, honestOK, honestN, honest429, honestErr, popPending)
		if sustainedOther != 0 || sustained429 == 0 {
			t.Fatalf("expected attacker rate-limiting during sustained NAT flood, got 401=%d 429=%d other=%d", sustained401, sustained429, sustainedOther)
		}
		if honestOK != honestN || honest429 != 0 || honestErr != 0 {
			t.Fatalf("honest devices starved behind NAT noisy neighbor: ok=%d/%d 429=%d err=%d", honestOK, honestN, honest429, honestErr)
		}
		if popPending != 0 {
			t.Fatalf("PopStore leaked %d entries during NAT noisy neighbor test", popPending)
		}
	}

	// 5C: CGNAT / shared /24 subnet distributed invalid-token flood across 40
	// distinct IPs in 127.0.10.0/24. Subnet failed-auth bucket (Burst=30) must
	// trigger 429 for anonymous probes while honest devices inside the same /24
	// still receive verified bundles and subscriptions with 0 errors.
	{
		f, _, devs, srv, authURL := newDefaultAuth()
		badChalBody, _ := (&csync.GetBundleChallengeRequest{
			Version:   csync.ProtocolVersion,
			NetworkID: f.netID[:],
			DeviceID:  devs[0].devID,
		}).Encode()

		var sub401, sub429, subOther int
		for i := range 40 {
			ip := fmt.Sprintf("127.0.10.%d", i+1)
			c := newPinnedClientFromIP(ed25519.PublicKey(f.authPub[:]), nil, ip, 1)
			code, _, _, err := cborPostWithRetry(ctx, c, authURL+csync.PathGetBundleChallenge, badChalBody, bogusValidLenToken(0x5C, uint64(i)), csync.MaxGetBundleChallengeResponseBytes)
			c.CloseIdleConnections()
			if err != nil {
				t.Fatalf("cgnat /24 probe[%d]: %v", i, err)
			}
			switch code {
			case http.StatusUnauthorized:
				sub401++
			case http.StatusTooManyRequests:
				sub429++
			default:
				subOther++
			}
		}

		// Honest device inside the exact same exhausted 127.0.10.0/24 subnet.
		honestClient := newPinnedClientFromIP(ed25519.PublicKey(f.authPub[:]), nil, "127.0.10.50", 2)
		defer honestClient.CloseIdleConnections()
		nowHLC := hlc.New(f.clk.Now(), 0).Uint64()
		bRes := fetchBundleDetailed(ctx, honestClient, authURL, f.netID, devs[0], 0, nil, nil, nil, nowHLC, true)

		subReq, err := http.NewRequestWithContext(ctx, http.MethodGet, authURL+csync.PathGetSubscription+"/"+devs[0].subToken+"?format=singbox", nil)
		if err != nil {
			t.Fatal(err)
		}
		subResp, err := honestClient.Do(subReq)
		if err != nil {
			t.Fatal(err)
		}
		subBody, err := io.ReadAll(subResp.Body)
		_ = subResp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}

		t.Logf("nat-5C-cgnat-slash24-subnet: probes401=%d probes429=%d probesOther=%d honestBundleOK=%v honestSubHTTP=%d subBytes=%d popPending=%d",
			sub401, sub429, subOther, bRes.err == nil && bRes.getStatus == http.StatusOK && bRes.bundleStat == csync.BundleOK,
			subResp.StatusCode, len(subBody), srv.PopStore().Len())
		if sub401 != 30 || sub429 != 10 || subOther != 0 {
			t.Fatalf("CGNAT /24 failed-auth subnet limit mismatch: 401=%d 429=%d other=%d (want 30/10/0)", sub401, sub429, subOther)
		}
		if bRes.err != nil || bRes.chalStatus != http.StatusOK || bRes.getStatus != http.StatusOK || bRes.bundleStat != csync.BundleOK {
			t.Fatalf("honest device inside exhausted /24 failed bundle fetch: %+v", bRes)
		}
		if subResp.StatusCode != http.StatusOK || len(subBody) == 0 {
			t.Fatalf("honest device inside exhausted /24 failed subscription fetch: HTTP %d bytes=%d", subResp.StatusCode, len(subBody))
		}
	}

	// 5D: GET /v1/sub/{token} under identical devCount NAT burst + invalid-token
	// flood from ONE NAT IP (127.0.0.1) with UNMODIFIED DefaultRateLimits().
	{
		f, _, devs, _, authURL := newDefaultAuth()
		client := newPinnedClientFromIP(ed25519.PublicKey(f.authPub[:]), nil, "127.0.0.1", 32)
		defer client.CloseIdleConnections()

		badSub404, badSub429, badSubOther := 0, 0, 0
		for i := range 20 {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, authURL+csync.PathGetSubscription+"/"+bogusValidLenToken(0x5D, uint64(i)), nil)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			switch resp.StatusCode {
			case http.StatusNotFound:
				badSub404++
			case http.StatusTooManyRequests:
				badSub429++
			default:
				badSubOther++
			}
		}

		var sub200, sub429, subOther atomic.Int64
		var idx atomic.Int64
		var wg sync.WaitGroup
		for range 32 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					i := int(idx.Add(1) - 1)
					if i >= devCount {
						return
					}
					req, _ := http.NewRequestWithContext(ctx, http.MethodGet, authURL+csync.PathGetSubscription+"/"+devs[i].subToken+"?format=links", nil)
					resp, err := client.Do(req)
					if err != nil {
						subOther.Add(1)
						continue
					}
					n, copyErr := io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					if copyErr != nil || n == 0 {
						subOther.Add(1)
						continue
					}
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
		t.Logf("nat-5D-subscription-burst-after-flood: devices=%d badFlood(404=%d 429=%d other=%d) honestSub200=%d honestSub429=%d other=%d",
			devCount, badSub404, badSub429, badSubOther, sub200.Load(), sub429.Load(), subOther.Load())
		if badSub404 != 5 || badSub429 != 15 || badSubOther != 0 {
			t.Fatalf("unexpected sub invalid-token flood results: 404=%d 429=%d other=%d (want 5/15/0)", badSub404, badSub429, badSubOther)
		}
		if sub200.Load() != int64(devCount) || sub429.Load() != 0 || subOther.Load() != 0 {
			t.Fatalf("expected %d/%d honest subscriptions after NAT IP flood, got 200=%d 429=%d other=%d",
				devCount, devCount, sub200.Load(), sub429.Load(), subOther.Load())
		}
	}

	// 5E: Node mTLS GetBundle behind the same NAT IP (127.0.0.1) succeeds even
	// after exhausting failed-auth buckets AND after 35 device fetches.
	{
		f, _, devs, _, authURL := newDefaultAuth()
		devClient := newPinnedClientFromIP(ed25519.PublicKey(f.authPub[:]), nil, "127.0.0.1", 8)
		defer devClient.CloseIdleConnections()
		nodeCert, err := keys.Ed25519LeafCert(f.nodes[0].sign, f.rnd, time.UnixMilli(f.clk.Now()))
		if err != nil {
			t.Fatal(err)
		}
		nodeClient := newPinnedClientFromIP(ed25519.PublicKey(f.authPub[:]), &nodeCert, "127.0.0.1", 2)
		defer nodeClient.CloseIdleConnections()

		badGetBody, _ := (&csync.GetBundleRequest{
			Version:   csync.ProtocolVersion,
			NetworkID: f.netID[:],
			Audience:  csync.Audience{Kind: csync.AudienceDevice, ID: devs[0].devID},
		}).Encode()
		bad429 := 0
		for i := range 40 {
			code, _, _, err := cborPostWithRetry(ctx, devClient, authURL+csync.PathGetBundle, badGetBody, bogusValidLenToken(0x5E, uint64(i)), csync.MaxGetBundleResponseBytes)
			if err != nil {
				t.Fatal(err)
			}
			if code == http.StatusTooManyRequests {
				bad429++
			}
		}
		if bad429 != 10 {
			t.Fatalf("expected 10 failed-auth 429s before node sync, got %d", bad429)
		}

		nowHLC := hlc.New(f.clk.Now(), 0).Uint64()
		for i := range min(35, devCount) {
			res := fetchBundleDetailed(ctx, devClient, authURL, f.netID, devs[i], 0, nil, nil, nil, nowHLC, false)
			if res.getStatus != http.StatusOK {
				t.Fatalf("setup dev[%d] failed: get=%d err=%v", i, res.getStatus, res.err)
			}
		}

		nodeReq, _ := (&csync.GetBundleRequest{
			Version:   csync.ProtocolVersion,
			NetworkID: f.netID[:],
			Audience:  csync.Audience{Kind: csync.AudienceNode, ID: f.nodes[0].id[:]},
		}).Encode()
		nCode, _, nRetry, err := cborPostWithRetry(ctx, nodeClient, authURL+csync.PathGetBundle, nodeReq, "", csync.MaxGetBundleResponseBytes)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("nat-5E-node-mtls-same-IP-after-flood-and-devices: bad429=%d nodeGetBundleHTTP=%d retryAfter=%ds", bad429, nCode, nRetry)
		if nCode != http.StatusOK {
			t.Fatalf("expected authenticated mTLS node GetBundle to succeed behind NAT IP, got HTTP %d", nCode)
		}
	}

	// 5F: Per-device rate limit enforcement behind NAT (Burst=5 on challenge &
	// subscription); one abusive device is capped without impacting its neighbor.
	{
		f, _, devs, _, authURL := newDefaultAuth()
		client := newPinnedClientFromIP(ed25519.PublicKey(f.authPub[:]), nil, "127.0.0.1", 4)
		defer client.CloseIdleConnections()

		chalBody, _ := (&csync.GetBundleChallengeRequest{
			Version:   csync.ProtocolVersion,
			NetworkID: f.netID[:],
			DeviceID:  devs[0].devID,
		}).Encode()
		var c200, c429, s200, s429 int
		for range 10 {
			code, _, _, err := cborPostWithRetry(ctx, client, authURL+csync.PathGetBundleChallenge, chalBody, devs[0].bundleToken, csync.MaxGetBundleChallengeResponseBytes)
			if err != nil {
				t.Fatal(err)
			}
			switch code {
			case http.StatusOK:
				c200++
			case http.StatusTooManyRequests:
				c429++
			default:
				t.Fatalf("dev0 challenge unexpected HTTP %d", code)
			}

			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, authURL+csync.PathGetSubscription+"/"+devs[0].subToken+"?format=links", nil)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			switch resp.StatusCode {
			case http.StatusOK:
				s200++
			case http.StatusTooManyRequests:
				s429++
			default:
				t.Fatalf("dev0 sub unexpected HTTP %d", resp.StatusCode)
			}
		}

		// Neighbor device behind same NAT IP must remain completely unaffected.
		neighbor := devs[min(1, devCount-1)]
		nowHLC := hlc.New(f.clk.Now(), 0).Uint64()
		nRes := fetchBundleDetailed(ctx, client, authURL, f.netID, neighbor, 0, nil, nil, nil, nowHLC, true)
		nReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, authURL+csync.PathGetSubscription+"/"+neighbor.subToken+"?format=links", nil)
		nSubResp, err := client.Do(nReq)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, nSubResp.Body)
		_ = nSubResp.Body.Close()

		t.Logf("nat-5F-per-device-limit-and-isolation: dev0Chal(200=%d 429=%d) dev0Sub(200=%d 429=%d) neighborBundleHTTP=%d neighborSubHTTP=%d",
			c200, c429, s200, s429, nRes.getStatus, nSubResp.StatusCode)
		if c200 != 5 || c429 != 5 || s200 != 5 || s429 != 5 {
			t.Fatalf("per-device Burst=5 mismatch: chal(200=%d 429=%d) sub(200=%d 429=%d)", c200, c429, s200, s429)
		}
		if devCount > 1 && (nRes.err != nil || nRes.getStatus != http.StatusOK || nSubResp.StatusCode != http.StatusOK) {
			t.Fatalf("neighbor device affected by dev0 rate limit: bundle=%+v subHTTP=%d", nRes, nSubResp.StatusCode)
		}
	}

	// 5G: Admin SubmitOp under DefaultRateLimits (60/min, Burst=20), even after
	// unknown-cert failed-auth flood on the same IP.
	{
		f, _, _, _, authURL := newDefaultAuth()
		unknownCert, err := keys.Ed25519LeafCert(mustKey(t, 0x99), f.rnd, time.UnixMilli(f.clk.Now()))
		if err != nil {
			t.Fatal(err)
		}
		unknownClient := newPinnedClientFromIP(ed25519.PublicKey(f.authPub[:]), &unknownCert, "127.0.0.1", 2)
		defer unknownClient.CloseIdleConnections()
		adminCert, err := keys.Ed25519LeafCert(f.admin, f.rnd, time.UnixMilli(f.clk.Now()))
		if err != nil {
			t.Fatal(err)
		}
		adminClient := newPinnedClientFromIP(ed25519.PublicKey(f.authPub[:]), &adminCert, "127.0.0.1", 2)
		defer adminClient.CloseIdleConnections()

		// Exhaust admin failed-auth bucket with unknown mTLS certs.
		unk401, unk429 := 0, 0
		dummyOp := f.nextOp(t, oplog.EntityUser, bytes.Repeat([]byte{0xD1}, creds.UserIDSize), oplog.ActionPut, map[uint64]any{
			oplog.UserStatus: uint64(1), oplog.UserCredGen: uint64(0),
		})
		for range 40 {
			code, _, _, _, err := submitOpHTTP(ctx, unknownClient, authURL, f.netID, dummyOp)
			if err != nil {
				t.Fatal(err)
			}
			switch code {
			case http.StatusUnauthorized:
				unk401++
			case http.StatusTooManyRequests:
				unk429++
			default:
				t.Fatalf("unknown admin SubmitOp unexpected HTTP %d", code)
			}
		}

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
		t.Logf("nat-5G-admin-submitop-default-limits: unknownCert(401=%d 429=%d) adminFirst50(ok=%d 429=%d)",
			unk401, unk429, okCnt, rlCnt)
		if unk401 != 30 || unk429 != 10 {
			t.Fatalf("expected 30x401 + 10x429 for unknown admin certs, got 401=%d 429=%d", unk401, unk429)
		}
		if okCnt != 20 || rlCnt != 30 {
			t.Fatalf("expected 20 ok + 30 429 for SubmitOpAdmin Burst=20, got ok=%d 429=%d", okCnt, rlCnt)
		}
	}
}

func testAuthority1kRateLimiterNonNAT(t *testing.T) {
	userCount, devCount := load1kCounts(t)
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	newDefaultAuth := func() (*load1kFixture, *csync.MemStore, []load1kDevice, *authority.Server, string) {
		f := newLoad1kFixture(t, 1)
		st := csync.NewMemStore()
		f.seedTopology(t, st, false)
		users, devs := f.makeUsersAndDevices(t, userCount, devCount)
		f.putDevicesIntoStore(t, st, users, devs, nil)
		srv, authURL := f.startAuthority(ctx, t, st, csync.DefaultRateLimits(), "")
		return f, st, devs, srv, authURL
	}

	// 6A: Non-NAT honest delivery wave across 64 distinct /24 client subnets
	// (127.1.0.1..127.1.63.1): all devCount devices fetch verified PoP bundles
	// and sing-box subscriptions under unmodified DefaultRateLimits().
	{
		f, _, devs, _, authURL := newDefaultAuth()
		const ipPool = 64
		clients := make([]*http.Client, ipPool)
		for k := range ipPool {
			clients[k] = newPinnedClientFromIP(ed25519.PublicKey(f.authPub[:]), nil, fmt.Sprintf("127.1.%d.1", k), 2)
		}
		defer func() {
			for _, c := range clients {
				c.CloseIdleConnections()
			}
		}()

		nowHLC := hlc.New(f.clk.Now(), 0).Uint64()
		var b200, b429, bErr, s200, s429, sErr atomic.Int64
		var bIdx, sIdx atomic.Int64
		var wg sync.WaitGroup

		t0 := time.Now()
		for range 32 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					i := int(bIdx.Add(1) - 1)
					if i >= devCount {
						return
					}
					res := fetchBundleDetailed(ctx, clients[i%ipPool], authURL, f.netID, devs[i], 0, nil, nil, nil, nowHLC, true)
					if res.err != nil {
						bErr.Add(1)
					} else if res.chalStatus == http.StatusOK && res.getStatus == http.StatusOK && res.bundleStat == csync.BundleOK {
						b200.Add(1)
					} else if res.chalStatus == http.StatusTooManyRequests || res.getStatus == http.StatusTooManyRequests {
						b429.Add(1)
					} else {
						bErr.Add(1)
					}
				}
			}()
		}
		for range 32 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					i := int(sIdx.Add(1) - 1)
					if i >= devCount {
						return
					}
					req, _ := http.NewRequestWithContext(ctx, http.MethodGet, authURL+csync.PathGetSubscription+"/"+devs[i].subToken+"?format=singbox", nil)
					resp, err := clients[i%ipPool].Do(req)
					if err != nil {
						sErr.Add(1)
						continue
					}
					n, copyErr := io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					if copyErr != nil {
						sErr.Add(1)
						continue
					}
					switch {
					case resp.StatusCode == http.StatusOK && n > 0:
						s200.Add(1)
					case resp.StatusCode == http.StatusTooManyRequests:
						s429.Add(1)
					default:
						sErr.Add(1)
					}
				}
			}()
		}
		wg.Wait()
		wall := time.Since(t0)
		t.Logf("nonnat-6A-distinct-slash24-honest-wave: users=%d devices=%d subnets=%d wall=%s bundle(200=%d 429=%d err=%d) sub(200=%d 429=%d err=%d)",
			userCount, devCount, ipPool, wall.Round(time.Millisecond),
			b200.Load(), b429.Load(), bErr.Load(), s200.Load(), s429.Load(), sErr.Load())
		if b200.Load() != int64(devCount) || b429.Load() != 0 || bErr.Load() != 0 ||
			s200.Load() != int64(devCount) || s429.Load() != 0 || sErr.Load() != 0 {
			t.Fatalf("non-NAT honest delivery failed: bundle(200=%d 429=%d err=%d) sub(200=%d 429=%d err=%d)",
				b200.Load(), b429.Load(), bErr.Load(), s200.Load(), s429.Load(), sErr.Load())
		}
	}

	// 6B: Cross-/24 failed-auth isolation: exhausting failed-auth buckets on
	// 127.2.0.1 does not rate-limit an unrelated /24 (127.2.1.1).
	{
		f, _, devs, _, authURL := newDefaultAuth()
		attClient := newPinnedClientFromIP(ed25519.PublicKey(f.authPub[:]), nil, "127.2.0.1", 2)
		otherClient := newPinnedClientFromIP(ed25519.PublicKey(f.authPub[:]), nil, "127.2.1.1", 2)
		defer attClient.CloseIdleConnections()
		defer otherClient.CloseIdleConnections()

		badChalBody, _ := (&csync.GetBundleChallengeRequest{
			Version:   csync.ProtocolVersion,
			NetworkID: f.netID[:],
			DeviceID:  devs[0].devID,
		}).Encode()
		badGetBody, _ := (&csync.GetBundleRequest{
			Version:   csync.ProtocolVersion,
			NetworkID: f.netID[:],
			Audience:  csync.Audience{Kind: csync.AudienceDevice, ID: devs[0].devID},
		}).Encode()

		var attChal429, attGet429, attSub429 int
		for i := range 40 {
			tok := bogusValidLenToken(0x6B, uint64(i))
			if code, _, _, err := cborPostWithRetry(ctx, attClient, authURL+csync.PathGetBundleChallenge, badChalBody, tok, csync.MaxGetBundleChallengeResponseBytes); err != nil {
				t.Fatal(err)
			} else if code == http.StatusTooManyRequests {
				attChal429++
			}
			if code, _, _, err := cborPostWithRetry(ctx, attClient, authURL+csync.PathGetBundle, badGetBody, tok, csync.MaxGetBundleResponseBytes); err != nil {
				t.Fatal(err)
			} else if code == http.StatusTooManyRequests {
				attGet429++
			}
			if i < 10 {
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, authURL+csync.PathGetSubscription+"/"+tok, nil)
				resp, err := attClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusTooManyRequests {
					attSub429++
				}
			}
		}

		// Unrelated /24 probe gets 401/404 (not 429).
		otherTok := bogusValidLenToken(0x6B02, 1)
		oChal, _, _, err := cborPostWithRetry(ctx, otherClient, authURL+csync.PathGetBundleChallenge, badChalBody, otherTok, csync.MaxGetBundleChallengeResponseBytes)
		if err != nil {
			t.Fatal(err)
		}
		oGet, _, _, err := cborPostWithRetry(ctx, otherClient, authURL+csync.PathGetBundle, badGetBody, otherTok, csync.MaxGetBundleResponseBytes)
		if err != nil {
			t.Fatal(err)
		}
		oSubReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, authURL+csync.PathGetSubscription+"/"+otherTok, nil)
		oSubResp, err := otherClient.Do(oSubReq)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, oSubResp.Body)
		_ = oSubResp.Body.Close()

		t.Logf("nonnat-6B-cross-slash24-isolation: attacker429(chal=%d get=%d sub=%d) otherSubnet(chal=%d get=%d sub=%d)",
			attChal429, attGet429, attSub429, oChal, oGet, oSubResp.StatusCode)
		if attChal429 != 10 || attGet429 != 10 || attSub429 != 5 {
			t.Fatalf("attacker 429 counts mismatch: chal=%d get=%d sub=%d (want 10/10/5)", attChal429, attGet429, attSub429)
		}
		if oChal != http.StatusUnauthorized || oGet != http.StatusUnauthorized || oSubResp.StatusCode != http.StatusNotFound {
			t.Fatalf("unrelated /24 contaminated by attacker: chal=%d get=%d sub=%d (want 401/401/404)", oChal, oGet, oSubResp.StatusCode)
		}
	}

	// 6C: Distributed multi-subnet non-NAT invalid-token flood across 32
	// distinct /24 subnets (127.3.0.1..127.3.31.1), 40 invalid requests per
	// subnet per endpoint = 3,840 distributed invalid requests (mixing
	// valid-length random tokens and malformed tokens).
	{
		f, _, devs, srv, authURL := newDefaultAuth()
		const subnets = 32
		const perSubnet = 40
		badChalBody, _ := (&csync.GetBundleChallengeRequest{
			Version:   csync.ProtocolVersion,
			NetworkID: f.netID[:],
			DeviceID:  devs[0].devID,
		}).Encode()
		badGetBody, _ := (&csync.GetBundleRequest{
			Version:   csync.ProtocolVersion,
			NetworkID: f.netID[:],
			Audience:  csync.Audience{Kind: csync.AudienceDevice, ID: devs[0].devID},
		}).Encode()

		var ch401, ch429, chOther atomic.Int64
		var gb401, gb429, gbOther atomic.Int64
		var sb404, sb429, sbOther atomic.Int64
		var wg sync.WaitGroup
		t0 := time.Now()
		for s := range subnets {
			wg.Add(1)
			go func(s int) {
				defer wg.Done()
				c := newPinnedClientFromIP(ed25519.PublicKey(f.authPub[:]), nil, fmt.Sprintf("127.3.%d.1", s), 2)
				defer c.CloseIdleConnections()
				for i := range perSubnet {
					tok := bogusValidLenToken(0x6C00+uint64(s), uint64(i)) //nolint:gosec // s, i >= 0
					if i%4 == 0 {
						tok = "short-bad-tok"
					}
					code, _, _, err := cborPostWithRetry(ctx, c, authURL+csync.PathGetBundleChallenge, badChalBody, tok, csync.MaxGetBundleChallengeResponseBytes)
					if err != nil {
						chOther.Add(1)
					} else if code == http.StatusUnauthorized {
						ch401.Add(1)
					} else if code == http.StatusTooManyRequests {
						ch429.Add(1)
					} else {
						chOther.Add(1)
					}

					code, _, _, err = cborPostWithRetry(ctx, c, authURL+csync.PathGetBundle, badGetBody, tok, csync.MaxGetBundleResponseBytes)
					if err != nil {
						gbOther.Add(1)
					} else if code == http.StatusUnauthorized {
						gb401.Add(1)
					} else if code == http.StatusTooManyRequests {
						gb429.Add(1)
					} else {
						gbOther.Add(1)
					}

					req, _ := http.NewRequestWithContext(ctx, http.MethodGet, authURL+csync.PathGetSubscription+"/"+tok, nil)
					resp, err := c.Do(req)
					if err != nil {
						sbOther.Add(1)
					} else {
						_, _ = io.Copy(io.Discard, resp.Body)
						_ = resp.Body.Close()
						switch resp.StatusCode {
						case http.StatusNotFound:
							sb404.Add(1)
						case http.StatusTooManyRequests:
							sb429.Add(1)
						default:
							sbOther.Add(1)
						}
					}
				}
			}(s)
		}
		wg.Wait()
		wall := time.Since(t0)
		popLen := srv.PopStore().Len()
		t.Logf("nonnat-6C-distributed-flood: subnets=%d totalReqs=%d wall=%s chal(401=%d 429=%d other=%d) bundle(401=%d 429=%d other=%d) sub(404=%d 429=%d other=%d) popPending=%d",
			subnets, subnets*perSubnet*3, wall.Round(time.Millisecond),
			ch401.Load(), ch429.Load(), chOther.Load(),
			gb401.Load(), gb429.Load(), gbOther.Load(),
			sb404.Load(), sb429.Load(), sbOther.Load(), popLen)
		wantPreAuth401 := int64(subnets * 30)
		wantPreAuth429 := int64(subnets * (perSubnet - 30))
		wantSub404 := int64(subnets * 5)
		wantSub429 := int64(subnets * (perSubnet - 5))
		if ch401.Load() != wantPreAuth401 || ch429.Load() != wantPreAuth429 || chOther.Load() != 0 ||
			gb401.Load() != wantPreAuth401 || gb429.Load() != wantPreAuth429 || gbOther.Load() != 0 ||
			sb404.Load() != wantSub404 || sb429.Load() != wantSub429 || sbOther.Load() != 0 || popLen != 0 {
			t.Fatalf("distributed non-NAT flood mismatch: chal(%d/%d/%d) bundle(%d/%d/%d) sub(%d/%d/%d) pop=%d",
				ch401.Load(), ch429.Load(), chOther.Load(),
				gb401.Load(), gb429.Load(), gbOther.Load(),
				sb404.Load(), sb429.Load(), sbOther.Load(), popLen)
		}
	}

	// 6D: Per-device rate limit holds across non-NAT IP roaming (same device
	// rotating across 10 distinct /24 subnets still hits Burst=5).
	{
		f, _, devs, _, authURL := newDefaultAuth()
		chalBody, _ := (&csync.GetBundleChallengeRequest{
			Version:   csync.ProtocolVersion,
			NetworkID: f.netID[:],
			DeviceID:  devs[0].devID,
		}).Encode()
		var c200, c429, s200, s429 int
		for k := range 10 {
			c := newPinnedClientFromIP(ed25519.PublicKey(f.authPub[:]), nil, fmt.Sprintf("127.4.%d.1", k), 1)
			code, _, _, err := cborPostWithRetry(ctx, c, authURL+csync.PathGetBundleChallenge, chalBody, devs[0].bundleToken, csync.MaxGetBundleChallengeResponseBytes)
			if err != nil {
				c.CloseIdleConnections()
				t.Fatal(err)
			}
			switch code {
			case http.StatusOK:
				c200++
			case http.StatusTooManyRequests:
				c429++
			default:
				c.CloseIdleConnections()
				t.Fatalf("roam challenge[%d]: HTTP %d", k, code)
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, authURL+csync.PathGetSubscription+"/"+devs[0].subToken+"?format=links", nil)
			resp, err := c.Do(req)
			if err != nil {
				c.CloseIdleConnections()
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			c.CloseIdleConnections()
			switch resp.StatusCode {
			case http.StatusOK:
				s200++
			case http.StatusTooManyRequests:
				s429++
			default:
				t.Fatalf("roam sub[%d]: HTTP %d", k, resp.StatusCode)
			}
		}
		t.Logf("nonnat-6D-device-roaming-across-10-subnets: chal(200=%d 429=%d) sub(200=%d 429=%d)", c200, c429, s200, s429)
		if c200 != 5 || c429 != 5 || s200 != 5 || s429 != 5 {
			t.Fatalf("IP roaming bypassed per-device Burst=5: chal(%d/%d) sub(%d/%d)", c200, c429, s200, s429)
		}
	}
}

// testAuthority1kInvalidTokenFlood evaluates the MESH-25 acceptance criteria:
// full honest bundle + subscription delivery for all configured users/devices
// (on a 4-node topology with AWG leases and unmodified DefaultRateLimits)
// under a concurrent NAT + multi-subnet non-NAT invalid-token flood, measuring
// CPU, RAM, goroutine stability, recovery, and zero delivery errors.
func testAuthority1kInvalidTokenFlood(t *testing.T) {
	userCount, devCount := load1kCounts(t)
	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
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
		t.Logf("flood-mem[%s]: %s heapObjs=%d", label, s, ms.HeapObjects)
		return s, ms.TotalAlloc
	}

	baseMem0, _ := snapMem("0-before-setup", true)

	f := newLoad1kFixture(t, load1kNodeCount)
	st := csync.NewMemStore()
	node0Hash := f.seedTopology(t, st, true)
	users, devs := f.makeUsersAndDevices(t, userCount, devCount)
	f.putDevicesIntoStore(t, st, users, devs, node0Hash)
	srv, authURL := f.startAuthority(ctx, t, st, csync.DefaultRateLimits(), "")

	// Honest client pools: half via shared NAT IP (127.0.0.1), half via 16
	// distinct non-NAT /24 subnets (127.10.0.1..127.10.15.1).
	honestNATClient := newPinnedClientFromIP(ed25519.PublicKey(f.authPub[:]), nil, "127.0.0.1", 32)
	const honestNonNATPools = 16
	honestNonNATClients := make([]*http.Client, honestNonNATPools)
	for k := range honestNonNATPools {
		honestNonNATClients[k] = newPinnedClientFromIP(ed25519.PublicKey(f.authPub[:]), nil, fmt.Sprintf("127.10.%d.1", k), 4)
	}
	clientForHonest := func(i int) *http.Client {
		if i%2 == 0 {
			return honestNATClient
		}
		return honestNonNATClients[(i/2)%honestNonNATPools]
	}

	// Flood client pools: NAT attacker on exact same 127.0.0.1 as honest NAT
	// devices, plus 32 distinct non-NAT /24 subnets (127.11.0.1..127.11.31.1).
	floodNATClient := newPinnedClientFromIP(ed25519.PublicKey(f.authPub[:]), nil, "127.0.0.1", 8)
	const floodSubnets = 32
	floodNonNATClients := make([]*http.Client, floodSubnets)
	for k := range floodSubnets {
		floodNonNATClients[k] = newPinnedClientFromIP(ed25519.PublicKey(f.authPub[:]), nil, fmt.Sprintf("127.11.%d.1", k), 2)
	}
	closeAllClients := func() {
		honestNATClient.CloseIdleConnections()
		for _, c := range honestNonNATClients {
			c.CloseIdleConnections()
		}
		floodNATClient.CloseIdleConnections()
		for _, c := range floodNonNATClients {
			c.CloseIdleConnections()
		}
	}
	defer closeAllClients()

	// Warm snapshot + BundleCompiler before baseline measurement.
	warmHLC := hlc.New(f.clk.Now(), 0).Uint64()
	if res := fetchBundleDetailed(ctx, honestNATClient, authURL, f.netID, devs[0], 0, nil, nil, nil, warmHLC, true); res.err != nil || res.getStatus != http.StatusOK {
		t.Fatalf("warm bundle failed: %+v", res)
	}
	warmSubReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, authURL+csync.PathGetSubscription+"/"+devs[0].subToken+"?format=singbox", nil)
	warmSubResp, err := honestNATClient.Do(warmSubReq)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, warmSubResp.Body)
	_ = warmSubResp.Body.Close()
	if warmSubResp.StatusCode != http.StatusOK {
		t.Fatalf("warm sub HTTP %d", warmSubResp.StatusCode)
	}
	f.clk.ms.Add(120_000)

	type waveResult struct {
		wall        time.Duration
		cpuUser     time.Duration
		cpuSys      time.Duration
		cpuGC       time.Duration
		bundle200   int64
		bundle429   int64
		bundleErr   int64
		sub200      int64
		sub429      int64
		subErr      int64
		bundleStats latencyStats
		subStats    latencyStats
	}

	runHonestWave := func(phase string) waveResult {
		nowHLC := hlc.New(f.clk.Now(), 0).Uint64()
		bundleLats := make([]time.Duration, devCount)
		subLats := make([]time.Duration, devCount)

		var b200, b429, bErr, s200, s429, sErr atomic.Int64
		var bIdx, sIdx atomic.Int64
		var wg sync.WaitGroup

		u0, s0 := processCPUTime()
		gc0 := gcCPUTime()
		t0 := time.Now()

		// 16 concurrent honest verified PoP bundle workers (NAT + non-NAT).
		for range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					i := int(bIdx.Add(1) - 1)
					if i >= devCount {
						return
					}
					ts := time.Now()
					res := fetchBundleDetailed(ctx, clientForHonest(i), authURL, f.netID, devs[i], 0, nil, nil, nil, nowHLC, true)
					bundleLats[i] = time.Since(ts)
					if res.err != nil {
						bErr.Add(1)
					} else if res.chalStatus == http.StatusOK && res.getStatus == http.StatusOK && res.bundleStat == csync.BundleOK {
						b200.Add(1)
					} else if res.chalStatus == http.StatusTooManyRequests || res.getStatus == http.StatusTooManyRequests {
						b429.Add(1)
					} else {
						bErr.Add(1)
					}
				}
			}()
		}

		// 16 concurrent honest subscription workers (NAT + non-NAT).
		for range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					i := int(sIdx.Add(1) - 1)
					if i >= devCount {
						return
					}
					req, err := http.NewRequestWithContext(ctx, http.MethodGet, authURL+csync.PathGetSubscription+"/"+devs[i].subToken+"?format=singbox", nil)
					if err != nil {
						sErr.Add(1)
						continue
					}
					ts := time.Now()
					resp, err := clientForHonest(i).Do(req)
					if err != nil {
						subLats[i] = time.Since(ts)
						sErr.Add(1)
						continue
					}
					n, copyErr := io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					subLats[i] = time.Since(ts)
					if copyErr != nil {
						sErr.Add(1)
						continue
					}
					switch {
					case resp.StatusCode == http.StatusOK && n > 0:
						s200.Add(1)
					case resp.StatusCode == http.StatusTooManyRequests:
						s429.Add(1)
					default:
						sErr.Add(1)
					}
				}
			}()
		}

		wg.Wait()
		wall := time.Since(t0)
		u1, s1 := processCPUTime()
		gc1 := gcCPUTime()

		out := waveResult{
			wall:        wall,
			cpuUser:     u1 - u0,
			cpuSys:      s1 - s0,
			cpuGC:       gc1 - gc0,
			bundle200:   b200.Load(),
			bundle429:   b429.Load(),
			bundleErr:   bErr.Load(),
			sub200:      s200.Load(),
			sub429:      s429.Load(),
			subErr:      sErr.Load(),
			bundleStats: computePercentiles(bundleLats),
			subStats:    computePercentiles(subLats),
		}
		t.Logf("flood-wave[%s]: users=%d devices=%d wall=%s cpu(user=%s sys=%s total=%s gc=%s) bundle(200=%d 429=%d err=%d [%s]) sub(200=%d 429=%d err=%d [%s])",
			phase, userCount, devCount, out.wall.Round(time.Millisecond),
			out.cpuUser.Round(time.Millisecond), out.cpuSys.Round(time.Millisecond),
			(out.cpuUser + out.cpuSys).Round(time.Millisecond), out.cpuGC.Round(time.Millisecond),
			out.bundle200, out.bundle429, out.bundleErr, out.bundleStats,
			out.sub200, out.sub429, out.subErr, out.subStats)
		return out
	}

	// Phase 1: Baseline honest wave (no invalid-token flood).
	memPreBase, _ := snapMem("1-baseline-pre", true)
	baseWave := runHonestWave("baseline")
	memPostBase, _ := snapMem("2-baseline-postGC", true)
	if baseWave.bundle200 != int64(devCount) || baseWave.bundle429 != 0 || baseWave.bundleErr != 0 ||
		baseWave.sub200 != int64(devCount) || baseWave.sub429 != 0 || baseWave.subErr != 0 {
		t.Fatalf("baseline delivery errors: bundle(200=%d 429=%d err=%d) sub(200=%d 429=%d err=%d)",
			baseWave.bundle200, baseWave.bundle429, baseWave.bundleErr,
			baseWave.sub200, baseWave.sub429, baseWave.subErr)
	}
	f.clk.ms.Add(120_000)

	// Phase 2: Full honest wave + continuous NAT & multi-subnet non-NAT
	// invalid-token flood.
	badChalBody, _ := (&csync.GetBundleChallengeRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: f.netID[:],
		DeviceID:  devs[0].devID,
	}).Encode()
	badGetBody, _ := (&csync.GetBundleRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: f.netID[:],
		Audience:  csync.Audience{Kind: csync.AudienceDevice, ID: devs[0].devID},
	}).Encode()

	minFloodReqs := int64(max(10_000, 5*devCount))
	var floodStop atomic.Bool
	var floodTotal, flood401, flood404, floodNAT429, floodNonNAT429 atomic.Int64
	var flood200, flood5xx, floodOther, floodNetErr atomic.Int64
	var floodReady sync.WaitGroup
	var floodWg sync.WaitGroup

	// Pre-saturate NAT failed-auth buckets so honest NAT traffic runs into an
	// already-exhausted attacker IP from the very first request.
	const floodWorkers = 8
	floodReady.Add(floodWorkers)
	floodStart := time.Now()
	for w := range floodWorkers {
		floodWg.Add(1)
		go func(workerID int) {
			defer floodWg.Done()
			isNAT := workerID < floodWorkers/2
			signaled := false
			var seq uint64
			for {
				if floodStop.Load() && floodTotal.Load() >= minFloodReqs {
					return
				}
				seq++
				var c *http.Client
				if isNAT {
					c = floodNATClient
				} else {
					c = floodNonNATClients[int(seq+uint64(workerID))%floodSubnets] //nolint:gosec // workerID >= 0
				}

				tok := bogusValidLenToken(uint64(0xF100+workerID), seq) //nolint:gosec // workerID >= 0
				if seq%5 == 0 {
					tok = "bad" // malformed short token path
				}

				var status int
				var reqErr error
				switch seq % 3 {
				case 0:
					status, _, _, reqErr = cborPostWithRetry(ctx, c, authURL+csync.PathGetBundleChallenge, badChalBody, tok, csync.MaxGetBundleChallengeResponseBytes)
				case 1:
					status, _, _, reqErr = cborPostWithRetry(ctx, c, authURL+csync.PathGetBundle, badGetBody, tok, csync.MaxGetBundleResponseBytes)
				default:
					req, err := http.NewRequestWithContext(ctx, http.MethodGet, authURL+csync.PathGetSubscription+"/"+tok, nil)
					if err != nil {
						reqErr = err
					} else {
						resp, err := c.Do(req)
						if err != nil {
							reqErr = err
						} else {
							_, _ = io.Copy(io.Discard, resp.Body)
							_ = resp.Body.Close()
							status = resp.StatusCode
						}
					}
				}

				if reqErr != nil {
					floodNetErr.Add(1)
				} else {
					switch {
					case status == http.StatusUnauthorized:
						flood401.Add(1)
					case status == http.StatusNotFound:
						flood404.Add(1)
					case status == http.StatusTooManyRequests:
						if isNAT {
							floodNAT429.Add(1)
						} else {
							floodNonNAT429.Add(1)
						}
					case status == http.StatusOK:
						flood200.Add(1)
					case status >= 500:
						flood5xx.Add(1)
					default:
						floodOther.Add(1)
					}
				}
				floodTotal.Add(1)
				if !signaled && seq >= 20 {
					signaled = true
					floodReady.Done()
				}
			}
		}(w)
	}

	// Wait until all flood workers are actively hammering the authority.
	floodReady.Wait()

	// Run the full honest bundle + subscription delivery wave while the flood
	// continues unabated.
	floodWave := runHonestWave("under-flood")
	memPeakPreGC, _ := snapMem("3-under-flood-preGC", false)

	// Signal flood workers to stop once minFloodReqs is met, then close
	// attacker connections so post-flood heap reflects server + honest clients.
	floodStop.Store(true)
	floodWg.Wait()
	floodWall := time.Since(floodStart)
	floodNATClient.CloseIdleConnections()
	for _, c := range floodNonNATClients {
		c.CloseIdleConnections()
	}
	popAfterFlood := srv.PopStore().Len()
	memPostFloodGC, _ := snapMem("4-post-flood-postGC", true)

	t.Logf("flood-attacker-summary: total=%d wall=%s rps=%.1f 401=%d 404=%d nat429=%d nonNat429=%d 200=%d 5xx=%d other=%d netErr=%d popPending=%d",
		floodTotal.Load(), floodWall.Round(time.Millisecond), float64(floodTotal.Load())/floodWall.Seconds(),
		flood401.Load(), flood404.Load(), floodNAT429.Load(), floodNonNAT429.Load(),
		flood200.Load(), flood5xx.Load(), floodOther.Load(), floodNetErr.Load(), popAfterFlood)

	// Phase 3: Post-flood recovery wave after advancing clock (evicts expired
	// rate-limit buckets & challenges) to verify zero lasting CPU/RAM degradation.
	f.clk.ms.Add(120_000)
	purged := srv.PopStore().PurgeExpired()
	memPreRecovery, _ := snapMem("5-pre-recovery-postGC", true)
	recoveryWave := runHonestWave("post-flood-recovery")
	memPostRecoveryGC, _ := snapMem("6-post-recovery-postGC", true)

	closeAllClients()
	_ = srv.Close()
	time.Sleep(50 * time.Millisecond)
	memFinal, _ := snapMem("7-after-close-postGC", true)

	baseCPU := baseWave.cpuUser + baseWave.cpuSys
	floodCPU := floodWave.cpuUser + floodWave.cpuSys
	recovCPU := recoveryWave.cpuUser + recoveryWave.cpuSys
	t.Logf("flood-degradation-ratios: wall(flood/base=%.2fx recov/base=%.2fx) cpu(flood/base=%.2fx recov/base=%.2fx) heapPostGC(preBase=%.1fMiB postBase=%.1fMiB peakPreGC=%.1fMiB postFlood=%.1fMiB preRecov=%.1fMiB postRecov=%.1fMiB) goroutines(start=%d end=%d) popPurged=%d",
		float64(floodWave.wall)/float64(max(baseWave.wall, time.Nanosecond)),
		float64(recoveryWave.wall)/float64(max(baseWave.wall, time.Nanosecond)),
		float64(floodCPU)/float64(max(baseCPU, time.Nanosecond)),
		float64(recovCPU)/float64(max(baseCPU, time.Nanosecond)),
		memPreBase.allocMB, memPostBase.allocMB, memPeakPreGC.allocMB, memPostFloodGC.allocMB, memPreRecovery.allocMB, memPostRecoveryGC.allocMB,
		baseMem0.goroutines, memFinal.goroutines, purged)

	// Strict assertions (MESH-25):
	// 1. Zero bundle or subscription delivery errors during flood and recovery.
	if floodWave.bundle200 != int64(devCount) || floodWave.bundle429 != 0 || floodWave.bundleErr != 0 {
		t.Errorf("FAIL: bundle delivery errors under flood: 200=%d/%d 429=%d err=%d",
			floodWave.bundle200, devCount, floodWave.bundle429, floodWave.bundleErr)
	}
	if floodWave.sub200 != int64(devCount) || floodWave.sub429 != 0 || floodWave.subErr != 0 {
		t.Errorf("FAIL: subscription delivery errors under flood: 200=%d/%d 429=%d err=%d",
			floodWave.sub200, devCount, floodWave.sub429, floodWave.subErr)
	}
	if recoveryWave.bundle200 != int64(devCount) || recoveryWave.bundle429 != 0 || recoveryWave.bundleErr != 0 ||
		recoveryWave.sub200 != int64(devCount) || recoveryWave.sub429 != 0 || recoveryWave.subErr != 0 {
		t.Errorf("FAIL: recovery wave delivery errors: bundle(200=%d 429=%d err=%d) sub(200=%d 429=%d err=%d)",
			recoveryWave.bundle200, recoveryWave.bundle429, recoveryWave.bundleErr,
			recoveryWave.sub200, recoveryWave.sub429, recoveryWave.subErr)
	}

	// 2. Invalid-token flood integrity: 0 accepts, 0 5xx, rate-limiting active on
	// both NAT and non-NAT attackers, 0 PopStore leak.
	if floodTotal.Load() < minFloodReqs {
		t.Errorf("FAIL: flood sent %d requests, want >= %d", floodTotal.Load(), minFloodReqs)
	}
	if flood200.Load() != 0 || flood5xx.Load() != 0 || floodOther.Load() != 0 || floodNetErr.Load() != 0 {
		t.Errorf("FAIL: unexpected flood responses: 200=%d 5xx=%d other=%d netErr=%d",
			flood200.Load(), flood5xx.Load(), floodOther.Load(), floodNetErr.Load())
	}
	if floodNAT429.Load() == 0 || floodNonNAT429.Load() == 0 {
		t.Errorf("FAIL: expected 429 enforcement on both NAT (%d) and non-NAT (%d) flood traffic",
			floodNAT429.Load(), floodNonNAT429.Load())
	}
	if popAfterFlood != 0 {
		t.Errorf("FAIL: PopStore retained %d pending entries after flood", popAfterFlood)
	}

	// 3. RAM stability: no retained heap leak after flood, bounded pre-GC peak,
	// and no goroutine leak after server close.
	heapLimitMB := memPostBase.allocMB + max(5.0, memPostBase.allocMB*0.25)
	if memPostFloodGC.allocMB > heapLimitMB {
		t.Errorf("FAIL: post-flood retained heap degraded: %.1fMiB > limit %.1fMiB (baseline %.1fMiB)",
			memPostFloodGC.allocMB, heapLimitMB, memPostBase.allocMB)
	}
	peakLimitMB := max(memPostBase.allocMB*3.0, memPostBase.allocMB+64.0)
	if memPeakPreGC.allocMB > peakLimitMB {
		t.Errorf("FAIL: under-flood pre-GC peak heap spike: %.1fMiB > limit %.1fMiB (baseline %.1fMiB)",
			memPeakPreGC.allocMB, peakLimitMB, memPostBase.allocMB)
	}
	if memFinal.goroutines > baseMem0.goroutines+4 {
		t.Errorf("FAIL: goroutine leak after close: end=%d > baseline=%d+4",
			memFinal.goroutines, baseMem0.goroutines)
	}

	// 4. CPU and latency stability: post-flood recovery matches baseline within
	// 1.35x (+100ms jitter allowance), and under-flood p99 stays bounded.
	maxRecovWall := time.Duration(float64(baseWave.wall)*1.35) + 100*time.Millisecond
	if recoveryWave.wall > maxRecovWall {
		t.Errorf("FAIL: post-flood wall time degraded: %s > limit %s (baseline %s)",
			recoveryWave.wall.Round(time.Millisecond), maxRecovWall.Round(time.Millisecond), baseWave.wall.Round(time.Millisecond))
	}
	maxRecovCPU := time.Duration(float64(baseCPU)*1.35) + 100*time.Millisecond
	if baseCPU > 0 && recovCPU > maxRecovCPU {
		t.Errorf("FAIL: post-flood CPU time degraded: %s > limit %s (baseline %s)",
			recovCPU.Round(time.Millisecond), maxRecovCPU.Round(time.Millisecond), baseCPU.Round(time.Millisecond))
	}
	if floodWave.bundleStats.p99 > 500*time.Millisecond {
		t.Errorf("FAIL: under-flood bundle p99 latency degraded: %s > 500ms", floodWave.bundleStats.p99.Round(time.Millisecond))
	}
	if floodWave.subStats.p99 > 500*time.Millisecond {
		t.Errorf("FAIL: under-flood subscription p99 latency degraded: %s > 500ms", floodWave.subStats.p99.Round(time.Millisecond))
	}

	runtime.KeepAlive(st)
	runtime.KeepAlive(devs)
}
