package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/client/enroll"
	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/pop"
	csync "meshvpn.local/core/sync"
	"meshvpn.local/server/authority"
)

type popE2EClock struct {
	ms atomic.Int64
}

func (c *popE2EClock) Now() int64 { return c.ms.Load() }
func (c *popE2EClock) AfterFunc(delay int64, f func()) env.Timer {
	return time.AfterFunc(time.Duration(delay)*time.Millisecond, f)
}

type popE2ERand struct{}

func (popE2ERand) Uint64() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
}
func (popE2ERand) IntN(n int) int {
	if n <= 0 {
		panic("IntN: non-positive n")
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic(err)
	}
	return int(v.Int64())
}
func (popE2ERand) Read(p []byte) (int, error) { return rand.Read(p) }

type popE2ENetwork struct {
	netID    chain.Hash
	head     chain.Hash
	secrets  authority.SecretsSnapshot
	userID   []byte
	dev1ID   []byte
	dev2ID   []byte
	manualID []byte
	auth1    *authority.Server
	auth2    *authority.Server
	auth1Cfg enroll.Authority
	auth2Cfg enroll.Authority
	clk      *popE2EClock
}

func mustTestEd25519Key(t *testing.T, seed byte) crypto.PrivateKey {
	t.Helper()
	k, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{seed}, crypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func buildPopE2ENetwork(t *testing.T, seedBase byte, dev1PK, dev2PK crypto.BoxPublicKey) *popE2ENetwork {
	t.Helper()
	clk := &popE2EClock{}
	clk.ms.Store(time.Now().UnixMilli())

	root := mustTestEd25519Key(t, seedBase+1)
	admin := mustTestEd25519Key(t, seedBase+2)
	issuer1 := mustTestEd25519Key(t, seedBase+3)
	issuer2 := mustTestEd25519Key(t, seedBase+4)
	auth1Sign := mustTestEd25519Key(t, seedBase+5)
	auth2Sign := mustTestEd25519Key(t, seedBase+6)
	entrySign := mustTestEd25519Key(t, seedBase+7)
	_, entryBoxPK, err := crypto.GenerateBoxKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	mkID := func(k crypto.PrivateKey) [32]byte {
		p := k.Public()
		raw, err := creds.NodeID(p[:])
		if err != nil {
			t.Fatal(err)
		}
		var out [32]byte
		copy(out[:], raw)
		return out
	}
	auth1ID := mkID(auth1Sign)
	auth2ID := mkID(auth2Sign)
	entryID := mkID(entrySign)

	mkDef := func(k crypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		p := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: p[:], Role: role, Weight: weight, Scopes: scopes}
	}

	gen := &chain.AUM{
		Version: 1, Kind: chain.KindGenesis,
		Key:     mkDef(root, chain.RoleRoot, 100, chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "sealed-pop-e2e", ChainThreshold: 100},
		Created: 1000 + uint64(seedBase),
	}
	_ = gen.Sign(root)
	genRaw, _ := gen.Encode()
	netID, _ := gen.Hash()

	addAdmin := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: netID[:],
		Key:     mkDef(admin, chain.RoleAdmin, 10, "network:write", "nodes:revoke", "nodes:write", "users:write"),
		Created: 1001 + uint64(seedBase),
	}
	_ = addAdmin.Sign(root)
	addAdminRaw, _ := addAdmin.Encode()
	h1, _ := addAdmin.Hash()

	addIss1 := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: h1[:],
		Key:     mkDef(issuer1, chain.RoleService, 0, "awg:lease", "bundle:issue"),
		Created: 1002 + uint64(seedBase),
	}
	_ = addIss1.Sign(root)
	addIss1Raw, _ := addIss1.Encode()
	h2, _ := addIss1.Hash()

	addIss2 := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: h2[:],
		Key:     mkDef(issuer2, chain.RoleService, 0, "awg:lease", "bundle:issue"),
		Created: 1003 + uint64(seedBase),
	}
	_ = addIss2.Sign(root)
	addIss2Raw, _ := addIss2.Encode()
	head, _ := addIss2.Hash()

	aums := [][]byte{genRaw, addAdminRaw, addIss1Raw, addIss2Raw}

	master := bytes.Repeat([]byte{seedBase + 0x40}, 32)
	credSec, _ := creds.CredSecret(master, netID[:], 1)
	pseudoSec, _ := creds.PseudoSecret(master, netID[:])
	subSec, _ := creds.SubSecret(master, netID[:], 1)
	var sec authority.SecretsSnapshot
	sec.SecretGen = 1
	sec.HasCredSecret = true
	sec.HasPseudoSecret = true
	sec.HasSubSecret = true
	copy(sec.CredSecret[:], credSec)
	copy(sec.PseudoSecret[:], pseudoSec)
	copy(sec.SubSecret[:], subSec)

	userID := bytes.Repeat([]byte{seedBase + 0x10}, 16)
	dev1ID := []byte("dev-honest")
	dev2ID := []byte("dev-other")
	manualID := []byte("dev-manual")

	adminPub := admin.Public()
	adminKID := chain.KeyIDOf(chain.KeyTypeEd25519, adminPub[:])
	var ops [][]byte
	var prev []byte
	var opTick int64
	addOp := func(seq uint64, entType uint8, entID []byte, fields map[uint64]any) {
		opTick++
		f := make(map[uint64]cbor.RawMessage, len(fields))
		for k, v := range fields {
			b, err := cbor.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			f[k] = b
		}
		op := &oplog.Op{
			Version:      1,
			Network:      netID[:],
			Author:       oplog.SignerID{Key: adminKID[:], Incarnation: 1},
			Seq:          seq,
			PrevByAuthor: prev,
			TrustHead:    head[:],
			Time:         hlc.New(clk.Now()+opTick, 0).Uint64(),
			Body: oplog.OpBody{
				Entity: oplog.EntityRef{Type: entType, ID: entID},
				Action: oplog.ActionPut,
				Fields: f,
			},
		}
		if err := op.Sign(admin); err != nil {
			t.Fatal(err)
		}
		raw, err := op.Encode()
		if err != nil {
			t.Fatal(err)
		}
		h, _ := op.Hash()
		prev = h[:]
		ops = append(ops, raw)
	}

	a1Pub := auth1Sign.Public()
	a2Pub := auth2Sign.Public()
	entryPub := entrySign.Public()
	addOp(1, oplog.EntityNode, auth1ID[:], map[uint64]any{
		oplog.NodeSignKey: a1Pub[:],
		oplog.NodeRoles:   []string{"authority"},
	})
	addOp(2, oplog.EntityNode, auth2ID[:], map[uint64]any{
		oplog.NodeSignKey: a2Pub[:],
		oplog.NodeRoles:   []string{"authority"},
	})
	addOp(3, oplog.EntityTransportProfile, []byte("prof-reality"), map[uint64]any{
		oplog.ProfileProtocol: "vless",
		oplog.ProfileParams: map[string]any{
			"flow":     "xtls-rprx-vision",
			"security": "reality",
			"sni":      "example.net",
		},
	})
	addOp(4, oplog.EntityNode, entryID[:], map[uint64]any{
		oplog.NodeSignKey: entryPub[:],
		oplog.NodeBoxKey:  entryBoxPK[:],
		oplog.NodeRoles:   []string{"entry", "exit"},
		oplog.NodeOverlay: []byte{100, 64, 0, 10},
		oplog.NodeReality: map[uint64]any{
			1: bytes.Repeat([]byte{0x33}, 32),
			2: [][]byte{{0x01, 0x02}},
		},
		oplog.NodeEndpoints: []map[uint64]any{{
			1: []byte("ep1"),
			2: []byte{198, 51, 100, 10},
			3: uint64(443),
			4: []byte("prof-reality"),
			5: []byte("default"),
		}},
	})
	addOp(5, oplog.EntityUser, userID, map[uint64]any{
		oplog.UserStatus:  uint64(1),
		oplog.UserCredGen: uint64(0),
	})
	addOp(6, oplog.EntityDevice, dev1ID, map[uint64]any{
		oplog.DeviceUser:    userID,
		oplog.DeviceBoxKey:  dev1PK[:],
		oplog.DeviceKind:    uint64(3),
		oplog.DeviceSlot:    uint64(0),
		oplog.DeviceSlotGen: uint64(0),
	})
	addOp(7, oplog.EntityDevice, dev2ID, map[uint64]any{
		oplog.DeviceUser:    userID,
		oplog.DeviceBoxKey:  dev2PK[:],
		oplog.DeviceKind:    uint64(3),
		oplog.DeviceSlot:    uint64(1),
		oplog.DeviceSlotGen: uint64(0),
	})
	addOp(8, oplog.EntityDevice, manualID, map[uint64]any{
		oplog.DeviceUser:    userID,
		oplog.DeviceKind:    uint64(4),
		oplog.DeviceSlot:    uint64(2),
		oplog.DeviceSlotGen: uint64(0),
		oplog.DeviceManual:  true,
	})

	newStore := func() *csync.MemStore {
		st := csync.NewMemStore()
		for _, a := range aums {
			if _, _, err := st.AddAUM(a); err != nil {
				t.Fatal(err)
			}
		}
		for _, op := range ops {
			if _, err := st.IngestOp(netID, op); err != nil {
				t.Fatal(err)
			}
		}
		return st
	}

	limits := csync.DefaultRateLimits()
	limits.GetBundle = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
	limits.GetBundleChallenge = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
	limits.GetBundleChallengePreAuth = csync.RateLimitRule{RatePerMin: 600, Burst: 100}

	startAuth := func(id [32]byte, sign, issuer crypto.PrivateKey) (*authority.Server, enroll.Authority) {
		srv, err := authority.NewServer(authority.ServerConfig{
			NetworkID:     netID,
			AuthorityID:   id,
			SignKey:       sign,
			IssuerKey:     issuer,
			ListenAddr:    "127.0.0.1:0",
			Store:         newStore(),
			Clock:         clk,
			Rand:          popE2ERand{},
			RateLimiter:   csync.NewRateLimiter(clk, limits),
			ChallengeTTL:  30 * time.Second,
			Secrets:       sec,
			LeaseInterval: -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		if err := srv.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = srv.Close() })
		pub := sign.Public()
		return srv, enroll.Authority{
			URL:    "https://" + srv.Addr(),
			PinKey: hex.EncodeToString(pub[:]),
		}
	}

	auth1, cfg1 := startAuth(auth1ID, auth1Sign, issuer1)
	auth2, cfg2 := startAuth(auth2ID, auth2Sign, issuer2)

	return &popE2ENetwork{
		netID:    netID,
		head:     head,
		secrets:  sec,
		userID:   userID,
		dev1ID:   dev1ID,
		dev2ID:   dev2ID,
		manualID: manualID,
		auth1:    auth1,
		auth2:    auth2,
		auth1Cfg: cfg1,
		auth2Cfg: cfg2,
		clk:      clk,
	}
}

func startLoopbackConnectProxy(t *testing.T, user, pass string) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var count atomic.Int32
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				if req.Header.Get("Proxy-Authorization") != want {
					_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
					return
				}
				up, err := net.Dial("tcp", req.Host)
				if err != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer func() { _ = up.Close() }()
				count.Add(1)
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return ln.Addr().String(), &count
}

// TestSealedViewAndPopLoopbackEndToEnd exercises the real client/enroll
// Manager and AuthorityClient against real server/authority Servers over
// loopback TLS 1.3 (direct and via tunnel proxy).
func TestSealedViewAndPopLoopbackEndToEnd(t *testing.T) {
	dev1Dir := t.TempDir()
	dev1PK, err := enroll.GenerateKey(dev1Dir, false)
	if err != nil {
		t.Fatal(err)
	}
	dev1Key, err := enroll.LoadKey(dev1Dir)
	if err != nil {
		t.Fatal(err)
	}

	dev2Dir := t.TempDir()
	dev2PK, err := enroll.GenerateKey(dev2Dir, false)
	if err != nil {
		t.Fatal(err)
	}
	dev2Key, err := enroll.LoadKey(dev2Dir)
	if err != nil {
		t.Fatal(err)
	}

	net1 := buildPopE2ENetwork(t, 10, dev1PK, dev2PK)
	net2 := buildPopE2ENetwork(t, 80, dev1PK, dev2PK)

	_, tok1, err := csync.BundleToken(net1.secrets.SubSecret[:], net1.userID, net1.dev1ID)
	if err != nil {
		t.Fatal(err)
	}
	_, tok2, err := csync.BundleToken(net1.secrets.SubSecret[:], net1.userID, net1.dev2ID)
	if err != nil {
		t.Fatal(err)
	}
	_, tokManual, err := csync.BundleToken(net1.secrets.SubSecret[:], net1.userID, net1.manualID)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	// 1. Honest device enrolls via real AuthorityServer (direct), opens SealedView,
	// and confirms wire bundle carries field 17 (SealedView) and never field 11.
	inv1 := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(net1.netID[:]),
		DeviceID:    hex.EncodeToString(net1.dev1ID),
		BundleToken: tok1,
		Authorities: []enroll.Authority{net1.auth1Cfg, net1.auth2Cfg},
	}
	mgr1 := enroll.NewManager(dev1Dir)
	mgr1.Store.WithClock(func() time.Time { return time.UnixMilli(net1.clk.Now()) })
	enrollRes, err := mgr1.Enroll(ctx, inv1, false)
	if err != nil {
		t.Fatalf("honest device Enroll: %v", err)
	}
	if enrollRes.Status != enroll.UpdateUpdated || enrollRes.Verified == nil || enrollRes.Verified.View == nil {
		t.Fatalf("unexpected Enroll result: %+v", enrollRes)
	}
	if len(enrollRes.Verified.View.Entries) != 1 || enrollRes.Verified.View.Entries[0].Port != 443 {
		t.Fatalf("opened ClientView entries = %+v, want 1 entry on port 443", enrollRes.Verified.View.Entries)
	}
	rawBundle, err := mgr1.Store.LoadActiveBundleRaw()
	if err != nil {
		t.Fatal(err)
	}
	var rawMap map[uint64]cbor.RawMessage
	if err := cbor.Unmarshal(rawBundle, &rawMap); err != nil {
		t.Fatal(err)
	}
	if _, hasPlainView := rawMap[11]; hasPlainView {
		t.Fatal("wire NetworkBundle unexpectedly carries retired plaintext field 11")
	}
	if len(rawMap[17]) == 0 {
		t.Fatal("wire NetworkBundle missing field 17 (SealedView)")
	}

	// Honest device updates through the tunnel fallback channel (PoP + SealedView over tunnel).
	ti, err := enroll.NewTunnelInfo()
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr, proxyHits := startLoopbackConnectProxy(t, ti.Username, ti.Password)
	ti.Proxy = proxyAddr
	net1.auth1.InvalidateBundles()
	net1.auth2.InvalidateBundles()
	mgr1.Client.DialContext = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("direct path blocked")
	}
	mgr1.Fallback = []enroll.Channel{ti.Channel()}
	tunRes, err := mgr1.Update(ctx)
	if err != nil {
		t.Fatalf("honest device tunnel Update: %v", err)
	}
	if tunRes.Channel != enroll.ChannelTunnel || tunRes.Status != enroll.UpdateUpdated || tunRes.Verified.View == nil {
		t.Fatalf("unexpected tunnel Update result: %+v", tunRes)
	}
	if proxyHits.Load() == 0 {
		t.Fatal("tunnel proxy was not used")
	}

	// 2. Another device cannot open device 1's SealedView.
	if _, err := bundle.Verify(rawBundle, bundle.Recipient{
		NetworkID: net1.netID[:],
		Kind:      bundle.AudienceDevice,
		ID:        net1.dev1ID,
		BoxKey:    dev2Key.Private[:],
	}, nil, hlc.New(net1.clk.Now(), 0).Uint64()); bundle.Code(err) != bundle.CodeViewOpenFailed {
		t.Fatalf("device 2 opening device 1 SealedView = %q (%v), want view_open_failed", bundle.Code(err), err)
	}

	// 3. Stolen bundle_token without device 1's key is refused (both via Manager
	// with attacker key and via raw GetBundle omitting Pop).
	attackerDir := t.TempDir()
	if _, err := enroll.GenerateKey(attackerDir, false); err != nil {
		t.Fatal(err)
	}
	attackerMgr := enroll.NewManager(attackerDir)
	if _, err := attackerMgr.Enroll(ctx, inv1, false); err == nil {
		t.Fatal("stolen token without device key succeeded in Enroll")
	}
	rawClient := enroll.NewAuthorityClient()
	_, err = rawClient.GetBundle(ctx, net1.auth1Cfg, &csync.GetBundleRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: net1.netID[:],
		Audience:  csync.Audience{Kind: csync.AudienceDevice, ID: net1.dev1ID},
	}, tok1)
	var ae *enroll.AuthorityError
	if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusUnauthorized || ae.Code != csync.CodePopRequired {
		t.Fatalf("stolen token without Pop err = %v, want 401 pop_required", err)
	}

	// 4. Replayed proof is refused.
	ch, err := rawClient.GetBundleChallenge(ctx, net1.auth1Cfg, &csync.GetBundleChallengeRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: net1.netID[:],
		DeviceID:  net1.dev1ID,
	}, tok1)
	if err != nil {
		t.Fatalf("GetBundleChallenge: %v", err)
	}
	binding1 := pop.RequestBinding{
		NetworkID:    net1.netID[:],
		AudienceKind: csync.AudienceDevice,
		AudienceID:   net1.dev1ID,
	}
	proof1, err := pop.BuildProof(dev1Key.Private[:], ch.Box, ch.ChallengeID, ch.ExpiresAt, binding1)
	if err != nil {
		t.Fatal(err)
	}
	req1 := &csync.GetBundleRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: net1.netID[:],
		Audience:  csync.Audience{Kind: csync.AudienceDevice, ID: net1.dev1ID},
		Pop:       &csync.BundlePop{ChallengeID: ch.ChallengeID, Proof: proof1[:]},
	}
	if _, err := rawClient.GetBundle(ctx, net1.auth1Cfg, req1, tok1); err != nil {
		t.Fatalf("first use of valid PoP failed: %v", err)
	}
	_, err = rawClient.GetBundle(ctx, net1.auth1Cfg, req1, tok1)
	if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusUnauthorized || ae.Code != csync.CodePopInvalid {
		t.Fatalf("replayed PoP err = %v, want 401 pop_invalid", err)
	}

	// 5. Proof for another device is refused.
	chOtherDev, err := rawClient.GetBundleChallenge(ctx, net1.auth1Cfg, &csync.GetBundleChallengeRequest{
		Version: csync.ProtocolVersion, NetworkID: net1.netID[:], DeviceID: net1.dev1ID,
	}, tok1)
	if err != nil {
		t.Fatal(err)
	}
	nonceOtherDev, err := pop.OpenChallenge(dev1Key.Private[:], chOtherDev.Box, net1.netID[:], net1.dev1ID, chOtherDev.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	proofForDev2, err := pop.BuildProofFromNonce(nonceOtherDev, chOtherDev.ChallengeID, chOtherDev.ExpiresAt, pop.RequestBinding{
		NetworkID: net1.netID[:], AudienceKind: csync.AudienceDevice, AudienceID: net1.dev2ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawClient.GetBundle(ctx, net1.auth1Cfg, &csync.GetBundleRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: net1.netID[:],
		Audience:  csync.Audience{Kind: csync.AudienceDevice, ID: net1.dev2ID},
		Pop:       &csync.BundlePop{ChallengeID: chOtherDev.ChallengeID, Proof: proofForDev2[:]},
	}, tok2)
	if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusUnauthorized || ae.Code != csync.CodePopInvalid {
		t.Fatalf("other-device PoP err = %v, want 401 pop_invalid", err)
	}

	// 6. Proof for another authority (auth1 challenge sent to auth2) is refused.
	chAuth1, err := rawClient.GetBundleChallenge(ctx, net1.auth1Cfg, &csync.GetBundleChallengeRequest{
		Version: csync.ProtocolVersion, NetworkID: net1.netID[:], DeviceID: net1.dev1ID,
	}, tok1)
	if err != nil {
		t.Fatal(err)
	}
	proofAuth1, err := pop.BuildProof(dev1Key.Private[:], chAuth1.Box, chAuth1.ChallengeID, chAuth1.ExpiresAt, binding1)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawClient.GetBundle(ctx, net1.auth2Cfg, &csync.GetBundleRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: net1.netID[:],
		Audience:  csync.Audience{Kind: csync.AudienceDevice, ID: net1.dev1ID},
		Pop:       &csync.BundlePop{ChallengeID: chAuth1.ChallengeID, Proof: proofAuth1[:]},
	}, tok1)
	if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusUnauthorized || ae.Code != csync.CodePopInvalid {
		t.Fatalf("other-authority PoP err = %v, want 401 pop_invalid", err)
	}

	// 7. Proof for another network is refused (both targeting net2 authority and
	// binding proof to net2 while targeting net1 authority).
	_, tok1Net2, err := csync.BundleToken(net2.secrets.SubSecret[:], net2.userID, net2.dev1ID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawClient.GetBundle(ctx, net2.auth1Cfg, &csync.GetBundleRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: net2.netID[:],
		Audience:  csync.Audience{Kind: csync.AudienceDevice, ID: net2.dev1ID},
		Pop:       &csync.BundlePop{ChallengeID: chAuth1.ChallengeID, Proof: proofAuth1[:]},
	}, tok1Net2)
	if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusUnauthorized || ae.Code != csync.CodePopInvalid {
		t.Fatalf("cross-network authority PoP err = %v, want 401 pop_invalid", err)
	}

	chNet := func() *csync.GetBundleChallengeResponse {
		c, e := rawClient.GetBundleChallenge(ctx, net1.auth1Cfg, &csync.GetBundleChallengeRequest{
			Version: csync.ProtocolVersion, NetworkID: net1.netID[:], DeviceID: net1.dev1ID,
		}, tok1)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}()
	nonceNet, err := pop.OpenChallenge(dev1Key.Private[:], chNet.Box, net1.netID[:], net1.dev1ID, chNet.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	wrongNetProof, err := pop.BuildProofFromNonce(nonceNet, chNet.ChallengeID, chNet.ExpiresAt, pop.RequestBinding{
		NetworkID: net2.netID[:], AudienceKind: csync.AudienceDevice, AudienceID: net1.dev1ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawClient.GetBundle(ctx, net1.auth1Cfg, &csync.GetBundleRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: net1.netID[:],
		Audience:  csync.Audience{Kind: csync.AudienceDevice, ID: net1.dev1ID},
		Pop:       &csync.BundlePop{ChallengeID: chNet.ChallengeID, Proof: wrongNetProof[:]},
	}, tok1)
	if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusUnauthorized || ae.Code != csync.CodePopInvalid {
		t.Fatalf("proof bound to other network err = %v, want 401 pop_invalid", err)
	}

	// 8. Expired challenge is refused with 401 pop_expired.
	chExp, err := rawClient.GetBundleChallenge(ctx, net1.auth1Cfg, &csync.GetBundleChallengeRequest{
		Version: csync.ProtocolVersion, NetworkID: net1.netID[:], DeviceID: net1.dev1ID,
	}, tok1)
	if err != nil {
		t.Fatal(err)
	}
	proofExp, err := pop.BuildProof(dev1Key.Private[:], chExp.Box, chExp.ChallengeID, chExp.ExpiresAt, binding1)
	if err != nil {
		t.Fatal(err)
	}
	net1.clk.ms.Add(31_000)
	_, err = rawClient.GetBundle(ctx, net1.auth1Cfg, &csync.GetBundleRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: net1.netID[:],
		Audience:  csync.Audience{Kind: csync.AudienceDevice, ID: net1.dev1ID},
		Pop:       &csync.BundlePop{ChallengeID: chExp.ChallengeID, Proof: proofExp[:]},
	}, tok1)
	if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusUnauthorized || ae.Code != csync.CodePopExpired {
		t.Fatalf("expired challenge err = %v, want 401 pop_expired", err)
	}

	// 9. Legacy third-party subscription links keep working unchanged (including
	// for manual=true devices that are refused on GetBundleChallenge/GetBundle).
	_, err = rawClient.GetBundleChallenge(ctx, net1.auth1Cfg, &csync.GetBundleChallengeRequest{
		Version: csync.ProtocolVersion, NetworkID: net1.netID[:], DeviceID: net1.manualID,
	}, tokManual)
	if !errors.As(err, &ae) || ae.HTTPStatus != http.StatusForbidden || ae.Code != csync.CodeForbidden {
		t.Fatalf("manual device GetBundleChallenge err = %v, want 403 forbidden", err)
	}
	tlsCfg, err := rawClient.TLSConfigFor(net1.auth1Cfg)
	if err != nil {
		t.Fatal(err)
	}
	subClient := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	defer subClient.CloseIdleConnections()

	for _, dev := range [][]byte{net1.dev1ID, net1.manualID} {
		_, subTok, err := csync.SubToken(net1.secrets.SubSecret[:], net1.userID, dev)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := subClient.Get(net1.auth1Cfg.URL + csync.PathGetSubscription + "/" + subTok + "?format=links")
		if err != nil {
			t.Fatalf("GetSubscription(%s): %v", dev, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GetSubscription(%s) status = %d, want 200", dev, resp.StatusCode)
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(body)))
		if err != nil || !strings.Contains(string(decoded), "vless://") {
			t.Fatalf("GetSubscription(%s) decoded = %q (%v), want vless:// share URI", dev, decoded, err)
		}
	}
}
