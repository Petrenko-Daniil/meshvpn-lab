package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"

	"meshvpn.local/client/enroll"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/path"
	csync "meshvpn.local/core/sync"
	"meshvpn.local/server/authority"
)

// TestBundleUpdateAutoPickup covers tracker task MESH-368, sub-task 3 (the
// 2026-12-24 MVP acceptance run, MESH-321, cell 6 "bundle update": BLOCKED,
// never exercised end to end). It proves the gap the acceptance report
// described verbatim: "the authority signs a new bundle after some state
// change -> an already-running client picks it up automatically", using
// the client's real automatic background updater (client/enroll.Updater,
// the same type cmd/meshvpn/bgupdate.go's startBundleUpdater wires into
// `meshvpn up`/`run`), not a manual one-shot `meshvpn bundle update` /
// Manager.Update call (that path is already covered by
// authority_backup_restore_doc_test.go and TestInstallDocEndToEnd).
//
// Interval note: client/enroll/updater.go's DefaultUpdateInterval is 5
// minutes and cmd/meshvpn's startBundleUpdater never overrides it (no CLI
// flag/config field exists to shorten it — confirmed by reading
// cmd/meshvpn/bgupdate.go and cmd/meshvpn/up.go). Waiting a real 5 minutes
// per run is wasteful of this task's token/time budget for a property this
// test can establish just as genuinely at a shorter interval, so this test
// constructs the real enroll.Updater type directly (identical struct/Run
// loop used in production, just not behind the `up`/`run` CLI) with
// Interval shortened to 2s and Jitter disabled, against a real HTTP
// authority.Server. This is explicitly a shortened interval, not the
// production default; the mechanism under test (Updater.Run's background
// polling loop noticing a changed seq and calling Apply with no explicit
// trigger from the test) is unchanged.
func TestBundleUpdateAutoPickup(t *testing.T) {
	clk := &popE2EClock{}
	clk.ms.Store(time.Now().UnixMilli())

	root := mustTestEd25519Key(t, 0xb0)
	admin := mustTestEd25519Key(t, 0xb1)
	issuer := mustTestEd25519Key(t, 0xb2)
	authSign := mustTestEd25519Key(t, 0xb3)
	entryASign := mustTestEd25519Key(t, 0xb4)
	entryBSign := mustTestEd25519Key(t, 0xb5)
	_, entryABoxPK, err := crypto.GenerateBoxKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, entryBBoxPK, err := crypto.GenerateBoxKey(rand.Reader)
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
	mkDef := func(k crypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		p := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: p[:], Role: role, Weight: weight, Scopes: scopes}
	}

	authID := mkID(authSign)
	entryAID := mkID(entryASign)
	entryBID := mkID(entryBSign)

	gen := &chain.AUM{
		Version: 1, Kind: chain.KindGenesis,
		Key:     mkDef(root, chain.RoleRoot, 100, chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "bundle-auto-pickup-e2e", ChainThreshold: 100},
		Created: 5000,
	}
	if err := gen.Sign(root); err != nil {
		t.Fatal(err)
	}
	genRaw, err := gen.Encode()
	if err != nil {
		t.Fatal(err)
	}
	netID, _ := gen.Hash()

	addAdmin := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: netID[:],
		Key:     mkDef(admin, chain.RoleAdmin, 10, "network:write", "nodes:write", "users:write"),
		Created: 5001,
	}
	if err := addAdmin.Sign(root); err != nil {
		t.Fatal(err)
	}
	addAdminRaw, err := addAdmin.Encode()
	if err != nil {
		t.Fatal(err)
	}
	h1, _ := addAdmin.Hash()

	addIss := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: h1[:],
		Key:     mkDef(issuer, chain.RoleService, 0, "awg:lease", "bundle:issue"),
		Created: 5002,
	}
	if err := addIss.Sign(root); err != nil {
		t.Fatal(err)
	}
	addIssRaw, err := addIss.Encode()
	if err != nil {
		t.Fatal(err)
	}
	head, _ := addIss.Hash()

	aums := [][]byte{genRaw, addAdminRaw, addIssRaw}

	adminPub := admin.Public()
	adminKID := chain.KeyIDOf(chain.KeyTypeEd25519, adminPub[:])
	var ops [][]byte
	var prevOp []byte
	var opSeq uint64
	addPutOp := func(entType uint8, entID []byte, fields map[uint64]any) []byte {
		opSeq++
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
			Seq:          opSeq,
			PrevByAuthor: prevOp,
			TrustHead:    head[:],
			Time:         hlc.New(clk.Now()+int64(opSeq), 0).Uint64(), //nolint:gosec // small test seq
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
		prevOp = h[:]
		ops = append(ops, raw)
		return raw
	}

	entryAPub := entryASign.Public()
	addPutOp(oplog.EntityNode, authID[:], map[uint64]any{oplog.NodeSignKey: authSign.Public(), oplog.NodeRoles: []string{"authority"}})
	profileID := []byte("prof-reality")
	addPutOp(oplog.EntityTransportProfile, profileID, map[uint64]any{
		oplog.ProfileProtocol: "vless",
		oplog.ProfileParams: map[string]any{
			"flow":     "xtls-rprx-vision",
			"security": "reality",
			"sni":      "example.net",
		},
	})
	addPutOp(oplog.EntityNode, entryAID[:], map[uint64]any{
		oplog.NodeSignKey: entryAPub[:],
		oplog.NodeBoxKey:  entryABoxPK[:],
		oplog.NodeRoles:   []string{"entry", "exit"},
		oplog.NodeOverlay: []byte{100, 64, 0, 20},
		oplog.NodeReality: map[uint64]any{
			1: bytes.Repeat([]byte{0x55}, 32),
			2: [][]byte{{0x01, 0x02}},
		},
		oplog.NodeEndpoints: []map[uint64]any{{
			1: []byte("epA"),
			2: []byte{198, 51, 100, 40},
			3: uint64(443),
			4: profileID,
			5: []byte("default"),
		}},
	})

	userA := bytes.Repeat([]byte{0xb9}, 16)
	dev1ID := []byte("dev-auto-pickup")

	devDir := t.TempDir()
	dev1PK, err := enroll.GenerateKey(devDir, false)
	if err != nil {
		t.Fatal(err)
	}
	addPutOp(oplog.EntityUser, userA, map[uint64]any{oplog.UserStatus: uint64(1), oplog.UserCredGen: uint64(0)})
	addPutOp(oplog.EntityDevice, dev1ID, map[uint64]any{
		oplog.DeviceUser: userA, oplog.DeviceBoxKey: dev1PK[:], oplog.DeviceKind: uint64(3),
		oplog.DeviceSlot: uint64(0), oplog.DeviceSlotGen: uint64(0),
	})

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

	master := bytes.Repeat([]byte{0xba}, 32)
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

	limits := csync.DefaultRateLimits()
	limits.GetBundle = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
	limits.GetBundleChallenge = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
	limits.GetBundleChallengePreAuth = csync.RateLimitRule{RatePerMin: 600, Burst: 100}

	srv, err := authority.NewServer(authority.ServerConfig{
		NetworkID: netID, AuthorityID: authID, SignKey: authSign, IssuerKey: issuer,
		ListenAddr: "127.0.0.1:0", Store: st, Clock: clk, Rand: popE2ERand{},
		RateLimiter: csync.NewRateLimiter(clk, limits), ChallengeTTL: 30 * time.Second,
		Secrets: sec, LeaseInterval: -1,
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

	authPub := authSign.Public()
	authCfg := enroll.Authority{URL: "https://" + srv.Addr(), PinKey: hex.EncodeToString(authPub[:])}

	_, tok1, err := csync.BundleToken(sec.SubSecret[:], userA, dev1ID)
	if err != nil {
		t.Fatal(err)
	}
	inv := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(netID[:]),
		DeviceID:    hex.EncodeToString(dev1ID),
		BundleToken: tok1,
		Authorities: []enroll.Authority{authCfg},
	}
	mgr := enroll.NewManager(devDir)
	mgr.Store.WithClock(func() time.Time { return time.UnixMilli(clk.Now()) })
	if _, err := mgr.Enroll(context.Background(), inv, false); err != nil {
		t.Fatalf("enroll: %v", err)
	}

	entryAHex := hex.EncodeToString(entryAID[:])
	entryBHex := hex.EncodeToString(entryBID[:])
	findPath := func(cands []path.Candidate, nodeHex string) bool {
		for _, c := range cands {
			if len(c.Spec.Hops) > 0 && c.Spec.Hops[0].Node == nodeHex {
				return true
			}
		}
		return false
	}

	// applied carries every candidate set the real background Updater puts
	// into service, in order, with no manual Update() calls from the test.
	type appliedRound struct {
		at    time.Time
		cands []path.Candidate
	}
	appliedCh := make(chan appliedRound, 16)
	apply := func(_ context.Context, b *enroll.ActiveBundle) error {
		cands, err := pathconf.FromBundle(b.Verified.View, b.Verified.Creds, b.NowHLC)
		if err != nil {
			return err
		}
		appliedCh <- appliedRound{at: time.Now(), cands: cands.Candidates()}
		return nil
	}

	u := &enroll.Updater{
		Manager:  mgr,
		Apply:    apply,
		Interval: 2 * time.Second,
		Jitter:   -1, // disabled, for a deterministic measurement
	}
	updaterCtx, updaterCancel := context.WithCancel(context.Background())
	t.Cleanup(updaterCancel)
	go u.Run(updaterCtx)

	// First round: the already-enrolled bundle, with only entryA.
	var first appliedRound
	select {
	case first = <-appliedCh:
	case <-time.After(10 * time.Second):
		t.Fatal("background updater did not apply the initial bundle within 10s")
	}
	if !findPath(first.cands, entryAHex) {
		t.Fatalf("initial auto-applied candidates missing entryA: %+v", first.cands)
	}
	if findPath(first.cands, entryBHex) {
		t.Fatalf("initial auto-applied candidates already have entryB: %+v", first.cands)
	}

	// Real state change: the admin adds a second entry node and the
	// authority signs a new bundle for it, exactly as `meshctl node add` +
	// `meshctl sync push` would via the admin workspace.
	stateChangeAt := time.Now()
	entryBPub := entryBSign.Public()
	newNodeOp := addPutOp(oplog.EntityNode, entryBID[:], map[uint64]any{
		oplog.NodeSignKey: entryBPub[:],
		oplog.NodeBoxKey:  entryBBoxPK[:],
		oplog.NodeRoles:   []string{"entry", "exit"},
		oplog.NodeOverlay: []byte{100, 64, 0, 21},
		oplog.NodeReality: map[uint64]any{
			1: bytes.Repeat([]byte{0x66}, 32),
			2: [][]byte{{0x03, 0x04}},
		},
		oplog.NodeEndpoints: []map[uint64]any{{
			1: []byte("epB"),
			2: []byte{198, 51, 100, 41},
			3: uint64(443),
			4: profileID,
			5: []byte("default"),
		}},
	})
	if _, err := st.IngestOp(netID, newNodeOp); err != nil {
		t.Fatalf("ingest new-node op: %v", err)
	}
	srv.InvalidateBundles()

	// Do not call mgr.Update ourselves: wait for the real background
	// Updater to notice and apply the new bundle on its own schedule.
	deadline := time.After(30 * time.Second)
	for {
		select {
		case r := <-appliedCh:
			if findPath(r.cands, entryBHex) {
				t.Logf("MEASURED: background Updater (shortened Interval=2s) auto-applied the new node %.3fs after the state change, with no manual trigger from the test",
					r.at.Sub(stateChangeAt).Seconds())
				if !findPath(r.cands, entryAHex) {
					t.Fatalf("auto-applied candidates after state change lost entryA: %+v", r.cands)
				}
				return
			}
		case <-deadline:
			t.Fatal("background updater did not auto-pick-up the new node within 30s of the state change")
		}
	}
}
