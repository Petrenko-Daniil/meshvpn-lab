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

// TestNodeRevokeDropsCandidateAndFailsOver covers tracker task MESH-363: an
// operator who must cut a censored/blocked node loose (meshctl node revoke,
// core/internal/meshctl's BuildNodeRevokeBody) needs an already-enrolled
// client, routing through that node, to fail over to a remaining node without
// any manual per-client re-enrollment.
//
// Unlike authority_failover_revocation_test.go (which revokes a device's
// credential/slot and checks that its own subscription/bundle access is
// denied), this test revokes a *node* that a different, unrelated device is
// actively routing through, and checks the two steps of the "recovery" path
// end to end:
//
//  1. Config-log propagation: oplog.ActionRevoke on the node's EntityNode
//     (the same primitive core/oplog already exposes for nodes,
//     {EntityNode, ActionRevoke}: "nodes:revoke") removes it from the
//     authority's compiled ClientView (core/compile's generic
//     revoked-entities-are-absent rule, oplog/log.go's entityAcc.publish)
//     without any node/server-specific code: the device's next bundle update
//     no longer offers it as a path.
//  2. Client-side failover: core/path's kernel (contract C10, SetPaths) drops
//     the primary path immediately when the candidate set no longer contains
//     it (ReasonPathsChanged), rather than waiting for a live connectivity
//     failure, and the client's next connection routes through the remaining
//     node.
//
// The revoke op is ingested directly into the authority's own store, the same
// idiom authority_failover_revocation_test.go uses for device revocation
// (meshctl itself only wraps BuildNodeRevokeBody + the same signed-op submit
// path already exercised by core/internal/meshctl's own CLI tests).
func TestNodeRevokeDropsCandidateAndFailsOver(t *testing.T) {
	clk := &popE2EClock{}
	clk.ms.Store(time.Now().UnixMilli())

	root := mustTestEd25519Key(t, 0xd0)
	admin := mustTestEd25519Key(t, 0xd1)
	issuer := mustTestEd25519Key(t, 0xd2)
	authSign := mustTestEd25519Key(t, 0xd3)
	entryASign := mustTestEd25519Key(t, 0xd4)
	entryBSign := mustTestEd25519Key(t, 0xd5)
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
		Params:  &chain.Params{NetworkName: "node-revoke-e2e", ChainThreshold: 100},
		Created: 4000,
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
		Key:     mkDef(admin, chain.RoleAdmin, 10, "network:write", "nodes:revoke", "nodes:write", "users:write"),
		Created: 4001,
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
		Created: 4002,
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
	addPutOp := func(entType uint8, entID []byte, fields map[uint64]any) {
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
	}
	// buildRevokeOp mirrors authority_failover_revocation_test.go's
	// buildRevokeOp: the wire encoding of an ActionRevoke op, chained after
	// whatever addPutOp produced so far but not replayed into newStore()'s
	// initial set, so the caller can ingest it directly into the live
	// authority's store as an admin's meshctl node revoke would.
	buildRevokeOp := func(entType uint8, entID []byte) []byte {
		opSeq++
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
				Action: oplog.ActionRevoke,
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
		return raw
	}

	authPub := authSign.Public()
	entryAPub := entryASign.Public()
	entryBPub := entryBSign.Public()

	addPutOp(oplog.EntityNode, authID[:], map[uint64]any{oplog.NodeSignKey: authPub[:], oplog.NodeRoles: []string{"authority"}})
	profileID := []byte("prof-reality")
	addPutOp(oplog.EntityTransportProfile, profileID, map[uint64]any{
		oplog.ProfileProtocol: "vless",
		oplog.ProfileParams: map[string]any{
			"flow":     "xtls-rprx-vision",
			"security": "reality",
			"sni":      "example.net",
		},
	})
	// Two entry nodes the client can route through; entryA is the one that
	// gets revoked mid-scenario.
	addPutOp(oplog.EntityNode, entryAID[:], map[uint64]any{
		oplog.NodeSignKey: entryAPub[:],
		oplog.NodeBoxKey:  entryABoxPK[:],
		oplog.NodeRoles:   []string{"entry", "exit"},
		oplog.NodeOverlay: []byte{100, 64, 0, 10},
		oplog.NodeReality: map[uint64]any{
			1: bytes.Repeat([]byte{0x33}, 32),
			2: [][]byte{{0x01, 0x02}},
		},
		oplog.NodeEndpoints: []map[uint64]any{{
			1: []byte("epA"),
			2: []byte{198, 51, 100, 30},
			3: uint64(443),
			4: profileID,
			5: []byte("default"),
		}},
	})
	addPutOp(oplog.EntityNode, entryBID[:], map[uint64]any{
		oplog.NodeSignKey: entryBPub[:],
		oplog.NodeBoxKey:  entryBBoxPK[:],
		oplog.NodeRoles:   []string{"entry", "exit"},
		oplog.NodeOverlay: []byte{100, 64, 0, 11},
		oplog.NodeReality: map[uint64]any{
			1: bytes.Repeat([]byte{0x44}, 32),
			2: [][]byte{{0x03, 0x04}},
		},
		oplog.NodeEndpoints: []map[uint64]any{{
			1: []byte("epB"),
			2: []byte{198, 51, 100, 31},
			3: uint64(443),
			4: profileID,
			5: []byte("default"),
		}},
	})

	userA := bytes.Repeat([]byte{0xa1}, 16)
	dev1ID := []byte("dev-honest")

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

	master := bytes.Repeat([]byte{0xd9}, 32)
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
		NetworkID:     netID,
		AuthorityID:   authID,
		SignKey:       authSign,
		IssuerKey:     issuer,
		ListenAddr:    "127.0.0.1:0",
		Store:         st,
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

	ctxCall := context.Background()
	if _, err := mgr.Enroll(ctxCall, inv, false); err != nil {
		t.Fatalf("enroll: %v", err)
	}

	loadCandidates := func() []path.Candidate {
		t.Helper()
		active, err := mgr.Store.LoadActiveVerified()
		if err != nil {
			t.Fatalf("LoadActiveVerified: %v", err)
		}
		nowHLC := hlc.New(clk.Now(), 0).Uint64()
		pc, err := pathconf.FromBundle(active.Verified.View, active.Verified.Creds, nowHLC)
		if err != nil {
			t.Fatalf("pathconf.FromBundle: %v", err)
		}
		return pc.Candidates()
	}

	entryAHex := hex.EncodeToString(entryAID[:])
	entryBHex := hex.EncodeToString(entryBID[:])
	findPath := func(cands []path.Candidate, nodeHex string) (path.PathID, bool) {
		for _, c := range cands {
			if len(c.Spec.Hops) > 0 && c.Spec.Hops[0].Node == nodeHex {
				return c.Spec.ID, true
			}
		}
		return "", false
	}

	// 1. Before revocation: both entries are offered as candidate paths.
	cands := loadCandidates()
	idA, okA := findPath(cands, entryAHex)
	idB, okB := findPath(cands, entryBHex)
	if !okA || !okB {
		t.Fatalf("expected candidate paths through both entryA (%s) and entryB (%s), got %+v", entryAHex, entryBHex, cands)
	}

	// The client's path kernel picks entryA first (it was added first, so it
	// gets the lower prior cost) and is actively routing through it.
	eng := path.New(path.DefaultConfig(), clk, popE2ERand{})
	eng.SetPaths(cands)
	dec1 := eng.Route(path.ConnMeta{Conn: 1, Network: path.NetTCP, Class: path.ClassInteractive})
	if dec1.Path != idA {
		t.Fatalf("initial primary path = %q, want entryA's path %q (cands=%+v)", dec1.Path, idA, cands)
	}
	if dec1.Reason != path.ReasonPrimary {
		t.Fatalf("initial decision reason = %q, want %q", dec1.Reason, path.ReasonPrimary)
	}

	// 2. The operator revokes entryA (meshctl node revoke --id <entryAHex>):
	// ingest the ActionRevoke op directly into the authority's own store, the
	// same idiom authority_failover_revocation_test.go uses for an admin op
	// that reached only this authority.
	revokeRaw := buildRevokeOp(oplog.EntityNode, entryAID[:])
	if _, err := st.IngestOp(netID, revokeRaw); err != nil {
		t.Fatalf("ingest node revoke op: %v", err)
	}
	srv.InvalidateBundles()

	// 3. Config-log propagation: the next bundle update no longer offers
	// entryA as a candidate path, while entryB (unaffected) still is.
	if _, err := mgr.Update(ctxCall); err != nil {
		t.Fatalf("update after node revoke: %v", err)
	}
	cands2 := loadCandidates()
	if _, stillThere := findPath(cands2, entryAHex); stillThere {
		t.Fatalf("revoked entryA is still offered as a candidate path: %+v", cands2)
	}
	idB2, okB2 := findPath(cands2, entryBHex)
	if !okB2 || idB2 != idB {
		t.Fatalf("expected entryB's path %q to still be offered, got %+v", idB, cands2)
	}

	// 4. Client-side failover: handing the new candidate set to the path
	// kernel drops the no-longer-offered path immediately (ReasonPathsChanged,
	// contract C10) and the next connection routes through the remaining
	// node, without waiting for any live connectivity failure.
	eng.SetPaths(cands2)
	dec2 := eng.Route(path.ConnMeta{Conn: 2, Network: path.NetTCP, Class: path.ClassInteractive})
	if dec2.Path != idB {
		t.Fatalf("post-revoke primary path = %q, want entryB's path %q", dec2.Path, idB)
	}
	switches := eng.Switches()
	if len(switches) == 0 || switches[len(switches)-1].To != idB || switches[len(switches)-1].Reason != path.ReasonPathsChanged {
		t.Fatalf("expected a switch to %q with reason %q, got %+v", idB, path.ReasonPathsChanged, switches)
	}
}
