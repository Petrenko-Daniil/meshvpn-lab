//go:build with_utls && with_quic

package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"meshvpn.local/client/enroll"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	csync "meshvpn.local/core/sync"
	"meshvpn.local/server/authority"
)

// TestAuthorityFailoverRevocationAndExternalSubscription covers issue #19
// ("Authority reachability from censored networks"), accepted 2026-12-16,
// rule 2: an already-enrolled device must keep working through its own
// tunnel/direct path to whichever authority is reachable, even while another
// configured authority is down. This test keeps authority 2 unreachable from
// the start (loopback, connection refused after an immediate Close) and
// drives everything through the sole live authority 1:
//
//  1. An honest device enrolls and updates its bundle through the live
//     authority only.
//  2. A legacy/third-party (manual) subscription link keeps resolving
//     through the live authority.
//  3. A device belonging to a second, otherwise unrelated user is revoked
//     (oplog.ActionRevoke on its EntityDevice, the "credential/slot"
//     revocation primitive per core/oplog's scopes table and
//     server/authority/token_index.go's documented behaviour: "Unknown,
//     revoked, and suspended-user tokens are absent from the index"). The
//     revoke op is ingested directly into the live authority's own store,
//     exactly as it would be after a bootstrap/admin submit while the other
//     authority is unreachable, and the live authority alone must both serve
//     the still-valid devices and refuse the revoked one.
//
// No new timer/timeout/disconnect-after-N logic is exercised or added here;
// revocation is observed through the existing token-index and subscription
// paths only.
func TestAuthorityFailoverRevocationAndExternalSubscription(t *testing.T) {
	const (
		reqTimeout = 3 * time.Second
		bound      = 30 * time.Second
	)

	clk := &popE2EClock{}
	clk.ms.Store(time.Now().UnixMilli())

	root := mustTestEd25519Key(t, 0xc0)
	admin := mustTestEd25519Key(t, 0xc1)
	issuer := mustTestEd25519Key(t, 0xc2)
	auth1Sign := mustTestEd25519Key(t, 0xc3)
	auth2Sign := mustTestEd25519Key(t, 0xc4)
	entrySign := mustTestEd25519Key(t, 0xc5)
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
	mkDef := func(k crypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		p := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: p[:], Role: role, Weight: weight, Scopes: scopes}
	}

	auth1ID := mkID(auth1Sign)
	auth2ID := mkID(auth2Sign)
	entryID := mkID(entrySign)

	gen := &chain.AUM{
		Version: 1, Kind: chain.KindGenesis,
		Key:     mkDef(root, chain.RoleRoot, 100, chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "authority-revoke-e2e", ChainThreshold: 100},
		Created: 3000,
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
		Created: 3001,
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
		Created: 3002,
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
	// buildRevokeOp returns the wire encoding of an ActionRevoke op on the
	// given entity, chained after whatever addPutOp has produced so far, but
	// does not append it to ops/newStore()'s replay set: the caller ingests
	// it directly into the one live authority's store, as if it had been
	// submitted (or synced in) only there.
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

	a1Pub := auth1Sign.Public()
	a2Pub := auth2Sign.Public()
	entryPub := entrySign.Public()

	// Network entities: both authorities, one entry/exit node with a Reality
	// transport profile (needed to compile a non-empty vless:// subscription
	// link), a normal user with an honest device and a legacy/manual
	// (third-party subscription) device, and a second, independent user with
	// a single device that will be revoked later.
	addPutOp(oplog.EntityNode, auth1ID[:], map[uint64]any{oplog.NodeSignKey: a1Pub[:], oplog.NodeRoles: []string{"authority"}})
	addPutOp(oplog.EntityNode, auth2ID[:], map[uint64]any{oplog.NodeSignKey: a2Pub[:], oplog.NodeRoles: []string{"authority"}})
	profileID := []byte("prof-reality")
	addPutOp(oplog.EntityTransportProfile, profileID, map[uint64]any{
		oplog.ProfileProtocol: "vless",
		oplog.ProfileParams: map[string]any{
			"flow":     "xtls-rprx-vision",
			"security": "reality",
			"sni":      "example.net",
		},
	})
	addPutOp(oplog.EntityNode, entryID[:], map[uint64]any{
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
			2: []byte{198, 51, 100, 30},
			3: uint64(443),
			4: profileID,
			5: []byte("default"),
		}},
	})

	userA := bytes.Repeat([]byte{0xa1}, 16)
	userB := bytes.Repeat([]byte{0xb1}, 16)
	dev1ID := []byte("dev-honest")
	manualID := []byte("dev-manual")
	dev2ID := []byte("dev-other-user")

	devDir := t.TempDir()
	dev1PK, err := enroll.GenerateKey(devDir, false)
	if err != nil {
		t.Fatal(err)
	}
	dev2Dir := t.TempDir()
	dev2PK, err := enroll.GenerateKey(dev2Dir, false)
	if err != nil {
		t.Fatal(err)
	}

	addPutOp(oplog.EntityUser, userA, map[uint64]any{oplog.UserStatus: uint64(1), oplog.UserCredGen: uint64(0)})
	addPutOp(oplog.EntityDevice, dev1ID, map[uint64]any{
		oplog.DeviceUser: userA, oplog.DeviceBoxKey: dev1PK[:], oplog.DeviceKind: uint64(3),
		oplog.DeviceSlot: uint64(0), oplog.DeviceSlotGen: uint64(0),
	})
	addPutOp(oplog.EntityDevice, manualID, map[uint64]any{
		oplog.DeviceUser: userA, oplog.DeviceKind: uint64(4),
		oplog.DeviceSlot: uint64(1), oplog.DeviceSlotGen: uint64(0), oplog.DeviceManual: true,
	})
	addPutOp(oplog.EntityUser, userB, map[uint64]any{oplog.UserStatus: uint64(1), oplog.UserCredGen: uint64(0)})
	addPutOp(oplog.EntityDevice, dev2ID, map[uint64]any{
		oplog.DeviceUser: userB, oplog.DeviceBoxKey: dev2PK[:], oplog.DeviceKind: uint64(3),
		oplog.DeviceSlot: uint64(0), oplog.DeviceSlotGen: uint64(0),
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

	master := bytes.Repeat([]byte{0xc9}, 32)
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
	limits.GetSubscription = csync.RateLimitRule{RatePerMin: 600, Burst: 100}

	startAuth := func(id [32]byte, sign crypto.PrivateKey, st *csync.MemStore) *authority.Server {
		t.Helper()
		srv, err := authority.NewServer(authority.ServerConfig{
			NetworkID:     netID,
			AuthorityID:   id,
			SignKey:       sign,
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
		return srv
	}

	st1 := newStore()
	st2 := newStore()

	auth1 := startAuth(auth1ID, auth1Sign, st1)
	auth2 := startAuth(auth2ID, auth2Sign, st2)

	auth1Cfg := enroll.Authority{URL: "https://" + auth1.Addr(), PinKey: hex.EncodeToString(a1Pub[:])}
	auth2Cfg := enroll.Authority{URL: "https://" + auth2.Addr(), PinKey: hex.EncodeToString(a2Pub[:])}

	// Authority 2 is unreachable from the start of the scenario: closed right
	// after Start, its pinned address now refuses every connection.
	if err := auth2.Close(); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	// 1. Enroll the honest device with both authorities configured; only
	// authority 1 (the live one) can answer.
	_, tok1, err := csync.BundleToken(sec.SubSecret[:], userA, dev1ID)
	if err != nil {
		t.Fatal(err)
	}
	inv := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(netID[:]),
		DeviceID:    hex.EncodeToString(dev1ID),
		BundleToken: tok1,
		Authorities: []enroll.Authority{auth1Cfg, auth2Cfg},
	}
	mgr := enroll.NewManager(devDir)
	mgr.Store.WithClock(func() time.Time { return time.UnixMilli(clk.Now()) })
	mgr.Client.Timeout = reqTimeout

	start := time.Now()
	enrollRes, err := mgr.Enroll(ctx, inv, false)
	if err != nil {
		t.Fatalf("Enroll through the live authority (authority 2 down) failed after %s: %v", time.Since(start), err)
	}
	if time.Since(start) > bound {
		t.Fatalf("Enroll took %s, want at most %s", time.Since(start), bound)
	}
	if !strings.Contains(enrollRes.AuthorityURL, auth1.Addr()) {
		t.Fatalf("Enroll answered by %q, want the live authority %s", enrollRes.AuthorityURL, auth1.Addr())
	}

	// Bundle updates keep working through the live authority.
	auth1.InvalidateBundles()
	start = time.Now()
	updRes, err := mgr.Update(ctx)
	if err != nil {
		t.Fatalf("Update through the live authority (authority 2 down) failed after %s: %v", time.Since(start), err)
	}
	if time.Since(start) > bound {
		t.Fatalf("Update took %s, want at most %s", time.Since(start), bound)
	}
	if updRes.Status != enroll.UpdateUpdated && updRes.Status != enroll.UpdateNotModified {
		t.Fatalf("Update status = %q, want updated or not_modified", updRes.Status)
	}

	rawClient := enroll.NewAuthorityClient()
	tlsCfg, err := rawClient.TLSConfigFor(auth1Cfg)
	if err != nil {
		t.Fatal(err)
	}
	subClient := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	defer subClient.CloseIdleConnections()

	fetchSub := func(userID, devID []byte) (int, string) {
		t.Helper()
		_, subTok, err := csync.SubToken(sec.SubSecret[:], userID, devID)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := subClient.Get(auth1Cfg.URL + csync.PathGetSubscription + "/" + subTok + "?format=links")
		if err != nil {
			t.Fatalf("GetSubscription(%s): %v", devID, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(body)
	}

	// 2. Legacy/third-party subscription links keep resolving through the
	// live authority: the honest device's own link, and the manual
	// (non-enrolled, third-party) device sharing the same user.
	for _, devID := range [][]byte{dev1ID, manualID} {
		status, body := fetchSub(userA, devID)
		if status != http.StatusOK {
			t.Fatalf("GetSubscription(%s) before revocation status = %d, want 200", devID, status)
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(body))
		if err != nil || !strings.Contains(string(decoded), "vless://") {
			t.Fatalf("GetSubscription(%s) decoded = %q (%v), want vless:// share URI", devID, decoded, err)
		}
	}

	// The second user's device also resolves, before it is revoked.
	if status, body := fetchSub(userB, dev2ID); status != http.StatusOK {
		t.Fatalf("GetSubscription(dev2) before revocation status = %d body = %q, want 200", status, body)
	}

	// 3. Revoke the second user's device (credential/slot revocation) by
	// ingesting an ActionRevoke op directly into the live authority's own
	// store, exactly as would happen if an admin's op reached only this
	// authority while the other stayed down.
	revokeRaw := buildRevokeOp(oplog.EntityDevice, dev2ID)
	if _, err := st1.IngestOp(netID, revokeRaw); err != nil {
		t.Fatalf("ingest revoke op into the live authority's store: %v", err)
	}
	auth1.InvalidateBundles()

	// The revoked device's subscription link, and any of its credentials,
	// are now gone: server/authority/token_index.go documents that revoked
	// devices are absent from the token index.
	if status, body := fetchSub(userB, dev2ID); status != http.StatusNotFound {
		t.Fatalf("GetSubscription(dev2) after revocation status = %d body = %q, want 404", status, body)
	}

	// 4. Revocation of an unrelated user's device must not disturb the live
	// authority's service to everyone else: the honest device keeps updating
	// its bundle, and both still-valid subscription links keep resolving,
	// all through the sole live authority (authority 2 remains down
	// throughout this entire test).
	start = time.Now()
	updRes2, err := mgr.Update(ctx)
	if err != nil {
		t.Fatalf("Update after an unrelated device's revocation failed after %s: %v", time.Since(start), err)
	}
	if updRes2.Status != enroll.UpdateUpdated && updRes2.Status != enroll.UpdateNotModified {
		t.Fatalf("post-revocation Update status = %q, want updated or not_modified", updRes2.Status)
	}
	for _, devID := range [][]byte{dev1ID, manualID} {
		status, body := fetchSub(userA, devID)
		if status != http.StatusOK {
			t.Fatalf("GetSubscription(%s) after unrelated revocation status = %d, want 200", devID, status)
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(body))
		if err != nil || !strings.Contains(string(decoded), "vless://") {
			t.Fatalf("GetSubscription(%s) after unrelated revocation decoded = %q (%v), want vless:// share URI", devID, decoded, err)
		}
	}
}
