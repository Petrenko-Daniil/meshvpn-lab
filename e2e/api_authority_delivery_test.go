package e2e_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	gosync "sync"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/pop"
	csync "meshvpn.local/core/sync"
	"meshvpn.local/server/authority"
)

// TestAPIAuthorityDeliveryEndToEnd proves the delivery chain from real
// meshvpn-api HTTP handlers (running as a compiled subprocess against SQLite)
// through a real server/authority.Server into node desired config (NodeSlots +
// NodeExtCreds) and sealed device bundles (GetBundleChallenge + PoP GetBundle).
//
// Two delegated key profiles are exercised against separate fresh API
// instances and databases (the root key is used strictly to seed the trust
// chain, node, transport profile, and gateway resource in the test fixture and
// is never passed to or held by any API process):
//
//  1. Hosted service key (RoleService, weight 0, scopes res:lease +
//     users:create, ADR-0041 addendum):
//     - create user -> reaches authority
//     - add native device (boxKey) -> visible in node bundle NodeSlots and
//     can fetch its own sealed device bundle via PoP
//     - assign gateway seat with beneficiaryUserId -> visible in node bundle
//     NodeExtCreds (with the device's UID/slot in AllowedUsers) and in the
//     device's sealed ClientView
//     - suspend / reactivate user -> node bundle drops / restores device slot
//     and device PoP bundle fetch is denied while suspended
//     - negative: revoke device and delete user are refused (HTTP 503) by the
//     users:create-only service key; signer:import rejects --role root, the
//     root key disguised as service, and a service key carrying users:write.
//
//  2. Delegated non-root admin key (RoleAdmin, weight 10, scopes res:lease +
//     users:write, no chain:*):
//     - create user, add native device, assign seat -> visible in node and
//     device bundles
//     - suspend / reactivate user -> node bundle drops / restores device slot
//     - revoke device -> node bundle drops device slot, device PoP bundle fetch
//     is denied, and seat AllowedUsers drops the revoked device
//     - delete (tombstone) user -> node bundle drops all slots for the user
//     - revoke seat -> node bundle NodeExtCreds drops the seat
//
// Both subtests assert that every post-fixture op in the authority's store was
// authored by the delegated key (never root), and that the root key seed never
// appears in the API SQLite database or logs.
func TestAPIAuthorityDeliveryEndToEnd(t *testing.T) {
	apiBin := buildMeshVPNAPIBinary(t)

	t.Run("ServiceKeyUsersCreateAndResLease", func(t *testing.T) {
		fx := newAPIAuthFixture(t, 0x10)
		defer fx.close()

		api := startAPIProcess(t, apiBin, fx, "service", fx.webKey)
		defer api.stop()

		// Negative signer:import checks against the real binary and authority.
		if err := api.tryImportSigner(hex.EncodeToString(fx.rootKey.Seed()), "root"); err == nil {
			t.Fatal("signer:import unexpectedly accepted --role root")
		}
		if err := api.tryImportSigner(hex.EncodeToString(fx.rootKey.Seed()), "service"); err == nil {
			t.Fatal("signer:import unexpectedly accepted root key as --role service")
		}
		if err := api.tryImportSigner(hex.EncodeToString(fx.badSvcKey.Seed()), "service"); err == nil {
			t.Fatal("signer:import unexpectedly accepted RoleService key carrying users:write")
		}

		token := api.login(t)

		// 1. Create user.
		userID := api.createUser(t, token, "alice")

		// 2. Add native device with boxKey.
		devSK, devPK, err := crypto.GenerateBoxKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		devID := api.createDevice(t, token, userID, "linux", "laptop", hex.EncodeToString(devPK[:]))

		wantUID := fx.mustUID(t, userID)
		nb := fx.fetchNodeBundle(t)
		assertNodeHasSlot(t, nb, wantUID, 0, true)

		st, devVer, errCode := fx.fetchDeviceBundle(t, userID, devID, devSK)
		if st != http.StatusOK || devVer == nil || devVer.View == nil {
			t.Fatalf("device bundle after create = (%d, %q, %v), want 200 with view", st, errCode, devVer)
		}
		if len(devVer.View.Entries) != 1 || devVer.View.Entries[0].Port != 443 {
			t.Fatalf("device view entries = %+v, want 1 entry on port 443", devVer.View.Entries)
		}

		// 3. Assign gateway seat with beneficiaryUserId.
		seatID := api.assignSeat(t, token, fx.resIDHex, 0, fx.entryIDHex, userID)
		nb = fx.fetchNodeBundle(t)
		assertNodeHasExtSeat(t, nb, fx.resID, 0, true)
		if len(nb.ExtOutbounds[0].AllowedUsers) != 1 {
			t.Fatalf("expected 1 allowed user on seat 0, got %v", nb.ExtOutbounds[0].AllowedUsers)
		}

		st, devVer, errCode = fx.fetchDeviceBundle(t, userID, devID, devSK)
		if st != http.StatusOK || devVer == nil || devVer.View == nil {
			t.Fatalf("device bundle after seat assign = (%d, %q)", st, errCode)
		}
		if !viewHasExtExit(devVer.View, fx.resID, 0) {
			t.Fatalf("device ClientView missing assigned gateway seat exit: nodes=%+v", devVer.View.Nodes)
		}

		// 4. Suspend user -> node drops slot, device bundle denied.
		api.patchUserStatus(t, token, userID, "suspended")
		nb = fx.fetchNodeBundle(t)
		assertNodeHasSlot(t, nb, wantUID, 0, false)
		assertNodeHasExtSeat(t, nb, fx.resID, 0, true)
		if len(nb.ExtOutbounds[0].AllowedUsers) != 0 {
			t.Fatalf("expected 0 allowed users while beneficiary suspended, got %v", nb.ExtOutbounds[0].AllowedUsers)
		}
		st, _, errCode = fx.fetchDeviceBundle(t, userID, devID, devSK)
		if st != http.StatusUnauthorized && st != http.StatusForbidden {
			t.Fatalf("suspended user device bundle status = %d (code=%q), want 401/403", st, errCode)
		}

		// 5. Reactivate user -> node restores slot, device bundle succeeds again.
		api.patchUserStatus(t, token, userID, "active")
		nb = fx.fetchNodeBundle(t)
		assertNodeHasSlot(t, nb, wantUID, 0, true)
		st, _, errCode = fx.fetchDeviceBundle(t, userID, devID, devSK)
		if st != http.StatusOK {
			t.Fatalf("reactivated user device bundle status = %d (code=%q), want 200", st, errCode)
		}

		// 6. ADR-0041 addendum: users:create-only service key cannot revoke
		// devices or delete users (fails closed with 503).
		if got := api.doStatus(t, token, http.MethodDelete, "/api/v1/networks/"+fx.netIDHex+"/devices/"+devID, nil); got != http.StatusServiceUnavailable {
			t.Fatalf("DELETE device with users:create service key = %d, want 503", got)
		}
		if got := api.doStatus(t, token, http.MethodDelete, "/api/v1/networks/"+fx.netIDHex+"/users/"+userID, nil); got != http.StatusServiceUnavailable {
			t.Fatalf("DELETE user with users:create service key = %d, want 503", got)
		}

		// Revoking the seat succeeds under res:lease.
		api.revokeSeat(t, token, fx.resIDHex, seatID)
		nb = fx.fetchNodeBundle(t)
		assertNodeHasExtSeat(t, nb, fx.resID, 0, false)

		fx.assertAllNewOpsAuthoredBy(t, fx.webKey)
		api.assertNoRootKeyStored(t, hex.EncodeToString(fx.rootKey.Seed()), fx.rootKey.Seed())
	})

	t.Run("DelegatedAdminKeyFullLifecycle", func(t *testing.T) {
		fx := newAPIAuthFixture(t, 0x50)
		defer fx.close()

		api := startAPIProcess(t, apiBin, fx, "admin", fx.adminAPIKey)
		defer api.stop()

		token := api.login(t)

		// 1. Create user and two native devices.
		userID := api.createUser(t, token, "bob")
		dev0SK, dev0PK, err := crypto.GenerateBoxKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		dev1SK, dev1PK, err := crypto.GenerateBoxKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		dev0ID := api.createDevice(t, token, userID, "windows", "desktop", hex.EncodeToString(dev0PK[:]))
		dev1ID := api.createDevice(t, token, userID, "linux", "laptop", hex.EncodeToString(dev1PK[:]))

		wantUID := fx.mustUID(t, userID)
		nb := fx.fetchNodeBundle(t)
		assertNodeHasSlot(t, nb, wantUID, 0, true)
		assertNodeHasSlot(t, nb, wantUID, 1, true)

		if st, _, code := fx.fetchDeviceBundle(t, userID, dev0ID, dev0SK); st != http.StatusOK {
			t.Fatalf("dev0 bundle before revoke = %d (%q), want 200", st, code)
		}
		if st, _, code := fx.fetchDeviceBundle(t, userID, dev1ID, dev1SK); st != http.StatusOK {
			t.Fatalf("dev1 bundle before revoke = %d (%q), want 200", st, code)
		}

		// 2. Assign gateway seat to beneficiary user.
		seatID := api.assignSeat(t, token, fx.resIDHex, 0, fx.entryIDHex, userID)
		nb = fx.fetchNodeBundle(t)
		assertNodeHasExtSeat(t, nb, fx.resID, 0, true)
		if len(nb.ExtOutbounds[0].AllowedUsers) != 2 {
			t.Fatalf("expected 2 allowed users on seat 0, got %v", nb.ExtOutbounds[0].AllowedUsers)
		}

		// 3. Suspend and reactivate user.
		api.patchUserStatus(t, token, userID, "suspended")
		nb = fx.fetchNodeBundle(t)
		assertNodeHasSlot(t, nb, wantUID, 0, false)
		assertNodeHasSlot(t, nb, wantUID, 1, false)
		if st, _, code := fx.fetchDeviceBundle(t, userID, dev0ID, dev0SK); st != http.StatusUnauthorized && st != http.StatusForbidden {
			t.Fatalf("dev0 bundle while user suspended = %d (%q), want 401/403", st, code)
		}

		api.patchUserStatus(t, token, userID, "active")
		nb = fx.fetchNodeBundle(t)
		assertNodeHasSlot(t, nb, wantUID, 0, true)
		assertNodeHasSlot(t, nb, wantUID, 1, true)

		// 4. Revoke device 0 -> slot 0 gone, dev0 denied, slot 1 still active.
		api.revokeDevice(t, token, dev0ID)
		nb = fx.fetchNodeBundle(t)
		assertNodeHasSlot(t, nb, wantUID, 0, false)
		assertNodeHasSlot(t, nb, wantUID, 1, true)
		assertNodeHasExtSeat(t, nb, fx.resID, 0, true)
		if len(nb.ExtOutbounds[0].AllowedUsers) != 1 {
			t.Fatalf("expected 1 allowed user after dev0 revoke, got %v", nb.ExtOutbounds[0].AllowedUsers)
		}
		if st, _, code := fx.fetchDeviceBundle(t, userID, dev0ID, dev0SK); st != http.StatusUnauthorized && st != http.StatusForbidden {
			t.Fatalf("revoked dev0 bundle status = %d (%q), want 401/403", st, code)
		}
		if st, _, code := fx.fetchDeviceBundle(t, userID, dev1ID, dev1SK); st != http.StatusOK {
			t.Fatalf("dev1 bundle after dev0 revoke = %d (%q), want 200", st, code)
		}

		// 5. Delete (tombstone) user -> slot 1 gone, dev1 denied, seat has 0 allowed users.
		api.deleteUser(t, token, userID)
		nb = fx.fetchNodeBundle(t)
		assertNodeHasSlot(t, nb, wantUID, 0, false)
		assertNodeHasSlot(t, nb, wantUID, 1, false)
		assertNodeHasExtSeat(t, nb, fx.resID, 0, true)
		if len(nb.ExtOutbounds[0].AllowedUsers) != 0 {
			t.Fatalf("expected 0 allowed users after user delete, got %v", nb.ExtOutbounds[0].AllowedUsers)
		}
		if st, _, code := fx.fetchDeviceBundle(t, userID, dev1ID, dev1SK); st != http.StatusUnauthorized && st != http.StatusForbidden {
			t.Fatalf("deleted user dev1 bundle status = %d (%q), want 401/403", st, code)
		}

		// 6. Revoke seat -> node bundle drops NodeExtCreds for seat 0.
		api.revokeSeat(t, token, fx.resIDHex, seatID)
		nb = fx.fetchNodeBundle(t)
		assertNodeHasExtSeat(t, nb, fx.resID, 0, false)

		fx.assertAllNewOpsAuthoredBy(t, fx.adminAPIKey)
		api.assertNoRootKeyStored(t, hex.EncodeToString(fx.rootKey.Seed()), fx.rootKey.Seed())
	})
}

func buildMeshVPNAPIBinary(t *testing.T) string {
	t.Helper()
	apiDir, err := filepath.Abs(filepath.Join("..", "..", "api"))
	if err != nil {
		t.Fatalf("resolve api dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(apiDir, "go.mod")); err != nil {
		t.Fatalf("meshvpn-api module not found at %s: %v", apiDir, err)
	}
	binPath := filepath.Join(t.TempDir(), "meshvpn-api")
	cmd := exec.Command("go", "build", "-o", binPath, ".") // #nosec G204 -- test compiles local meshvpn-api binary into t.TempDir()
	cmd.Dir = apiDir
	cmd.Env = os.Environ()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build meshvpn-api: %v\n%s", err, out)
	}
	return binPath
}

type staticSnapshotSource struct {
	resID []byte
	snap  *extsub.ExternalSubSnapshot
}

func (s staticSnapshotSource) Snapshot(resourceID []byte) (*extsub.ExternalSubSnapshot, error) {
	if bytes.Equal(resourceID, s.resID) {
		return s.snap, nil
	}
	return nil, nil
}

type apiAuthFixture struct {
	clk         *popE2EClock
	rootKey     crypto.PrivateKey
	issuerKey   crypto.PrivateKey
	authKey     crypto.PrivateKey
	entryKey    crypto.PrivateKey
	webKey      crypto.PrivateKey
	badSvcKey   crypto.PrivateKey
	adminAPIKey crypto.PrivateKey

	entryBoxSK crypto.BoxPrivateKey
	entryBoxPK crypto.BoxPublicKey
	entryID    [32]byte
	entryIDHex string
	authID     [32]byte
	netID      chain.Hash
	netIDHex   string
	head       chain.Hash
	resID      []byte
	resIDHex   string
	secrets    authority.SecretsSnapshot
	store      *csync.MemStore
	srv        *authority.Server
	authURL    string
	authPub    ed25519.PublicKey
	nodeClient *http.Client
	anonClient *http.Client

	fixtureOpHashes map[oplog.Hash]bool
}

func newAPIAuthFixture(t *testing.T, seedBase byte) *apiAuthFixture {
	t.Helper()
	clk := &popE2EClock{}
	clk.ms.Store(time.Now().UTC().UnixMilli())
	nowSec := uint64(max(clk.Now()/1000, 0)) // #nosec G115 -- clamped non-negative Unix timestamp

	rootKey := mustTestEd25519Key(t, seedBase+1)
	issuerKey := mustTestEd25519Key(t, seedBase+2)
	authKey := mustTestEd25519Key(t, seedBase+3)
	entryKey := mustTestEd25519Key(t, seedBase+4)
	webKey := mustTestEd25519Key(t, seedBase+5)
	badSvcKey := mustTestEd25519Key(t, seedBase+6)
	adminAPIKey := mustTestEd25519Key(t, seedBase+7)

	entryBoxSK, entryBoxPK, err := crypto.GenerateBoxKey(rand.Reader)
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

	authID := mkID(authKey)
	entryID := mkID(entryKey)

	var aums [][]byte
	var prev chain.Hash
	addAUM := func(a *chain.AUM) chain.Hash {
		if prev != (chain.Hash{}) {
			a.Prev = prev[:]
		}
		if err := a.Sign(rootKey); err != nil {
			t.Fatal(err)
		}
		raw, err := a.Encode()
		if err != nil {
			t.Fatal(err)
		}
		h, err := a.Hash()
		if err != nil {
			t.Fatal(err)
		}
		aums = append(aums, raw)
		prev = h
		return h
	}

	nowHLC := hlc.New(clk.Now(), 0).Uint64()
	netID := addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     mkDef(rootKey, chain.RoleRoot, 100, chain.ScopeChain, "network:write", "nodes:write", "res:write", "users:write"),
		Params:  &chain.Params{NetworkName: "api-delivery-e2e", ChainThreshold: 100},
		Created: nowHLC,
	})
	addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     mkDef(issuerKey, chain.RoleService, 0, "awg:lease", "bundle:issue"),
		Created: nowHLC + 1,
	})
	addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     mkDef(webKey, chain.RoleService, 0, "res:lease", "users:create"),
		Created: nowHLC + 2,
	})
	addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     mkDef(badSvcKey, chain.RoleService, 0, "res:lease", "users:write"),
		Created: nowHLC + 3,
	})
	head := addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     mkDef(adminAPIKey, chain.RoleAdmin, 10, "res:lease", "users:write"),
		Created: nowHLC + 4,
	})

	store := csync.NewMemStore()
	if _, err := store.AddAUMsAtomic(aums); err != nil {
		t.Fatal(err)
	}

	rootPub := rootKey.Public()
	rootKID := chain.KeyIDOf(chain.KeyTypeEd25519, rootPub[:])
	resNonce := bytes.Repeat([]byte{seedBase + 0x30}, 16)
	resID := oplog.CreatorID(oplog.LabelResourceID, rootKID[:], resNonce)

	var opSeq uint64
	var prevOp []byte
	fixtureOpHashes := map[oplog.Hash]bool{}
	seedOp := func(entType uint8, entID []byte, fields map[uint64]any) {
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
			Author:       oplog.SignerID{Key: rootKID[:], Incarnation: 1},
			Seq:          opSeq,
			PrevByAuthor: prevOp,
			TrustHead:    head[:],
			Time:         hlc.New(clk.Now()+int64(opSeq), 0).Uint64(), // #nosec G115 -- small fixture op counter
			Body: oplog.OpBody{
				Entity: oplog.EntityRef{Type: entType, ID: entID},
				Action: oplog.ActionPut,
				Fields: f,
			},
		}
		if err := op.Sign(rootKey); err != nil {
			t.Fatal(err)
		}
		raw, err := op.Encode()
		if err != nil {
			t.Fatal(err)
		}
		h, err := op.Hash()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.IngestOp(netID, raw); err != nil {
			t.Fatalf("seed fixture op %d: %v", opSeq, err)
		}
		fixtureOpHashes[h] = true
		prevOp = h[:]
	}

	entryPub := entryKey.Public()
	seedOp(oplog.EntityTransportProfile, []byte("prof-reality"), map[uint64]any{
		oplog.ProfileProtocol: "vless",
		oplog.ProfileParams: map[string]any{
			"flow":     "xtls-rprx-vision",
			"security": "reality",
			"sni":      "example.net",
		},
	})
	seedOp(oplog.EntityNode, entryID[:], map[uint64]any{
		oplog.NodeSignKey: entryPub[:],
		oplog.NodeBoxKey:  entryBoxPK[:],
		oplog.NodeRoles:   []string{compile.RoleEntry, compile.RoleExit},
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
	seedOp(oplog.EntityResource, resID, map[uint64]any{
		oplog.ResourceLabel:        "ext-gw-1",
		oplog.ResourceProvider:     "example-provider",
		oplog.ResourceKind:         uint64(1),
		oplog.ResourceDelivery:     uint64(1),
		oplog.ResourceCapacityMode: uint64(1),
		oplog.ResourceCapacity:     uint64(4),
		oplog.ResourceCreatorKey:   rootKID[:],
		oplog.ResourceIDNonce:      resNonce,
		oplog.ResourceStatus:       uint64(1),
	})

	master := bytes.Repeat([]byte{seedBase + 0x40}, 32)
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
	var sec authority.SecretsSnapshot
	sec.SecretGen = 1
	sec.HasCredSecret = true
	sec.HasPseudoSecret = true
	sec.HasSubSecret = true
	copy(sec.CredSecret[:], credSec)
	copy(sec.PseudoSecret[:], pseudoSec)
	copy(sec.SubSecret[:], subSec)

	snap := &extsub.ExternalSubSnapshot{
		Version:    1,
		ResourceID: resID,
		FetchedAt:  nowSec,
		Health:     extsub.HealthActive,
		Endpoints: []extsub.ExternalEndpoint{{
			Ref:      bytes.Repeat([]byte{0x01}, 16),
			Protocol: "vless",
			Host:     "198.51.100.50",
			Port:     443,
		}},
	}
	limits := csync.DefaultRateLimits()
	limits.GetBundle = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
	limits.GetBundleChallenge = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
	limits.GetBundleChallengePreAuth = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
	limits.SubmitOpAdmin = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
	limits.SyncOps = csync.RateLimitRule{RatePerMin: 600, Burst: 100}
	limits.SyncDigest = csync.RateLimitRule{RatePerMin: 600, Burst: 100}

	authLogs := &lockedBuffer{}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("authority logs:\n%s", authLogs.String())
		}
	})
	authPort := reserveTestPort(t)
	srv, err := authority.NewServer(authority.ServerConfig{
		NetworkID:    netID,
		AuthorityID:  authID,
		SignKey:      authKey,
		IssuerKey:    issuerKey,
		ListenAddr:   fmt.Sprintf("127.0.0.1:%d", authPort),
		Store:        store,
		Clock:        clk,
		Rand:         popE2ERand{},
		RateLimiter:  csync.NewRateLimiter(clk, limits),
		ChallengeTTL: 30 * time.Second,
		BundleTTL:    5 * time.Minute,
		Secrets:      sec,
		Logger:       slog.New(slog.NewTextHandler(authLogs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Compiler: &authority.DefaultCompiler{
			Rand:      rand.Reader,
			Snapshots: staticSnapshotSource{resID: resID, snap: snap},
		},
	})
	if err != nil {
		t.Fatalf("authority.NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("authority.Start: %v", err)
	}
	authURL := "https://" + srv.Addr()
	authPubBytes := authKey.Public()
	authPub := ed25519.PublicKey(bytes.Clone(authPubBytes[:]))

	nodeClient := pinnedMTLSClient(t, authPub, entryKey)
	anonClient := subE2EPinnedTLSClient(authPub)

	return &apiAuthFixture{
		clk:             clk,
		rootKey:         rootKey,
		issuerKey:       issuerKey,
		authKey:         authKey,
		entryKey:        entryKey,
		webKey:          webKey,
		badSvcKey:       badSvcKey,
		adminAPIKey:     adminAPIKey,
		entryBoxSK:      entryBoxSK,
		entryBoxPK:      entryBoxPK,
		entryID:         entryID,
		entryIDHex:      hex.EncodeToString(entryID[:]),
		authID:          authID,
		netID:           netID,
		netIDHex:        hex.EncodeToString(netID[:]),
		head:            head,
		resID:           resID,
		resIDHex:        hex.EncodeToString(resID),
		secrets:         sec,
		store:           store,
		srv:             srv,
		authURL:         authURL,
		authPub:         authPub,
		nodeClient:      nodeClient,
		anonClient:      anonClient,
		fixtureOpHashes: fixtureOpHashes,
	}
}

func (fx *apiAuthFixture) close() {
	fx.nodeClient.CloseIdleConnections()
	fx.anonClient.CloseIdleConnections()
	_ = fx.srv.Close()
}

func (fx *apiAuthFixture) mustUID(t *testing.T, userIDHex string) []byte {
	t.Helper()
	uidBytes, err := hex.DecodeString(userIDHex)
	if err != nil {
		t.Fatalf("decode userID: %v", err)
	}
	uid, err := creds.UID(fx.secrets.PseudoSecret[:], fx.entryID[:], uidBytes)
	if err != nil {
		t.Fatalf("creds.UID: %v", err)
	}
	return uid
}

func (fx *apiAuthFixture) fetchNodeBundle(t *testing.T) *bundle.Verified {
	t.Helper()
	req := &csync.GetBundleRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: fx.netID[:],
		Audience:  csync.Audience{Kind: csync.AudienceNode, ID: fx.entryID[:]},
	}
	raw, err := req.Encode()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := fx.nodeClient.Post(fx.authURL+csync.PathGetBundle, "application/cbor", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("node GetBundle: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("node GetBundle status = %d, body = %x", resp.StatusCode, body)
	}
	gbResp, err := csync.DecodeGetBundleResponse(body)
	if err != nil {
		t.Fatalf("DecodeGetBundleResponse: %v", err)
	}
	if gbResp.Status != csync.BundleOK {
		t.Fatalf("node GetBundle status field = %q, want ok", gbResp.Status)
	}
	ver, err := bundle.Verify(gbResp.Bundle, bundle.Recipient{
		NetworkID: fx.netID[:],
		Kind:      bundle.AudienceNode,
		ID:        fx.entryID[:],
		BoxKey:    fx.entryBoxSK[:],
	}, nil, hlc.New(fx.clk.Now(), 0).Uint64())
	if err != nil {
		t.Fatalf("bundle.Verify(node): %v", err)
	}
	return ver
}

func (fx *apiAuthFixture) fetchDeviceBundle(t *testing.T, userIDHex, devIDHex string, devSK crypto.BoxPrivateKey) (int, *bundle.Verified, string) {
	t.Helper()
	userID, err := hex.DecodeString(userIDHex)
	if err != nil {
		t.Fatal(err)
	}
	devID, err := hex.DecodeString(devIDHex)
	if err != nil {
		t.Fatal(err)
	}
	_, bTok, err := csync.BundleToken(fx.secrets.SubSecret[:], userID, devID)
	if err != nil {
		t.Fatal(err)
	}

	chRaw, err := (&csync.GetBundleChallengeRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: fx.netID[:],
		DeviceID:  devID,
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	httpChReq, err := http.NewRequest(http.MethodPost, fx.authURL+csync.PathGetBundleChallenge, bytes.NewReader(chRaw))
	if err != nil {
		t.Fatal(err)
	}
	httpChReq.Header.Set("Content-Type", "application/cbor")
	httpChReq.Header.Set("Authorization", "Bearer "+bTok)
	chHTTPResp, err := fx.anonClient.Do(httpChReq)
	if err != nil {
		t.Fatalf("GetBundleChallenge: %v", err)
	}
	chBody, _ := io.ReadAll(chHTTPResp.Body)
	_ = chHTTPResp.Body.Close()
	if chHTTPResp.StatusCode != http.StatusOK {
		code := ""
		if er, derr := csync.DecodeErrorResponse(chBody); derr == nil {
			code = er.Code
		}
		return chHTTPResp.StatusCode, nil, code
	}
	chResp, err := csync.DecodeGetBundleChallengeResponse(chBody)
	if err != nil {
		t.Fatalf("DecodeGetBundleChallengeResponse: %v", err)
	}

	proof, err := pop.BuildProof(devSK[:], chResp.Box, chResp.ChallengeID, chResp.ExpiresAt, pop.RequestBinding{
		NetworkID:    fx.netID[:],
		AudienceKind: csync.AudienceDevice,
		AudienceID:   devID,
	})
	if err != nil {
		t.Fatalf("pop.BuildProof: %v", err)
	}
	gbRaw, err := (&csync.GetBundleRequest{
		Version:   csync.ProtocolVersion,
		NetworkID: fx.netID[:],
		Audience:  csync.Audience{Kind: csync.AudienceDevice, ID: devID},
		Pop: &csync.BundlePop{
			ChallengeID: chResp.ChallengeID,
			Proof:       proof[:],
		},
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	httpReq, err := http.NewRequest(http.MethodPost, fx.authURL+csync.PathGetBundle, bytes.NewReader(gbRaw))
	if err != nil {
		t.Fatal(err)
	}
	httpReq.Header.Set("Content-Type", "application/cbor")
	httpReq.Header.Set("Authorization", "Bearer "+bTok)
	resp, err := fx.anonClient.Do(httpReq)
	if err != nil {
		t.Fatalf("device GetBundle: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		code := ""
		if er, derr := csync.DecodeErrorResponse(body); derr == nil {
			code = er.Code
		}
		return resp.StatusCode, nil, code
	}
	gbResp, err := csync.DecodeGetBundleResponse(body)
	if err != nil {
		t.Fatalf("DecodeGetBundleResponse(device): %v", err)
	}
	ver, err := bundle.Verify(gbResp.Bundle, bundle.Recipient{
		NetworkID: fx.netID[:],
		Kind:      bundle.AudienceDevice,
		ID:        devID,
		BoxKey:    devSK[:],
	}, nil, hlc.New(fx.clk.Now(), 0).Uint64())
	if err != nil {
		t.Fatalf("bundle.Verify(device): %v", err)
	}
	return http.StatusOK, ver, ""
}

func (fx *apiAuthFixture) assertAllNewOpsAuthoredBy(t *testing.T, allowedKey crypto.PrivateKey) {
	t.Helper()
	allowedPub := allowedKey.Public()
	allowedKID := chain.KeyIDOf(chain.KeyTypeEd25519, allowedPub[:])
	rootPub := fx.rootKey.Public()
	rootKID := chain.KeyIDOf(chain.KeyTypeEd25519, rootPub[:])

	var checked int
	for _, h := range fx.store.OpHashes() {
		if fx.fixtureOpHashes[h] {
			continue
		}
		raws, ok := fx.store.GetOps(h)
		if !ok || len(raws) == 0 {
			t.Fatalf("missing op bytes for %x", h)
		}
		op, err := oplog.Decode(raws[0])
		if err != nil {
			t.Fatalf("decode op %x: %v", h, err)
		}
		if bytes.Equal(op.Author.Key, rootKID[:]) {
			t.Fatalf("op %x was authored by root key %x", h, rootKID)
		}
		if !bytes.Equal(op.Author.Key, allowedKID[:]) {
			t.Fatalf("op %x author = %x, want delegated key %x", h, op.Author.Key, allowedKID)
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("expected at least one API-authored op in authority store")
	}
}

func assertNodeHasSlot(t *testing.T, nb *bundle.Verified, uid []byte, slot uint64, want bool) {
	t.Helper()
	found := false
	if nb.Bundle.NodeSlots != nil {
		for _, s := range nb.Bundle.NodeSlots.Slots {
			if bytes.Equal(s.UID, uid) && s.Slot == slot {
				found = true
				break
			}
		}
	}
	if found != want {
		t.Fatalf("node bundle slot (uid=%x, slot=%d) present=%v, want %v", uid, slot, found, want)
	}
}

func assertNodeHasExtSeat(t *testing.T, nb *bundle.Verified, resID []byte, seatIdx uint16, want bool) {
	t.Helper()
	found := false
	for _, o := range nb.ExtOutbounds {
		if bytes.Equal(o.ResourceID, resID) && o.SeatIdx == seatIdx {
			found = true
			break
		}
	}
	if found != want {
		t.Fatalf("node bundle ext seat (res=%x, seat=%d) present=%v, want %v", resID, seatIdx, found, want)
	}
}

func viewHasExtExit(view *bundle.ClientView, resID []byte, seatIdx uint16) bool {
	wantRef := compile.ExtExitRef(resID, seatIdx)
	for _, n := range view.Nodes {
		if bytes.Equal(n.Ref, wantRef) {
			return true
		}
	}
	return false
}

func pinnedMTLSClient(t *testing.T, authSignPub ed25519.PublicKey, clientKey crypto.PrivateKey) *http.Client {
	t.Helper()
	stdPriv := ed25519.NewKeyFromSeed(clientKey.Seed())
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "meshvpn-node"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, stdPriv.Public(), stdPriv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: stdPriv}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:             tls.VersionTLS13,
				MaxVersion:             tls.VersionTLS13,
				InsecureSkipVerify:     true, // #nosec G402 -- pinned manually in VerifyConnection below
				SessionTicketsDisabled: true,
				Certificates:           []tls.Certificate{cert},
				VerifyConnection: func(cs tls.ConnectionState) error {
					if len(cs.PeerCertificates) == 0 {
						return fmt.Errorf("no server certificate")
					}
					pub, ok := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
					if !ok || !bytes.Equal(pub, authSignPub) {
						return fmt.Errorf("server sign_key pin mismatch")
					}
					return nil
				},
			},
		},
	}
}

type apiProcess struct {
	bin      string
	dbPath   string
	baseURL  string
	env      []string
	peers    string
	netIDHex string
	handle   string
	password string
	httpCli  *http.Client

	cmd     *exec.Cmd
	logBuf  lockedBuffer
	stopped bool
}

type lockedBuffer struct {
	mu  gosync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func startAPIProcess(t *testing.T, bin string, fx *apiAuthFixture, role string, signerKey crypto.PrivateKey) *apiProcess {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "api.sqlite")
	port := reserveTestPort(t)
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	appKeyBytes := make([]byte, 32)
	if _, err := rand.Read(appKeyBytes); err != nil {
		t.Fatal(err)
	}
	kekBytes := make([]byte, 32)
	if _, err := rand.Read(kekBytes); err != nil {
		t.Fatal(err)
	}
	peersRaw, err := json.Marshal([]map[string]any{{
		"url":      fx.authURL,
		"sign_key": hex.EncodeToString(fx.authPub),
		"enabled":  true,
		"priority": 0,
	}})
	if err != nil {
		t.Fatal(err)
	}

	env := append(os.Environ(),
		"APP_ENV=testing",
		"APP_DEBUG=false",
		"APP_KEY=base64:"+base64.StdEncoding.EncodeToString(appKeyBytes),
		"APP_URL="+baseURL,
		"SERVER_HOST=127.0.0.1",
		fmt.Sprintf("SERVER_PORT=%d", port),
		"DATABASE_URL=sqlite:"+dbPath,
		"CACHE_STORE=memory",
		"QUEUE_CONNECTION=sync",
		"BROADCAST_CONNECTION=discard",
		"LOG_CHANNEL=stderr",
		"LOG_LEVEL=warn",
		"OTEL_SDK_DISABLED=true",
		"BCRYPT_ROUNDS=4",
		"SIGNER_MASTER_KEY="+hex.EncodeToString(kekBytes),
	)

	p := &apiProcess{
		bin:      bin,
		dbPath:   dbPath,
		baseURL:  baseURL,
		env:      env,
		peers:    string(peersRaw),
		netIDHex: fx.netIDHex,
		handle:   "e2e-owner",
		password: "fake-test-password-e2e-123",
		httpCli:  &http.Client{Timeout: 10 * time.Second},
	}

	// 1. Run real migrations.
	p.mustRunCLI(t, "", "migrate", "--force")

	// 2. Seed network and resource rows in SQLite (no secrets or keys).
	seedNetworkAndResource(t, dbPath, fx.netIDHex, fx.resIDHex)

	// 3. Create operator via operator:create.
	p.mustRunCLI(t, p.password+"\n", "operator:create",
		"--handle", p.handle,
		"--role", "owner",
		"--network", fx.netIDHex,
		"--password-stdin",
	)

	// 4. Import delegated key (never root) via signer:import.
	if err := p.tryImportSigner(hex.EncodeToString(signerKey.Seed()), role); err != nil {
		t.Fatalf("signer:import (%s): %v", role, err)
	}

	// 5. Start real HTTP server subprocess.
	cmd := exec.Command(bin, "serve")
	cmd.Env = env
	cmd.Stdout = &p.logBuf
	cmd.Stderr = &p.logBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start meshvpn-api serve: %v", err)
	}
	p.cmd = cmd

	deadline := time.Now().Add(15 * time.Second)
	for {
		resp, err := p.httpCli.Get(baseURL + "/up")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			p.stop()
			t.Fatalf("meshvpn-api /up not ready: %v\nlogs:\n%s", err, p.logBuf.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	return p
}

func (p *apiProcess) mustRunCLI(t *testing.T, stdin string, args ...string) {
	t.Helper()
	cmd := exec.Command(p.bin, args...) // #nosec G204 -- test executes freshly built meshvpn-api binary
	cmd.Env = p.env
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("meshvpn-api %v failed: %v\n%s", args, err, out)
	}
}

func (p *apiProcess) tryImportSigner(seedHex, role string) error {
	cmd := exec.Command(p.bin, "signer:import", // #nosec G204 -- test executes freshly built meshvpn-api binary
		"--network", p.netIDHex,
		"--role", role,
		"--peers", p.peers,
		"--key-stdin",
	)
	cmd.Env = p.env
	cmd.Stdin = strings.NewReader(seedHex + "\n")
	out, err := cmd.CombinedOutput()
	if strings.Contains(string(out), seedHex) {
		return fmt.Errorf("signer:import leaked private key seed in output")
	}
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (p *apiProcess) stop() {
	if p.stopped {
		return
	}
	p.stopped = true
	p.httpCli.CloseIdleConnections()
	if p.cmd != nil && p.cmd.Process != nil {
		_ = p.cmd.Process.Signal(os.Interrupt)
		done := make(chan struct{})
		go func() {
			_ = p.cmd.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = p.cmd.Process.Kill()
			<-done
		}
	}
}

func (p *apiProcess) assertNoRootKeyStored(t *testing.T, rootSeedHex string, rootSeedRaw []byte) {
	t.Helper()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		data, err := os.ReadFile(p.dbPath + suffix) // #nosec G304 -- test inspects its own SQLite file under t.TempDir()
		if err != nil {
			continue
		}
		if bytes.Contains(data, []byte(rootSeedHex)) || bytes.Contains(data, rootSeedRaw) {
			t.Fatalf("root key material found in %s%s", p.dbPath, suffix)
		}
	}
	if strings.Contains(p.logBuf.String(), rootSeedHex) {
		t.Fatal("root key seed appeared in API process logs")
	}
}

func (p *apiProcess) doJSON(t *testing.T, token, method, path string, body any) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, p.baseURL+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := p.httpCli.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, out
}

func (p *apiProcess) doStatus(t *testing.T, token, method, path string, body any) int {
	t.Helper()
	status, _ := p.doJSON(t, token, method, path, body)
	return status
}

func (p *apiProcess) login(t *testing.T) string {
	t.Helper()
	status, body := p.doJSON(t, "", http.MethodPost, "/api/v1/auth/login", map[string]any{
		"networkId":  p.netIDHex,
		"handle":     p.handle,
		"credential": p.password,
	})
	if status != http.StatusOK {
		t.Fatalf("POST /auth/login = %d: %s", status, body)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.Token == "" {
		t.Fatalf("decode login response: err=%v body=%s", err, body)
	}
	return out.Token
}

func (p *apiProcess) createUser(t *testing.T, token, name string) string {
	t.Helper()
	status, body := p.doJSON(t, token, http.MethodPost, "/api/v1/networks/"+p.netIDHex+"/users", map[string]any{
		"displayName": name,
	})
	if status != http.StatusCreated {
		t.Fatalf("POST /users = %d: %s", status, body)
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.ID == "" {
		t.Fatalf("decode user response: err=%v body=%s", err, body)
	}
	return out.ID
}

func (p *apiProcess) patchUserStatus(t *testing.T, token, userID, statusVal string) {
	t.Helper()
	status, body := p.doJSON(t, token, http.MethodPatch, "/api/v1/networks/"+p.netIDHex+"/users/"+userID, map[string]any{
		"status": statusVal,
	})
	if status != http.StatusOK {
		t.Fatalf("PATCH /users/%s (%s) = %d: %s", userID, statusVal, status, body)
	}
}

func (p *apiProcess) deleteUser(t *testing.T, token, userID string) {
	t.Helper()
	status, body := p.doJSON(t, token, http.MethodDelete, "/api/v1/networks/"+p.netIDHex+"/users/"+userID, nil)
	if status != http.StatusNoContent {
		t.Fatalf("DELETE /users/%s = %d: %s", userID, status, body)
	}
}

func (p *apiProcess) createDevice(t *testing.T, token, userID, kind, label, boxKeyHex string) string {
	t.Helper()
	status, body := p.doJSON(t, token, http.MethodPost, "/api/v1/networks/"+p.netIDHex+"/users/"+userID+"/devices", map[string]any{
		"kind":   kind,
		"label":  label,
		"boxKey": boxKeyHex,
	})
	if status != http.StatusCreated {
		t.Fatalf("POST /devices = %d: %s", status, body)
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.ID == "" {
		t.Fatalf("decode device response: err=%v body=%s", err, body)
	}
	return out.ID
}

func (p *apiProcess) revokeDevice(t *testing.T, token, deviceID string) {
	t.Helper()
	status, body := p.doJSON(t, token, http.MethodDelete, "/api/v1/networks/"+p.netIDHex+"/devices/"+deviceID, nil)
	if status != http.StatusNoContent {
		t.Fatalf("DELETE /devices/%s = %d: %s", deviceID, status, body)
	}
}

func (p *apiProcess) assignSeat(t *testing.T, token, resID string, seatIdx uint64, nodeID, beneficiaryUserID string) string {
	t.Helper()
	payload := map[string]any{
		"seatIdx":    seatIdx,
		"holderKind": "node",
		"holderId":   nodeID,
	}
	if beneficiaryUserID != "" {
		payload["beneficiaryUserId"] = beneficiaryUserID
	}
	status, body := p.doJSON(t, token, http.MethodPost, "/api/v1/networks/"+p.netIDHex+"/resources/"+resID+"/seats", payload)
	if status != http.StatusCreated {
		t.Fatalf("POST /seats = %d: %s", status, body)
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.ID == "" {
		t.Fatalf("decode seat response: err=%v body=%s", err, body)
	}
	return out.ID
}

func (p *apiProcess) revokeSeat(t *testing.T, token, resID, seatID string) {
	t.Helper()
	status, body := p.doJSON(t, token, http.MethodDelete, "/api/v1/networks/"+p.netIDHex+"/resources/"+resID+"/seats/"+seatID, nil)
	if status != http.StatusNoContent {
		t.Fatalf("DELETE /seats/%s = %d: %s", seatID, status, body)
	}
}

func seedNetworkAndResource(t *testing.T, dbPath, netIDHex, resIDHex string) {
	t.Helper()
	const script = `
import sqlite3, sys, datetime
db_path, net_id, res_id = sys.argv[1], sys.argv[2], sys.argv[3]
now = datetime.datetime.now(datetime.timezone.utc)
ts = now.isoformat().replace("+00:00", "Z")
ms = int(now.timestamp() * 1000)
conn = sqlite3.connect(db_path)
conn.execute(
    "INSERT INTO networks (id, name, authority_node, region, peers_count, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    (net_id, "api-delivery-e2e", "192.0.2.10:8443", "eu-central", 1, ts, ts),
)
conn.execute(
    "INSERT INTO resources (network_id, resource_id, label, provider, kind, delivery, capacity_mode, capacity, source_gen, status, tags_json, updated_at_ms, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    (net_id, res_id, "ext-gw-1", "example-provider", "ext_sub", "gateway", "fixed", 4, 0, "active", "[]", ms, ts, ts),
)
conn.commit()
conn.close()
`
	cmd := exec.Command("python3", "-c", script, dbPath, netIDHex, resIDHex) // #nosec G204 -- constant script with parameterized sqlite args
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("seed sqlite network/resource: %v\n%s", err, out)
	}
}
