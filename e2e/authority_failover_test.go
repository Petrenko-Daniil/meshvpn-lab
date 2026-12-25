//go:build with_utls && with_quic

package e2e_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"meshvpn.local/client/enroll"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	corenode "meshvpn.local/core/node"
	"meshvpn.local/core/oplog"
	csync "meshvpn.local/core/sync"
	"meshvpn.local/server/authority"
	"meshvpn.local/server/config"
	srvnode "meshvpn.local/server/node"
)

// Issue #23: the network must keep working while any one authority is
// reachable. This test configures three authorities, two of them unreachable
// on loopback (one refused port, one blackhole that accepts TCP and never
// answers TLS) and one live authority placed at index 0, 1 or 2. Enrollment
// and bundle update must succeed through the live one within a bounded time.
//
// Today's client (client/enroll.Manager) walks the authority list in stored
// order, once per call; every unreachable entry costs at most one request
// timeout before the next one is tried.
func TestAuthorityFailoverOneReachableLoopback(t *testing.T) {
	const (
		// Per-request timeout for this test only; the production default is
		// csync.DefaultRequestTimeoutMs (15 s). Keeps the blackhole cost small.
		reqTimeout = 3 * time.Second
		// Generous bound: two blackholed entries at reqTimeout each, plus
		// the live round trips and slack for loaded machines.
		bound = 60 * time.Second
	)
	for live := range 3 {
		t.Run(fmt.Sprintf("live_at_index_%d", live), func(t *testing.T) {
			runAuthorityFailoverLoopback(t, live, reqTimeout, bound)
		})
	}
}

func runAuthorityFailoverLoopback(t *testing.T, liveIdx int, reqTimeout, bound time.Duration) {
	t.Helper()
	devDir := t.TempDir()
	devPK, err := enroll.GenerateKey(devDir, false)
	if err != nil {
		t.Fatal(err)
	}
	dev2Dir := t.TempDir()
	dev2PK, err := enroll.GenerateKey(dev2Dir, false)
	if err != nil {
		t.Fatal(err)
	}

	// Distinct seed base per subtest so the networks do not share keys.
	seedBases := [3]byte{150, 160, 170}
	net := buildPopE2ENetwork(t, seedBases[liveIdx], devPK, dev2PK)

	_, tok, err := csync.BundleToken(net.secrets.SubSecret[:], net.userID, net.dev1ID)
	if err != nil {
		t.Fatal(err)
	}

	refused := refusedLoopbackAuthority(t)
	blackhole := blackholeLoopbackAuthority(t)
	dead := []enroll.Authority{
		{URL: refused, PinKey: hex.EncodeToString(bytes.Repeat([]byte{0xd1}, 32))},
		{URL: blackhole, PinKey: hex.EncodeToString(bytes.Repeat([]byte{0xd2}, 32))},
	}
	list := make([]enroll.Authority, 0, 3)
	k := 0
	for i := range 3 {
		if i == liveIdx {
			list = append(list, net.auth1Cfg)
			continue
		}
		list = append(list, dead[k])
		k++
	}
	t.Logf("authority list: live=%s (index %d), refused=%s, blackhole=%s", net.auth1Cfg.URL, liveIdx, refused, blackhole)

	inv := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(net.netID[:]),
		DeviceID:    hex.EncodeToString(net.dev1ID),
		BundleToken: tok,
		Authorities: list,
	}

	ctx := context.Background()
	mgr := enroll.NewManager(devDir)
	mgr.Store.WithClock(func() time.Time { return time.UnixMilli(net.clk.Now()) })
	mgr.Client.Timeout = reqTimeout

	start := time.Now()
	enrollRes, err := mgr.Enroll(ctx, inv, false)
	enrollElapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Enroll through the only live authority (index %d of 3) failed after %s: %v", liveIdx, enrollElapsed, err)
	}
	if enrollElapsed > bound {
		t.Fatalf("Enroll took %s, want at most %s", enrollElapsed, bound)
	}
	if !strings.Contains(enrollRes.AuthorityURL, net.auth1.Addr()) {
		t.Fatalf("Enroll answered by %q, want the live authority %s", enrollRes.AuthorityURL, net.auth1.Addr())
	}
	t.Logf("Enroll: status=%s channel=%s in %s", enrollRes.Status, enrollRes.Channel, enrollElapsed)

	// Force the live authority to recompile so Update fetches a bundle again
	// rather than only confirming the current one.
	net.auth1.InvalidateBundles()
	start = time.Now()
	updRes, err := mgr.Update(ctx)
	updElapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Update through the only live authority (index %d of 3) failed after %s: %v", liveIdx, updElapsed, err)
	}
	if updElapsed > bound {
		t.Fatalf("Update took %s, want at most %s", updElapsed, bound)
	}
	if !strings.Contains(updRes.AuthorityURL, net.auth1.Addr()) {
		t.Fatalf("Update answered by %q, want the live authority %s", updRes.AuthorityURL, net.auth1.Addr())
	}
	if updRes.Status != enroll.UpdateUpdated && updRes.Status != enroll.UpdateNotModified {
		t.Fatalf("Update status = %q, want updated or not_modified", updRes.Status)
	}
	t.Logf("Update: status=%s in %s", updRes.Status, updElapsed)
}

// TestAuthorityFailoverNodeSyncGap closes the node-side gap noted in issue
// #23 and ADR-0042/0043: a node must keep syncing/serving while at least one
// authority is reachable. It builds a node entity in the trust chain, three
// independent authority.Server instances sharing identical chain/oplog
// content (loopback, no real network or VPN), and drives server/node.Daemon
// against all three with a fake ServerEngine standing in for meshbox so
// Engine.Apply (what would serve bundles to a client in production) can be
// observed directly.
//
//  1. All three authorities up: SyncOnce succeeds and applies a DesiredNode.
//  2. Two authorities killed, including the one the node is currently synced
//     through (list index 0): the store behind the sole survivor changes, and
//     SyncOnce must keep succeeding and keep compiling/applying through it.
//  3. The two killed authorities come back (same pinned address, caught up to
//     the survivor's current chain/ops) and the previously-sole survivor goes
//     down instead: SyncOnce must still succeed, now served by the recovered
//     authorities, proving the node resyncs once an authority is reachable
//     again.
func TestAuthorityFailoverNodeSyncGap(t *testing.T) {
	clk := &popE2EClock{}
	clk.ms.Store(time.Now().UnixMilli())

	root := mustTestEd25519Key(t, 0xb0)
	admin := mustTestEd25519Key(t, 0xb1)
	issuer := mustTestEd25519Key(t, 0xb2)
	auth1Sign := mustTestEd25519Key(t, 0xb3)
	auth2Sign := mustTestEd25519Key(t, 0xb4)
	auth3Sign := mustTestEd25519Key(t, 0xb5)
	nodeSign := mustTestEd25519Key(t, 0xb6)
	var nodeBoxSK crypto.BoxPrivateKey
	copy(nodeBoxSK[:], bytes.Repeat([]byte{0xb7}, 32))
	nodeBoxPK := nodeBoxSK.Public()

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
	auth3ID := mkID(auth3Sign)
	nodeID := mkID(nodeSign)

	gen := &chain.AUM{
		Version: 1, Kind: chain.KindGenesis,
		Key:     mkDef(root, chain.RoleRoot, 100, chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "node-failover-e2e", ChainThreshold: 100},
		Created: 2000,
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
		Key:     mkDef(admin, chain.RoleAdmin, 10, "network:write", "nodes:write"),
		Created: 2001,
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
		Created: 2002,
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
	addOp := func(st *csync.MemStore, entType uint8, entID []byte, fields map[uint64]any) {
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
		if st != nil {
			if _, ierr := st.IngestOp(netID, raw); ierr != nil {
				t.Fatal(ierr)
			}
		}
	}

	a1Pub := auth1Sign.Public()
	a2Pub := auth2Sign.Public()
	a3Pub := auth3Sign.Public()
	nodePub := nodeSign.Public()

	newStore := func() *csync.MemStore {
		st := csync.NewMemStore()
		for _, a := range aums {
			if _, _, aerr := st.AddAUM(a); aerr != nil {
				t.Fatal(aerr)
			}
		}
		for _, op := range ops {
			if _, ierr := st.IngestOp(netID, op); ierr != nil {
				t.Fatal(ierr)
			}
		}
		return st
	}
	// cloneStoreUpTo copies every AUM on the chain path to head and every op
	// currently known to src into a fresh MemStore, so a revived authority
	// starts caught up with whatever the survivor has accumulated.
	cloneStoreUpTo := func(src *csync.MemStore) *csync.MemStore {
		dst := csync.NewMemStore()
		path, perr := src.ChainPath(head)
		if perr != nil {
			t.Fatal(perr)
		}
		for _, raw := range path {
			if _, _, aerr := dst.AddAUM(raw); aerr != nil {
				t.Fatal(aerr)
			}
		}
		for _, h := range src.OpHashes() {
			copies, ok := src.GetOps(h)
			if !ok {
				continue
			}
			for _, raw := range copies {
				if _, ierr := dst.IngestOp(netID, raw); ierr != nil {
					t.Fatal(ierr)
				}
			}
		}
		return dst
	}

	// Build the authority and node EntityNode ops once; newStore() below
	// replays the full ops list into each authority's own MemStore, so all
	// three start out with identical chain/oplog content.
	addOp(nil, oplog.EntityNode, auth1ID[:], map[uint64]any{oplog.NodeSignKey: a1Pub[:], oplog.NodeRoles: []string{"authority"}})
	addOp(nil, oplog.EntityNode, auth2ID[:], map[uint64]any{oplog.NodeSignKey: a2Pub[:], oplog.NodeRoles: []string{"authority"}})
	addOp(nil, oplog.EntityNode, auth3ID[:], map[uint64]any{oplog.NodeSignKey: a3Pub[:], oplog.NodeRoles: []string{"authority"}})
	addOp(nil, oplog.EntityNode, nodeID[:], map[uint64]any{oplog.NodeSignKey: nodePub[:], oplog.NodeBoxKey: nodeBoxPK[:]})

	st1 := newStore()
	st2 := newStore()
	st3 := newStore()

	master := bytes.Repeat([]byte{0xc0}, 32)
	credSec, _ := creds.CredSecret(master, netID[:], 1)
	pseudoSec, _ := creds.PseudoSecret(master, netID[:])
	var sec authority.SecretsSnapshot
	sec.SecretGen = 1
	sec.HasCredSecret = true
	sec.HasPseudoSecret = true
	copy(sec.CredSecret[:], credSec)
	copy(sec.PseudoSecret[:], pseudoSec)

	limits := csync.DefaultRateLimits()
	limits.GetBundle = csync.RateLimitRule{RatePerMin: 600, Burst: 100}

	type authInst struct {
		srv  *authority.Server
		addr string
	}
	startAuth := func(addr string, id [32]byte, sign crypto.PrivateKey, st *csync.MemStore) *authInst {
		t.Helper()
		if addr == "" {
			addr = "127.0.0.1:0"
		}
		srv, serr := authority.NewServer(authority.ServerConfig{
			NetworkID:     netID,
			AuthorityID:   id,
			SignKey:       sign,
			IssuerKey:     issuer,
			ListenAddr:    addr,
			Store:         st,
			Clock:         clk,
			Rand:          popE2ERand{},
			RateLimiter:   csync.NewRateLimiter(clk, limits),
			Secrets:       sec,
			LeaseInterval: -1,
		})
		if serr != nil {
			t.Fatal(serr)
		}
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		if serr := srv.Start(ctx); serr != nil {
			t.Fatal(serr)
		}
		t.Cleanup(func() { _ = srv.Close() })
		return &authInst{srv: srv, addr: srv.Addr()}
	}

	auth1Addr := "127.0.0.1:" + fmt.Sprintf("%d", subE2EFreeTCPPort(t))
	auth2Addr := "127.0.0.1:" + fmt.Sprintf("%d", subE2EFreeTCPPort(t))

	auth1 := startAuth(auth1Addr, auth1ID, auth1Sign, st1)
	auth2 := startAuth(auth2Addr, auth2ID, auth2Sign, st2)
	auth3 := startAuth("", auth3ID, auth3Sign, st3)

	peer1 := config.AuthorityPeer{URL: "https://" + auth1.addr, SignKey: hex.EncodeToString(a1Pub[:])}
	peer2 := config.AuthorityPeer{URL: "https://" + auth2.addr, SignKey: hex.EncodeToString(a2Pub[:])}
	peer3 := config.AuthorityPeer{URL: "https://" + auth3.addr, SignKey: hex.EncodeToString(a3Pub[:])}
	peers := []config.AuthorityPeer{peer1, peer2, peer3}

	eng := newNodeGapFakeEngine()
	nd, err := srvnode.NewDaemon(srvnode.Config{
		NetworkID:    netID,
		NodeID:       nodeID,
		SignKey:      nodeSign,
		BoxKey:       nodeBoxSK,
		Authorities:  peers,
		PollInterval: time.Hour, // driven manually via SyncOnce in this test
		StateDir:     t.TempDir(),
		Engine:       eng,
		Compiler:     &srvnode.DefaultCompiler{},
		Clock:        clk,
		Rand:         popE2ERand{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nd.Close() })

	ctx := context.Background()

	// 1. All three authorities up: SyncOnce succeeds through the first one
	// tried (index 0, auth1) and compiles/applies a DesiredNode.
	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce with all three authorities up failed: %v", err)
	}
	if n := eng.count(); n != 1 {
		t.Fatalf("Engine.Apply count after first SyncOnce = %d, want 1", n)
	}

	// 2. Kill two authorities, including auth1 (index 0, the one the node is
	// currently synced through). Only auth3 survives. Change auth3's store so
	// a fresh sync still compiles and applies.
	_ = auth1.srv.Close()
	_ = auth2.srv.Close()

	addOp(st3, oplog.EntityUser, bytes.Repeat([]byte{0xc1}, 16), map[uint64]any{
		oplog.UserStatus:  uint64(1),
		oplog.UserCredGen: uint64(0),
	})
	auth3.srv.InvalidateBundles()

	for i := range 3 {
		if err := nd.SyncOnce(ctx); err != nil {
			t.Fatalf("SyncOnce(%d) with only auth3 reachable failed: %v", i, err)
		}
	}
	if n := eng.count(); n < 2 {
		t.Fatalf("Engine.Apply count while degraded = %d, want at least 2 (node must keep compiling/serving)", n)
	}

	// 3. Bring auth1 and auth2 back on their original pinned addresses,
	// caught up to auth3's current chain/ops, then take auth3 down. SyncOnce
	// must still succeed, now served by the recovered authorities, proving
	// the node resyncs once an authority is reachable again.
	st1Revived := cloneStoreUpTo(st3)
	st2Revived := cloneStoreUpTo(st3)
	startAuth(auth1Addr, auth1ID, auth1Sign, st1Revived)
	startAuth(auth2Addr, auth2ID, auth2Sign, st2Revived)
	_ = auth3.srv.Close()

	beforeRecover := eng.count()
	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce after reviving auth1/auth2 (auth3 down) failed: %v", err)
	}
	if eng.count() < beforeRecover {
		t.Fatalf("Engine.Apply count regressed after recovery: before=%d after=%d", beforeRecover, eng.count())
	}
}

// nodeGapFakeEngine is a minimal corenode.ServerEngine stand-in for meshbox,
// used to observe Engine.Apply (bundle compile+serve, in production) without
// any real network or VPN data plane.
type nodeGapFakeEngine struct {
	mu      sync.Mutex
	applied []corenode.DesiredNode
}

func newNodeGapFakeEngine() *nodeGapFakeEngine { return &nodeGapFakeEngine{} }

func (e *nodeGapFakeEngine) Apply(_ context.Context, d corenode.DesiredNode) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.applied = append(e.applied, d.Clone())
	return nil
}

func (e *nodeGapFakeEngine) KillSessions(context.Context, string) (int, error) { return 0, nil }

func (e *nodeGapFakeEngine) Sessions(context.Context) ([]corenode.SessionInfo, error) {
	return nil, nil
}

func (e *nodeGapFakeEngine) Close() error { return nil }

func (e *nodeGapFakeEngine) count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.applied)
}

// refusedLoopbackAuthority returns an https URL whose port is closed, so a
// connection is refused at once.
func refusedLoopbackAuthority(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return "https://" + addr
}

// blackholeLoopbackAuthority returns an https URL of a loopback listener that
// accepts TCP connections and never sends anything, so every request to it
// times out. The held connections are closed at cleanup.
func blackholeLoopbackAuthority(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range held {
			_ = c.Close()
		}
		mu.Unlock()
	})
	return "https://" + ln.Addr().String()
}
