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
	csync "meshvpn.local/core/sync"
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

// TestAuthorityFailoverNodeSyncGap is a placeholder for the node side of
// issue #23. It is skipped: this fixture does not build a node entity in the
// trust chain nor a meshbox ServerEngine, so srvnode.Daemon.SyncOnce
// (server/node/daemon.go) is not exercised against several authorities here.
func TestAuthorityFailoverNodeSyncGap(t *testing.T) {
	t.Skip("GAP (issue #23): node SyncOnce failover with one live authority is not covered by a loopback e2e test yet; needs a node entity in the chain and a ServerEngine in this fixture")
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
