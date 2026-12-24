//go:build with_utls && with_quic

package e2e_test

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"meshvpn.local/client/enroll"
	csync "meshvpn.local/core/sync"
)

// TestAuthorityRelayFallbackWhenNoAuthorityDirectlyReachable covers issue #19
// ("Authority reachability from censored networks"), rule 2's other
// scenario: not "one of two authorities is down, the other reachable
// directly" (TestAuthorityFailoverRevocationAndExternalSubscription), but
// "no authority is directly reachable at all, from the client's own
// network". Both authorities here stay up and directly reachable from
// anyone else for the whole test; only this client's own direct dialer is
// made to fail unconditionally (simulating a censor blocking the client's
// direct path to every authority address), so the only way through is the
// relay-via-own-entry-node tunnel channel (enroll.Manager.Fallback), exactly
// as a client behind a censor would configure it.
//
// Enroll() itself never uses fallback channels (by design: first enrollment
// without a directly reachable authority is out of scope for issue #19), so
// this test enrolls first with the direct path open, then blocks direct
// access and drives two further Update cycles through the tunnel alone,
// confirming each one reports Channel == enroll.ChannelTunnel, actually
// advances the bundle (via InvalidateBundles forcing a new seq each time),
// and keeps working across authority rotation (closing the authority the
// tunnel just used, so the next Update must reach the device through the
// *other* authority, still only over the tunnel).
func TestAuthorityRelayFallbackWhenNoAuthorityDirectlyReachable(t *testing.T) {
	dev1Dir := t.TempDir()
	dev1PK, err := enroll.GenerateKey(dev1Dir, false)
	if err != nil {
		t.Fatal(err)
	}
	dev2Dir := t.TempDir()
	dev2PK, err := enroll.GenerateKey(dev2Dir, false)
	if err != nil {
		t.Fatal(err)
	}

	net1 := buildPopE2ENetwork(t, 0x40, dev1PK, dev2PK)

	_, tok1, err := csync.BundleToken(net1.secrets.SubSecret[:], net1.userID, net1.dev1ID)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	inv := &enroll.Invite{
		Version:     enroll.InviteVersion,
		NetworkID:   hex.EncodeToString(net1.netID[:]),
		DeviceID:    hex.EncodeToString(net1.dev1ID),
		BundleToken: tok1,
		Authorities: []enroll.Authority{net1.auth1Cfg, net1.auth2Cfg},
	}
	mgr := enroll.NewManager(dev1Dir)
	mgr.Store.WithClock(func() time.Time { return time.UnixMilli(net1.clk.Now()) })

	// 1. Enroll over the direct channel: both authorities are up and
	// directly reachable at this point, so enrollment (out of fallback's
	// scope) succeeds the ordinary way.
	enrollRes, err := mgr.Enroll(ctx, inv, false)
	if err != nil {
		t.Fatalf("Enroll over the direct channel: %v", err)
	}
	if enrollRes.Channel != enroll.ChannelDirect {
		t.Fatalf("Enroll Channel = %q, want %q", enrollRes.Channel, enroll.ChannelDirect)
	}

	// 2. Now the client's network can no longer reach either authority
	// directly at all: every direct dial fails, unconditionally, for both
	// authorities. This is the distinct scenario from "one authority down":
	// both authority processes stay up and reachable from the tunnel/proxy
	// side; only this client's own direct path is cut.
	mgr.Client.DialContext = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("censored: direct path to authority blocked")
	}

	// The relay path: a loopback CONNECT proxy standing in for the client's
	// own entry node, which can still reach both authorities (it dials the
	// real upstream address, unaffected by the client-side block above).
	ti, err := enroll.NewTunnelInfo()
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr, proxyHits := startLoopbackConnectProxy(t, ti.Username, ti.Password)
	ti.Proxy = proxyAddr
	mgr.Fallback = []enroll.Channel{ti.Channel()}

	// 3. First Update with no authority directly reachable: must go through
	// the tunnel channel and must actually fetch a newer bundle.
	net1.auth1.InvalidateBundles()
	net1.auth2.InvalidateBundles()
	seqBefore := enrollRes.Seq
	hitsBefore := proxyHits.Load()
	upd1, err := mgr.Update(ctx)
	if err != nil {
		t.Fatalf("first tunnel-only Update: %v", err)
	}
	if upd1.Channel != enroll.ChannelTunnel {
		t.Fatalf("first tunnel-only Update Channel = %q, want %q", upd1.Channel, enroll.ChannelTunnel)
	}
	if upd1.Status != enroll.UpdateUpdated {
		t.Fatalf("first tunnel-only Update Status = %q, want %q (InvalidateBundles forces a newer bundle)", upd1.Status, enroll.UpdateUpdated)
	}
	if upd1.Seq <= seqBefore {
		t.Fatalf("first tunnel-only Update Seq = %d, want > %d (enrollment seq)", upd1.Seq, seqBefore)
	}
	if proxyHits.Load() <= hitsBefore {
		t.Fatal("first tunnel-only Update did not actually use the loopback relay proxy")
	}

	// 4. Close whichever authority served that Update, so the second cycle
	// must both stay on the tunnel channel (direct is still blocked) *and*
	// rotate to the other authority to succeed: this rules out the tunnel
	// channel being wired to one hardcoded authority.
	served := upd1.AuthorityURL
	switch {
	case strings.Contains(served, net1.auth1.Addr()):
		if err := net1.auth1.Close(); err != nil {
			t.Fatal(err)
		}
		net1.auth2.InvalidateBundles()
	case strings.Contains(served, net1.auth2.Addr()):
		if err := net1.auth2.Close(); err != nil {
			t.Fatal(err)
		}
		net1.auth1.InvalidateBundles()
	default:
		t.Fatalf("first tunnel-only Update AuthorityURL = %q, matches neither authority address", served)
	}

	hitsBefore = proxyHits.Load()
	upd2, err := mgr.Update(ctx)
	if err != nil {
		t.Fatalf("second tunnel-only Update (first authority now closed too): %v", err)
	}
	if upd2.Channel != enroll.ChannelTunnel {
		t.Fatalf("second tunnel-only Update Channel = %q, want %q", upd2.Channel, enroll.ChannelTunnel)
	}
	if upd2.Status != enroll.UpdateUpdated {
		t.Fatalf("second tunnel-only Update Status = %q, want %q", upd2.Status, enroll.UpdateUpdated)
	}
	if upd2.Seq <= upd1.Seq {
		t.Fatalf("second tunnel-only Update Seq = %d, want > %d", upd2.Seq, upd1.Seq)
	}
	if strings.Contains(upd2.AuthorityURL, served) {
		t.Fatalf("second tunnel-only Update again answered by the now-closed authority %q", served)
	}
	if proxyHits.Load() <= hitsBefore {
		t.Fatal("second tunnel-only Update did not actually use the loopback relay proxy")
	}
	if upd2.Verified == nil || upd2.Verified.View == nil {
		t.Fatal("second tunnel-only Update produced no verified ClientView")
	}
}
