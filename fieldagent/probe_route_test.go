package fieldagent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestChooseProbeBinding(t *testing.T) {
	physical := []probeAdapter{
		{index: 1, up: true, physical: true, name: "eth0", local4: net.ParseIP("192.0.2.10")},
		{index: 2, up: true, physical: true, name: "eth1", local4: net.ParseIP("192.0.2.20"), local6: net.ParseIP("2001:db8::20")},
	}
	tun := probeAdapter{index: 9, up: true, tun: true, name: "tun0", local4: net.ParseIP("198.51.100.1")}
	t.Run("tun split defaults picks lowest metric physical with local addresses", func(t *testing.T) {
		a := append(append([]probeAdapter{}, physical...), tun)
		r := []probeRoute{
			{index: 9, family: 4, prefix: 1},
			{index: 9, family: 4, prefix: 1},
			{index: 1, family: 4, prefix: 0, metric: 20, gateway: true},
			{index: 2, family: 4, prefix: 0, metric: 5, gateway: true},
			{index: 2, family: 6, prefix: 0, metric: 5, gateway: true},
		}
		vpn, b, ok := chooseProbeBinding(a, r)
		if !ok || vpn != "tun" || b == nil || b.v4 != 2 || b.v6 != 2 {
			t.Fatalf("got vpn=%q binding=%+v ok=%v", vpn, b, ok)
		}
		if !b.local4.Equal(net.ParseIP("192.0.2.20")) || !b.local6.Equal(net.ParseIP("2001:db8::20")) {
			t.Fatalf("local addrs not propagated: local4=%v local6=%v", b.local4, b.local6)
		}
		if b.name4 != "eth1" || b.name6 != "eth1" || b.name != "eth1" {
			t.Fatalf("names not propagated: %+v", b)
		}
	})
	t.Run("tun absent", func(t *testing.T) {
		vpn, b, ok := chooseProbeBinding(physical, []probeRoute{{index: 1, family: 4, prefix: 0, gateway: true}})
		if !ok || vpn != "none" || b != nil {
			t.Fatalf("got vpn=%q binding=%+v ok=%v", vpn, b, ok)
		}
	})
	t.Run("no physical default route", func(t *testing.T) {
		vpn, b, ok := chooseProbeBinding([]probeAdapter{physical[0], tun}, []probeRoute{{index: 9, family: 4, prefix: 0}, {index: 9, family: 4, prefix: 1}})
		if ok || vpn != "tun" || b != nil {
			t.Fatalf("got vpn=%q binding=%+v ok=%v", vpn, b, ok)
		}
	})
}

func TestBuildRoutePlan(t *testing.T) {
	physIP := netip.MustParseAddr("192.0.2.20")
	tunIP := netip.MustParseAddr("198.51.100.1")
	phys := probeAdapter{index: 2, up: true, physical: true, name: "eth1", local4: net.ParseIP("192.0.2.20"), addrs: []netip.Addr{physIP}}
	tun := probeAdapter{index: 9, up: true, tun: true, name: "tun0", local4: net.ParseIP("198.51.100.1"), addrs: []netip.Addr{tunIP}}

	t.Run("no_tun", func(t *testing.T) {
		rp := buildRoutePlan([]probeAdapter{phys}, []probeRoute{{index: 2, family: 4, prefix: 0, gateway: true}})
		if rp.vpn != "none" || rp.plan != routePlanNoTUN || rp.binding != nil {
			t.Fatalf("got %+v", rp)
		}
		if rp.classifyAddr(physIP) != addrPhysical || rp.classifyIfIndex(2) != routePhysical {
			t.Fatalf("physical classification failed")
		}
	})
	t.Run("binding_ready", func(t *testing.T) {
		rp := buildRoutePlan([]probeAdapter{phys, tun}, []probeRoute{
			{index: 9, family: 4, prefix: 1},
			{index: 2, family: 4, prefix: 0, gateway: true},
		})
		if rp.vpn != "tun" || rp.plan != routePlanBindingReady || rp.binding == nil {
			t.Fatalf("got %+v", rp)
		}
		if rp.classifyAddr(tunIP) != addrTUN || rp.classifyIfIndex(9) != routeTUN {
			t.Fatalf("tun classification failed")
		}
	})
	t.Run("no_physical_default", func(t *testing.T) {
		rp := buildRoutePlan([]probeAdapter{phys, tun}, []probeRoute{{index: 9, family: 4, prefix: 0}})
		if rp.vpn != "tun" || rp.plan != routePlanNoPhysicalDefault || rp.binding != nil {
			t.Fatalf("got %+v", rp)
		}
	})
}

func TestPickUnicastAddrs(t *testing.T) {
	raw4 := net.ParseIP("192.0.2.50").To4()
	cands := []unicastAddr{
		{ip: net.ParseIP("127.0.0.1"), usable: true, preferred: true},
		{ip: net.ParseIP("169.254.1.1"), usable: true, preferred: true},
		{ip: net.ParseIP("0.0.0.0"), usable: true, preferred: true},
		{ip: net.ParseIP("224.0.0.1"), usable: true, preferred: true},
		{ip: net.ParseIP("192.0.2.10"), usable: false, preferred: false}, // tentative/duplicate
		{ip: net.ParseIP("192.0.2.20"), usable: true, preferred: false},  // deprecated
		{ip: raw4, usable: true, preferred: true},                        // preferred
		{ip: net.ParseIP("fe80::1"), usable: true, preferred: true},
		{ip: net.ParseIP("::1"), usable: true, preferred: true},
		{ip: net.ParseIP("fd00::1"), usable: true, preferred: true},      // ULA preferred
		{ip: net.ParseIP("2001:db8::2"), usable: true, preferred: false}, // global deprecated
		{ip: net.ParseIP("2001:db8::1"), usable: true, preferred: true},  // global preferred
	}
	v4, v6, all := pickUnicastAddrs(cands)
	if !v4.Equal(net.ParseIP("192.0.2.50")) {
		t.Fatalf("local4 = %v, want 192.0.2.50", v4)
	}
	if !v6.Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("local6 = %v, want 2001:db8::1", v6)
	}
	// Returned slice must not alias caller buffer.
	raw4[3] = 99
	if !v4.Equal(net.ParseIP("192.0.2.50")) {
		t.Fatalf("local4 aliased input slice: %v", v4)
	}
	// Non-usable unicast (192.0.2.10) is still tracked in all for getsockname matching.
	foundTentative := false
	for _, a := range all {
		if a == netip.MustParseAddr("192.0.2.10") {
			foundTentative = true
		}
		if a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
			t.Errorf("unwanted address in all: %v", a)
		}
	}
	if !foundTentative {
		t.Fatalf("expected non-usable unicast in all: %v", all)
	}
}

func TestClassifyAdapter(t *testing.T) {
	for _, c := range []struct {
		name          string
		ifType        uint32
		hardware      bool
		desc          string
		tun, physical bool
	}{
		{"wintun", 53, false, "sing-tun Tunnel", true, false},
		{"tap", 6, false, "TAP-Windows Adapter V9", true, false},
		{"ethernet", 6, true, "Realtek PCIe GbE", false, true},
		{"wifi", 71, true, "Intel Wi-Fi 6", false, true},
		{"hyper-v", 6, false, "Hyper-V Virtual Ethernet Adapter", false, false},
		{"loopback", 24, false, "Software Loopback", false, false},
	} {
		tun, physical := classifyAdapter(c.ifType, c.hardware, c.desc)
		if tun != c.tun || physical != c.physical {
			t.Errorf("%s: tun=%v physical=%v", c.name, tun, physical)
		}
	}
}

func TestDetermineProbePath(t *testing.T) {
	cases := []struct {
		name string
		obs  pathObservation
		want string
	}{
		{
			name: "setsockopt accepted alone never yields physical",
			obs: pathObservation{
				vpn: "tun", routePlan: routePlanBindingReady, bindResult: bindAccepted,
				boundLocalAddr: true, localAddrClass: addrPhysical, bestRouteClass: routeUnknown,
				tcpConnectMS: 40, udpRefMS: -1,
			},
			want: probePathUnknown,
		},
		{
			name: "tunnel with accepted bind and no getsockname yields unknown",
			obs: pathObservation{
				vpn: "tun", routePlan: routePlanBindingReady, bindResult: bindAccepted,
				boundLocalAddr: true, localAddrClass: addrUnknown, bestRouteClass: routePhysical,
				tcpConnectMS: -1, udpRefMS: 40,
			},
			want: probePathUnknown,
		},
		{
			name: "getsockname on tun ip yields local even when bind accepted",
			obs: pathObservation{
				vpn: "tun", routePlan: routePlanBindingReady, bindResult: bindAccepted,
				localAddrClass: addrTUN, bestRouteClass: routePhysical,
				tcpConnectMS: 40, udpRefMS: 45, udpSameIP: true,
			},
			want: probePathLocal,
		},
		{
			name: "getsockname on loopback yields local",
			obs: pathObservation{
				vpn: "none", routePlan: routePlanNoTUN, bindResult: bindSkipped,
				localAddrClass: addrLoopback, bestRouteClass: routeLoopback,
				tcpConnectMS: 0, udpRefMS: 0, udpSameIP: true,
			},
			want: probePathLocal,
		},
		{
			name: "best route into tun overrides bound physical local addr",
			obs: pathObservation{
				vpn: "tun", routePlan: routePlanBindingReady, bindResult: bindAccepted,
				boundLocalAddr: true, localAddrClass: addrPhysical, bestRouteClass: routeTUN,
				tcpConnectMS: 40, udpRefMS: 45, udpSameIP: true,
			},
			want: probePathLocal,
		},
		{
			name: "implausible tcp connect rtt vs same-ip udp echo yields local",
			obs: pathObservation{
				vpn: "tun", routePlan: routePlanBindingReady, bindResult: bindAccepted,
				boundLocalAddr: true, localAddrClass: addrPhysical, bestRouteClass: routePhysical,
				tcpConnectMS: 1, udpRefMS: 45, udpSameIP: true,
			},
			want: probePathLocal,
		},
		{
			name: "implausible 0ms tcp connect vs different-ip udp echo under tun yields local",
			obs: pathObservation{
				vpn: "tun", routePlan: routePlanBindingReady, bindResult: bindAccepted,
				boundLocalAddr: true, localAddrClass: addrPhysical, bestRouteClass: routePhysical,
				tcpConnectMS: 0, udpRefMS: 30, udpSameIP: false,
			},
			want: probePathLocal,
		},
		{
			name: "1ms tcp connect vs different-ip udp echo without tun stays physical",
			obs: pathObservation{
				vpn: "none", routePlan: routePlanNoTUN, bindResult: bindSkipped,
				localAddrClass: addrPhysical, bestRouteClass: routePhysical,
				tcpConnectMS: 1, udpRefMS: 30, udpSameIP: false,
			},
			want: probePathPhysical,
		},
		{
			name: "lan low rtt for both tcp and udp stays physical",
			obs: pathObservation{
				vpn: "tun", routePlan: routePlanBindingReady, bindResult: bindAccepted,
				boundLocalAddr: true, localAddrClass: addrPhysical, bestRouteClass: routePhysical,
				tcpConnectMS: 1, udpRefMS: 2, udpSameIP: true,
			},
			want: probePathPhysical,
		},
		{
			name: "weak host send or forwarding blocks physical claim",
			obs: pathObservation{
				vpn: "tun", routePlan: routePlanBindingReady, bindResult: bindAccepted,
				boundLocalAddr: true, localAddrClass: addrPhysical, bestRouteClass: routePhysical,
				ifaceBypassRisk: true, tcpConnectMS: 40, udpRefMS: 45, udpSameIP: true,
			},
			want: probePathUnknown,
		},
		{
			name: "verified bound physical with best route and plausible rtt yields physical",
			obs: pathObservation{
				vpn: "tun", routePlan: routePlanBindingReady, bindResult: bindAccepted,
				boundLocalAddr: true, localAddrClass: addrPhysical, bestRouteClass: routePhysical,
				tcpConnectMS: 42, udpRefMS: 45, udpSameIP: true,
			},
			want: probePathPhysical,
		},
		{
			name: "unbound kernel-selected physical ip under tun yields physical",
			obs: pathObservation{
				vpn: "tun", routePlan: routePlanBindingReady, bindResult: bindAccepted,
				boundLocalAddr: false, localAddrClass: addrPhysical, bestRouteClass: routeUnknown,
				tcpConnectMS: 42, udpRefMS: 45, udpSameIP: true,
			},
			want: probePathPhysical,
		},
		{
			name: "no tun with physical local ip yields physical",
			obs: pathObservation{
				vpn: "none", routePlan: routePlanNoTUN, bindResult: bindSkipped,
				localAddrClass: addrPhysical, bestRouteClass: routeUnknown,
				tcpConnectMS: 30, udpRefMS: 32, udpSameIP: true,
			},
			want: probePathPhysical,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := determineProbePath(tc.obs); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestFinalizeProbeResultsAndAggregation(t *testing.T) {
	physIP := netip.MustParseAddr("192.0.2.20")
	remoteIP := netip.MustParseAddr("203.0.113.10")
	nodeIP := netip.MustParseAddr("203.0.113.20")
	rp := buildRoutePlan(
		[]probeAdapter{
			{index: 2, up: true, physical: true, name: "Realtek PCIe GbE", local4: net.ParseIP("192.0.2.20"), addrs: []netip.Addr{physIP}},
			{index: 9, up: true, tun: true, name: "Wintun Userspace Tunnel", local4: net.ParseIP("198.51.100.1"), addrs: []netip.Addr{netip.MustParseAddr("198.51.100.1")}},
		},
		[]probeRoute{
			{index: 9, family: 4, prefix: 1},
			{index: 2, family: 4, prefix: 0, gateway: true},
		},
	)
	routePhys := func(*routePlan, netip.Addr, netip.Addr, bool) routeClass { return routePhysical }
	routeUnk := func(*routePlan, netip.Addr, netip.Addr, bool) routeClass { return routeUnknown }

	t.Run("local tcp interception detected despite accepted bind", func(t *testing.T) {
		res := []Result{
			{ID: "tcp", Type: CheckTCP, OK: true, Attempts: 3, Successes: 3, MS: 1, BindResult: bindAccepted, boundLocalAddr: true, obsLocalIP: physIP, obsRemoteIP: remoteIP, connectTimes: []int64{0, 1, 1}},
			{ID: "tls", Type: CheckTLS, OK: true, Attempts: 1, Successes: 1, MS: 55, BindResult: bindAccepted, boundLocalAddr: true, obsLocalIP: physIP, obsRemoteIP: remoteIP, connectTimes: []int64{0}},
			{ID: "udp", Type: CheckUDP, OK: true, Attempts: 3, Successes: 3, MS: 45, BindResult: bindAccepted, boundLocalAddr: true, obsLocalIP: physIP, obsRemoteIP: remoteIP},
			{ID: "tun", Type: CheckTunnel, OK: true, Attempts: 1, Successes: 1, MS: 90, BindResult: bindAccepted, boundLocalAddr: true, obsRemoteIP: nodeIP},
		}
		vpn, plan, bindRes, probePath, bypass := finalizeProbeResults(rp, res, routePhys)
		if vpn != "tun" || plan != routePlanBindingReady || bindRes != bindAccepted || probePath != probePathLocal || bypass != "failed" {
			t.Fatalf("got vpn=%q plan=%q bind=%q path=%q bypass=%q", vpn, plan, bindRes, probePath, bypass)
		}
		if res[0].ProbePath != probePathLocal || res[1].ProbePath != probePathLocal {
			t.Fatalf("expected tcp/tls local, got %q/%q", res[0].ProbePath, res[1].ProbePath)
		}
		if res[2].ProbePath != probePathPhysical {
			t.Fatalf("expected udp physical, got %q", res[2].ProbePath)
		}
		if res[3].ProbePath != probePathUnknown {
			t.Fatalf("expected tunnel unknown, got %q", res[3].ProbePath)
		}
	})

	t.Run("verified physical bypass reports direct only when observed physical", func(t *testing.T) {
		res := []Result{
			{ID: "tcp", Type: CheckTCP, OK: true, Attempts: 1, Successes: 1, MS: 42, BindResult: bindAccepted, boundLocalAddr: true, obsLocalIP: physIP, obsRemoteIP: remoteIP, connectTimes: []int64{42}},
			{ID: "udp", Type: CheckUDP, OK: true, Attempts: 1, Successes: 1, MS: 45, BindResult: bindAccepted, boundLocalAddr: true, obsLocalIP: physIP, obsRemoteIP: remoteIP},
			{ID: "tun", Type: CheckTunnel, OK: true, Attempts: 1, Successes: 1, MS: 90, BindResult: bindAccepted, boundLocalAddr: true, obsRemoteIP: nodeIP},
		}
		_, plan, bindRes, probePath, bypass := finalizeProbeResults(rp, res, routePhys)
		if plan != routePlanBindingReady || bindRes != bindAccepted || probePath != probePathPhysical || bypass != "direct" {
			t.Fatalf("got plan=%q bind=%q path=%q bypass=%q", plan, bindRes, probePath, bypass)
		}
	})

	t.Run("unverifiable accepted bind reports unknown and never direct", func(t *testing.T) {
		res := []Result{
			{ID: "tcp", Type: CheckTCP, OK: true, Attempts: 1, Successes: 1, MS: 42, BindResult: bindAccepted, boundLocalAddr: true, obsLocalIP: physIP, obsRemoteIP: remoteIP, connectTimes: []int64{42}},
		}
		_, plan, bindRes, probePath, bypass := finalizeProbeResults(rp, res, routeUnk)
		if plan != routePlanBindingReady || bindRes != bindAccepted || probePath != probePathUnknown || bypass != "unknown" {
			t.Fatalf("got plan=%q bind=%q path=%q bypass=%q", plan, bindRes, probePath, bypass)
		}
	})

	t.Run("query_failed and no_physical_default", func(t *testing.T) {
		for _, tc := range []struct {
			rp   *routePlan
			plan string
		}{
			{&routePlan{vpn: "unknown", plan: routePlanQueryFailed}, routePlanQueryFailed},
			{&routePlan{vpn: "tun", plan: routePlanNoPhysicalDefault}, routePlanNoPhysicalDefault},
		} {
			_, plan, bindRes, probePath, bypass := finalizeProbeResults(tc.rp, nil, routeUnk)
			if plan != tc.plan || bindRes != bindSkipped || probePath != probePathUnknown || bypass != "failed" {
				t.Fatalf("%s: got plan=%q bind=%q path=%q bypass=%q", tc.plan, plan, bindRes, probePath, bypass)
			}
		}
	})

	t.Run("report json contains no adapter names indexes or local addresses", func(t *testing.T) {
		res := []Result{
			{ID: "tcp", Type: CheckTCP, OK: true, Attempts: 1, Successes: 1, MS: 1, RemoteIP: "203.0.113.10", BindResult: bindAccepted, boundLocalAddr: true, obsLocalIP: physIP, obsRemoteIP: remoteIP, connectTimes: []int64{1}},
			{ID: "udp", Type: CheckUDP, OK: true, Attempts: 1, Successes: 1, MS: 40, RemoteIP: "203.0.113.10", BindResult: bindAccepted, boundLocalAddr: true, obsLocalIP: physIP, obsRemoteIP: remoteIP},
		}
		vpn, plan, bindRes, probePath, bypass := finalizeProbeResults(rp, res, routePhys)
		b, err := json.Marshal(Report{
			V: 1, Build: 3, Platform: "windows/amd64", Seq: 1, Time: 1,
			VPN: vpn, RoutePlan: plan, BindResult: bindRes, ProbePath: probePath, Bypass: bypass, Results: res,
		})
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		for _, forbidden := range []string{"Realtek", "Wintun", "192.0.2.20", "198.51.100.1"} {
			if strings.Contains(s, forbidden) {
				t.Errorf("report leaked %q: %s", forbidden, s)
			}
		}
	})
}

func TestApplyTunnelBind(t *testing.T) {
	ob4 := map[string]any{"type": "vless"}
	applyTunnelBind(ob4, netip.MustParseAddr("192.0.2.10"), "Ethernet", net.ParseIP("198.51.100.5"))
	if ob4["bind_interface"] != "Ethernet" || ob4["inet4_bind_address"] != "198.51.100.5" {
		t.Fatalf("v4 outbound bind: %+v", ob4)
	}
	if _, ok := ob4["inet6_bind_address"]; ok {
		t.Fatalf("unexpected inet6_bind_address on v4 outbound: %+v", ob4)
	}

	ob6 := map[string]any{"type": "hysteria2"}
	applyTunnelBind(ob6, netip.MustParseAddr("2001:db8::10"), "Ethernet", net.ParseIP("2001:db8::5"))
	if ob6["bind_interface"] != "Ethernet" || ob6["inet6_bind_address"] != "2001:db8::5" {
		t.Fatalf("v6 outbound bind: %+v", ob6)
	}
	if _, ok := ob6["inet4_bind_address"]; ok {
		t.Fatalf("unexpected inet4_bind_address on v6 outbound: %+v", ob6)
	}
}

func TestIsLocalBindError(t *testing.T) {
	for _, err := range []error{
		errBindFailure,
		&net.OpError{Op: "dial", Err: os.NewSyscallError("bind", syscall.EADDRNOTAVAIL)},
		errors.New("dial tcp: mismatched local address type"),
		errors.New("interface not found"),
	} {
		if !isLocalBindError(err) {
			t.Errorf("expected local bind error for %v", err)
		}
	}
	for _, err := range []error{
		nil,
		context.DeadlineExceeded,
		&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)},
		errors.New("i/o timeout"),
	} {
		if isLocalBindError(err) {
			t.Errorf("unexpected local bind error for %v", err)
		}
	}
}

func TestOrderResolvedIPs(t *testing.T) {
	v6 := netip.MustParseAddr("2001:db8::1")
	v4 := netip.MustParseAddr("192.0.2.1")
	got := orderResolvedIPs([]netip.Addr{v6, v4}, &probeBinding{v4: 2, local4: net.ParseIP("192.0.2.20")})
	if len(got) != 2 || got[0] != v4 || got[1] != v6 {
		t.Fatalf("v4-only binding order = %v", got)
	}
	got = orderResolvedIPs([]netip.Addr{v4, v6}, &probeBinding{v6: 3, local6: net.ParseIP("2001:db8::20")})
	if len(got) != 2 || got[0] != v6 || got[1] != v4 {
		t.Fatalf("v6-only binding order = %v", got)
	}
}
