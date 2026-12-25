//go:build linux && !android && desync

package desync

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"meshvpn.local/client/platform/linux/killswitch"
	"meshvpn.local/client/platform/linux/routes"
)

const (
	spike1TableExact  = "meshvpn_spike1_exact"
	spike1TableMasked = "meshvpn_spike1_masked"
	spike1QueueNum    = 200
	spike1AntiloopBit = 0x40000000
	spike1DesyncMark  = 0x5a

	envNFQHelper     = "MESHVPN_DESYNC_NFQ_HELPER"
	envNFQQueue      = "MESHVPN_DESYNC_NFQ_QUEUE"
	envNFQMode       = "MESHVPN_DESYNC_NFQ_MODE"
	envSpike1Peer    = "MESHVPN_DESYNC_S1_PEER"
	envSpike1PeerDev = "MESHVPN_DESYNC_S1_PEER_DEV"
)

// TestSpike1FwmarkAndNFQueue runs Spike 1 inside a rootless `unshare -Urn`.
func TestSpike1FwmarkAndNFQueue(t *testing.T) {
	if os.Getenv(envInNetns) == "" {
		out, err := runInRootlessNetns("^TestSpike1FwmarkAndNFQueue$")
		t.Logf("namespace output:\n%s", out)
		if err != nil {
			t.Fatalf("spike1 netns failed: %v", err)
		}
		if !strings.Contains(out, readyToken) {
			t.Fatalf("spike1 did not confirm namespace readiness")
		}
		return
	}

	netNS, userNS, err := AssertIsolatedNamespace()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s netns=%s userns=%s host_netns=%s host_userns=%s",
		readyToken, netNS, userNS, os.Getenv(envHostNetNS), os.Getenv(envHostUsrNS))

	ctx := context.Background()
	setupSpike1Links(ctx, t)

	t.Run("ExactFwmarkBreaksOnOR", func(t *testing.T) {
		testExactFwmarkBreaksOnOR(ctx, t)
	})
	t.Run("MaskedFwmarkAndAntiLoop", func(t *testing.T) {
		testMaskedFwmarkAndAntiLoop(ctx, t)
	})
	t.Run("NFQueueFailClosedVsBypass", func(t *testing.T) {
		testNFQueueFailClosedVsBypass(ctx, t)
	})
}

func setupSpike1Links(ctx context.Context, t *testing.T) {
	t.Helper()
	cmds := [][]string{
		{"link", "set", "lo", "up"},
		{"link", "add", "mvwan0", "type", "dummy"},
		{"addr", "add", "192.0.2.1/24", "dev", "mvwan0"},
		{"link", "set", "mvwan0", "up"},
		{"route", "replace", "default", "dev", "mvwan0"},
		{"link", "add", "mvtun0", "type", "dummy"},
		{"addr", "add", "198.51.100.1/24", "dev", "mvtun0"},
		{"link", "set", "mvtun0", "up"},
	}
	for _, args := range cmds {
		if _, err := runCmd(ctx, "", "ip", args...); err != nil {
			t.Fatalf("setup ip %v: %v", args, err)
		}
	}
}

func routeGet(ctx context.Context, t *testing.T, dst string, mark uint32) string {
	t.Helper()
	args := []string{"-4", "route", "get", dst}
	if mark != 0 {
		args = append(args, "mark", fmt.Sprintf("0x%x", mark))
	}
	out, err := runCmd(ctx, "", "ip", args...)
	if err != nil {
		t.Fatalf("ip %v: %v", args, err)
	}
	return strings.TrimSpace(strings.ReplaceAll(out, "\n", " "))
}

func routeDev(routeLine string) string {
	fields := strings.Fields(routeLine)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "dev" {
			return fields[i+1]
		}
	}
	return ""
}

func probeUDP(addr string, mark uint32, payload []byte) error {
	d := net.Dialer{Timeout: 500 * time.Millisecond}
	if mark != 0 {
		d.Control = func(_, _ string, c syscall.RawConn) error {
			var serr error
			err := c.Control(func(fd uintptr) {
				serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark)) //nolint:gosec // fwmark is 32-bit bitmask
			})
			if err != nil {
				return err
			}
			return serr
		}
	}
	conn, err := d.Dial("udp4", addr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_, err = conn.Write(payload)
	return err
}

func testExactFwmarkBreaksOnOR(ctx context.Context, t *testing.T) {
	const (
		entryMark   = 0x4d56
		directMark  = 0x4d57
		monitorMark = 0x4d58
		tableID     = 0x4d56
		prio        = 0x4d56
	)
	rcfg := routes.Config{
		TUN:         "mvtun0",
		Mark:        entryMark,
		Table:       tableID,
		Priority:    prio,
		DirectMark:  directMark,
		MonitorMark: monitorMark,
	}
	rV4, _, err := routes.Render(rcfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("rendered routes.Render v4:\n%s", rV4)
	if _, err := runCmd(ctx, rV4, "ip", "-4", "-batch", "-"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup := fmt.Sprintf("rule del priority %d\nrule del priority %d\nrule del priority %d\nrule del priority %d\nroute flush table %d\n",
			prio, prio-1, prio-2, prio-3, tableID)
		_, _ = runCmd(ctx, cleanup, "ip", "-4", "-force", "-batch", "-")
	}()

	kcfg := killswitch.Config{
		Table:       spike1TableExact,
		TUN:         "mvtun0",
		Mark:        entryMark,
		DirectMark:  directMark,
		DirectDNS:   netip.MustParseAddr("192.0.2.53"),
		MonitorMark: monitorMark,
		DNSRedirect: netip.MustParseAddr("198.51.100.53"),
		Endpoints: []killswitch.Endpoint{
			{Addr: netip.MustParseAddr("192.0.2.10"), Port: 443, Proto: killswitch.UDP},
		},
	}
	kScript, err := killswitch.Render(kcfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runCmd(ctx, kScript, "nft", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = runCmd(ctx, "", "nft", "delete", "table", "inet", spike1TableExact)
	}()

	// Use 203.0.113.x (non-local, non-connected) so default route selection applies.
	cases := []struct {
		name      string
		dst       string
		addr      string
		cleanMark uint32
		oredMark  uint32
	}{
		{"entry_mark", "203.0.113.10", "192.0.2.10:443", entryMark, entryMark | spike1AntiloopBit},
		{"direct_mark", "203.0.113.50", "203.0.113.50:443", directMark, directMark | spike1AntiloopBit},
		{"monitor_mark", "203.0.113.60", "203.0.113.60:443", monitorMark, monitorMark | spike1AntiloopBit},
	}

	for _, tc := range cases {
		// 1. Clean mark: routes via mvwan0, killswitch accepts.
		rClean := routeGet(ctx, t, tc.dst, tc.cleanMark)
		rOred := routeGet(ctx, t, tc.dst, tc.oredMark)
		devClean := routeDev(rClean)
		devOred := routeDev(rOred)

		errClean := probeUDP(tc.addr, tc.cleanMark, []byte("clean"))
		errOred := probeUDP(tc.addr, tc.oredMark, []byte("ored"))

		t.Logf("EXACT %-12s clean=0x%08x route_dev=%s egress=%v | ored=0x%08x route_dev=%s egress=%v",
			tc.name, tc.cleanMark, devClean, errClean, tc.oredMark, devOred, errOred)

		if devClean != "mvwan0" {
			t.Fatalf("%s clean route expected mvwan0, got %s (%s)", tc.name, devClean, rClean)
		}
		if errClean != nil {
			t.Fatalf("%s clean egress expected pass, got %v", tc.name, errClean)
		}
		// With current exact fwmark matching, OR'ing 0x40000000 MUST break routing.
		if devOred != "mvtun0" {
			t.Fatalf("%s ored route expected mvtun0 (exact-match break), got %s (%s)", tc.name, devOred, rOred)
		}
		// Note: direct_mark and monitor_mark to 203.0.113.x route into mvtun0 after breaking,
		// so killswitch accepts them into oifname "mvtun0" (loop back into TUN!).
		// Meanwhile entry_mark to 192.0.2.10:443 is a connected route on mvwan0, so it hits
		// output on mvwan0 and is DROPPED (EPERM) by killswitch!
		if tc.name == "entry_mark" && !errors.Is(errOred, syscall.EPERM) {
			t.Fatalf("%s ored egress expected EPERM drop, got %v", tc.name, errOred)
		}
	}

	// Extra direct check: direct_mark + OR to connected address on mvwan0 (bypasses default route)
	// proves killswitch ITSELF drops 0x40004d57 with EPERM even when route lands on mvwan0.
	errDirectConnected := probeUDP("192.0.2.50:443", directMark|spike1AntiloopBit, []byte("ored-conn"))
	errMonitorConnected := probeUDP("192.0.2.50:443", monitorMark|spike1AntiloopBit, []byte("ored-conn"))
	t.Logf("EXACT connected-on-mvwan0 direct|0x40000000=%v monitor|0x40000000=%v", errDirectConnected, errMonitorConnected)
	if !errors.Is(errDirectConnected, syscall.EPERM) {
		t.Fatalf("expected EPERM for direct|0x40000000 on mvwan0, got %v", errDirectConnected)
	}
	if !errors.Is(errMonitorConnected, syscall.EPERM) {
		t.Fatalf("expected EPERM for monitor|0x40000000 on mvwan0, got %v", errMonitorConnected)
	}
}

func testMaskedFwmarkAndAntiLoop(ctx context.Context, t *testing.T) {
	const (
		tableID = 0x4d56
		prio    = 0x4d56
	)
	rScript := strings.Join([]string{
		fmt.Sprintf("route replace default dev mvtun0 table %d", tableID),
		fmt.Sprintf("rule add fwmark 0x58/0xff table main priority %d", prio-4),
		fmt.Sprintf("rule add fwmark 0x57/0xff table main priority %d", prio-3),
		fmt.Sprintf("rule add fwmark 0x5a/0xff table main priority %d", prio-2),
		fmt.Sprintf("rule add table main suppress_prefixlength 0 priority %d", prio-1),
		fmt.Sprintf("rule add not fwmark 0x56/0xff table %d priority %d", tableID, prio),
	}, "\n") + "\n"
	if _, err := runCmd(ctx, rScript, "ip", "-4", "-batch", "-"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup := fmt.Sprintf("rule del priority %d\nrule del priority %d\nrule del priority %d\nrule del priority %d\nrule del priority %d\nroute flush table %d\n",
			prio, prio-1, prio-2, prio-3, prio-4, tableID)
		_, _ = runCmd(ctx, cleanup, "ip", "-4", "-force", "-batch", "-")
	}()

	nftScript := fmt.Sprintf(`table inet %s {
	counter leaked {}
	counter dns_blocked {}
	counter queued {}
	counter antiloop_skipped {}
	set endpoints4 {
		type ipv4_addr . inet_proto . inet_service
		elements = { 192.0.2.10 . udp . 443 }
	}
	chain output {
		type filter hook output priority filter; policy drop;
		oifname "lo" accept
		meta mark & 0x000000ff == 0x58 accept
		meta mark & 0x000000ff == 0x56 ip daddr . meta l4proto . th dport @endpoints4 accept
		meta mark & 0x000000ff == 0x57 meta l4proto { tcp, udp } th dport { 53, 853 } counter name "dns_blocked" drop
		meta mark & 0x000000ff == 0x57 meta nfproto ipv4 accept
		meta mark & 0x000000ff == 0x5a meta l4proto { tcp, udp } th dport { 53, 853 } counter name "dns_blocked" drop
		meta mark & 0x000000ff == 0x5a meta nfproto ipv4 accept
		oifname "mvtun0" accept
		meta l4proto { tcp, udp } th dport { 53, 853 } counter name "dns_blocked" drop
		counter name "leaked" drop
	}
	chain post_desync {
		type filter hook postrouting priority 10; policy accept;
		meta mark & 0x000000ff == 0x5a meta mark & 0x40000000 != 0 counter name "antiloop_skipped" accept
		meta mark & 0x000000ff == 0x5a meta mark & 0x40000000 == 0 counter name "queued" queue num %d
	}
}
`, spike1TableMasked, spike1QueueNum)
	if _, err := runCmd(ctx, nftScript, "nft", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = runCmd(ctx, "", "nft", "delete", "table", "inet", spike1TableMasked)
	}()

	// Verify routing stays on mvwan0 when bit 30 is OR'd, and fails to mvtun0 when overwritten.
	for _, tc := range []struct {
		name    string
		mark    uint32
		wantDev string
	}{
		{"entry_clean", 0x56, "mvwan0"},
		{"entry_ored", 0x56 | spike1AntiloopBit, "mvwan0"},
		{"direct_clean", 0x57, "mvwan0"},
		{"direct_ored", 0x57 | spike1AntiloopBit, "mvwan0"},
		{"monitor_clean", 0x58, "mvwan0"},
		{"monitor_ored", 0x58 | spike1AntiloopBit, "mvwan0"},
		{"desync_clean", 0x5a, "mvwan0"},
		{"desync_ored", 0x5a | spike1AntiloopBit, "mvwan0"},
		{"overwrite_only_bit30", spike1AntiloopBit, "mvtun0"},
	} {
		r := routeGet(ctx, t, "203.0.113.50", tc.mark)
		got := routeDev(r)
		t.Logf("MASKED %-20s mark=0x%08x route_dev=%s", tc.name, tc.mark, got)
		if got != tc.wantDev {
			t.Fatalf("%s: expected dev %s, got %s (%s)", tc.name, tc.wantDev, got, r)
		}
	}

	// Verify overwrite (0x40000000 only) fails closed on mvwan0.
	if err := probeUDP("192.0.2.50:443", spike1AntiloopBit, []byte("overwrite")); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("overwrite-only 0x40000000 on mvwan0 expected EPERM, got %v", err)
	}

	// Open pure-Go NFQUEUE consumer in repeat-or mode (NF_REPEAT with NFQA_MARK = mark | 0x40000000).
	q, err := OpenNFQueue(spike1QueueNum)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = q.Close() }()
	_ = q.SetReadDeadline(150 * time.Millisecond)

	type seenPkt struct {
		mark uint32
		hook uint8
	}
	seenCh := make(chan seenPkt, 32)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65536)
		for {
			pkt, rerr := q.Recv(buf)
			if rerr != nil {
				if errors.Is(rerr, unix.EAGAIN) || errors.Is(rerr, unix.EWOULDBLOCK) {
					select {
					case <-stop:
						return
					default:
						continue
					}
				}
				return
			}
			seenCh <- seenPkt{mark: pkt.Mark, hook: pkt.Hook}
			_ = q.Verdict(pkt.ID, NFQVerdict{
				Verdict: nfRepeat,
				Mark:    pkt.Mark | spike1AntiloopBit,
				SetMark: true,
			})
		}
	}()

	// 1. Blocked by killswitch in output (unmarked & desync DNS) -> MUST NOT reach postrouting NFQUEUE.
	if err := probeUDP("192.0.2.50:9999", 0, []byte("blocked-unmarked")); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("unmarked expected EPERM, got %v", err)
	}
	if err := probeUDP("192.0.2.60:53", spike1DesyncMark, []byte("blocked-dns")); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("desync DNS expected EPERM, got %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if n := len(seenCh); n != 0 {
		t.Fatalf("killswitch-dropped packets reached NFQUEUE: count=%d", n)
	}

	// 2. Allowed desync packet (0x5a) -> hits NFQUEUE ONCE, gets NF_REPEAT + OR 0x40000000, skips queue on re-entry!
	if err := probeUDP("192.0.2.50:443", spike1DesyncMark, []byte("desync-ok")); err != nil {
		t.Fatalf("desync packet failed: %v", err)
	}
	// 3. Pre-marked packet (0x4000005a) -> bypasses NFQUEUE completely!
	if err := probeUDP("192.0.2.50:443", spike1DesyncMark|spike1AntiloopBit, []byte("premarked-ok")); err != nil {
		t.Fatalf("premarked packet failed: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	close(stop)
	_ = q.Close()
	<-done

	var seen []seenPkt
	for len(seenCh) > 0 {
		seen = append(seen, <-seenCh)
	}
	if len(seen) != 1 {
		t.Fatalf("expected exactly 1 packet seen in NFQUEUE (anti-loop + hook ordering), got %d: %+v", len(seen), seen)
	}
	if seen[0].mark != spike1DesyncMark {
		t.Fatalf("expected NFQ packet mark 0x%x, got 0x%x", spike1DesyncMark, seen[0].mark)
	}
	outCounters, err := runCmd(ctx, "", "nft", "list", "counters", "table", "inet", spike1TableMasked)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("NFQ anti-loop verified (seen=1, mark=0x%x, hook=%d); counters:\n%s", seen[0].mark, seen[0].hook, outCounters)
}

func testNFQueueFailClosedVsBypass(ctx context.Context, t *testing.T) {
	// Real veth pair to a peer netns so we measure ACTUAL packet delivery!
	for _, args := range [][]string{
		{"link", "add", "ds1a", "type", "veth", "peer", "name", "ds1b"},
		{"addr", "add", "198.18.1.1/24", "dev", "ds1a"},
		{"link", "set", "ds1a", "up"},
	} {
		if _, err := runCmd(ctx, "", "ip", args...); err != nil {
			t.Fatalf("ip %v: %v", args, err)
		}
	}
	defer func() {
		_, _ = runCmd(ctx, "", "ip", "link", "del", "ds1a")
	}()

	peerIn, peerOut, peerDone := startSpike1Peer(t, "ds1b")
	defer peerDone()

	for _, tc := range []struct {
		name         string
		queueClause  string
		expectOnDead string // "closed" or "open"
	}{
		{"without_bypass", fmt.Sprintf("queue num %d", spike1QueueNum), "closed"},
		{"with_bypass", fmt.Sprintf("queue num %d bypass", spike1QueueNum+1), "open"},
	} {
		qnum := spike1QueueNum
		if tc.expectOnDead == "open" {
			qnum = spike1QueueNum + 1
		}
		table := "meshvpn_s1_" + tc.name
		script := fmt.Sprintf(`table inet %s {
	counter queued {}
	chain output {
		type filter hook output priority filter; policy accept;
		meta mark & 0x000000ff == 0x5a ip daddr 198.18.1.2 udp dport 9999 accept
	}
	chain post_desync {
		type filter hook postrouting priority 10; policy accept;
		meta mark & 0x000000ff == 0x5a meta mark & 0x40000000 == 0 ip daddr 198.18.1.2 udp dport 9999 counter name "queued" %s
	}
}
`, table, tc.queueClause)
		if _, err := runCmd(ctx, script, "nft", "-f", "-"); err != nil {
			t.Fatal(err)
		}

		// Phase 0: no consumer ever started.
		before := peerCount(t, peerIn, peerOut)
		writeErrsUnbound := sendBurst("198.18.1.2:9999", spike1DesyncMark, 5)
		time.Sleep(150 * time.Millisecond)
		gotUnbound := peerCount(t, peerIn, peerOut) - before

		// Phase 1: live consumer helper subprocess.
		cmd, killHelper := startNFQHelper(t, qnum, "repeat-or")
		before = peerCount(t, peerIn, peerOut)
		writeErrsLive := sendBurst("198.18.1.2:9999", spike1DesyncMark, 5)
		time.Sleep(150 * time.Millisecond)
		gotLive := peerCount(t, peerIn, peerOut) - before

		// Phase 2: SIGKILL the consumer helper subprocess.
		killHelper()
		_ = cmd
		before = peerCount(t, peerIn, peerOut)
		writeErrsDead := sendBurst("198.18.1.2:9999", spike1DesyncMark, 5)
		time.Sleep(150 * time.Millisecond)
		gotDead := peerCount(t, peerIn, peerOut) - before

		_, _ = runCmd(ctx, "", "nft", "delete", "table", "inet", table)

		t.Logf("QUEUE %-14s unbound=%d/5 (errs=%s) | live=%d/5 (errs=%s) | after_SIGKILL=%d/5 (errs=%s)",
			tc.name, gotUnbound, writeErrsUnbound, gotLive, writeErrsLive, gotDead, writeErrsDead)

		if gotLive != 5 {
			t.Fatalf("%s live consumer expected 5/5 delivered, got %d/5", tc.name, gotLive)
		}
		if tc.expectOnDead == "closed" {
			if gotUnbound != 0 || gotDead != 0 {
				t.Fatalf("%s expected fail-closed (0/5), got unbound=%d/5 dead=%d/5", tc.name, gotUnbound, gotDead)
			}
		} else {
			if gotUnbound != 5 || gotDead != 5 {
				t.Fatalf("%s expected fail-open (5/5), got unbound=%d/5 dead=%d/5", tc.name, gotUnbound, gotDead)
			}
		}
	}
}

func sendBurst(addr string, mark uint32, n int) string {
	var errs []string
	for i := 0; i < n; i++ {
		if err := probeUDP(addr, mark, []byte(fmt.Sprintf("p%d", i))); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) == 0 {
		return "none"
	}
	return fmt.Sprintf("%d:%s", len(errs), errs[0])
}

func TestDesyncNFQConsumerHelper(t *testing.T) {
	if os.Getenv(envNFQHelper) == "" {
		t.Skip("helper process only")
	}
	qnum, err := strconv.Atoi(os.Getenv(envNFQQueue))
	if err != nil {
		t.Fatal(err)
	}
	mode := os.Getenv(envNFQMode)
	q, err := OpenNFQueue(uint16(qnum)) //nolint:gosec // test queue id
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = q.Close() }()
	_, _ = io.WriteString(os.Stdout, "NFQ-READY\n")

	buf := make([]byte, 65536)
	for {
		pkt, rerr := q.Recv(buf)
		if rerr != nil {
			continue
		}
		switch mode {
		case "repeat-or":
			_ = q.Verdict(pkt.ID, NFQVerdict{
				Verdict: nfRepeat,
				Mark:    pkt.Mark | spike1AntiloopBit,
				SetMark: true,
			})
		default:
			_ = q.Verdict(pkt.ID, NFQVerdict{Verdict: nfAccept})
		}
	}
}

func startNFQHelper(t *testing.T, queueNum int, mode string) (*exec.Cmd, func()) {
	t.Helper()
	//nolint:gosec // re-exec of current test binary inside verified netns
	cmd := exec.Command(os.Args[0], "-test.run=^TestDesyncNFQConsumerHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(),
		envNFQHelper+"=1",
		envNFQQueue+"="+strconv.Itoa(queueNum),
		envNFQMode+"="+mode,
	)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(out)
	ready := false
	for sc.Scan() {
		if strings.Contains(sc.Text(), "NFQ-READY") {
			ready = true
			break
		}
	}
	if !ready {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("NFQ helper did not become ready")
	}
	kill := func() {
		_ = cmd.Process.Signal(syscall.SIGKILL)
		_ = cmd.Wait()
	}
	return cmd, kill
}

func TestSpike1PeerHelper(t *testing.T) {
	if os.Getenv(envSpike1Peer) == "" {
		t.Skip("peer helper only")
	}
	dev := os.Getenv(envSpike1PeerDev)
	ctx := context.Background()
	for _, args := range [][]string{
		{"link", "set", "lo", "up"},
		{"addr", "add", "198.18.1.2/24", "dev", dev},
		{"link", "set", dev, "up"},
	} {
		if _, err := runCmd(ctx, "", "ip", args...); err != nil {
			_, _ = io.WriteString(os.Stdout, "ERR "+err.Error()+"\n")
			return
		}
	}
	pc, err := net.ListenPacket("udp4", "198.18.1.2:9999")
	if err != nil {
		_, _ = io.WriteString(os.Stdout, "ERR "+err.Error()+"\n")
		return
	}
	defer func() { _ = pc.Close() }()

	var count atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			if _, _, rerr := pc.ReadFrom(buf); rerr != nil {
				return
			}
			count.Add(1)
		}
	}()

	_, _ = io.WriteString(os.Stdout, "OK\n")
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		switch strings.TrimSpace(sc.Text()) {
		case "COUNT":
			_, _ = io.WriteString(os.Stdout, strconv.FormatInt(count.Load(), 10)+"\n")
		case "QUIT":
			_ = pc.Close()
			<-done
			_, _ = io.WriteString(os.Stdout, "OK\n")
			return
		}
	}
}

func startSpike1Peer(t *testing.T, peerDev string) (io.WriteCloser, *bufio.Scanner, func()) {
	t.Helper()
	//nolint:gosec // re-exec of current test binary in child netns
	cmd := exec.Command(os.Args[0], "-test.run=^TestSpike1PeerHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(),
		envSpike1Peer+"=1",
		envSpike1PeerDev+"="+peerDev,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := runCmd(context.Background(), "", "ip", "link", "set", peerDev, "netns", strconv.Itoa(cmd.Process.Pid)); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("move %s to peer netns: %v", peerDev, err)
	}
	sc := bufio.NewScanner(stdout)
	if !sc.Scan() || sc.Text() != "OK" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("peer init failed: %q (err=%v)", sc.Text(), sc.Err())
	}
	done := func() {
		_, _ = io.WriteString(stdin, "QUIT\n")
		_ = stdin.Close()
		_ = cmd.Wait()
	}
	return stdin, sc, done
}

func peerCount(t *testing.T, in io.WriteCloser, out *bufio.Scanner) int {
	t.Helper()
	if _, err := io.WriteString(in, "COUNT\n"); err != nil {
		t.Fatal(err)
	}
	if !out.Scan() {
		t.Fatalf("peer closed unexpectedly: %v", out.Err())
	}
	n, err := strconv.Atoi(strings.TrimSpace(out.Text()))
	if err != nil {
		t.Fatalf("bad peer count %q: %v", out.Text(), err)
	}
	return n
}
