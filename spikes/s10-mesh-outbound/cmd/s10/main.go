// Command s10 is the S10 spike bench: it embeds sing-box with the `mesh`
// outbound behind a mixed (SOCKS/HTTP) inbound, runs a local Xray server and
// fault-injecting relays on 127.0.0.0/8, and measures interruptions.
//
//	s10 -xray /path/to/xray smoke
//	s10 -xray /path/to/xray -userns -repeat 5 run blackhole drop freeze reset latency
//
// With -userns the whole bench runs inside `unshare -rn` (no root needed),
// which enables the packet-level `drop` fault via nftables.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"meshvpn.local/lab/spikes/s10meshoutbound/harness"
)

var (
	xrayBin = flag.String("xray", os.Getenv("S10_XRAY"), "path to the Xray binary (or $S10_XRAY)")
	userns  = flag.Bool("userns", false, "run inside an unprivileged user+net namespace (enables `drop`)")
	repeat  = flag.Int("repeat", 3, "runs per scenario")
	static  = flag.Bool("static", false, "baseline: mesh never switches (always path A)")
	warmup  = flag.Duration("warmup", 3*time.Second, "time before the fault")
	hold    = flag.Duration("hold", 10*time.Second, "fault duration")
	tail    = flag.Duration("tail", 3*time.Second, "time after the fault is removed")
	outDir  = flag.String("out", "", "directory for per-run logs (default: none)")
	noShort = flag.Bool("noshort", false, "no short requests (no new dials): isolates in-connection detection")
	verbose = flag.Bool("v", false, "print mesh events of every run")
)

func main() {
	flag.Parse()
	log.SetFlags(log.Ltime | log.Lmicroseconds)
	if *userns && !harness.InUserNS() {
		if err := harness.ReexecInUserNS(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if harness.InUserNS() {
		if err := harness.SetupLoopback(); err != nil {
			log.Fatal(err)
		}
	}
	if *xrayBin == "" {
		log.Fatal("need -xray or $S10_XRAY")
	}
	args := flag.Args()
	if len(args) == 0 {
		args = []string{"smoke"}
	}
	b, cleanup, err := setupBench()
	if err != nil {
		log.Fatal(err)
	}
	defer cleanup()
	switch args[0] {
	case "smoke":
		err = smoke(b)
	case "run":
		err = runScenarios(b, args[1:])
	default:
		err = fmt.Errorf("unknown command %q", args[0])
	}
	if err != nil {
		cleanup()
		log.Fatal(err)
	}
}

// benchFull holds the server side plus the Xray ports of paths A and B.
type benchFull struct {
	*bench
	portA, portB int
}

func setupBench() (*benchFull, func(), error) {
	dir, err := os.MkdirTemp("", "s10-*")
	if err != nil {
		return nil, nil, err
	}
	var closers []func()
	cleanup := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
		closers = nil
		os.RemoveAll(dir)
	}
	fail := func(err error) (*benchFull, func(), error) { cleanup(); return nil, nil, err }
	tgt, err := harness.StartTarget("127.0.0.1:0")
	if err != nil {
		return fail(err)
	}
	closers = append(closers, func() { tgt.Close() })
	const sni = "reality.test"
	tlsAddr, tlsClose, err := harness.StartTLSTarget("127.0.0.1:0", sni)
	if err != nil {
		return fail(err)
	}
	closers = append(closers, tlsClose)
	keys, err := harness.NewRealityKeys()
	if err != nil {
		return fail(err)
	}
	ports := make([]int, 3)
	for i := range ports {
		if ports[i], err = harness.FreePort(); err != nil {
			return fail(err)
		}
	}
	b := &benchFull{
		bench: &bench{
			uuid: "00000000-0000-4000-8000-0000000000aa", pubKey: keys.Public, serverName: sni,
			target: tgt.Addr, portC: ports[2],
			egress: map[string]string{"127.0.0.2": "A", "127.0.0.3": "B", "127.0.0.4": "C"},
		},
		portA: ports[0], portB: ports[1],
	}
	x, err := harness.StartXray(*xrayBin, dir, harness.XrayConfig{
		UUID: b.uuid, Keys: keys, ServerName: sni, TLSTarget: tlsAddr,
		Inbounds: []harness.XrayInbound{
			{Tag: "A", Port: b.portA, Reality: true, Egress: "127.0.0.2"},
			{Tag: "B", Port: b.portB, Reality: true, Egress: "127.0.0.3"},
			{Tag: "C", Port: b.portC, Reality: false, Egress: "127.0.0.4"},
		},
		AllowEgress: []string{"127.0.0.0/8"},
	})
	if err != nil {
		return fail(err)
	}
	closers = append(closers, func() { x.Close() })
	log.Printf("bench: target %s, reality target %s, xray A:%d B:%d C:%d, userns=%v", tgt.Addr, tlsAddr, b.portA, b.portB, b.portC, harness.InUserNS())
	return b, cleanup, nil
}

// fetchSmall GETs /small over an already open conn and returns the src line.
func fetchSmall(c io.ReadWriter, host string) (string, error) {
	fmt.Fprintf(c, "GET /small HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	line, _, _ := strings.Cut(string(body), "\n")
	return line, err
}

// smoke checks the mechanics: per-path dialing (incl. a 2-hop chain),
// TCP_INFO, closing live connections, runtime path changes, the tracker.
func smoke(b *benchFull) error {
	relayA, err := harness.StartRelay("127.0.0.1:0", fmt.Sprintf("127.0.0.1:%d", b.portA))
	if err != nil {
		return err
	}
	defer relayA.Close()
	relayB, err := harness.StartRelay("127.0.0.1:0", fmt.Sprintf("127.0.0.1:%d", b.portB))
	if err != nil {
		return err
	}
	defer relayB.Close()
	socksPort, _ := harness.FreePort()
	e, err := startEngine(engineConfig(b.bench, socksPort, relayA.Addr, relayB.Addr, false))
	if err != nil {
		return err
	}
	defer e.Close()
	ctx := context.Background()
	dest := M.ParseSocksaddr(b.target)

	fmt.Println("== 1. per-path dial (mesh-owned hops; C is a 2-hop chain B→C)")
	for _, id := range []string{"A", "B", "C"} {
		start := time.Now()
		c, err := e.mesh.DialPath(ctx, pathID(id), N.NetworkTCP, dest)
		if err != nil {
			fmt.Printf("  path %s: dial error %v\n", id, err)
			continue
		}
		src, err := fetchSmall(c, b.target)
		c.Close()
		fmt.Printf("  path %s: %s (egress of path %s) in %v err=%v\n", id, src, b.egress[strings.TrimPrefix(src, "src=")], time.Since(start).Round(time.Millisecond), err)
	}

	fmt.Println("== 2. through the SOCKS inbound (route final → mesh)")
	proxy := fmt.Sprintf("127.0.0.1:%d", socksPort)
	m := &harness.Meter{Proxy: proxy, Target: b.target, Every: 200 * time.Millisecond, Timeout: 5 * time.Second}
	mctx, mcancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	go m.Run(mctx)
	time.Sleep(1200 * time.Millisecond)
	fmt.Println("== 3. TCP_INFO of live outer sockets (during a download)")
	for id, infos := range e.mesh.SocketInfo() {
		for _, in := range infos {
			fmt.Printf("  path %s: state=%d unacked=%d rtt=%v last_ack=%v last_rx=%v bytes_recv=%d retr=%d\n",
				id, in.State, in.Unacked, in.RTT, in.LastAckAgo, in.LastRxAgo, in.BytesRecv, in.TotalRetr)
		}
	}
	<-mctx.Done()
	mcancel()
	time.Sleep(300 * time.Millisecond)
	shorts, chunks, inter, _ := m.Results()
	ok := 0
	for _, s := range shorts {
		if s.OK {
			ok++
		}
	}
	fmt.Printf("  short requests ok %d/%d, download chunks %d, interactive replies %d\n", ok, len(shorts), len(chunks), len(inter))
	e.tracker.mu.Lock()
	fmt.Printf("  tracker: %v, first: %s, bytes to app %d\n", e.tracker.byOutbound, e.tracker.firstMeta, e.tracker.bytesToApp.Load())
	e.tracker.mu.Unlock()

	fmt.Println("== 4. closing live connections of a path: does the app see it?")
	dl, err := harness.SOCKSStream(ctx, proxy, b.target)
	if err != nil {
		return err
	}
	time.Sleep(500 * time.Millisecond)
	t0 := time.Now()
	n := e.mesh.ClosePath("A", "smoke test")
	err = dl.WaitEnd(5 * time.Second)
	fmt.Printf("  ClosePath(A) closed %d conns; app read ended after %v with %v\n", n, time.Since(t0).Round(time.Microsecond), err)

	fmt.Println("== 5. runtime path set change (after start)")
	dl2, err := harness.SOCKSStream(ctx, proxy, b.target)
	if err != nil {
		return err
	}
	time.Sleep(300 * time.Millisecond)
	cfg := engineConfig(b.bench, socksPort, relayA.Addr, relayB.Addr, false)
	paths := meshPathsFromConfig(cfg)
	// New path D (A's relay with a different hop instance) replaces A.
	paths[0].ID = "D"
	t1 := time.Now()
	if err := e.mesh.SetPaths(paths); err != nil {
		return fmt.Errorf("SetPaths: %w", err)
	}
	err = dl2.WaitEnd(5 * time.Second)
	fmt.Printf("  SetPaths [D,B,C] in %v; download on removed A ended after %v with %v\n", time.Since(t1).Round(time.Microsecond), time.Since(t1).Round(time.Millisecond), err)
	c, err := e.mesh.DialPath(ctx, pathID("D"), N.NetworkTCP, dest)
	if err == nil {
		src, ferr := fetchSmall(c, b.target)
		c.Close()
		fmt.Printf("  new path D works: %s err=%v\n", src, ferr)
	} else {
		fmt.Printf("  new path D: %v\n", err)
	}
	for _, s := range e.mesh.Status() {
		fmt.Println("  status:", s)
	}
	fmt.Println("== events")
	for _, ev := range e.mesh.Events() {
		if ev.Kind != "dial" {
			fmt.Printf("  %s %-12s %s %s\n", ev.At.Format("15:04:05.000"), ev.Kind, ev.Path, ev.Detail)
		}
	}
	return nil
}
