package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"meshvpn.local/lab/spikes/s10meshoutbound/harness"
	"meshvpn.local/lab/spikes/s10meshoutbound/mesh"
)

// runResult holds the numbers of one run.
type runResult struct {
	scenario string
	// Times relative to the fault injection t0; -1 = never.
	suspect, failed, closed time.Duration
	firstBackup             time.Duration // first short request served via another path
	shortGap                time.Duration // longest success-to-success gap overlapping the fault window
	longGap                 time.Duration // longest download data gap overlapping the fault window
	interGap                time.Duration // longest gap of the interactive keep-alive flow
	shortFail, shortTotal   int
	reconnects              int
	closedConns             string
	tcpInfo                 string
	falseSwitch             bool // a path change happened in a scenario that must not switch
}

func inject(s string, relayA *harness.Relay, on bool) error {
	if !on {
		relayA.SetMode(harness.Pass, 0, 0)
		if s == "drop" {
			return harness.PacketDrop(portOf(relayA.Addr), false)
		}
		return nil
	}
	switch s {
	case "blackhole":
		relayA.SetMode(harness.Blackhole, 0, 0)
	case "freeze":
		relayA.SetMode(harness.FreezeAfter, 16<<10, 0)
	case "reset":
		relayA.SetMode(harness.Reset, 0, 0)
	case "latency":
		relayA.SetMode(harness.Latency, 0, 150*time.Millisecond)
	case "drop":
		if !harness.InUserNS() {
			return fmt.Errorf("scenario drop needs -userns")
		}
		return harness.PacketDrop(portOf(relayA.Addr), true)
	default:
		return fmt.Errorf("unknown scenario %q", s)
	}
	return nil
}

func portOf(addr string) int {
	var p int
	fmt.Sscan(addr[strings.LastIndex(addr, ":")+1:], &p)
	return p
}

func runScenarios(b *benchFull, names []string) error {
	if len(names) == 0 {
		names = []string{"blackhole", "freeze", "reset", "latency"}
		if harness.InUserNS() {
			names = append(names, "drop")
		}
	}
	all := map[string][]runResult{}
	for _, name := range names {
		for i := 0; i < *repeat; i++ {
			r, err := runOne(b, name, i)
			if err != nil {
				return fmt.Errorf("%s #%d: %w", name, i, err)
			}
			log.Printf("%-9s #%d suspect=%v failed=%v closed=%v firstBackup=%v shortGap=%v longGap=%v interGap=%v shortFail=%d/%d reconnects=%d %s",
				name, i, fmtD(r.suspect), fmtD(r.failed), fmtD(r.closed), fmtD(r.firstBackup), fmtD(r.shortGap), fmtD(r.longGap), fmtD(r.interGap),
				r.shortFail, r.shortTotal, r.reconnects, r.closedConns)
			if r.tcpInfo != "" {
				log.Printf("          tcp_info at detection: %s", r.tcpInfo)
			}
			all[name] = append(all[name], r)
		}
	}
	mode := "mesh"
	if *static {
		mode = "static (baseline)"
	}
	fmt.Printf("\n## Summary: %s, %d run(s) per scenario, fault %v, userns=%v\n\n", mode, *repeat, *hold, harness.InUserNS())
	fmt.Println("| scenario | detect (suspect) p50/max | new conns on backup p50/p95/max | short gap p50/p95/max | long gap p50/max | interactive gap p50/max | close conns p50 | short fails |")
	fmt.Println("|---|---|---|---|---|---|---|---|")
	for _, name := range names {
		rs := all[name]
		col := func(f func(runResult) time.Duration) []time.Duration {
			var ds []time.Duration
			for _, r := range rs {
				ds = append(ds, f(r))
			}
			return ds
		}
		fails, total := 0, 0
		for _, r := range rs {
			fails += r.shortFail
			total += r.shortTotal
		}
		sus := col(func(r runResult) time.Duration { return r.suspect })
		fb := col(func(r runResult) time.Duration { return r.firstBackup })
		sg := col(func(r runResult) time.Duration { return r.shortGap })
		lg := col(func(r runResult) time.Duration { return r.longGap })
		ig := col(func(r runResult) time.Duration { return r.interGap })
		cl := col(func(r runResult) time.Duration { return r.closed })
		fmt.Printf("| %s | %s / %s | %s / %s / %s | %s / %s / %s | %s / %s | %s / %s | %s | %d/%d |\n", name,
			q(sus, .5), q(sus, 1), q(fb, .5), q(fb, .95), q(fb, 1), q(sg, .5), q(sg, .95), q(sg, 1), q(lg, .5), q(lg, 1), q(ig, .5), q(ig, 1), q(cl, .5), fails, total)
	}
	return nil
}

func q(ds []time.Duration, p float64) string {
	for _, d := range ds {
		if d < 0 {
			// "never" counts as worse than any number.
			var ok []time.Duration
			for _, x := range ds {
				if x >= 0 {
					ok = append(ok, x)
				}
			}
			if float64(len(ok)) < p*float64(len(ds)) || p == 1 {
				return "never"
			}
			return fmtD(harness.Quantile(ok, p*float64(len(ds))/float64(len(ok))))
		}
	}
	return fmtD(harness.Quantile(ds, p))
}

func fmtD(d time.Duration) string {
	if d < 0 {
		return "never"
	}
	return d.Round(10 * time.Millisecond).String()
}

func runOne(b *benchFull, scenario string, idx int) (runResult, error) {
	res := runResult{scenario: scenario, suspect: -1, failed: -1, closed: -1, firstBackup: -1}
	relayA, err := harness.StartRelay("127.0.0.1:0", fmt.Sprintf("127.0.0.1:%d", b.portA))
	if err != nil {
		return res, err
	}
	defer relayA.Close()
	relayB, err := harness.StartRelay("127.0.0.1:0", fmt.Sprintf("127.0.0.1:%d", b.portB))
	if err != nil {
		return res, err
	}
	defer relayB.Close()
	socksPort, err := harness.FreePort()
	if err != nil {
		return res, err
	}
	e, err := startEngine(engineConfig(b.bench, socksPort, relayA.Addr, relayB.Addr, *static))
	if err != nil {
		return res, err
	}
	defer e.Close()
	m := &harness.Meter{Proxy: fmt.Sprintf("127.0.0.1:%d", socksPort), Target: b.target, Every: 200 * time.Millisecond, Timeout: 8 * time.Second, NoShort: *noShort}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	time.Sleep(*warmup)
	t0 := time.Now()
	if err := inject(scenario, relayA, true); err != nil {
		cancel()
		<-done
		return res, err
	}
	// TCP_INFO snapshot of path A shortly after the fault.
	time.Sleep(700 * time.Millisecond)
	var snaps []string
	for _, in := range e.mesh.SocketInfo()["A"] {
		snaps = append(snaps, fmt.Sprintf("{unacked=%d retr=%d last_ack=%v last_rx=%v rtt=%v}", in.Unacked, in.TotalRetr, in.LastAckAgo, in.LastRxAgo, in.RTT))
	}
	if len(snaps) > 3 {
		snaps = append(snaps[:3], fmt.Sprintf("...(%d sockets)", len(snaps)))
	}
	res.tcpInfo = strings.Join(snaps, " ")
	time.Sleep(*hold - 700*time.Millisecond)
	heal := time.Now()
	if err := inject(scenario, relayA, false); err != nil {
		cancel()
		<-done
		return res, err
	}
	time.Sleep(*tail)
	cancel()
	<-done
	events := e.mesh.Events()
	shorts, chunks, inter, errs := m.Results()

	// Mesh reaction times.
	for _, ev := range events {
		if ev.At.Before(t0) || ev.Path != "A" {
			continue
		}
		switch {
		case ev.Kind == "transition" && strings.Contains(ev.Detail, "-> suspect") && res.suspect < 0:
			res.suspect = ev.At.Sub(t0)
		case ev.Kind == "dial-fail" && res.suspect < 0:
			res.suspect = ev.At.Sub(t0)
		case ev.Kind == "transition" && strings.Contains(ev.Detail, "-> failed") && res.failed < 0:
			res.failed = ev.At.Sub(t0)
		case ev.Kind == "close-path" && res.closed < 0:
			res.closed = ev.At.Sub(t0)
			res.closedConns = ev.Detail
		}
	}
	// Short requests.
	var okTimes []time.Time
	for _, s := range shorts {
		if s.OK {
			okTimes = append(okTimes, s.End)
		}
		if !s.Start.Before(t0) && s.Start.Before(heal) {
			res.shortTotal++
			if !s.OK {
				res.shortFail++
			}
		}
		if s.OK && !s.End.Before(t0) && b.egress[s.Src] != "A" && (res.firstBackup < 0 || s.End.Sub(t0) < res.firstBackup) {
			res.firstBackup = s.End.Sub(t0)
		}
	}
	res.shortGap = maxGapOverlapping(okTimes, t0, heal)
	var chunkTimes []time.Time
	for _, c := range chunks {
		chunkTimes = append(chunkTimes, c.At)
		if c.Conn > res.reconnects+1 {
			res.reconnects = c.Conn - 1
		}
	}
	res.longGap = maxGapOverlapping(chunkTimes, t0, heal)
	res.interGap = maxGapOverlapping(inter, t0, heal)
	// Path changes in a no-switch scenario.
	if scenario == "latency" {
		for _, ev := range events {
			if ev.Kind == "transition" && !ev.At.Before(t0) {
				res.falseSwitch = true
			}
		}
	}
	if *outDir != "" || *verbose {
		var sb strings.Builder
		fmt.Fprintf(&sb, "# %s run %d, t0=%s heal=%s\n", scenario, idx, t0.Format("15:04:05.000"), heal.Format("15:04:05.000"))
		for _, ev := range events {
			if ev.Kind == "dial" && ev.At.Before(t0.Add(-200*time.Millisecond)) {
				continue
			}
			fmt.Fprintf(&sb, "%+8.3fs %-12s %-2s conn=%-4d %s\n", ev.At.Sub(t0).Seconds(), ev.Kind, ev.Path, ev.Conn, ev.Detail)
		}
		for _, s := range errs {
			fmt.Fprintf(&sb, "meter: %s\n", s)
		}
		var failed []string
		for _, s := range shorts {
			if !s.OK {
				failed = append(failed, fmt.Sprintf("%+.3fs..%+.3fs %s", s.Start.Sub(t0).Seconds(), s.End.Sub(t0).Seconds(), s.Err))
			}
		}
		sort.Strings(failed)
		for _, f := range failed {
			fmt.Fprintf(&sb, "short fail: %s\n", f)
		}
		if *verbose {
			fmt.Print(sb.String())
		}
		if *outDir != "" {
			_ = os.MkdirAll(*outDir, 0o755)
			mode := "mesh"
			if *static {
				mode = "static"
			}
			_ = os.WriteFile(filepath.Join(*outDir, fmt.Sprintf("%s-%s-%d.log", mode, scenario, idx)), []byte(sb.String()), 0o644)
		}
	}
	_ = mesh.TCPInfoSupported
	return res, nil
}

// maxGapOverlapping returns the longest gap between consecutive event times
// that overlaps [from, to]; if no event follows from, the gap runs to the
// last observation time (reported as from→to+tail, i.e. "until the end").
func maxGapOverlapping(times []time.Time, from, to time.Time) time.Duration {
	sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
	var best time.Duration
	for i := 1; i < len(times); i++ {
		a, z := times[i-1], times[i]
		if z.Before(from) || a.After(to) {
			continue
		}
		if d := z.Sub(a); d > best {
			best = d
		}
	}
	// No success after the fault at all.
	if len(times) > 0 && times[len(times)-1].Before(from) {
		return -1
	}
	return best
}
