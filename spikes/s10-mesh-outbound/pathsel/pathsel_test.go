package pathsel

import (
	"errors"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time          { return c.t }
func (c *fakeClock) Advance(d time.Duration) { c.t = c.t.Add(d) }

func newSel(t *testing.T) (*Selector, *fakeClock) {
	t.Helper()
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	return New(DefaultConfig(), clk, []PathID{"A", "B"}), clk
}

func mustPick(t *testing.T, s *Selector, want PathID) {
	t.Helper()
	got, ok := s.Pick()
	if !ok || got != want {
		t.Fatalf("Pick = %q, %v; want %q", got, ok, want)
	}
}

func kinds(acts []Action) map[ActionKind][]PathID {
	m := map[ActionKind][]PathID{}
	for _, a := range acts {
		m[a.Kind] = append(m[a.Kind], a.Path)
	}
	return m
}

func TestPrefersFirstHealthy(t *testing.T) {
	s, _ := newSel(t)
	mustPick(t, s, "A")
}

func TestDialFailureSwitchesNewConnsAtOnce(t *testing.T) {
	s, _ := newSel(t)
	s.DialResult("A", 0, errors.New("connection refused"))
	mustPick(t, s, "B")
	acts := kinds(s.Tick())
	if len(acts[ActProbe]) != 1 || acts[ActProbe][0] != "A" {
		t.Fatalf("want confirming probe of A, got %v", acts)
	}
	if len(acts[ActCloseConns]) != 0 {
		t.Fatalf("suspect must not close conns: %v", acts)
	}
}

func TestStalledRequestThenFailedProbeClosesConns(t *testing.T) {
	s, clk := newSel(t)
	s.ConnOpened(1, "A")
	sent := clk.Now()
	clk.Advance(1 * time.Second)
	s.ObserveConn(ConnSample{Conn: 1, Path: "A", TxBytes: 100, PendingSince: sent})
	mustPick(t, s, "A") // 1 s < StallTimeout
	clk.Advance(600 * time.Millisecond)
	s.ObserveConn(ConnSample{Conn: 1, Path: "A", TxBytes: 100, PendingSince: sent})
	mustPick(t, s, "B")
	acts := kinds(s.Tick())
	if len(acts[ActProbe]) != 1 {
		t.Fatalf("want probe, got %v", acts)
	}
	s.ProbeResult("A", errors.New("timeout"))
	acts = kinds(s.Tick())
	if len(acts[ActCloseConns]) != 1 || acts[ActCloseConns][0] != "A" {
		t.Fatalf("want close A, got %v", acts)
	}
	if st := s.Status()[0].State; st != Failed {
		t.Fatalf("A state %v", st)
	}
}

func TestFalseAlarmReturnsToHealthy(t *testing.T) {
	s, _ := newSel(t)
	s.DialResult("A", 0, errors.New("reset"))
	s.Tick()
	s.ProbeResult("A", nil)
	mustPick(t, s, "A")
}

func TestTCPStall(t *testing.T) {
	s, _ := newSel(t)
	s.ObserveSocket(SocketSample{Socket: 7, Path: "A", Unacked: 3, LastAckAgo: 400 * time.Millisecond, RTT: 10 * time.Millisecond})
	mustPick(t, s, "A") // below the 500 ms floor
	s.ObserveSocket(SocketSample{Socket: 7, Path: "A", Unacked: 3, LastAckAgo: 600 * time.Millisecond, RTT: 10 * time.Millisecond})
	mustPick(t, s, "B")
	// High RTT stretches the limit.
	s2, _ := newSel(t)
	s2.ObserveSocket(SocketSample{Socket: 7, Path: "A", Unacked: 3, LastAckAgo: 600 * time.Millisecond, RTT: 300 * time.Millisecond})
	mustPick(t, s2, "A")
	// No unacked data means an idle socket, not a stall.
	s2.ObserveSocket(SocketSample{Socket: 7, Path: "A", Unacked: 0, LastAckAgo: time.Minute, RTT: 10 * time.Millisecond})
	mustPick(t, s2, "A")
}

func TestRxGapAsksProbeOnlyOnce(t *testing.T) {
	s, clk := newSel(t)
	s.ConnOpened(1, "A")
	last := clk.Now()
	clk.Advance(2 * time.Second)
	smp := ConnSample{Conn: 1, Path: "A", RxBytes: 1 << 20, LastRx: last}
	s.ObserveConn(smp)
	mustPick(t, s, "A") // soft signal does not switch
	if a := kinds(s.Tick()); len(a[ActProbe]) != 1 {
		t.Fatalf("want probe, got %v", a)
	}
	s.ProbeResult("A", nil)
	clk.Advance(2 * time.Second)
	s.ObserveConn(smp) // same gap: no second probe
	if a := kinds(s.Tick()); len(a[ActProbe]) != 0 {
		t.Fatalf("unexpected probe %v", a)
	}
}

func TestRecoveryNeedsStableWindow(t *testing.T) {
	s, clk := newSel(t)
	s.DialResult("A", 0, errors.New("x"))
	s.Tick()
	s.ProbeResult("A", errors.New("x"))
	s.Tick() // close
	for i := 0; i < 3; i++ {
		clk.Advance(time.Second)
		s.Tick()
		s.ProbeResult("A", errors.New("x"))
	}
	mustPick(t, s, "B")
	clk.Advance(time.Second)
	s.Tick()
	s.ProbeResult("A", nil)
	if st := s.Status()[0].State; st != Recovering {
		t.Fatalf("state %v", st)
	}
	mustPick(t, s, "B")
	// A failed probe inside the window resets to failed.
	clk.Advance(time.Second)
	s.Tick()
	s.ProbeResult("A", errors.New("flap"))
	if st := s.Status()[0].State; st != Failed {
		t.Fatalf("state %v", st)
	}
	clk.Advance(time.Second)
	s.Tick()
	s.ProbeResult("A", nil)
	for i := 0; i < 10; i++ {
		clk.Advance(time.Second)
		for _, a := range s.Tick() {
			if a.Kind == ActProbe {
				s.ProbeResult(a.Path, nil)
			}
		}
	}
	mustPick(t, s, "A")
}

func TestAllBadStillPicksSomething(t *testing.T) {
	s, _ := newSel(t)
	s.DialResult("A", 0, errors.New("x"))
	s.DialResult("B", 0, errors.New("x"))
	if _, ok := s.Pick(); !ok {
		t.Fatal("no path")
	}
	if got, _ := s.PickExcluding("A"); got != "B" {
		t.Fatalf("PickExcluding = %q", got)
	}
}

// TestNoFlapUnderPeriodicOutage is a tiny property check: with the primary
// flapping every 4 s (shorter than the recovery window), new connections must
// not oscillate back to it.
func TestNoFlapUnderPeriodicOutage(t *testing.T) {
	s, clk := newSel(t)
	switches := 0
	prev, _ := s.Pick()
	for step := 0; step < 600; step++ { // 60 s in 100 ms steps
		clk.Advance(100 * time.Millisecond)
		down := (step/40)%2 == 1
		if down && step%10 == 0 {
			s.DialResult("A", 0, errors.New("blocked"))
		}
		for _, a := range s.Tick() {
			if a.Kind == ActProbe {
				if a.Path == "A" && down {
					s.ProbeResult("A", errors.New("blocked"))
				} else {
					s.ProbeResult(a.Path, nil)
				}
			}
		}
		cur, _ := s.Pick()
		if cur != prev {
			switches++
			prev = cur
		}
	}
	if switches > 3 {
		t.Fatalf("too many switches: %d; history %v", switches, s.History())
	}
}

func TestHedgeDelayAdapts(t *testing.T) {
	s, _ := newSel(t)
	if d := s.HedgeDelay("A"); d != time.Second {
		t.Fatalf("no data: %v", d)
	}
	for i := 0; i < 20; i++ {
		s.DialResult("A", 200*time.Millisecond, nil)
	}
	if d := s.HedgeDelay("A"); d != 600*time.Millisecond {
		t.Fatalf("hedge %v", d)
	}
	s.DialSlow("A", 600*time.Millisecond)
	mustPick(t, s, "B")
}
