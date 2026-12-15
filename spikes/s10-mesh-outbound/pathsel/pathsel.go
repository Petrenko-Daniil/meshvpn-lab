// Package pathsel is the S10 sketch of the core/path decision kernel.
//
// It is pure: no engine imports, no goroutines, no wall-clock reads except
// through the injected Clock, no I/O. The dataplane (the engine adapter)
// feeds it observations and executes the actions it returns. This is the
// shape the future core/path package must keep so that it can run inside the
// deterministic simulator (core/sim).
//
// Path states follow plan v3 §2.3: healthy → suspect → failed → recovering.
//   - suspect: new connections go to a backup at once; a confirming probe runs.
//   - failed: connections on the path are closed so applications reconnect.
//   - recovering: the path is used again only after a stability window.
package pathsel

import (
	"fmt"
	"time"
)

// PathID names a candidate path (a chain of hops) known to the dataplane.
type PathID string

// ConnID names one application connection carried by the dataplane.
type ConnID uint64

// SocketID names one outer transport socket (the TCP socket to the first hop).
type SocketID uint64

// Clock is the only source of time for the kernel.
type Clock interface{ Now() time.Time }

// State is the health state of a path.
type State int

const (
	Healthy State = iota
	Suspect
	Failed
	Recovering
)

func (s State) String() string {
	switch s {
	case Healthy:
		return "healthy"
	case Suspect:
		return "suspect"
	case Failed:
		return "failed"
	case Recovering:
		return "recovering"
	}
	return fmt.Sprintf("state(%d)", int(s))
}

// Config holds the tunables (in the real system: tactics parameters).
type Config struct {
	// StallTimeout: a connection that sent data and got nothing back for
	// this long is stalled (ROUTING §5.2 freeze detector, inner level).
	StallTimeout time.Duration
	// TCPStallFloor and TCPStallRTTMul: an outer socket with unacknowledged
	// data and no ACK for max(TCPStallRTTMul·srtt, TCPStallFloor) is stalled.
	TCPStallFloor  time.Duration
	TCPStallRTTMul int
	// RxGapTimeout: a connection that was streaming (≥ RxGapMinBytes) and then
	// received nothing for this long triggers a confirming probe (soft signal).
	RxGapTimeout  time.Duration
	RxGapMinBytes uint64
	// ProbeInterval: probes of failed/recovering paths and the minimum gap
	// between soft-signal probes of one path.
	ProbeInterval time.Duration
	// RecoverWindow: a recovering path becomes healthy after this long with
	// every probe successful.
	RecoverWindow time.Duration
	// FailAfterProbeFailures: consecutive failed probes that move a suspect
	// path to failed.
	FailAfterProbeFailures int
	// Hedged dial: the backup path is dialed in parallel after
	// clamp(HedgeMul × typical dial time, HedgeMin, HedgeMax).
	HedgeMul           int
	HedgeMin, HedgeMax time.Duration
}

// DefaultConfig returns the values used in the S10 measurements.
func DefaultConfig() Config {
	return Config{
		StallTimeout:           1500 * time.Millisecond,
		TCPStallFloor:          500 * time.Millisecond,
		TCPStallRTTMul:         3,
		RxGapTimeout:           1500 * time.Millisecond,
		RxGapMinBytes:          64 << 10,
		ProbeInterval:          1 * time.Second,
		RecoverWindow:          10 * time.Second,
		FailAfterProbeFailures: 1,
		HedgeMul:               3,
		HedgeMin:               300 * time.Millisecond,
		HedgeMax:               1 * time.Second,
	}
}

// ConnSample is a periodic snapshot of one application connection.
type ConnSample struct {
	Conn ConnID
	Path PathID
	// TxBytes/RxBytes: payload bytes written to / read from the path.
	TxBytes, RxBytes uint64
	LastRx           time.Time // zero if nothing received yet
	// PendingSince: time of the first write not followed by any read; zero
	// if nothing is outstanding.
	PendingSince time.Time
}

// SocketSample is a snapshot of an outer socket (Linux TCP_INFO).
type SocketSample struct {
	Socket     SocketID
	Path       PathID
	Unacked    uint32
	LastAckAgo time.Duration // time since the last ACK was received
	RTT        time.Duration // smoothed RTT
	Retrans    uint32        // total retransmitted segments
}

// ActionKind says what the dataplane must do.
type ActionKind int

const (
	// ActProbe: run one end-to-end probe over the path and report ProbeResult.
	ActProbe ActionKind = iota
	// ActCloseConns: close every connection currently carried by the path.
	ActCloseConns
)

// Action is an instruction to the dataplane.
type Action struct {
	Kind   ActionKind
	Path   PathID
	Reason string
}

// Transition is one state change, kept for `explain`.
type Transition struct {
	At       time.Time
	Path     PathID
	From, To State
	Reason   string
}

// PathStatus is the externally visible state of a path.
type PathStatus struct {
	Path          PathID
	State         State
	Since         time.Time
	Conns         int
	ProbeInFlight bool
}

type pathState struct {
	id            PathID
	state         State
	since         time.Time
	probeInFlight bool
	probeWant     bool
	lastProbe     time.Time
	probeFails    int
	pendingClose  bool
	dialEWMA      time.Duration
	reason        string
}

type connState struct {
	path        PathID
	gapReported time.Time // LastRx value for which an rx-gap probe was asked
	stalled     bool
}

// Selector is the decision kernel. It is not safe for concurrent use; the
// dataplane serialises calls.
type Selector struct {
	cfg     Config
	clock   Clock
	order   []PathID
	paths   map[PathID]*pathState
	conns   map[ConnID]*connState
	history []Transition
}

// New creates a selector over paths given in preference order.
func New(cfg Config, clock Clock, paths []PathID) *Selector {
	s := &Selector{
		cfg:   cfg,
		clock: clock,
		paths: map[PathID]*pathState{},
		conns: map[ConnID]*connState{},
	}
	s.SetPaths(paths)
	return s
}

// SetPaths replaces the candidate set, keeping the state of known paths.
func (s *Selector) SetPaths(paths []PathID) {
	now := s.clock.Now()
	s.order = append([]PathID(nil), paths...)
	keep := map[PathID]*pathState{}
	for _, id := range paths {
		if p, ok := s.paths[id]; ok {
			keep[id] = p
		} else {
			keep[id] = &pathState{id: id, state: Healthy, since: now}
		}
	}
	s.paths = keep
}

// Pick returns the path for a new connection. ok is false when no path is
// configured.
func (s *Selector) Pick() (PathID, bool) {
	for _, want := range []State{Healthy, Recovering, Suspect, Failed} {
		for _, id := range s.order {
			if s.paths[id].state == want {
				return id, true
			}
		}
	}
	return "", false
}

// PickExcluding is Pick for a retry after a failed dial on one path.
func (s *Selector) PickExcluding(bad PathID) (PathID, bool) {
	for _, want := range []State{Healthy, Recovering, Suspect, Failed} {
		for _, id := range s.order {
			if id != bad && s.paths[id].state == want {
				return id, true
			}
		}
	}
	return "", false
}

// DialResult reports the outcome of opening a connection over a path. A
// failed dial is a hard signal: the path becomes suspect at once.
func (s *Selector) DialResult(path PathID, elapsed time.Duration, err error) {
	p := s.paths[path]
	if p == nil {
		return
	}
	if err == nil {
		if p.dialEWMA == 0 {
			p.dialEWMA = elapsed
		} else {
			p.dialEWMA = (7*p.dialEWMA + elapsed) / 8
		}
		return
	}
	if p.state == Healthy || p.state == Recovering {
		s.move(p, Suspect, "dial failed: "+err.Error())
	}
}

// DialSlow reports that a dial on path is still not done after the hedge
// delay: new connections go elsewhere while a probe confirms.
func (s *Selector) DialSlow(path PathID, after time.Duration) {
	p := s.paths[path]
	if p == nil {
		return
	}
	if p.state == Healthy || p.state == Recovering {
		s.move(p, Suspect, fmt.Sprintf("dial not done after %v (typical %v)", after, p.dialEWMA.Round(time.Millisecond)))
	}
}

// HedgeDelay is how long a dial on path may take before the next path is
// dialed in parallel: HedgeRTTMul × the path's typical dial time, clamped.
func (s *Selector) HedgeDelay(path PathID) time.Duration {
	p := s.paths[path]
	if p == nil || p.dialEWMA == 0 {
		return s.cfg.HedgeMax
	}
	d := time.Duration(s.cfg.HedgeMul) * p.dialEWMA
	return min(max(d, s.cfg.HedgeMin), s.cfg.HedgeMax)
}

// ConnOpened registers a connection carried by path.
func (s *Selector) ConnOpened(conn ConnID, path PathID) {
	s.conns[conn] = &connState{path: path}
}

// ConnClosed forgets a connection.
func (s *Selector) ConnClosed(conn ConnID) { delete(s.conns, conn) }

// ObserveConn feeds a connection snapshot.
func (s *Selector) ObserveConn(c ConnSample) {
	cs := s.conns[c.Conn]
	p := s.paths[c.Path]
	if cs == nil || p == nil {
		return
	}
	now := s.clock.Now()
	if !c.PendingSince.IsZero() && now.Sub(c.PendingSince) >= s.cfg.StallTimeout {
		if !cs.stalled {
			cs.stalled = true
			if p.state == Healthy || p.state == Recovering {
				s.move(p, Suspect, fmt.Sprintf("conn %d: request without reply for %v", c.Conn, now.Sub(c.PendingSince).Round(time.Millisecond)))
			}
		}
		return
	}
	cs.stalled = false
	if c.RxBytes >= s.cfg.RxGapMinBytes && !c.LastRx.IsZero() &&
		now.Sub(c.LastRx) >= s.cfg.RxGapTimeout && !cs.gapReported.Equal(c.LastRx) {
		cs.gapReported = c.LastRx
		if p.state == Healthy {
			s.wantProbe(p) // soft signal: confirm before acting
		}
	}
}

// ObserveSocket feeds an outer-socket snapshot.
func (s *Selector) ObserveSocket(x SocketSample) {
	p := s.paths[x.Path]
	if p == nil || x.Unacked == 0 {
		return
	}
	limit := time.Duration(s.cfg.TCPStallRTTMul) * x.RTT
	if limit < s.cfg.TCPStallFloor {
		limit = s.cfg.TCPStallFloor
	}
	if x.LastAckAgo >= limit && (p.state == Healthy || p.state == Recovering) {
		s.move(p, Suspect, fmt.Sprintf("socket %d: %d segments unacked, no ACK for %v (rtt %v, retrans %d)",
			x.Socket, x.Unacked, x.LastAckAgo.Round(time.Millisecond), x.RTT.Round(time.Microsecond), x.Retrans))
	}
}

// ProbeResult reports the outcome of a probe asked by ActProbe.
func (s *Selector) ProbeResult(path PathID, err error) {
	p := s.paths[path]
	if p == nil {
		return
	}
	p.probeInFlight = false
	if err == nil {
		p.probeFails = 0
		switch p.state {
		case Suspect:
			s.move(p, Healthy, "confirming probe succeeded (false alarm)")
		case Failed:
			s.move(p, Recovering, "probe succeeded")
		}
		return
	}
	p.probeFails++
	switch p.state {
	case Healthy:
		s.move(p, Suspect, "probe failed: "+err.Error())
	case Suspect:
		if p.probeFails >= s.cfg.FailAfterProbeFailures {
			s.move(p, Failed, "confirming probe failed: "+err.Error())
		}
	case Recovering:
		s.move(p, Failed, "probe failed while recovering: "+err.Error())
	}
}

// Tick advances timers and returns the actions to execute now.
func (s *Selector) Tick() []Action {
	now := s.clock.Now()
	var out []Action
	for _, id := range s.order {
		p := s.paths[id]
		if p.pendingClose {
			p.pendingClose = false
			out = append(out, Action{Kind: ActCloseConns, Path: id, Reason: p.reason})
		}
		switch p.state {
		case Suspect:
			s.wantProbe(p) // the confirming probe; ProbeInterval does not apply
		case Failed:
			if now.Sub(p.lastProbe) >= s.cfg.ProbeInterval {
				s.wantProbe(p)
			}
		case Recovering:
			if now.Sub(p.since) >= s.cfg.RecoverWindow {
				s.move(p, Healthy, "stable for the recovery window")
			} else if now.Sub(p.lastProbe) >= s.cfg.ProbeInterval {
				s.wantProbe(p)
			}
		}
		if p.probeWant && !p.probeInFlight {
			p.probeWant = false
			p.probeInFlight = true
			p.lastProbe = now
			out = append(out, Action{Kind: ActProbe, Path: id, Reason: p.state.String()})
		}
	}
	return out
}

// Status returns the state of every path in preference order.
func (s *Selector) Status() []PathStatus {
	counts := map[PathID]int{}
	for _, c := range s.conns {
		counts[c.path]++
	}
	out := make([]PathStatus, 0, len(s.order))
	for _, id := range s.order {
		p := s.paths[id]
		out = append(out, PathStatus{Path: id, State: p.state, Since: p.since, Conns: counts[id], ProbeInFlight: p.probeInFlight})
	}
	return out
}

// History returns the state transitions so far (oldest first).
func (s *Selector) History() []Transition { return append([]Transition(nil), s.history...) }

func (s *Selector) move(p *pathState, to State, reason string) {
	now := s.clock.Now()
	s.history = append(s.history, Transition{At: now, Path: p.id, From: p.state, To: to, Reason: reason})
	if len(s.history) > 256 {
		s.history = s.history[len(s.history)-256:]
	}
	p.state, p.since, p.reason = to, now, reason
	if to == Failed {
		p.pendingClose = true
	}
	if to == Suspect {
		p.probeFails = 0
	}
}

// wantProbe marks that a probe should be issued at the next Tick.
func (s *Selector) wantProbe(p *pathState) {
	if p.probeInFlight {
		return
	}
	if p.state == Healthy && s.clock.Now().Sub(p.lastProbe) < s.cfg.ProbeInterval {
		return
	}
	p.probeWant = true
}
