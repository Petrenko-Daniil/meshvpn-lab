// Package mesh is the S10 prototype of the `mesh` outbound: a sing-box
// outbound registered from outside the engine that picks a path for every
// new connection, owns the hops of every path, watches every connection and
// outer socket, and closes connections of a path that is confirmed dead.
//
// It is the engine side (client/engine) of the C10 Dataplane sketch; all
// decisions are made by the pure pathsel package.
package mesh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"meshvpn.local/lab/spikes/s10meshoutbound/pathsel"
)

// Register adds the mesh outbound type to a registry.
func Register(registry *outbound.Registry) {
	outbound.Register[Options](registry, Type, New)
}

// Clock is the engine-side time source (wall clock in production).
type Clock interface{ Now() time.Time }

type wallClock struct{}

func (wallClock) Now() time.Time { return time.Now() }

// Event is one record of the mesh event log (for the report and `explain`).
type Event struct {
	At     time.Time
	Kind   string // dial, dial-fail, retry, transition, probe, close-path, conn-close
	Path   pathsel.PathID
	Conn   pathsel.ConnID
	Detail string
}

// Outbound is the mesh outbound.
type Outbound struct {
	outbound.Adapter
	ctx      context.Context
	router   adapter.Router
	logger   log.ContextLogger
	options  Options
	clock    Clock
	registry adapter.OutboundRegistry

	dialTimeout time.Duration
	sampleEvery time.Duration
	probeTO     time.Duration

	ids atomic.Uint64

	mu      sync.Mutex
	sel     *pathsel.Selector
	paths   map[pathsel.PathID]*meshPath
	order   []pathsel.PathID
	stage   adapter.StartStage
	started bool
	events  []Event
	histLen int
	cancel  context.CancelFunc
}

// meshPath is one candidate path and everything mesh owns for it.
type meshPath struct {
	id      pathsel.PathID
	hops    []adapter.Outbound // hops[0] dials through root
	root    *socketDialer
	scope   *adapter.Scope // lifecycle of the hops, closed on removal
	mu      sync.Mutex
	sockets map[pathsel.SocketID]*socketConn
	conns   map[pathsel.ConnID]*trackedConn
}

func (p *meshPath) last() adapter.Outbound { return p.hops[len(p.hops)-1] }

func (p *meshPath) addSocket(s *socketConn) {
	p.mu.Lock()
	p.sockets[s.id] = s
	p.mu.Unlock()
}

func (p *meshPath) removeSocket(s *socketConn) {
	p.mu.Lock()
	delete(p.sockets, s.id)
	p.mu.Unlock()
}

// New is the registry constructor.
func New(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options Options) (adapter.Outbound, error) {
	if len(options.Paths) == 0 {
		return nil, E.New("mesh: no paths")
	}
	o := &Outbound{
		Adapter:     outbound.NewAdapter(Type, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		ctx:         ctx,
		router:      router,
		logger:      logger,
		options:     options,
		clock:       wallClock{},
		registry:    service.FromContext[adapter.OutboundRegistry](ctx),
		dialTimeout: durOr(time.Duration(options.DialTimeout), 3*time.Second),
		sampleEvery: durOr(time.Duration(options.SampleInterval), 100*time.Millisecond),
		probeTO:     durOr(time.Duration(options.Probe.Timeout), 1500*time.Millisecond),
		paths:       map[pathsel.PathID]*meshPath{},
	}
	if o.registry == nil {
		return nil, E.New("mesh: missing outbound registry in context")
	}
	o.sel = pathsel.New(pathsel.DefaultConfig(), o.clock, nil)
	// Hops are NOT built here: adapter/outbound.Registry.CreateOutbound holds
	// the registry mutex while it runs this constructor, so a nested
	// CreateOutbound deadlocks (found in S10). They are built in
	// Start(initialize) instead, when box.New has returned.
	return o, nil
}

func durOr(d, def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return d
}

// hopManager is the OutboundManager seen by hops: it resolves the detour
// tags of mesh-owned hops and falls back to the box's manager for any other
// tag. This is how mesh injects its own dialer into stock outbounds without
// patching common/dialer (DetourDialer resolves a tag through the manager
// found in the constructor's context).
type hopManager struct {
	adapter.OutboundManager
	mu   sync.RWMutex
	hops map[string]adapter.Outbound
}

func (m *hopManager) Outbound(tag string) (adapter.Outbound, bool) {
	m.mu.RLock()
	o, ok := m.hops[tag]
	m.mu.RUnlock()
	if ok {
		return o, true
	}
	return m.OutboundManager.Outbound(tag)
}

func (m *hopManager) put(o adapter.Outbound) {
	m.mu.Lock()
	m.hops[o.Tag()] = o
	m.mu.Unlock()
}

// buildPath constructs the hops of one path through the registry.
func (o *Outbound) buildPath(po PathOptions) (*meshPath, error) {
	if po.ID == "" || len(po.Hops) == 0 {
		return nil, E.New("mesh: path needs id and hops")
	}
	p := &meshPath{
		id:      pathsel.PathID(po.ID),
		sockets: map[pathsel.SocketID]*socketConn{},
		conns:   map[pathsel.ConnID]*trackedConn{},
	}
	hm := &hopManager{
		OutboundManager: service.FromContext[adapter.OutboundManager](o.ctx),
		hops:            map[string]adapter.Outbound{},
	}
	hopCtx := service.ContextWith[adapter.OutboundManager](o.ctx, hm)
	prevTag := ""
	for i, hop := range po.Hops {
		wrapper, ok := hop.Options.(option.DialerOptionsWrapper)
		if !ok {
			return nil, E.New("mesh: path ", po.ID, " hop ", i, ": type ", hop.Type, " has no dialer options")
		}
		dopts := wrapper.TakeDialerOptions()
		if i == 0 {
			// The root socket keeps the first hop's own dial options
			// (bind interface, routing mark, resolver...), which stock
			// sing-box would ignore under a detour.
			base, err := dialer.New(o.ctx, dopts, true)
			if err != nil {
				return nil, E.Cause(err, "mesh: root dialer of path ", po.ID)
			}
			p.root = &socketDialer{tag: fmt.Sprintf("%s/%s/socket", o.Tag(), po.ID), path: p, base: base, ids: &o.ids}
			hm.put(p.root)
			prevTag = p.root.Tag()
		}
		dopts.Detour = prevTag
		wrapper.ReplaceDialerOptions(dopts)
		tag := fmt.Sprintf("%s/%s/%d-%s", o.Tag(), po.ID, i, hop.Type)
		child, err := o.registry.CreateOutbound(hopCtx, o.router, o.logger, tag, hop.Type, hop.Options)
		if err != nil {
			return nil, E.Cause(err, "mesh: create hop ", tag)
		}
		hm.put(child)
		p.hops = append(p.hops, child)
		prevTag = tag
	}
	p.scope = adapter.NewScope(o.ctx, o.logger)
	return p, nil
}

// startPathStages runs the given lifecycle stages of a path's hops.
func (o *Outbound) startPathStages(p *meshPath, stages ...adapter.StartStage) error {
	for _, stage := range stages {
		for _, h := range p.hops {
			lc, ok := h.(adapter.Lifecycle)
			if !ok {
				continue
			}
			if err := p.scope.Start("mesh-hop/"+h.Tag(), lc, stage); err != nil {
				return err
			}
		}
	}
	return nil
}

// SetPaths replaces the candidate set at any time (also after start).
// Unchanged path IDs keep their hops; removed paths are closed with their
// connections; new paths get all lifecycle stages the box has already run.
func (o *Outbound) SetPaths(list []PathOptions) error {
	built := map[pathsel.PathID]*meshPath{}
	var order []pathsel.PathID
	o.mu.Lock()
	stage, started := o.stage, o.started
	existing := o.paths
	o.mu.Unlock()
	for _, po := range list {
		id := pathsel.PathID(po.ID)
		order = append(order, id)
		if old, ok := existing[id]; ok {
			built[id] = old
			continue
		}
		p, err := o.buildPath(po)
		if err != nil {
			return err
		}
		if started {
			var stages []adapter.StartStage
			for _, s := range adapter.ListStartStages {
				if s <= stage {
					stages = append(stages, s)
				}
			}
			if err := o.startPathStages(p, stages...); err != nil {
				_ = p.scope.Close()
				return err
			}
		}
		built[id] = p
	}
	o.mu.Lock()
	var removed []*meshPath
	for id, p := range o.paths {
		if _, ok := built[id]; !ok {
			removed = append(removed, p)
		}
	}
	o.paths, o.order = built, order
	o.sel.SetPaths(order)
	o.mu.Unlock()
	for _, p := range removed {
		n := o.closePathConns(p, "path removed")
		_ = p.scope.Close()
		o.logEvent(Event{Kind: "path-removed", Path: p.id, Detail: fmt.Sprintf("%d conns closed", n)})
	}
	return nil
}

// Start implements adapter.Lifecycle: mesh runs the same stage on the hops
// it owns, then starts its monitor loop.
func (o *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		if err := o.SetPaths(o.options.Paths); err != nil {
			return err
		}
	}
	o.mu.Lock()
	paths := make([]*meshPath, 0, len(o.paths))
	for _, id := range o.order {
		paths = append(paths, o.paths[id])
	}
	o.mu.Unlock()
	for _, p := range paths {
		if err := o.startPathStages(p, stage); err != nil {
			return err
		}
	}
	o.mu.Lock()
	o.stage, o.started = stage, true
	o.mu.Unlock()
	switch stage {
	case adapter.StartStateInitialize:
		scope.Add(o.closeAll)
	case adapter.StartStateStarted:
		ctx, cancel := context.WithCancel(o.ctx)
		o.cancel = cancel
		go o.monitor(ctx)
	}
	return nil
}

func (o *Outbound) closeAll() error {
	if o.cancel != nil {
		o.cancel()
	}
	o.mu.Lock()
	paths := o.paths
	o.mu.Unlock()
	var errs []error
	for _, p := range paths {
		o.closePathConns(p, "shutdown")
		errs = append(errs, p.scope.Close())
	}
	return errors.Join(errs...)
}

// DialContext opens one application connection over the currently best
// path. The dial is hedged: if the chosen path has not connected within the
// selector's hedge delay, the next path is dialed in parallel and the first
// success wins (plan v3 §2.3: new connections on the backup p95 ≤ 1 s). A
// hard failure starts the backup dial at once.
func (o *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	o.mu.Lock()
	first, ok := o.pick("")
	hedge := o.sel.HedgeDelay(first)
	o.mu.Unlock()
	if !ok {
		return nil, E.New("mesh: no path")
	}
	if o.options.Static {
		r := o.dialRaw(ctx, first, network, destination)
		if r.err != nil {
			return nil, r.err
		}
		return o.track(ctx, r, network, destination), nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan dialResult, 2)
	go func() { results <- o.dialRaw(ctx, first, network, destination) }()
	pending, second := 1, pathsel.PathID("")
	startSecond := func(why string) {
		if second != "" {
			return
		}
		o.mu.Lock()
		id, ok := o.sel.PickExcluding(first)
		o.mu.Unlock()
		if !ok || id == first {
			return
		}
		second = id
		pending++
		o.logEvent(Event{Kind: "hedge", Path: id, Detail: why})
		go func() { results <- o.dialRaw(ctx, id, network, destination) }()
	}
	timer := time.NewTimer(hedge)
	defer timer.Stop()
	var firstErr error
	for pending > 0 {
		select {
		case <-timer.C:
			o.mu.Lock()
			o.sel.DialSlow(first, hedge)
			o.mu.Unlock()
			startSecond(fmt.Sprintf("%s not connected after %v", first, hedge))
		case r := <-results:
			pending--
			if r.err != nil {
				if firstErr == nil {
					firstErr = r.err
				}
				if r.path == first {
					startSecond("after " + string(first) + ": " + r.err.Error())
				}
				continue
			}
			cancel() // abort the loser; a late success is closed below
			if pending > 0 {
				go func() {
					if l := <-results; l.err == nil {
						l.closeRaw()
					}
				}()
			}
			return o.track(ctx, r, network, destination), nil
		}
	}
	return nil, firstErr
}

func (o *Outbound) pick(exclude pathsel.PathID) (pathsel.PathID, bool) {
	if o.options.Static {
		if len(o.order) == 0 {
			return "", false
		}
		return o.order[0], true
	}
	if exclude != "" {
		return o.sel.PickExcluding(exclude)
	}
	return o.sel.Pick()
}

type dialResult struct {
	path    pathsel.PathID
	p       *meshPath
	conn    net.Conn
	rec     *dialRecord
	err     error
	elapsed time.Duration
}

func (r dialResult) closeRaw() {
	r.conn.Close()
	r.rec.mu.Lock()
	socks := append([]*socketConn(nil), r.rec.sockets...)
	r.rec.mu.Unlock()
	for _, s := range socks {
		s.Close()
	}
}

// dialRaw opens a connection over one path and reports the outcome to the
// selector; the connection is not tracked yet.
func (o *Outbound) dialRaw(ctx context.Context, id pathsel.PathID, network string, destination M.Socksaddr) dialResult {
	o.mu.Lock()
	p := o.paths[id]
	o.mu.Unlock()
	if p == nil {
		return dialResult{path: id, err: E.New("mesh: path gone: ", id)}
	}
	rec := &dialRecord{}
	dctx, cancel := context.WithTimeout(withDialRecord(ctx, rec), o.dialTimeout)
	defer cancel()
	started := o.clock.Now()
	conn, err := dialWithDeadline(dctx, p.last(), network, destination)
	elapsed := o.clock.Now().Sub(started)
	if err != nil && ctx.Err() != nil {
		// Cancelled because another path won: not a signal about this path.
		return dialResult{path: id, err: err}
	}
	o.mu.Lock()
	o.sel.DialResult(id, elapsed, err)
	o.mu.Unlock()
	if err != nil {
		o.logEvent(Event{Kind: "dial-fail", Path: id, Detail: fmt.Sprintf("%v after %v", err, elapsed.Round(time.Millisecond))})
	}
	return dialResult{path: id, p: p, conn: conn, rec: rec, err: err, elapsed: elapsed}
}

func (o *Outbound) track(ctx context.Context, r dialResult, network string, destination M.Socksaddr) net.Conn {
	tc := newTrackedConn(r.conn, pathsel.ConnID(o.ids.Add(1)), r.p, o.clock, r.rec, o)
	r.p.mu.Lock()
	r.p.conns[tc.id] = tc
	r.p.mu.Unlock()
	o.mu.Lock()
	o.sel.ConnOpened(tc.id, r.path)
	o.mu.Unlock()
	meta := ""
	if m := adapter.ContextFrom(ctx); m != nil {
		meta = fmt.Sprintf(" inbound=%s domain=%q", m.Inbound, m.Domain)
	}
	o.logEvent(Event{Kind: "dial", Path: r.path, Conn: tc.id, Detail: fmt.Sprintf("%s %s in %v%s", network, destination, r.elapsed.Round(time.Millisecond), meta)})
	return tc
}

// dialWithDeadline enforces the context deadline even if a hop's handshake
// ignores the context.
func dialWithDeadline(ctx context.Context, d N.Dialer, network string, destination M.Socksaddr) (net.Conn, error) {
	type result struct {
		c   net.Conn
		err error
	}
	ch := make(chan result, 1)
	go func() {
		c, err := d.DialContext(ctx, network, destination)
		ch <- result{c, err}
	}()
	select {
	case r := <-ch:
		return r.c, r.err
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.c != nil {
				r.c.Close()
			}
		}()
		return nil, E.Cause(ctx.Err(), "dial")
	}
}

// ListenPacket: UDP goes over the best path without per-flow tracking in this
// spike (the tracking is the same wrapper idea for N.PacketConn).
func (o *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	o.mu.Lock()
	id, ok := o.pick("")
	p := o.paths[id]
	o.mu.Unlock()
	if !ok || p == nil {
		return nil, E.New("mesh: no path")
	}
	return p.last().ListenPacket(ctx, destination)
}

func (o *Outbound) connClosed(tc *trackedConn) {
	tc.path.mu.Lock()
	delete(tc.path.conns, tc.id)
	tc.path.mu.Unlock()
	o.mu.Lock()
	o.sel.ConnClosed(tc.id)
	o.mu.Unlock()
}

// monitor samples connections and sockets, ticks the selector and executes
// its actions.
func (o *Outbound) monitor(ctx context.Context) {
	t := time.NewTicker(o.sampleEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		o.step(ctx)
	}
}

func (o *Outbound) step(ctx context.Context) {
	o.mu.Lock()
	paths := make([]*meshPath, 0, len(o.order))
	for _, id := range o.order {
		paths = append(paths, o.paths[id])
	}
	o.mu.Unlock()
	var connSamples []pathsel.ConnSample
	var sockSamples []pathsel.SocketSample
	for _, p := range paths {
		p.mu.Lock()
		for _, c := range p.conns {
			connSamples = append(connSamples, c.sample())
		}
		for _, s := range p.sockets {
			if info, ok := readTCPInfo(s.raw); ok {
				sockSamples = append(sockSamples, pathsel.SocketSample{
					Socket: s.id, Path: p.id, Unacked: info.Unacked,
					LastAckAgo: info.LastAckAgo, RTT: info.RTT, Retrans: info.TotalRetr,
				})
			}
		}
		p.mu.Unlock()
	}
	if o.options.Static {
		return
	}
	o.mu.Lock()
	for _, c := range connSamples {
		o.sel.ObserveConn(c)
	}
	for _, s := range sockSamples {
		o.sel.ObserveSocket(s)
	}
	actions := o.sel.Tick()
	hist := o.sel.History()
	newHist := hist[min(o.histLen, len(hist)):]
	o.histLen = len(hist)
	o.mu.Unlock()
	for _, tr := range newHist {
		o.logEvent(Event{At: tr.At, Kind: "transition", Path: tr.Path, Detail: fmt.Sprintf("%s -> %s: %s", tr.From, tr.To, tr.Reason)})
	}
	for _, a := range actions {
		switch a.Kind {
		case pathsel.ActProbe:
			go o.probe(ctx, a.Path)
		case pathsel.ActCloseConns:
			o.mu.Lock()
			p := o.paths[a.Path]
			o.mu.Unlock()
			if p != nil {
				n := o.closePathConns(p, a.Reason)
				o.logEvent(Event{Kind: "close-path", Path: a.Path, Detail: fmt.Sprintf("%d conns closed: %s", n, a.Reason)})
			}
		}
	}
}

// closePathConns closes every app connection and outer socket of a path.
// Closing the app-side wrapper makes the engine's copy loop fail and close
// the inbound side too, so the application sees the connection end.
func (o *Outbound) closePathConns(p *meshPath, reason string) int {
	p.mu.Lock()
	conns := make([]*trackedConn, 0, len(p.conns))
	for _, c := range p.conns {
		conns = append(conns, c)
	}
	socks := make([]*socketConn, 0, len(p.sockets))
	for _, s := range p.sockets {
		socks = append(socks, s)
	}
	p.mu.Unlock()
	for _, c := range conns {
		c.closeReason.Store(&reason)
		c.Close()
	}
	for _, s := range socks {
		s.Close()
	}
	return len(conns)
}

// probe runs one end-to-end HTTP probe through the path.
func (o *Outbound) probe(ctx context.Context, id pathsel.PathID) {
	o.mu.Lock()
	p := o.paths[id]
	o.mu.Unlock()
	if p == nil {
		return
	}
	// The probe must tell "dead" from "slow": its connect limit is
	// 3× the hedge delay, at least 1 s (a hedge-sized limit closed
	// connections of a merely slower path in the latency scenario).
	o.mu.Lock()
	connectLimit := min(max(3*o.sel.HedgeDelay(id), time.Second), o.probeTO)
	o.mu.Unlock()
	started := o.clock.Now()
	n, err := httpProbe(ctx, p.last(), o.options.Probe, connectLimit, o.probeTO)
	if err == nil && n < o.options.Probe.MinBytes {
		err = fmt.Errorf("short body %d < %d", n, o.options.Probe.MinBytes)
	}
	o.mu.Lock()
	o.sel.ProbeResult(id, err)
	o.mu.Unlock()
	res := "ok"
	if err != nil {
		res = err.Error()
	}
	o.logEvent(Event{Kind: "probe", Path: id, Detail: fmt.Sprintf("%s, %d bytes in %v", res, n, o.clock.Now().Sub(started).Round(time.Millisecond))})
}

func (o *Outbound) logEvent(e Event) {
	if e.At.IsZero() {
		e.At = o.clock.Now()
	}
	o.mu.Lock()
	o.events = append(o.events, e)
	o.mu.Unlock()
	o.logger.Info("mesh ", e.Kind, " path=", e.Path, " conn=", e.Conn, " ", e.Detail)
}

// Events returns the event log.
func (o *Outbound) Events() []Event {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]Event(nil), o.events...)
}

// Status returns the selector's view of the paths plus live socket counts.
func (o *Outbound) Status() []string {
	o.mu.Lock()
	st := o.sel.Status()
	o.mu.Unlock()
	var out []string
	for _, s := range st {
		o.mu.Lock()
		p := o.paths[s.Path]
		o.mu.Unlock()
		p.mu.Lock()
		ns := len(p.sockets)
		p.mu.Unlock()
		out = append(out, fmt.Sprintf("%s %s since %s conns=%d sockets=%d", s.Path, s.State, s.Since.Format("15:04:05.000"), s.Conns, ns))
	}
	sort.Strings(out)
	return out
}

// SocketInfo returns TCP_INFO of every live outer socket (for the report).
func (o *Outbound) SocketInfo() map[pathsel.PathID][]TCPInfo {
	out := map[pathsel.PathID][]TCPInfo{}
	o.mu.Lock()
	paths := o.paths
	o.mu.Unlock()
	for id, p := range paths {
		p.mu.Lock()
		for _, s := range p.sockets {
			if info, ok := readTCPInfo(s.raw); ok {
				out[id] = append(out[id], info)
			}
		}
		p.mu.Unlock()
	}
	return out
}

// TCPInfoSupported reports whether TCP_INFO is wired on this OS.
func TCPInfoSupported() bool { return tcpInfoSupported }

// DialPath opens a connection over a given path, bypassing selection (the
// Dataplane.Dial used by probes and tests). It is not tracked.
func (o *Outbound) DialPath(ctx context.Context, id pathsel.PathID, network string, destination M.Socksaddr) (net.Conn, error) {
	o.mu.Lock()
	p := o.paths[id]
	o.mu.Unlock()
	if p == nil {
		return nil, E.New("mesh: no path ", id)
	}
	ctx, cancel := context.WithTimeout(ctx, o.dialTimeout)
	defer cancel()
	return dialWithDeadline(ctx, p.last(), network, destination)
}

// ClosePath closes every connection of a path (Dataplane.ClosePath).
func (o *Outbound) ClosePath(id pathsel.PathID, reason string) int {
	o.mu.Lock()
	p := o.paths[id]
	o.mu.Unlock()
	if p == nil {
		return 0
	}
	return o.closePathConns(p, reason)
}
