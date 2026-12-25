package fieldagent

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"
)

const (
	routePlanNoTUN             = "no_tun"
	routePlanNoPhysicalDefault = "no_physical_default"
	routePlanBindingReady      = "binding_ready"
	routePlanQueryFailed       = "query_failed"

	bindAccepted = "accepted"
	bindFailed   = "failed"
	bindSkipped  = "skipped"

	probePathLocal    = "local"
	probePathPhysical = "physical"
	probePathUnknown  = "unknown"
)

var errBindFailure = errors.New("probe interface binding failed")

type unicastAddr struct {
	ip        net.IP
	usable    bool
	preferred bool
}

type probeAdapter struct {
	index             uint32
	metric4, metric6  uint32 //nolint:unused // used on Windows (probe_route_windows.go)
	up, tun, physical bool
	name              string
	local4, local6    net.IP
	addrs             []netip.Addr
}

type probeRoute struct {
	index   uint32
	family  int
	prefix  int
	metric  uint32
	gateway bool
}

type probeBinding struct {
	v4, v6      uint32
	name        string
	name4       string
	name6       string
	local4      net.IP
	local6      net.IP
	bypassRisk4 bool // Windows WeakHostSend or ForwardingEnabled on the physical IPv4 adapter
	bypassRisk6 bool // Windows WeakHostSend or ForwardingEnabled on the physical IPv6 adapter
}

func (b *probeBinding) localFor(ip netip.Addr) net.IP {
	if b == nil || !ip.IsValid() {
		return nil
	}
	ip = ip.Unmap()
	if ip.Is4() {
		return b.local4
	}
	if ip.Is6() {
		return b.local6
	}
	return nil
}

func (b *probeBinding) localNetipFor(ip netip.Addr) netip.Addr {
	lip := b.localFor(ip)
	if lip == nil {
		return netip.Addr{}
	}
	a, ok := netip.AddrFromSlice(lip)
	if !ok {
		return netip.Addr{}
	}
	return a.Unmap()
}

func (b *probeBinding) nameFor(ip netip.Addr) string {
	if b == nil {
		return ""
	}
	if ip.IsValid() {
		ip = ip.Unmap()
		if ip.Is4() && b.name4 != "" {
			return b.name4
		}
		if ip.Is6() && b.name6 != "" {
			return b.name6
		}
	}
	return b.name
}

func (b *probeBinding) indexFor(ip netip.Addr) uint32 { //nolint:unused // used on Windows (probe_route_windows.go)
	if b == nil || !ip.IsValid() {
		return 0
	}
	ip = ip.Unmap()
	if ip.Is4() {
		return b.v4
	}
	if ip.Is6() {
		return b.v6
	}
	return 0
}

type routePlan struct {
	vpn        string
	plan       string
	binding    *probeBinding
	tunAddrs   map[netip.Addr]struct{}
	physAddrs  map[netip.Addr]struct{}
	tunIfaces  map[uint32]struct{}
	physIfaces map[uint32]struct{}
}

func safeProbeRoutePlan() (rp *routePlan) {
	defer func() {
		if recover() != nil {
			rp = &routePlan{vpn: "unknown", plan: routePlanQueryFailed}
		}
	}()
	rp, err := probeRoutePlan()
	if err != nil || rp == nil {
		return &routePlan{vpn: "unknown", plan: routePlanQueryFailed}
	}
	if rp.vpn == "" {
		rp.vpn = "unknown"
	}
	if rp.plan == "" {
		rp.plan = routePlanQueryFailed
	}
	return rp
}

// classifyAdapter decides whether an adapter is a VPN device or real hardware.
// Wintun and WireGuard report "proprietary virtual", not "tunnel", and
// TAP-Windows reports Ethernet, so the type alone is not enough. Virtual
// Ethernet of a hypervisor is neither. The description never leaves the machine.
func classifyAdapter(ifType uint32, hardware bool, description string) (tun, physical bool) {
	const ethernet, ppp, propVirtual, wifi, tunnel, wwan, wwan2 = 6, 23, 53, 71, 131, 243, 244
	switch ifType {
	case ppp, propVirtual, tunnel:
		return !hardware, false
	case ethernet, wifi, wwan, wwan2:
		if hardware {
			return false, true
		}
		d := strings.ToLower(description)
		for _, m := range []string{"tap-windows", "tap adapter", "wintun", "wireguard", "vpn"} {
			if strings.Contains(d, m) {
				return true, false
			}
		}
	}
	return false, false
}

// pickUnicastAddrs selects bindable IPv4 and IPv6 local addresses from an
// adapter's unicast list and returns all non-link-local/non-loopback addresses
// for local-endpoint matching.
func pickUnicastAddrs(cands []unicastAddr) (local4, local6 net.IP, all []netip.Addr) {
	var best4Preferred bool
	best6Score := 0
	for _, c := range cands {
		addr, ok := netip.AddrFromSlice(c.ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
			continue
		}
		all = append(all, addr)
		if !c.usable {
			continue
		}
		if addr.Is4() {
			if local4 == nil || (c.preferred && !best4Preferred) {
				a4 := addr.As4()
				local4 = append(net.IP(nil), a4[:]...)
				best4Preferred = c.preferred
			}
			continue
		}
		if addr.Is6() {
			score := 1
			if !addr.IsPrivate() {
				score++
			}
			if c.preferred {
				score += 2
			}
			if score > best6Score {
				a16 := addr.As16()
				local6 = append(net.IP(nil), a16[:]...)
				best6Score = score
			}
		}
	}
	return local4, local6, all
}

// chooseProbeBinding selects an up physical adapter carrying a default route.
// A VPN is active for this purpose only when a TUN route captures default
// traffic (including the two IPv4 /1 routes used by sing-box).
func chooseProbeBinding(adapters []probeAdapter, routes []probeRoute) (string, *probeBinding, bool) {
	byIndex := make(map[uint32]probeAdapter, len(adapters))
	for _, a := range adapters {
		byIndex[a.index] = a
	}
	tun := false
	for _, r := range routes {
		a, ok := byIndex[r.index]
		if ok && a.up && a.tun && ((r.family == 4 && (r.prefix == 0 || r.prefix == 1)) || (r.family == 6 && r.prefix == 0)) {
			tun = true
		}
	}
	if !tun {
		return "none", nil, true
	}
	best := map[int]probeRoute{}
	for _, r := range routes {
		a, ok := byIndex[r.index]
		defaultRoute := r.prefix == 0 || (r.family == 4 && r.prefix == 1)
		if !ok || !a.up || !a.physical || a.tun || !r.gateway || !defaultRoute {
			continue
		}
		prev, exists := best[r.family]
		if !exists || r.metric < prev.metric {
			best[r.family] = r
		}
	}
	b := &probeBinding{}
	if r, ok := best[4]; ok {
		a := byIndex[r.index]
		b.v4, b.local4, b.name4 = r.index, a.local4, a.name
		b.name = a.name
	}
	if r, ok := best[6]; ok {
		a := byIndex[r.index]
		b.v6, b.local6, b.name6 = r.index, a.local6, a.name
		if b.name == "" {
			b.name = a.name
		}
	}
	if b.v4 == 0 && b.v6 == 0 {
		return "tun", nil, false
	}
	return "tun", b, true
}

func buildRoutePlan(adapters []probeAdapter, routes []probeRoute) *routePlan {
	vpn, binding, ok := chooseProbeBinding(adapters, routes)
	rp := &routePlan{
		vpn:        vpn,
		binding:    binding,
		tunAddrs:   make(map[netip.Addr]struct{}),
		physAddrs:  make(map[netip.Addr]struct{}),
		tunIfaces:  make(map[uint32]struct{}),
		physIfaces: make(map[uint32]struct{}),
	}
	for _, a := range adapters {
		var dstAddrs map[netip.Addr]struct{}
		if a.tun {
			if a.index != 0 {
				rp.tunIfaces[a.index] = struct{}{}
			}
			dstAddrs = rp.tunAddrs
		} else if a.physical {
			if a.index != 0 {
				rp.physIfaces[a.index] = struct{}{}
			}
			dstAddrs = rp.physAddrs
		}
		if dstAddrs == nil {
			continue
		}
		for _, addr := range a.addrs {
			if addr.IsValid() {
				dstAddrs[addr.Unmap()] = struct{}{}
			}
		}
		for _, ip := range []net.IP{a.local4, a.local6} {
			if addr, ok := netip.AddrFromSlice(ip); ok && addr.IsValid() {
				dstAddrs[addr.Unmap()] = struct{}{}
			}
		}
	}
	switch {
	case vpn == "none":
		rp.plan = routePlanNoTUN
	case ok && binding != nil:
		rp.plan = routePlanBindingReady
	default:
		rp.plan = routePlanNoPhysicalDefault
	}
	return rp
}

type addrClass int

const (
	addrUnknown addrClass = iota
	addrLoopback
	addrTUN
	addrPhysical
	addrOther
)

type routeClass int

const (
	routeUnknown routeClass = iota
	routeLoopback
	routeTUN
	routePhysical
	routeOther
)

func (rp *routePlan) classifyAddr(ip netip.Addr) addrClass {
	if !ip.IsValid() {
		return addrUnknown
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() {
		return addrUnknown
	}
	if ip.IsLoopback() {
		return addrLoopback
	}
	if rp != nil {
		if _, ok := rp.tunAddrs[ip]; ok {
			return addrTUN
		}
		if _, ok := rp.physAddrs[ip]; ok {
			return addrPhysical
		}
	}
	return addrOther
}

func (rp *routePlan) classifyIfIndex(idx uint32) routeClass { //nolint:unused // used on Windows (probe_route_windows.go)
	if idx == 0 || rp == nil {
		return routeUnknown
	}
	if _, ok := rp.tunIfaces[idx]; ok {
		return routeTUN
	}
	if _, ok := rp.physIfaces[idx]; ok {
		return routePhysical
	}
	return routeOther
}

func (rp *routePlan) bypassRiskFor(dst netip.Addr) bool {
	if rp == nil || rp.binding == nil || !dst.IsValid() {
		return false
	}
	dst = dst.Unmap()
	if dst.Is4() {
		return rp.binding.bypassRisk4
	}
	if dst.Is6() {
		return rp.binding.bypassRisk6
	}
	return false
}

type pathObservation struct {
	vpn             string
	routePlan       string
	bindResult      string
	boundLocalAddr  bool
	localAddrClass  addrClass
	bestRouteClass  routeClass
	ifaceBypassRisk bool
	tcpConnectMS    int64
	udpRefMS        int64
	udpSameIP       bool
}

// implausibleTCPConnect reports whether a TCP connect RTT is too small relative
// to a real UDP echo RTT, indicating local TCP interception (such as a TUN
// stack completing SYN-ACK locally).
func implausibleTCPConnect(tcpConnectMS, udpRefMS int64, sameIP bool, vpn string) bool {
	if tcpConnectMS < 0 || udpRefMS < 0 {
		return false
	}
	if sameIP {
		return udpRefMS >= 15 && tcpConnectMS <= 2 && tcpConnectMS*5 <= udpRefMS
	}
	return vpn == "tun" && udpRefMS >= 20 && tcpConnectMS <= 1
}

// determineProbePath derives the observed probe path (local, physical, or
// unknown) strictly from observable facts, never from setsockopt acceptance
// alone.
func determineProbePath(obs pathObservation) string {
	if obs.localAddrClass == addrLoopback || obs.localAddrClass == addrTUN {
		return probePathLocal
	}
	if obs.bestRouteClass == routeLoopback || obs.bestRouteClass == routeTUN {
		return probePathLocal
	}
	if implausibleTCPConnect(obs.tcpConnectMS, obs.udpRefMS, obs.udpSameIP, obs.vpn) {
		return probePathLocal
	}
	if obs.vpn == "tun" && obs.ifaceBypassRisk {
		return probePathUnknown
	}
	if obs.localAddrClass == addrPhysical {
		if obs.vpn == "none" && obs.routePlan == routePlanNoTUN {
			return probePathPhysical
		}
		if obs.bestRouteClass == routePhysical {
			return probePathPhysical
		}
		if !obs.boundLocalAddr && obs.vpn == "tun" {
			return probePathPhysical
		}
	}
	return probePathUnknown
}

func mergeBindResult(cur, next string) string {
	if next == "" || next == bindSkipped {
		if cur == "" {
			return bindSkipped
		}
		return cur
	}
	if cur == bindFailed || next == bindFailed {
		return bindFailed
	}
	if next == bindAccepted {
		return bindAccepted
	}
	if cur == "" {
		return bindSkipped
	}
	return cur
}

func aggregateBindResult(plan string, results []Result) string {
	if plan != routePlanBindingReady {
		return bindSkipped
	}
	out := bindSkipped
	for _, r := range results {
		out = mergeBindResult(out, r.BindResult)
	}
	return out
}

func aggregateProbePath(results []Result) string {
	anyPhysical := false
	for _, r := range results {
		switch r.ProbePath {
		case probePathLocal:
			return probePathLocal
		case probePathPhysical:
			anyPhysical = true
		}
	}
	if anyPhysical {
		return probePathPhysical
	}
	return probePathUnknown
}

func deriveBypass(plan, bindResult, probePath string) string {
	switch plan {
	case routePlanNoTUN:
		return "not-attempted"
	case routePlanNoPhysicalDefault, routePlanQueryFailed:
		return "failed"
	case routePlanBindingReady:
		switch bindResult {
		case bindSkipped:
			return "not-attempted"
		case bindFailed:
			return "failed"
		case bindAccepted:
			switch probePath {
			case probePathPhysical:
				return "direct"
			case probePathLocal:
				return "failed"
			default:
				return "unknown"
			}
		}
	}
	return "failed"
}

type attemptDiag struct {
	bindResult     string
	boundLocalAddr bool
	localIP        netip.Addr
	remoteIP       netip.Addr
	connectMS      int64
}

func isLocalBindError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errBindFailure) {
		return true
	}
	var se *os.SyscallError
	if errors.As(err, &se) && se.Syscall == "bind" {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "mismatched local address type") ||
		strings.Contains(msg, "bind: ") ||
		strings.Contains(msg, "interface not found")
}

func familyNetwork(network string, ip netip.Addr) string {
	is4 := ip.Unmap().Is4()
	switch network {
	case "tcp", "tcp4", "tcp6":
		if is4 {
			return "tcp4"
		}
		return "tcp6"
	case "udp", "udp4", "udp6":
		if is4 {
			return "udp4"
		}
		return "udp6"
	}
	return network
}

func localAddrFor(network string, ip net.IP) net.Addr {
	if ip == nil {
		return nil
	}
	if strings.HasPrefix(network, "udp") {
		return &net.UDPAddr{IP: ip}
	}
	return &net.TCPAddr{IP: ip}
}

func addrIP(a net.Addr) netip.Addr {
	if a == nil {
		return netip.Addr{}
	}
	switch v := a.(type) {
	case *net.TCPAddr:
		if ap, ok := netip.AddrFromSlice(v.IP); ok {
			return ap.Unmap()
		}
	case *net.UDPAddr:
		if ap, ok := netip.AddrFromSlice(v.IP); ok {
			return ap.Unmap()
		}
	default:
		if h, _, err := net.SplitHostPort(a.String()); err == nil {
			if ap, err := netip.ParseAddr(h); err == nil {
				return ap.Unmap()
			}
		}
	}
	return netip.Addr{}
}

func orderResolvedIPs(ips []netip.Addr, binding *probeBinding) []netip.Addr {
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if ip.IsValid() {
			out = append(out, ip.Unmap())
		}
	}
	if binding == nil {
		return out
	}
	has4 := binding.v4 != 0 || binding.local4 != nil
	has6 := binding.v6 != 0 || binding.local6 != nil
	if has4 == has6 {
		return out
	}
	prefer := func(ip netip.Addr) bool {
		return (has4 && ip.Is4()) || (has6 && ip.Is6())
	}
	ordered := make([]netip.Addr, 0, len(out))
	for _, ip := range out {
		if prefer(ip) {
			ordered = append(ordered, ip)
		}
	}
	for _, ip := range out {
		if !prefer(ip) {
			ordered = append(ordered, ip)
		}
	}
	return ordered
}

func dialPlain(ctx context.Context, p *Prober, network, target string, ip netip.Addr, isTCP bool, bindRes string) (net.Conn, attemptDiag, error) {
	diag := attemptDiag{bindResult: bindRes, remoteIP: ip.Unmap(), connectMS: -1}
	d := &net.Dialer{Control: p.control}
	start := time.Now()
	conn, err := d.DialContext(ctx, network, target)
	if err == nil {
		if isTCP {
			diag.connectMS = time.Since(start).Milliseconds()
		}
		diag.localIP = addrIP(conn.LocalAddr())
	}
	return conn, diag, err
}

func safeBestRouteClass(rp *routePlan, src, dst netip.Addr, bound bool) (rc routeClass) {
	defer func() {
		if recover() != nil {
			rc = routeUnknown
		}
	}()
	if !dst.IsValid() {
		return routeUnknown
	}
	dst = dst.Unmap()
	if dst.IsLoopback() || (src.IsValid() && src.Unmap().IsLoopback()) {
		return routeLoopback
	}
	return platformBestRouteClass(rp, src, dst, bound)
}

func (p *Prober) control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || (!p.AllowPrivate && !publicAddr(ap.Addr())) {
		return errBlocked
	}
	return nil
}
