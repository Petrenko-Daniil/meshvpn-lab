//go:build windows

package fieldagent

import (
	"context"
	"errors"
	"math/bits"
	"net"
	"net/netip"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modiphlpapi       = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetBestRoute2 = modiphlpapi.NewProc("GetBestRoute2")
)

func probeRoutePlan() (*routePlan, error) {
	var size uint32
	_ = windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_ALL_INTERFACES, 0, nil, &size)
	if size == 0 {
		return nil, errors.New("adapter query failed")
	}
	size += 4096
	buf := make([]byte, size)
	first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])) //nolint:gosec // Win32 GetAdaptersAddresses output buffer
	if err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_ALL_INTERFACES, 0, first, &size); err != nil {
		return nil, err
	}
	var adapters []probeAdapter
	for a := first; a != nil; a = a.Next {
		name := windows.UTF16PtrToString(a.FriendlyName)
		row := windows.MibIfRow2{InterfaceIndex: a.IfIndex}
		if a.IfIndex == 0 {
			row.InterfaceIndex = a.Ipv6IfIndex
		}
		hardware := false
		if windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &row) == nil {
			hardware = row.InterfaceAndOperStatusFlags&1 != 0
		}
		tun, physical := classifyAdapter(a.IfType, hardware, windows.UTF16PtrToString(a.Description))
		var cands []unicastAddr
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			if u.Address.Sockaddr == nil || u.Address.SockaddrLength <= 0 {
				continue
			}
			rawIP := u.Address.IP()
			if len(rawIP) == 0 {
				continue
			}
			ip := append(net.IP(nil), rawIP...)
			usable := u.DadState == windows.IpDadStatePreferred || u.DadState == windows.IpDadStateDeprecated
			preferred := u.DadState == windows.IpDadStatePreferred
			cands = append(cands, unicastAddr{ip: ip, usable: usable, preferred: preferred})
		}
		local4, local6, allAddrs := pickUnicastAddrs(cands)
		up := a.OperStatus == 1
		if a.IfIndex != 0 {
			adapters = append(adapters, probeAdapter{
				index: a.IfIndex, metric4: a.Ipv4Metric, metric6: a.Ipv6Metric,
				up: up, tun: tun, physical: physical, name: name,
				local4: local4, local6: local6, addrs: allAddrs,
			})
		}
		if a.Ipv6IfIndex != 0 && a.Ipv6IfIndex != a.IfIndex {
			adapters = append(adapters, probeAdapter{
				index: a.Ipv6IfIndex, metric4: a.Ipv4Metric, metric6: a.Ipv6Metric,
				up: up, tun: tun, physical: physical, name: name,
				local4: local4, local6: local6, addrs: allAddrs,
			})
		}
	}
	var routes []probeRoute
	for _, family := range []uint16{windows.AF_INET, windows.AF_INET6} {
		var table *windows.MibIpForwardTable2
		if e := windows.GetIpForwardTable2(family, &table); e != nil {
			return nil, e
		}
		for _, row := range table.Rows() {
			fam := 4
			if family == windows.AF_INET6 {
				fam = 6
			}
			gw := false
			bytes := unsafe.Slice((*byte)(unsafe.Pointer(&row.NextHop)), int(unsafe.Sizeof(row.NextHop))) //nolint:gosec // inspect fixed-size SOCKADDR_INET union
			for _, b := range bytes[4:] {
				if b != 0 {
					gw = true
					break
				}
			}
			metric := row.Metric
			for _, a := range adapters {
				if a.index == row.InterfaceIndex {
					if fam == 4 {
						metric += a.metric4
					} else {
						metric += a.metric6
					}
					break
				}
			}
			routes = append(routes, probeRoute{index: row.InterfaceIndex, family: fam, prefix: int(row.DestinationPrefix.PrefixLength), metric: metric, gateway: gw})
		}
		windows.FreeMibTable(unsafe.Pointer(table)) //nolint:gosec // Win32 FreeMibTable expects opaque pointer
	}
	rp := buildRoutePlan(adapters, routes)
	if rp.binding != nil {
		rp.binding.bypassRisk4 = queryIfaceBypassRisk(windows.AF_INET, rp.binding.v4)
		rp.binding.bypassRisk6 = queryIfaceBypassRisk(windows.AF_INET6, rp.binding.v6)
	}
	return rp, nil
}

// queryIfaceBypassRisk reports whether Windows has WeakHostSend or
// ForwardingEnabled set on idx for family. When either is enabled, tcpip.sys
// ignores IP_UNICAST_IF / IPV6_UNICAST_IF and may route bound sockets back into
// a TUN interface.
func queryIfaceBypassRisk(family uint16, idx uint32) bool {
	if idx == 0 {
		return false
	}
	var row windows.MibIpInterfaceRow
	row.Family = family
	row.InterfaceIndex = idx
	if err := windows.GetIpInterfaceEntry(&row); err != nil {
		return false
	}
	return row.WeakHostSend != 0 || row.ForwardingEnabled != 0
}

func platformDialBound(ctx context.Context, p *Prober, network, target string, ip netip.Addr, isTCP bool) (net.Conn, attemptDiag, error) {
	ip = ip.Unmap()
	idx := p.binding.indexFor(ip)
	localIP := p.binding.localFor(ip)
	if idx == 0 {
		return dialPlain(ctx, p, network, target, ip, isTCP, bindFailed)
	}
	var sockoptFailed bool
	ctrl := func(netw, address string, raw syscall.RawConn) error {
		if err := p.control(netw, address, raw); err != nil {
			return err
		}
		level, opt, optIdx := windows.IPPROTO_IP, 31, idx
		if ip.Is6() {
			level = windows.IPPROTO_IPV6
		} else {
			optIdx = bits.ReverseBytes32(optIdx)
		}
		if err := setInterface(raw, level, opt, optIdx); err != nil {
			sockoptFailed = true
			return nil // keep the probe alive on the normal route
		}
		return nil
	}
	diag := attemptDiag{remoteIP: ip, connectMS: -1}
	d := &net.Dialer{Control: ctrl}
	if localIP != nil {
		d.LocalAddr = localAddrFor(network, localIP)
	}
	start := time.Now()
	conn, err := d.DialContext(ctx, network, target)
	if err != nil && localIP != nil && isLocalBindError(err) {
		// Fall back safely without LocalAddr if the physical IP cannot be bound.
		d.LocalAddr = nil
		start = time.Now()
		conn, err = d.DialContext(ctx, network, target)
		diag.bindResult = bindFailed
		if err == nil {
			if isTCP {
				diag.connectMS = time.Since(start).Milliseconds()
			}
			diag.localIP = addrIP(conn.LocalAddr())
		}
		return conn, diag, err
	}
	diag.boundLocalAddr = localIP != nil
	if sockoptFailed {
		diag.bindResult = bindFailed
	} else {
		diag.bindResult = bindAccepted
	}
	if err == nil {
		if isTCP {
			diag.connectMS = time.Since(start).Milliseconds()
		}
		diag.localIP = addrIP(conn.LocalAddr())
	}
	return conn, diag, err
}

func setInterface(raw syscall.RawConn, level, opt int, idx uint32) error {
	var setErr error
	if err := raw.Control(func(fd uintptr) { setErr = windows.SetsockoptInt(windows.Handle(fd), level, opt, int(idx)) }); err != nil {
		return errors.Join(errBindFailure, err)
	}
	if setErr != nil {
		return errors.Join(errBindFailure, setErr)
	}
	return nil
}

func platformListenUDP(ctx context.Context, p *Prober, dst netip.Addr) (net.PacketConn, attemptDiag, error) {
	dst = dst.Unmap()
	ipv4 := dst.Is4()
	network, anyAddr := "udp6", "[::]:0"
	if ipv4 {
		network, anyAddr = "udp4", "0.0.0.0:0"
	}
	diag := attemptDiag{bindResult: bindSkipped, remoteIP: dst, connectMS: -1}
	if p.binding == nil || dst.IsLoopback() {
		pc, err := net.ListenPacket(network, anyAddr)
		if err == nil {
			diag.localIP = addrIP(pc.LocalAddr())
		}
		return pc, diag, err
	}
	idx := p.binding.indexFor(dst)
	localIP := p.binding.localFor(dst)
	if idx == 0 {
		diag.bindResult = bindFailed
		pc, err := net.ListenPacket(network, anyAddr)
		if err == nil {
			diag.localIP = addrIP(pc.LocalAddr())
		}
		return pc, diag, err
	}
	var sockoptFailed bool
	var lc net.ListenConfig
	lc.Control = func(_, _ string, raw syscall.RawConn) error {
		level, optIdx := windows.IPPROTO_IPV6, idx
		if ipv4 {
			level, optIdx = windows.IPPROTO_IP, bits.ReverseBytes32(idx)
		}
		if err := setInterface(raw, level, 31, optIdx); err != nil {
			sockoptFailed = true
			return nil
		}
		return nil
	}
	if localIP != nil {
		pc, err := lc.ListenPacket(ctx, network, net.JoinHostPort(localIP.String(), "0"))
		if err == nil {
			diag.boundLocalAddr = true
			if sockoptFailed {
				diag.bindResult = bindFailed
			} else {
				diag.bindResult = bindAccepted
			}
			diag.localIP = addrIP(pc.LocalAddr())
			return pc, diag, nil
		}
		// Fall back safely if binding the local IP fails.
		diag.bindResult = bindFailed
		pc, err = lc.ListenPacket(ctx, network, anyAddr)
		if err != nil {
			pc, err = net.ListenPacket(network, anyAddr)
		}
		if err == nil {
			diag.localIP = addrIP(pc.LocalAddr())
		}
		return pc, diag, err
	}
	pc, err := lc.ListenPacket(ctx, network, anyAddr)
	if err != nil {
		diag.bindResult = bindFailed
		pc, err = net.ListenPacket(network, anyAddr)
	} else if sockoptFailed {
		diag.bindResult = bindFailed
	} else {
		diag.bindResult = bindAccepted
	}
	if err == nil {
		diag.localIP = addrIP(pc.LocalAddr())
	}
	return pc, diag, err
}

func toRawSockaddrInet(addr netip.Addr) (windows.RawSockaddrInet, bool) {
	var sa windows.RawSockaddrInet
	addr = addr.Unmap()
	if addr.Is4() {
		sa4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&sa)) //nolint:gosec // SOCKADDR_INET union view
		sa4.Family = windows.AF_INET
		sa4.Addr = addr.As4()
		return sa, true
	}
	if addr.Is6() {
		sa6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(&sa)) //nolint:gosec // SOCKADDR_INET union view
		sa6.Family = windows.AF_INET6
		sa6.Addr = addr.As16()
		return sa, true
	}
	return sa, false
}

func getBestRoute2IfIndex(src, dst netip.Addr) (uint32, error) {
	if err := procGetBestRoute2.Find(); err != nil {
		return 0, err
	}
	dstSA, ok := toRawSockaddrInet(dst)
	if !ok {
		return 0, errors.New("invalid destination address")
	}
	var srcSA windows.RawSockaddrInet
	var srcSAPtr *windows.RawSockaddrInet
	if src.IsValid() && !src.IsUnspecified() {
		if s, ok := toRawSockaddrInet(src); ok {
			srcSA = s
			srcSAPtr = &srcSA
		}
	}
	var bestRoute windows.MibIpForwardRow2
	var bestSrc windows.RawSockaddrInet
	r0, _, _ := procGetBestRoute2.Call(
		0,
		0,
		uintptr(unsafe.Pointer(srcSAPtr)), //nolint:gosec // Win32 GetBestRoute2 optional SourceAddress
		uintptr(unsafe.Pointer(&dstSA)),   //nolint:gosec // Win32 GetBestRoute2 DestinationAddress
		0,
		uintptr(unsafe.Pointer(&bestRoute)), //nolint:gosec // Win32 GetBestRoute2 BestRoute output
		uintptr(unsafe.Pointer(&bestSrc)),   //nolint:gosec // Win32 GetBestRoute2 BestSourceAddress output
	)
	if r0 != 0 {
		return 0, windows.Errno(r0)
	}
	return bestRoute.InterfaceIndex, nil
}

func getBestInterfaceEx(dst netip.Addr) (uint32, error) {
	dst = dst.Unmap()
	var sa windows.Sockaddr
	if dst.Is4() {
		sa = &windows.SockaddrInet4{Addr: dst.As4()}
	} else if dst.Is6() {
		sa = &windows.SockaddrInet6{Addr: dst.As16()}
	} else {
		return 0, errors.New("invalid destination address")
	}
	var idx uint32
	if err := windows.GetBestInterfaceEx(sa, &idx); err != nil {
		return 0, err
	}
	return idx, nil
}

func platformBestRouteClass(rp *routePlan, src, dst netip.Addr, bound bool) routeClass {
	if rp == nil {
		return routeUnknown
	}
	if idx, err := getBestRoute2IfIndex(src, dst); err == nil {
		return rp.classifyIfIndex(idx)
	}
	// Fallback: GetBestInterfaceEx ignores source address and IP_UNICAST_IF.
	// When the socket was not bound, it reflects the active route; when bound,
	// only a physical result is informative, while a TUN result leaves the
	// bound path unknown rather than claiming physical.
	if idx, err := getBestInterfaceEx(dst); err == nil {
		rc := rp.classifyIfIndex(idx)
		if !bound || rc == routePhysical {
			return rc
		}
	}
	return routeUnknown
}
