//go:build linux

package fieldagent

import (
	"bufio"
	"context"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func probeRoutePlan() (*routePlan, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	byName := map[string]probeAdapter{}
	for _, i := range ifs {
		var cands []unicastAddr
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			ip, _, e := net.ParseCIDR(a.String())
			if e == nil {
				cands = append(cands, unicastAddr{ip: ip, usable: true, preferred: true})
			}
		}
		v4, v6, allAddrs := pickUnicastAddrs(cands)
		n := strings.ToLower(i.Name)
		tun := strings.HasPrefix(n, "tun") || strings.HasPrefix(n, "tap") || strings.HasPrefix(n, "wg") || strings.HasPrefix(n, "tailscale") || strings.HasPrefix(n, "utun")
		byName[i.Name] = probeAdapter{
			index: uint32(i.Index), //nolint:gosec // G115: OS interface index fits in uint32
			up:    i.Flags&net.FlagUp != 0, tun: tun,
			physical: !tun && i.Flags&net.FlagLoopback == 0,
			name:     i.Name, local4: v4, local6: v6, addrs: allAddrs,
		}
	}
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	s := bufio.NewScanner(f)
	_ = s.Scan() // skip header line
	var routes []probeRoute
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 8 {
			continue
		}
		a, ok := byName[fields[0]]
		if !ok {
			continue
		}
		dest, e1 := strconv.ParseUint(fields[1], 16, 32)
		flags, e2 := strconv.ParseUint(fields[3], 16, 32)
		metric, e3 := strconv.ParseUint(fields[6], 10, 32)
		mask, e4 := strconv.ParseUint(fields[7], 16, 32)
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
			continue
		}
		prefix := bits.OnesCount32(bits.ReverseBytes32(uint32(mask)))
		dest = uint64(bits.ReverseBytes32(uint32(dest)))
		if prefix > 1 || (prefix == 1 && dest != 0 && dest != 0x80000000) {
			continue
		}
		routes = append(routes, probeRoute{index: a.index, family: 4, prefix: prefix, metric: uint32(metric), gateway: flags&2 != 0})
	}
	if s.Err() != nil {
		return nil, s.Err()
	}
	if f6, e := os.Open("/proc/net/ipv6_route"); e == nil {
		defer func() { _ = f6.Close() }()
		s6 := bufio.NewScanner(f6)
		for s6.Scan() {
			fields := strings.Fields(s6.Text())
			if len(fields) < 10 || fields[1] != "00" || fields[0] != strings.Repeat("0", 32) {
				continue
			}
			a, ok := byName[fields[9]]
			if !ok {
				continue
			}
			prefix64, e1 := strconv.ParseUint(fields[1], 16, 8)
			metric64, e2 := strconv.ParseUint(fields[5], 16, 32)
			if e1 != nil || e2 != nil {
				continue
			}
			nextHop := strings.Trim(fields[4], "0")
			routes = append(routes, probeRoute{index: a.index, family: 6, prefix: int(prefix64), metric: uint32(metric64), gateway: nextHop != ""})
		}
		if s6.Err() != nil {
			return nil, s6.Err()
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	return buildRoutePlan(mapValues(byName), routes), nil
}

func mapValues(m map[string]probeAdapter) []probeAdapter {
	out := make([]probeAdapter, 0, len(m))
	for _, a := range m {
		out = append(out, a)
	}
	return out
}

func platformDialBound(ctx context.Context, p *Prober, network, target string, ip netip.Addr, isTCP bool) (net.Conn, attemptDiag, error) {
	ip = ip.Unmap()
	ifaceName := p.binding.nameFor(ip)
	localIP := p.binding.localFor(ip)
	if ifaceName == "" {
		return dialPlain(ctx, p, network, target, ip, isTCP, bindFailed)
	}
	var sockoptFailed bool
	ctrl := func(netw, address string, raw syscall.RawConn) error {
		if err := p.control(netw, address, raw); err != nil {
			return err
		}
		if !bindLinuxDevice(ifaceName, raw) {
			sockoptFailed = true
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

func platformListenUDP(ctx context.Context, p *Prober, dst netip.Addr) (net.PacketConn, attemptDiag, error) {
	dst = dst.Unmap()
	network, anyAddr := "udp6", "[::]:0"
	if dst.Is4() {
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
	ifaceName := p.binding.nameFor(dst)
	localIP := p.binding.localFor(dst)
	if ifaceName == "" {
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
		if !bindLinuxDevice(ifaceName, raw) {
			sockoptFailed = true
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

func bindLinuxDevice(name string, raw syscall.RawConn) bool {
	var setErr error
	if err := raw.Control(func(fd uintptr) {
		setErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, name)
	}); err != nil {
		return false
	}
	return setErr == nil
}

func platformBestRouteClass(*routePlan, netip.Addr, netip.Addr, bool) routeClass {
	return routeUnknown
}
