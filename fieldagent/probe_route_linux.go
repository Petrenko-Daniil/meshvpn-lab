//go:build linux

package fieldagent

import (
	"bufio"
	"context"
	"math/bits"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func probeRoutePlan() (string, string, *probeBinding, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return "unknown", "failed", nil, err
	}
	byName := map[string]probeAdapter{}
	for _, i := range ifs {
		var v4, v6 net.IP
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			ip, _, e := net.ParseCIDR(a.String())
			if e == nil {
				if ip.To4() != nil && v4 == nil {
					v4 = ip.To4()
				}
				if ip.To4() == nil && v6 == nil {
					v6 = ip
				}
			}
		}
		n := strings.ToLower(i.Name)
		tun := strings.HasPrefix(n, "tun") || strings.HasPrefix(n, "tap") || strings.HasPrefix(n, "wg") || strings.HasPrefix(n, "tailscale") || strings.HasPrefix(n, "utun")
		byName[i.Name] = probeAdapter{index: uint32(i.Index), up: i.Flags&net.FlagUp != 0, tun: tun, physical: !tun && i.Flags&net.FlagLoopback == 0, name: i.Name, local4: v4, local6: v6} //nolint:gosec // G115: OS interface index fits in uint32
	}
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return "unknown", "failed", nil, err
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
		return "unknown", "failed", nil, s.Err()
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
			return "unknown", "failed", nil, s6.Err()
		}
	} else if !os.IsNotExist(e) {
		return "unknown", "failed", nil, e
	}
	vpn, b, ok := chooseProbeBinding(mapValues(byName), routes)
	if vpn == "none" {
		return vpn, "not-attempted", nil, nil
	}
	if !ok || b == nil {
		return vpn, "failed", nil, nil
	}
	return vpn, "not-attempted", b, nil
}

func mapValues(m map[string]probeAdapter) []probeAdapter {
	out := make([]probeAdapter, 0, len(m))
	for _, a := range m {
		out = append(out, a)
	}
	return out
}
func platformProbeDialer(p *Prober) *net.Dialer {
	return &net.Dialer{Control: func(network, address string, raw syscall.RawConn) error {
		if err := p.control(network, address, raw); err != nil {
			return err
		}
		return bindLinuxSocket(p, raw)
	}}
}
func platformListenUDP(p *Prober, _ bool) (net.PacketConn, error) {
	var lc net.ListenConfig
	lc.Control = func(_, _ string, raw syscall.RawConn) error { return bindLinuxSocket(p, raw) }
	return lc.ListenPacket(context.Background(), "udp", ":0")
}

func bindLinuxSocket(p *Prober, raw syscall.RawConn) error {
	if p.binding == nil {
		return nil
	}
	if p.binding.name == "" {
		p.markBindFailed()
		return nil
	}
	var setErr error
	if err := raw.Control(func(fd uintptr) {
		setErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, p.binding.name)
	}); err != nil {
		p.markBindFailed()
		return nil
	}
	if setErr != nil {
		p.markBindFailed()
	} else {
		p.markBindDirect()
	} // fall back to the normal route; never stop a check
	return nil
}
