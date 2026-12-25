//go:build windows

package fieldagent

import (
	"context"
	"errors"
	"math/bits"
	"net"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func probeRoutePlan() (string, string, *probeBinding, error) {
	var size uint32
	err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_ALL_INTERFACES, 0, nil, &size)
	if size == 0 {
		return "unknown", "failed", nil, errors.New("adapter query failed")
	}
	buf := make([]byte, size+4096)
	first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
	if err = windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_ALL_INTERFACES, 0, first, &size); err != nil {
		return "unknown", "failed", nil, err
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
		adapters = append(adapters, probeAdapter{index: a.IfIndex, metric4: a.Ipv4Metric, metric6: a.Ipv6Metric, up: a.OperStatus == 1, tun: tun, physical: physical, name: name})
		if a.Ipv6IfIndex != 0 && a.Ipv6IfIndex != a.IfIndex {
			adapters = append(adapters, probeAdapter{index: a.Ipv6IfIndex, metric4: a.Ipv4Metric, metric6: a.Ipv6Metric, up: a.OperStatus == 1, tun: tun, physical: physical, name: name})
		}
	}
	var routes []probeRoute
	for _, family := range []uint16{windows.AF_INET, windows.AF_INET6} {
		var table *windows.MibIpForwardTable2
		if e := windows.GetIpForwardTable2(family, &table); e != nil {
			return "unknown", "failed", nil, e
		}
		for _, row := range table.Rows() {
			fam := 4
			if family == windows.AF_INET6 {
				fam = 6
			}
			gw := false
			bytes := unsafe.Slice((*byte)(unsafe.Pointer(&row.NextHop)), int(unsafe.Sizeof(row.NextHop)))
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
		windows.FreeMibTable(unsafe.Pointer(table))
	}
	vpn, binding, ok := chooseProbeBinding(adapters, routes)
	if vpn == "none" {
		return vpn, "not-attempted", nil, nil
	}
	if !ok || binding == nil {
		return vpn, "failed", nil, nil
	}
	return vpn, "not-attempted", binding, nil
}

func platformProbeDialer(p *Prober) *net.Dialer {
	return &net.Dialer{Control: func(network, address string, raw syscall.RawConn) error {
		if err := p.control(network, address, raw); err != nil {
			return err
		}
		if p.binding == nil {
			return nil
		}
		ap, _ := netip.ParseAddrPort(address)
		idx := p.binding.v4
		level, opt := windows.IPPROTO_IP, 31
		if ap.Addr().Is6() {
			idx, level, opt = p.binding.v6, windows.IPPROTO_IPV6, 31
		}
		if idx == 0 {
			p.markBindFailed()
			return nil
		}
		if ap.Addr().Is4() {
			idx = bits.ReverseBytes32(idx)
		}
		if err := setInterface(raw, level, opt, idx); err != nil {
			p.markBindFailed()
			return nil // keep the probe alive on the normal route
		}
		p.markBindDirect()
		return nil
	}}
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

func platformListenUDP(p *Prober, ipv4 bool) (net.PacketConn, error) {
	var lc net.ListenConfig
	lc.Control = func(network, address string, raw syscall.RawConn) error {
		if p.binding == nil {
			return nil
		}
		idx, level := p.binding.v6, windows.IPPROTO_IPV6
		if ipv4 {
			idx, level = p.binding.v4, windows.IPPROTO_IP
		}
		if idx == 0 {
			p.markBindFailed()
			return nil
		}
		if ipv4 {
			idx = bits.ReverseBytes32(idx)
		}
		if err := setInterface(raw, level, 31, idx); err != nil {
			p.markBindFailed()
			return nil
		}
		p.markBindDirect()
		return nil
	}
	network, addr := "udp6", "[::]:0"
	if ipv4 {
		network, addr = "udp4", "0.0.0.0:0"
	}
	return lc.ListenPacket(context.Background(), network, addr)
}
