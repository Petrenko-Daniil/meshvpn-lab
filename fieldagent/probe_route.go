package fieldagent

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
)

var errBindFailure = errors.New("probe interface binding failed")

func safeProbeRoutePlan() (vpn, bypass string, binding *probeBinding) {
	defer func() {
		if recover() != nil {
			vpn, bypass, binding = "unknown", "failed", nil
		}
	}()
	vpn, bypass, binding, _ = probeRoutePlan()
	if vpn == "" {
		vpn = "unknown"
	}
	if bypass == "" {
		bypass = "failed"
	}
	return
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

type probeAdapter struct {
	index             uint32
	metric4, metric6  uint32 //nolint:unused // used on Windows (probe_route_windows.go)
	up, tun, physical bool
	name              string
	local4, local6    net.IP
}
type probeRoute struct {
	index   uint32
	family  int
	prefix  int
	metric  uint32
	gateway bool
}
type probeBinding struct {
	v4, v6         uint32
	name           string
	local4, local6 net.IP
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
	for fam, r := range best {
		a := byIndex[r.index]
		if fam == 4 {
			b.v4, b.local4 = r.index, a.local4
		} else {
			b.v6, b.local6 = r.index, a.local6
		}
		if b.name == "" {
			b.name = a.name
		}
	}
	if b.v4 == 0 && b.v6 == 0 {
		return "tun", nil, false
	}
	return "tun", b, true
}

func (p *Prober) control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || (!p.AllowPrivate && !publicAddr(ap.Addr())) {
		return errBlocked
	}
	return nil
}
