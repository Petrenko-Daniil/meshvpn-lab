//go:build !windows && !linux

package fieldagent

import (
	"context"
	"net"
	"net/netip"
)

func probeRoutePlan() (*routePlan, error) {
	return &routePlan{vpn: "unknown", plan: routePlanQueryFailed}, nil
}

func platformDialBound(ctx context.Context, p *Prober, network, target string, ip netip.Addr, isTCP bool) (net.Conn, attemptDiag, error) {
	return dialPlain(ctx, p, network, target, ip, isTCP, bindSkipped)
}

func platformListenUDP(_ context.Context, _ *Prober, dst netip.Addr) (net.PacketConn, attemptDiag, error) {
	dst = dst.Unmap()
	network, anyAddr := "udp6", "[::]:0"
	if dst.Is4() {
		network, anyAddr = "udp4", "0.0.0.0:0"
	}
	diag := attemptDiag{bindResult: bindSkipped, remoteIP: dst, connectMS: -1}
	pc, err := net.ListenPacket(network, anyAddr)
	if err == nil {
		diag.localIP = addrIP(pc.LocalAddr())
	}
	return pc, diag, err
}

func platformBestRouteClass(*routePlan, netip.Addr, netip.Addr, bool) routeClass {
	return routeUnknown
}
