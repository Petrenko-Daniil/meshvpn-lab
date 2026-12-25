//go:build !windows && !linux

package fieldagent

import (
	"net"
	"syscall"
)

func probeRoutePlan() (string, string, *probeBinding, error) { return "unknown", "failed", nil, nil }
func platformProbeDialer(p *Prober) *net.Dialer {
	return &net.Dialer{Control: func(network, address string, raw syscall.RawConn) error { return p.control(network, address, raw) }}
}
func platformListenUDP(*Prober, bool) (net.PacketConn, error) { return net.ListenPacket("udp", ":0") }
