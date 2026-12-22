package e2e_test

import (
	"fmt"
	"net"
	"sync"
	"testing"
)

const (
	// Disjoint from lab/compat (21000..21999), lab/loss (22000..22999),
	// lab/load (23000..23999), server/ and client/ (24000..29999),
	// engine/meshbox (30000..32000), and below Linux's default ephemeral
	// outbound range (32768..60999).
	testPortMin = 20000
	testPortMax = 21000 // exclusive; covers 20000..20999 inclusive
)

var (
	usedTestPortsMu sync.Mutex
	nextTestPort    uint16 = testPortMin
	usedTestPorts          = map[uint16]bool{}
)

// reserveTestPort reserves a free port from a single pool shared across TCP and
// UDP callers outside the kernel's ephemeral outbound range. Probing both TCP
// and UDP4 prevents concurrent tests or outbound dials from colliding on the
// port before the listener binds. The reservation is released on test cleanup.
func reserveTestPort(t *testing.T) uint16 {
	t.Helper()
	for range testPortMax - testPortMin {
		usedTestPortsMu.Lock()
		p := nextTestPort
		nextTestPort++
		if nextTestPort >= testPortMax {
			nextTestPort = testPortMin
		}
		if usedTestPorts[p] {
			usedTestPortsMu.Unlock()
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			usedTestPortsMu.Unlock()
			continue
		}
		_ = ln.Close()
		pc, err := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", p))
		if err != nil {
			usedTestPortsMu.Unlock()
			continue
		}
		_ = pc.Close()
		usedTestPorts[p] = true
		usedTestPortsMu.Unlock()
		t.Cleanup(func() {
			usedTestPortsMu.Lock()
			delete(usedTestPorts, p)
			usedTestPortsMu.Unlock()
		})
		return p
	}
	t.Fatal("no free test port in reserved range")
	return 0
}
