//go:build !linux

package mesh

import (
	"syscall"
	"time"
)

// TCPInfo is the subset of tcp_info that the freeze detector uses. Outside
// Linux it is unavailable in this spike (Windows has SIO_TCP_INFO, not wired).
type TCPInfo struct {
	State      uint8
	CAState    uint8
	Unacked    uint32
	Retrans    uint32
	TotalRetr  uint32
	Backoff    uint8
	Probes     uint8
	RTT        time.Duration
	RTTVar     time.Duration
	LastAckAgo time.Duration
	LastRxAgo  time.Duration
	LastTxAgo  time.Duration
	BytesAcked uint64
	BytesRecv  uint64
	NotSentB   uint32
}

const tcpInfoSupported = false

func readTCPInfo(syscall.RawConn) (TCPInfo, bool) { return TCPInfo{}, false }
