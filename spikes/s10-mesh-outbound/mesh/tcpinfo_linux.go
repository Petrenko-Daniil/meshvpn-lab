//go:build linux

package mesh

import (
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// TCPInfo is the subset of Linux struct tcp_info that the freeze detector uses.
type TCPInfo struct {
	State      uint8
	CAState    uint8
	Unacked    uint32
	Retrans    uint32 // currently retransmitted, unacked segments
	TotalRetr  uint32
	Backoff    uint8
	Probes     uint8
	RTT        time.Duration
	RTTVar     time.Duration
	LastAckAgo time.Duration // tcpi_last_ack_recv
	LastRxAgo  time.Duration // tcpi_last_data_recv
	LastTxAgo  time.Duration // tcpi_last_data_sent
	BytesAcked uint64
	BytesRecv  uint64
	NotSentB   uint32
}

const tcpInfoSupported = true

func readTCPInfo(raw syscall.RawConn) (TCPInfo, bool) {
	if raw == nil {
		return TCPInfo{}, false
	}
	var (
		info *unix.TCPInfo
		err  error
	)
	cerr := raw.Control(func(fd uintptr) {
		info, err = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	})
	if cerr != nil || err != nil || info == nil {
		return TCPInfo{}, false
	}
	ms := func(v uint32) time.Duration { return time.Duration(v) * time.Millisecond }
	us := func(v uint32) time.Duration { return time.Duration(v) * time.Microsecond }
	return TCPInfo{
		State:      info.State,
		CAState:    info.Ca_state,
		Unacked:    info.Unacked,
		Retrans:    info.Retrans,
		TotalRetr:  info.Total_retrans,
		Backoff:    info.Backoff,
		Probes:     info.Probes,
		RTT:        us(info.Rtt),
		RTTVar:     us(info.Rttvar),
		LastAckAgo: ms(info.Last_ack_recv),
		LastRxAgo:  ms(info.Last_data_recv),
		LastTxAgo:  ms(info.Last_data_sent),
		BytesAcked: info.Bytes_acked,
		BytesRecv:  info.Bytes_received,
		NotSentB:   info.Notsent_bytes,
	}, true
}
