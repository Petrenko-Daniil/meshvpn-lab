//go:build linux && !android && desync

package desync

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"sync"
)

// DPIVariant selects how deeply the emulated SNI DPI inspects TCP traffic.
type DPIVariant string

const (
	// DPINaivePacket matches the blocked SNI substring inside a single packet's
	// TCP payload (stateless per-packet scan, equivalent to iptables -m string).
	DPINaivePacket DPIVariant = "naive_packet"
	// DPIReassembleTCP reassembles the TCP byte stream per flow, but expects the
	// entire TLS ClientHello to live inside a single TLS record header.
	DPIReassembleTCP DPIVariant = "reassemble_tcp"
	// DPIReassembleTLS reassembles both the TCP byte stream AND multiple TLS
	// handshake (0x16) records into a logical ClientHello before parsing SNI.
	DPIReassembleTLS DPIVariant = "reassemble_tls"
)

type flowKey struct {
	srcIP   netip.Addr
	dstIP   netip.Addr
	srcPort uint16
	dstPort uint16
}

type tcpFlowState struct {
	hasBase   bool
	baseSeq   uint32
	buf       []byte
	seenBytes map[uint32]byte
	blocked   bool
	segments  int
	segSizes  []int
	records   int
}

// DPIStats summarizes what the DPI emulator observed for a run.
type DPIStats struct {
	TotalPackets   int
	PayloadPackets int
	BlockedPackets int
	BlockedFlows   int
	Flows          int
	FirstFlowSegs  int
	FirstFlowSizes []int
	FirstFlowRecs  int
	AllFlowSizes   [][]int
}

// SNIDPI is an in-process NFQUEUE-driven SNI DPI emulator.
type SNIDPI struct {
	variant    DPIVariant
	blockedSNI []byte
	mu         sync.Mutex
	flows      map[flowKey]*tcpFlowState
	order      []flowKey
	stats      DPIStats
}

// NewSNIDPI creates an SNI DPI emulator for one variant and blocked hostname.
func NewSNIDPI(variant DPIVariant, blockedSNI string) *SNIDPI {
	return &SNIDPI{
		variant:    variant,
		blockedSNI: []byte(blockedSNI),
		flows:      make(map[flowKey]*tcpFlowState),
	}
}

// Stats returns a snapshot of the emulator's observations.
func (d *SNIDPI) Stats() DPIStats {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.stats
	s.Flows = len(d.flows)
	if len(d.order) > 0 {
		f := d.flows[d.order[0]]
		s.FirstFlowSegs = f.segments
		s.FirstFlowSizes = append([]int(nil), f.segSizes...)
		s.FirstFlowRecs = f.records
		for _, k := range d.order {
			s.AllFlowSizes = append(s.AllFlowSizes, append([]int(nil), d.flows[k].segSizes...))
		}
	}
	return s
}

// Inspect processes one IPv4 packet payload and returns nfAccept or nfDrop.
func (d *SNIDPI) Inspect(ipPkt []byte) uint32 {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stats.TotalPackets++

	fk, seq, tcpPayload, ok := parseIPv4TCP(ipPkt)
	if !ok {
		return nfAccept
	}
	f, exists := d.flows[fk]
	if !exists {
		f = &tcpFlowState{seenBytes: make(map[uint32]byte)}
		d.flows[fk] = f
		d.order = append(d.order, fk)
	}
	if f.blocked {
		d.stats.BlockedPackets++
		return nfDrop
	}
	if len(tcpPayload) == 0 {
		return nfAccept
	}
	d.stats.PayloadPackets++
	f.segments++
	f.segSizes = append(f.segSizes, len(tcpPayload))

	var matched bool
	switch d.variant {
	case DPINaivePacket:
		matched = bytes.Contains(tcpPayload, d.blockedSNI)
		f.records = countTLSRecordsInPrefix(appendStream(f, seq, tcpPayload))
	case DPIReassembleTCP:
		stream := appendStream(f, seq, tcpPayload)
		f.records = countTLSRecordsInPrefix(stream)
		sni := parseSingleRecordSNI(stream)
		matched = sni != "" && bytes.Equal([]byte(sni), d.blockedSNI)
	case DPIReassembleTLS:
		stream := appendStream(f, seq, tcpPayload)
		f.records = countTLSRecordsInPrefix(stream)
		sni := parseMultiRecordSNI(stream)
		matched = sni != "" && bytes.Equal([]byte(sni), d.blockedSNI)
	}

	if matched {
		f.blocked = true
		d.stats.BlockedFlows++
		d.stats.BlockedPackets++
		return nfDrop
	}
	return nfAccept
}

func appendStream(f *tcpFlowState, seq uint32, payload []byte) []byte {
	if !f.hasBase {
		f.baseSeq = seq
		f.hasBase = true
	}
	for i, b := range payload {
		rel := seq - f.baseSeq + uint32(i) //nolint:gosec // intentional modular uint32 TCP seq arithmetic
		if rel < 16384 {
			f.seenBytes[rel] = b
		}
	}
	var out []byte
	for i := uint32(0); ; i++ {
		b, ok := f.seenBytes[i]
		if !ok {
			break
		}
		out = append(out, b)
	}
	f.buf = out
	return out
}

func parseIPv4TCP(pkt []byte) (fk flowKey, seq uint32, payload []byte, ok bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return fk, 0, nil, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+20 || pkt[9] != 6 {
		return fk, 0, nil, false
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl+20 || totalLen > len(pkt) {
		totalLen = len(pkt)
	}
	srcIP, _ := netip.AddrFromSlice(pkt[12:16])
	dstIP, _ := netip.AddrFromSlice(pkt[16:20])
	tcp := pkt[ihl:totalLen]
	srcPort := binary.BigEndian.Uint16(tcp[0:2])
	dstPort := binary.BigEndian.Uint16(tcp[2:4])
	seq = binary.BigEndian.Uint32(tcp[4:8])
	dataOff := int(tcp[12]>>4) * 4
	if dataOff < 20 || dataOff > len(tcp) {
		return fk, 0, nil, false
	}
	fk = flowKey{srcIP: srcIP, dstIP: dstIP, srcPort: srcPort, dstPort: dstPort}
	return fk, seq, tcp[dataOff:], true
}

// countTLSRecordsInPrefix counts complete or started TLS handshake (0x16) records.
func countTLSRecordsInPrefix(stream []byte) int {
	count := 0
	off := 0
	for off+5 <= len(stream) {
		ct := stream[off]
		if ct != 22 && ct != 20 {
			break
		}
		rlen := int(binary.BigEndian.Uint16(stream[off+3 : off+5]))
		if ct == 22 {
			count++
		}
		off += 5 + rlen
	}
	return count
}

// parseSingleRecordSNI parses the SNI only if the entire ClientHello handshake
// message fits inside the first TLS handshake record.
func parseSingleRecordSNI(stream []byte) string {
	if len(stream) < 5 || stream[0] != 22 {
		return ""
	}
	rlen := int(binary.BigEndian.Uint16(stream[3:5]))
	if len(stream) < 5+rlen {
		return ""
	}
	return parseClientHelloSNI(stream[5 : 5+rlen])
}

// parseMultiRecordSNI reassembles consecutive TLS handshake (0x16) records
// (skipping an optional leading dummy ChangeCipherSpec 0x14) and parses SNI.
func parseMultiRecordSNI(stream []byte) string {
	var hs []byte
	off := 0
	for off+5 <= len(stream) {
		ct := stream[off]
		rlen := int(binary.BigEndian.Uint16(stream[off+3 : off+5]))
		if off+5+rlen > len(stream) {
			break
		}
		if ct == 20 {
			off += 5 + rlen
			continue
		}
		if ct != 22 {
			break
		}
		hs = append(hs, stream[off+5:off+5+rlen]...)
		off += 5 + rlen
		if sni := parseClientHelloSNI(hs); sni != "" {
			return sni
		}
	}
	return ""
}

// parseClientHelloSNI extracts the DNS hostname SNI extension from a TLS
// ClientHello handshake message (without the 5-byte TLS record header).
func parseClientHelloSNI(hs []byte) string {
	if len(hs) < 4+2+32+1 || hs[0] != 1 { // HandshakeType ClientHello
		return ""
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if len(hs) < 4+hsLen {
		return ""
	}
	msg := hs[4 : 4+hsLen]
	off := 2 + 32 // legacy_version + random
	if off+1 > len(msg) {
		return ""
	}
	sidLen := int(msg[off])
	off += 1 + sidLen
	if off+2 > len(msg) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(msg[off : off+2]))
	off += 2 + csLen
	if off+1 > len(msg) {
		return ""
	}
	compLen := int(msg[off])
	off += 1 + compLen
	if off+2 > len(msg) {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(msg[off : off+2]))
	off += 2
	if off+extTotal > len(msg) {
		return ""
	}
	exts := msg[off : off+extTotal]
	for len(exts) >= 4 {
		et := binary.BigEndian.Uint16(exts[0:2])
		el := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if len(exts) < el {
			return ""
		}
		data := exts[:el]
		exts = exts[el:]
		if et != 0 || len(data) < 5 {
			continue
		}
		listLen := int(binary.BigEndian.Uint16(data[0:2]))
		if 2+listLen > len(data) {
			return ""
		}
		list := data[2 : 2+listLen]
		for len(list) >= 3 {
			nt := list[0]
			nl := int(binary.BigEndian.Uint16(list[1:3]))
			list = list[3:]
			if len(list) < nl {
				return ""
			}
			if nt == 0 { // host_name
				return string(list[:nl])
			}
			list = list[nl:]
		}
	}
	return ""
}
