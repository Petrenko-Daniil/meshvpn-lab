//go:build linux && !android && desync

// Package desync holds rootless network-namespace lab spikes for anti-DPI
// mark/NFQUEUE interaction (Spike 1) and engine-native TLS desync techniques
// against SNI-based DPI variants (Spike 2).
//
// Every test that runs nft/ip/iptables executes inside a dedicated
// unprivileged user+network namespace (`unshare -Urn`) and aborts if its netns
// or userns inode matches the caller's namespace.
package desync

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const (
	envInNetns   = "MESHVPN_DESYNC_NETNS"
	envHostNetNS = "MESHVPN_DESYNC_HOST_NETNS"
	envHostUsrNS = "MESHVPN_DESYNC_HOST_USERNS"
	readyToken   = "DESYNC-NETNS-READY"
)

// NamespaceInodes returns the readlink values of /proc/self/ns/net and /proc/self/ns/user.
func NamespaceInodes() (netNS, userNS string, err error) {
	netNS, err = os.Readlink("/proc/self/ns/net")
	if err != nil {
		return "", "", fmt.Errorf("readlink /proc/self/ns/net: %w", err)
	}
	userNS, err = os.Readlink("/proc/self/ns/user")
	if err != nil {
		return "", "", fmt.Errorf("readlink /proc/self/ns/user: %w", err)
	}
	return netNS, userNS, nil
}

// AssertIsolatedNamespace proves that this process is NOT running in the host
// network or user namespace recorded by the parent launcher, and aborts with a
// descriptive error otherwise.
func AssertIsolatedNamespace() (netNS, userNS string, err error) {
	hostNet := os.Getenv(envHostNetNS)
	hostUsr := os.Getenv(envHostUsrNS)
	if hostNet == "" || hostUsr == "" {
		return "", "", errors.New("ABORT: host namespace identifiers missing; refusing to run nft/ip")
	}
	netNS, userNS, err = NamespaceInodes()
	if err != nil {
		return "", "", fmt.Errorf("ABORT: cannot verify namespace isolation: %w", err)
	}
	if netNS == hostNet {
		return "", "", fmt.Errorf("ABORT: still in host network namespace (%s)", netNS)
	}
	if userNS == hostUsr {
		return "", "", fmt.Errorf("ABORT: still in host user namespace (%s)", userNS)
	}
	return netNS, userNS, nil
}

// runInRootlessNetns re-executes the test binary matching testPattern inside
// `unshare -Urn` with host namespace identifiers passed via env so the child
// can prove isolation before calling nft/ip/iptables.
func runInRootlessNetns(testPattern string) (string, error) {
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		return "", fmt.Errorf("unshare not found: %w", err)
	}
	for _, bin := range []string{"nft", "ip"} {
		if _, err := exec.LookPath(bin); err != nil {
			return "", fmt.Errorf("%s not found: %w", bin, err)
		}
	}
	hostNet, hostUsr, err := NamespaceInodes()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	//nolint:gosec // re-exec of the current test binary inside unshare -Urn
	cmd := exec.CommandContext(ctx, unshare, "-Urn", os.Args[0], "-test.run="+testPattern, "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(),
		envInNetns+"=1",
		envHostNetNS+"="+hostNet,
		envHostUsrNS+"="+hostUsr,
	)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func runCmd(ctx context.Context, stdin string, name string, args ...string) (string, error) {
	if _, _, err := AssertIsolatedNamespace(); err != nil {
		return "", err
	}
	//nolint:gosec // lab commands executed strictly inside verified unshare -Urn
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// --- Minimal pure-Go AF_NETLINK NFNL_SUBSYS_QUEUE consumer ---

const (
	nfnlSubsysQueue = 3

	nfqnlMsgPacket  = 0
	nfqnlMsgVerdict = 1
	nfqnlMsgConfig  = 2

	nfqnlCfgCmdBind = 1
	nfqnlCopyPacket = 2

	nfqaCfgCmd    = 1
	nfqaCfgParams = 2

	nfqaPacketHdr  = 1
	nfqaVerdictHdr = 2
	nfqaMark       = 3
	nfqaPayload    = 10

	nfDrop   = 0
	nfAccept = 1
	nfRepeat = 4
)

// NFQPacket is one packet delivered from the kernel via NFQUEUE.
type NFQPacket struct {
	ID      uint32
	Hook    uint8
	HWProto uint16
	Mark    uint32
	HasMark bool
	Payload []byte
}

// NFQVerdict is the decision sent back to the kernel for one packet.
type NFQVerdict struct {
	Verdict uint32 // nfDrop, nfAccept, nfRepeat
	Mark    uint32
	SetMark bool
}

// NFQueue is a minimal pure-Go netfilter queue client using AF_NETLINK.
type NFQueue struct {
	fd       int
	queueNum uint16
	seq      atomic.Uint32
}

// OpenNFQueue opens a netlink netfilter socket, binds to queueNum, and
// configures full-packet copy (65535 bytes).
func OpenNFQueue(queueNum uint16) (*NFQueue, error) {
	if _, _, err := AssertIsolatedNamespace(); err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, fmt.Errorf("socket(NETLINK_NETFILTER): %w", err)
	}
	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Bind(fd, sa); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("bind(NETLINK_NETFILTER): %w", err)
	}
	// Enlarge receive buffer to avoid spurious ENOBUFS during bursts.
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)

	q := &NFQueue{fd: fd, queueNum: queueNum}
	if err := q.sendConfigBind(); err != nil {
		_ = q.Close()
		return nil, err
	}
	if err := q.sendConfigCopyMode(0xffff, nfqnlCopyPacket); err != nil {
		_ = q.Close()
		return nil, err
	}
	return q, nil
}

// Close closes the underlying netlink socket.
func (q *NFQueue) Close() error {
	return unix.Close(q.fd)
}

func (q *NFQueue) SetReadDeadline(d time.Duration) error {
	tv := unix.NsecToTimeval(d.Nanoseconds())
	return unix.SetsockoptTimeval(q.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
}

func (q *NFQueue) sendConfigBind() error {
	// nfqnl_msg_config_cmd: command(1), _pad(1), pf(2 be)
	cmdVal := make([]byte, 4)
	cmdVal[0] = nfqnlCfgCmdBind
	binary.BigEndian.PutUint16(cmdVal[2:4], unix.AF_UNSPEC)
	return q.sendConfig(nfqaCfgCmd, cmdVal)
}

func (q *NFQueue) sendConfigCopyMode(copyRange uint32, mode uint8) error {
	// nfqnl_msg_config_params: copy_range(4 be), copy_mode(1)
	val := make([]byte, 5)
	binary.BigEndian.PutUint32(val[0:4], copyRange)
	val[4] = mode
	return q.sendConfig(nfqaCfgParams, val)
}

func (q *NFQueue) sendConfig(attrType uint16, attrVal []byte) error {
	seq := q.seq.Add(1)
	msg := buildNFQMsg((nfnlSubsysQueue<<8)|nfqnlMsgConfig, unix.NLM_F_REQUEST|unix.NLM_F_ACK, seq, q.queueNum, []nlAttr{{typ: attrType, val: attrVal}})
	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Sendto(q.fd, msg, 0, sa); err != nil {
		return fmt.Errorf("sendto config attr %d: %w", attrType, err)
	}
	buf := make([]byte, 4096)
	for {
		n, _, err := unix.Recvfrom(q.fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return fmt.Errorf("recvfrom config ack attr %d: %w", attrType, err)
		}
		if n < 20 {
			return fmt.Errorf("short netlink ack: %d bytes", n)
		}
		nlType := binary.LittleEndian.Uint16(buf[4:6])
		if nlType == unix.NLMSG_ERROR {
			errno := int32(binary.LittleEndian.Uint32(buf[16:20])) //nolint:gosec // kernel errno is signed int32
			if errno == 0 {
				return nil
			}
			return fmt.Errorf("netlink config attr %d failed: errno=%d (%s)", attrType, -errno, unix.Errno(-errno))
		}
	}
}

// Recv waits for the next NFQNL_MSG_PACKET. Returns nil, err on timeout or close.
func (q *NFQueue) Recv(buf []byte) (*NFQPacket, error) {
	for {
		n, _, err := unix.Recvfrom(q.fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return nil, err
		}
		if n < 20 {
			continue
		}
		nlLen := int(binary.LittleEndian.Uint32(buf[0:4]))
		if nlLen > n || nlLen < 20 {
			continue
		}
		nlType := binary.LittleEndian.Uint16(buf[4:6])
		if nlType != (nfnlSubsysQueue<<8)|nfqnlMsgPacket {
			continue
		}
		pkt, ok := parseNFQPacket(buf[20:nlLen])
		if !ok {
			continue
		}
		return pkt, nil
	}
}

// Verdict sends a verdict (and optional mark override) for pktID.
func (q *NFQueue) Verdict(pktID uint32, v NFQVerdict) error {
	hdr := make([]byte, 8)
	binary.BigEndian.PutUint32(hdr[0:4], v.Verdict)
	binary.BigEndian.PutUint32(hdr[4:8], pktID)
	attrs := []nlAttr{{typ: nfqaVerdictHdr, val: hdr}}
	if v.SetMark {
		m := make([]byte, 4)
		binary.BigEndian.PutUint32(m, v.Mark)
		attrs = append(attrs, nlAttr{typ: nfqaMark, val: m})
	}
	seq := q.seq.Add(1)
	msg := buildNFQMsg((nfnlSubsysQueue<<8)|nfqnlMsgVerdict, unix.NLM_F_REQUEST, seq, q.queueNum, attrs)
	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	return unix.Sendto(q.fd, msg, 0, sa)
}

type nlAttr struct {
	typ uint16
	val []byte
}

func align4(n int) int {
	return (n + 3) &^ 3
}

func buildNFQMsg(nlType, nlFlags uint16, seq uint32, queueNum uint16, attrs []nlAttr) []byte {
	bodyLen := 4 // nfgenmsg
	for _, a := range attrs {
		bodyLen += align4(4 + len(a.val))
	}
	total := 16 + bodyLen
	buf := make([]byte, total)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(total)) //nolint:gosec // small fixed message
	binary.LittleEndian.PutUint16(buf[4:6], nlType)
	binary.LittleEndian.PutUint16(buf[6:8], nlFlags)
	binary.LittleEndian.PutUint32(buf[8:12], seq)
	// buf[12:16] = pid (0 = kernel)

	// nfgenmsg
	buf[16] = unix.AF_UNSPEC
	buf[17] = 0 // NFNETLINK_V0
	binary.BigEndian.PutUint16(buf[18:20], queueNum)

	off := 20
	for _, a := range attrs {
		alen := 4 + len(a.val)
		binary.LittleEndian.PutUint16(buf[off:off+2], uint16(alen)) //nolint:gosec // small fixed attr
		binary.LittleEndian.PutUint16(buf[off+2:off+4], a.typ)
		copy(buf[off+4:], a.val)
		off += align4(alen)
	}
	return buf
}

func parseNFQPacket(attrs []byte) (*NFQPacket, bool) {
	pkt := &NFQPacket{}
	hasHdr := false
	for off := 0; off+4 <= len(attrs); {
		alen := int(binary.LittleEndian.Uint16(attrs[off : off+2]))
		atyp := binary.LittleEndian.Uint16(attrs[off+2:off+4]) & 0x3fff
		if alen < 4 || off+alen > len(attrs) {
			break
		}
		val := attrs[off+4 : off+alen]
		switch atyp {
		case nfqaPacketHdr:
			if len(val) >= 7 {
				pkt.ID = binary.BigEndian.Uint32(val[0:4])
				pkt.HWProto = binary.BigEndian.Uint16(val[4:6])
				pkt.Hook = val[6]
				hasHdr = true
			}
		case nfqaMark:
			if len(val) >= 4 {
				pkt.Mark = binary.BigEndian.Uint32(val[0:4])
				pkt.HasMark = true
			}
		case nfqaPayload:
			cp := make([]byte, len(val))
			copy(cp, val)
			pkt.Payload = cp
		}
		off += align4(alen)
	}
	return pkt, hasHdr
}
