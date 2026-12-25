//go:build linux && !android && desync

package desync

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	tf "github.com/sagernet/sing-box/common/tlsfragment"
	"golang.org/x/sys/unix"
)

const (
	spike2ClientIP   = "10.214.1.2"
	spike2CensorClIP = "10.214.1.1"
	spike2CensorSvIP = "10.214.2.1"
	spike2ServerIP   = "10.214.2.2"
	spike2Port       = 8443
	spike2QueueNum   = 210

	spike2BlockedSNI = "blocked.example.test"
	spike2AllowedSNI = "allowed.example.test"

	envS2Client = "MESHVPN_DESYNC_S2_CLIENT"
	envS2Server = "MESHVPN_DESYNC_S2_SERVER"
	envS2Dev    = "MESHVPN_DESYNC_S2_DEV"
)

type spike2ProbeResult struct {
	OK         bool    `json:"ok"`
	TLSVersion uint16  `json:"tls_version"`
	LatencyMS  float64 `json:"latency_ms"`
	Error      string  `json:"error,omitempty"`
}

type spike2Cell struct {
	Technique string
	DPI       string
	Pass      int
	Total     int
	MedianMS  float64
	Segs      int
	SegSizes  []int
	Records   int
	Flows     int
	DPIBlocks int
	SampleErr string
}

// TestSpike2NativeDesyncMatrix runs Spike 2 inside a rootless `unshare -Urn`
// with a 3-namespace veth topology mirroring lab/censor/lib/topology.sh:
//
//	client_ns [dc0 10.214.1.2] <-> [dc1 10.214.1.1] censor_ns [ds1 10.214.2.1] <-> [ds0 10.214.2.2] server_ns
func TestSpike2NativeDesyncMatrix(t *testing.T) {
	if os.Getenv(envInNetns) == "" {
		out, err := runInRootlessNetns("^TestSpike2NativeDesyncMatrix$")
		t.Logf("namespace output:\n%s", out)
		if err != nil {
			t.Fatalf("spike2 netns failed: %v", err)
		}
		if !strings.Contains(out, readyToken) {
			t.Fatalf("spike2 did not confirm namespace readiness")
		}
		return
	}

	netNS, userNS, err := AssertIsolatedNamespace()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s netns=%s userns=%s host_netns=%s host_userns=%s",
		readyToken, netNS, userNS, os.Getenv(envHostNetNS), os.Getenv(envHostUsrNS))

	ctx := context.Background()
	certPEM, keyPEM := mustGenerateSelfSignedCert(t, spike2BlockedSNI, spike2AllowedSNI)

	// Set up veth pairs in censor_ns (this netns).
	for _, args := range [][]string{
		{"link", "set", "lo", "up"},
		{"link", "add", "dc0", "type", "veth", "peer", "name", "dc1"},
		{"link", "add", "ds0", "type", "veth", "peer", "name", "ds1"},
		{"addr", "add", spike2CensorClIP + "/24", "dev", "dc1"},
		{"addr", "add", spike2CensorSvIP + "/24", "dev", "ds1"},
		{"link", "set", "dc1", "up"},
		{"link", "set", "ds1", "up"},
	} {
		if _, err := runCmd(ctx, "", "ip", args...); err != nil {
			t.Fatalf("censor ip %v: %v", args, err)
		}
	}
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o600); err != nil {
		t.Fatalf("enable ip_forward: %v", err)
	}
	// Best-effort conntrack accounting (optional, mirrors lab/censor/lib/topology.sh).
	_ = os.WriteFile("/proc/sys/net/netfilter/nf_conntrack_acct", []byte("1\n"), 0o600)

	srvIn, srvOut, srvDone := startS2Server(t, "ds0", certPEM, keyPEM)
	defer srvDone()
	_ = srvIn
	_ = srvOut

	cliIn, cliOut, cliDone := startS2Client(t, "dc0")
	defer cliDone()

	techniques := []struct {
		name string
		sni  string
	}{
		{"control_allowed", spike2AllowedSNI},
		{"baseline", spike2BlockedSNI},
		{"split_tcp_nodelay", spike2BlockedSNI},
		{"split_delay_50ms", spike2BlockedSNI},
		{"tls_fragment", spike2BlockedSNI},
		{"tls_record_fragment", spike2BlockedSNI},
		{"tls_fragment_and_record", spike2BlockedSNI},
	}

	dpiVariants := []string{
		"none",
		string(DPINaivePacket),
		"lab_censor_iptables",
		string(DPIReassembleTCP),
		string(DPIReassembleTLS),
	}
	hasIPTables := false
	if _, err := exec.LookPath("iptables"); err == nil {
		hasIPTables = true
	}

	const rounds = 5
	var cells []spike2Cell
	cellIdx := 0

	for _, dpiName := range dpiVariants {
		if dpiName == "lab_censor_iptables" && !hasIPTables {
			t.Logf("skipping lab_censor_iptables: iptables not found")
			continue
		}
		for _, tech := range techniques {
			cellIdx++
			r := rounds
			if dpiName == "none" || tech.name == "control_allowed" || tech.name == "baseline" {
				r = 3
			}
			// Give each cell a unique queue number so closing queues cannot cross-talk.
			qnum := spike2QueueNum + cellIdx
			cell := runSpike2Cell(ctx, t, cliIn, cliOut, dpiName, tech.name, tech.sni, r, qnum)
			cells = append(cells, cell)
			t.Logf("MATRIX dpi=%-19s tech=%-23s pass=%d/%d med=%.2fms segs=%d sizes=%v recs=%d flows=%d dpi_blocks=%d err=%q",
				cell.DPI, cell.Technique, cell.Pass, cell.Total, cell.MedianMS,
				cell.Segs, cell.SegSizes, cell.Records, cell.Flows, cell.DPIBlocks, cell.SampleErr)
		}
	}

	// Sanity assertions for core matrix invariants:
	// 1. With no DPI, EVERY technique must succeed 3/3 (valid TLS handshake + echo).
	for _, c := range cells {
		if c.DPI == "none" && c.Pass != c.Total {
			t.Fatalf("DPI=none tech=%s failed TLS handshake: %d/%d err=%q", c.Technique, c.Pass, c.Total, c.SampleErr)
		}
		if c.Technique == "control_allowed" && c.Pass != c.Total {
			t.Fatalf("control_allowed failed under DPI=%s: %d/%d err=%q", c.DPI, c.Pass, c.Total, c.SampleErr)
		}
		if c.Technique == "baseline" && c.DPI != "none" && c.Pass != 0 {
			t.Fatalf("baseline unexpectedly passed DPI=%s: %d/%d", c.DPI, c.Pass, c.Total)
		}
	}

	// Print compact Markdown summary table to test output.
	var sb strings.Builder
	sb.WriteString("\n| Technique | none | naive_packet | lab_censor_iptables | reassemble_tcp | reassemble_tls | Segs/Recs |\n")
	sb.WriteString("|---|---|---|---|---|---|---|\n")
	for _, tech := range techniques {
		sb.WriteString("| `" + tech.name + "` |")
		shape := "-"
		for _, dpiName := range dpiVariants {
			found := false
			for _, c := range cells {
				if c.Technique == tech.name && c.DPI == dpiName {
					fmt.Fprintf(&sb, " %d/%d (%.1fms) |", c.Pass, c.Total, c.MedianMS)
					if dpiName == string(DPIReassembleTLS) && c.Segs > 0 {
						shape = fmt.Sprintf("%d segs %v, %d recs", c.Segs, c.SegSizes, c.Records)
					}
					found = true
					break
				}
			}
			if !found {
				sb.WriteString(" n/a |")
			}
		}
		sb.WriteString(" " + shape + " |\n")
	}
	t.Log(sb.String())
}

func runSpike2Cell(ctx context.Context, t *testing.T, cliIn io.WriteCloser, cliOut *bufio.Scanner, dpiName, techName, sni string, rounds, qnum int) spike2Cell {
	t.Helper()
	cell := spike2Cell{Technique: techName, DPI: dpiName, Total: rounds}

	var stopDPI func()
	var getStats func() DPIStats

	switch dpiName {
	case "none":
		stopDPI = func() {}
	case "lab_censor_iptables":
		// Exact rule structure from lab/censor/local.sh / run.sh sni-block scenario.
		setup := [][]string{
			{"-F", "FORWARD"},
			{"-A", "FORWARD", "-m", "connmark", "--mark", "0x4d56", "-j", "DROP"},
			{"-A", "FORWARD", "-p", "tcp", "-d", spike2ServerIP, "--dport", strconv.Itoa(spike2Port),
				"-m", "string", "--algo", "bm", "--string", spike2BlockedSNI,
				"-j", "CONNMARK", "--set-mark", "0x4d56"},
			{"-A", "FORWARD", "-m", "connmark", "--mark", "0x4d56", "-j", "DROP"},
		}
		for _, args := range setup {
			if _, err := runCmd(ctx, "", "iptables", args...); err != nil {
				t.Fatalf("iptables %v: %v", args, err)
			}
		}
		stopDPI = func() {
			_, _ = runCmd(ctx, "", "iptables", "-F", "FORWARD")
		}
	default:
		table := "meshvpn_s2_dpi"
		script := fmt.Sprintf(`table inet %s {
	chain inspect_fwd {
		type filter hook forward priority filter; policy accept;
		ip saddr %s ip daddr %s tcp dport %d queue num %d
	}
}
`, table, spike2ClientIP, spike2ServerIP, spike2Port, qnum)
		if _, err := runCmd(ctx, script, "nft", "-f", "-"); err != nil {
			t.Fatal(err)
		}
		q, err := OpenNFQueue(uint16(qnum)) //nolint:gosec // bounded lab queue id
		if err != nil {
			_, _ = runCmd(ctx, "", "nft", "delete", "table", "inet", table)
			t.Fatal(err)
		}
		_ = q.SetReadDeadline(100 * time.Millisecond)
		dpi := NewSNIDPI(DPIVariant(dpiName), spike2BlockedSNI)
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 65536)
			for {
				pkt, rerr := q.Recv(buf)
				if rerr != nil {
					if errors.Is(rerr, unix.EAGAIN) || errors.Is(rerr, unix.EWOULDBLOCK) || errors.Is(rerr, unix.EINTR) {
						select {
						case <-stop:
							return
						default:
							continue
						}
					}
					select {
					case <-stop:
						return
					default:
						t.Logf("NFQ %s/%s unexpected recv err: %v", dpiName, techName, rerr)
						continue
					}
				}
				v := dpi.Inspect(pkt.Payload)
				_ = q.Verdict(pkt.ID, NFQVerdict{Verdict: v})
			}
		}()
		getStats = dpi.Stats
		stopDPI = func() {
			close(stop)
			_ = q.Close()
			<-done
			_, _ = runCmd(ctx, "", "nft", "delete", "table", "inet", table)
		}
	}
	defer stopDPI()

	var lats []float64
	var roundSummary []string
	for i := 0; i < rounds; i++ {
		if _, err := fmt.Fprintf(cliIn, "PROBE %s %s\n", techName, sni); err != nil {
			t.Fatal(err)
		}
		if !cliOut.Scan() {
			t.Fatalf("client closed on %s/%s: %v", dpiName, techName, cliOut.Err())
		}
		var res spike2ProbeResult
		if err := json.Unmarshal([]byte(cliOut.Text()), &res); err != nil {
			t.Fatalf("bad client JSON %q: %v", cliOut.Text(), err)
		}
		if res.OK {
			cell.Pass++
			lats = append(lats, res.LatencyMS)
			roundSummary = append(roundSummary, fmt.Sprintf("r%d:ok(%.0fms)", i, res.LatencyMS))
		} else {
			roundSummary = append(roundSummary, fmt.Sprintf("r%d:FAIL(%s)", i, res.Error))
			if cell.SampleErr == "" {
				cell.SampleErr = res.Error
			}
		}
	}
	if len(lats) > 0 {
		slices.Sort(lats)
		cell.MedianMS = lats[len(lats)/2]
	}
	if getStats != nil {
		st := getStats()
		cell.Segs = st.FirstFlowSegs
		cell.SegSizes = st.FirstFlowSizes
		cell.Records = st.FirstFlowRecs
		cell.Flows = st.Flows
		cell.DPIBlocks = st.BlockedFlows
		if (cell.Pass > 0 && cell.Pass < cell.Total) || (techName == "tls_fragment" && dpiName == string(DPINaivePacket)) {
			t.Logf("  DETAIL %s/%s: %s | flow_sizes=%v", dpiName, techName, strings.Join(roundSummary, " "), st.AllFlowSizes)
		}
	} else if cell.Pass > 0 && cell.Pass < cell.Total {
		t.Logf("  DETAIL %s/%s: %s", dpiName, techName, strings.Join(roundSummary, " "))
	}
	return cell
}

// --- Client & Server helpers in isolated child network namespaces ---

func TestSpike2ServerHelper(t *testing.T) {
	if os.Getenv(envS2Server) == "" {
		t.Skip("server helper only")
	}
	dev := os.Getenv(envS2Dev)
	ctx := context.Background()
	for _, args := range [][]string{
		{"link", "set", "lo", "up"},
		{"addr", "add", spike2ServerIP + "/24", "dev", dev},
		{"link", "set", dev, "up"},
		{"route", "add", "default", "via", spike2CensorSvIP},
	} {
		if _, err := runCmd(ctx, "", "ip", args...); err != nil {
			_, _ = io.WriteString(os.Stdout, "ERR "+err.Error()+"\n")
			return
		}
	}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 16384), 65536)
	if !sc.Scan() {
		return
	}
	var creds struct {
		Cert string `json:"cert"`
		Key  string `json:"key"`
	}
	if err := json.Unmarshal(sc.Bytes(), &creds); err != nil {
		_, _ = io.WriteString(os.Stdout, "ERR json: "+err.Error()+"\n")
		return
	}
	cert, err := tls.X509KeyPair([]byte(creds.Cert), []byte(creds.Key))
	if err != nil {
		_, _ = io.WriteString(os.Stdout, "ERR cert: "+err.Error()+"\n")
		return
	}
	ln, err := tls.Listen("tcp4", fmt.Sprintf("%s:%d", spike2ServerIP, spike2Port), &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		_, _ = io.WriteString(os.Stdout, "ERR listen: "+err.Error()+"\n")
		return
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 1024)
				n, rerr := c.Read(buf)
				if rerr == nil && n > 0 {
					_, _ = c.Write(buf[:n])
				}
			}()
		}
	}()
	_, _ = io.WriteString(os.Stdout, "OK\n")
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "QUIT" {
			return
		}
	}
}

func startS2Server(t *testing.T, dev string, certPEM, keyPEM []byte) (io.WriteCloser, *bufio.Scanner, func()) {
	t.Helper()
	//nolint:gosec // re-exec of current test binary in child netns
	cmd := exec.Command(os.Args[0], "-test.run=^TestSpike2ServerHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), envS2Server+"=1", envS2Dev+"="+dev)
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := runCmd(context.Background(), "", "ip", "link", "set", dev, "netns", strconv.Itoa(cmd.Process.Pid)); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("move %s to server netns: %v", dev, err)
	}
	payload, _ := json.Marshal(map[string]string{"cert": string(certPEM), "key": string(keyPEM)})
	_, _ = io.WriteString(stdin, string(payload)+"\n")
	sc := bufio.NewScanner(stdout)
	if !sc.Scan() || sc.Text() != "OK" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("server init failed: %q (err=%v)", sc.Text(), sc.Err())
	}
	return stdin, sc, func() {
		_, _ = io.WriteString(stdin, "QUIT\n")
		_ = stdin.Close()
		_ = cmd.Wait()
	}
}

func TestSpike2ClientHelper(t *testing.T) {
	if os.Getenv(envS2Client) == "" {
		t.Skip("client helper only")
	}
	dev := os.Getenv(envS2Dev)
	ctx := context.Background()
	for _, args := range [][]string{
		{"link", "set", "lo", "up"},
		{"addr", "add", spike2ClientIP + "/24", "dev", dev},
		{"link", "set", dev, "up"},
		{"route", "add", "default", "via", spike2CensorClIP},
	} {
		if _, err := runCmd(ctx, "", "ip", args...); err != nil {
			_, _ = io.WriteString(os.Stdout, "ERR "+err.Error()+"\n")
			return
		}
	}
	_, _ = io.WriteString(os.Stdout, "OK\n")
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "PROBE":
			res := runSpike2Probe(fields[1], fields[2])
			b, _ := json.Marshal(res)
			_, _ = io.WriteString(os.Stdout, string(b)+"\n")
		case "QUIT":
			return
		}
	}
}

func startS2Client(t *testing.T, dev string) (io.WriteCloser, *bufio.Scanner, func()) {
	t.Helper()
	//nolint:gosec // re-exec of current test binary in child netns
	cmd := exec.Command(os.Args[0], "-test.run=^TestSpike2ClientHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), envS2Client+"=1", envS2Dev+"="+dev)
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := runCmd(context.Background(), "", "ip", "link", "set", dev, "netns", strconv.Itoa(cmd.Process.Pid)); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("move %s to client netns: %v", dev, err)
	}
	sc := bufio.NewScanner(stdout)
	if !sc.Scan() || sc.Text() != "OK" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("client init failed: %q (err=%v)", sc.Text(), sc.Err())
	}
	return stdin, sc, func() {
		_, _ = io.WriteString(stdin, "QUIT\n")
		_ = stdin.Close()
		_ = cmd.Wait()
	}
}

func runSpike2Probe(technique, sni string) spike2ProbeResult {
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 2000*time.Millisecond)
	defer cancel()

	d := net.Dialer{Timeout: 1000 * time.Millisecond}
	rawConn, err := d.DialContext(ctx, "tcp4", fmt.Sprintf("%s:%d", spike2ServerIP, spike2Port))
	if err != nil {
		return spike2ProbeResult{Error: "dial: " + err.Error()}
	}
	// Reset on close so a blocked flow never lingers and retransmits into the next cell.
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	defer func() { _ = rawConn.Close() }()
	_ = rawConn.SetDeadline(time.Now().Add(2000 * time.Millisecond))

	var shaped net.Conn = rawConn
	switch technique {
	case "baseline", "control_allowed":
	case "split_tcp_nodelay":
		shaped = &splitSNIConn{Conn: rawConn, delay: 0}
	case "split_delay_50ms":
		shaped = &splitSNIConn{Conn: rawConn, delay: 50 * time.Millisecond}
	case "tls_fragment":
		shaped = tf.NewConn(rawConn, ctx, true, false, 500*time.Millisecond)
	case "tls_record_fragment":
		shaped = tf.NewConn(rawConn, ctx, false, true, 500*time.Millisecond)
	case "tls_fragment_and_record":
		shaped = tf.NewConn(rawConn, ctx, true, true, 500*time.Millisecond)
	default:
		return spike2ProbeResult{Error: "unknown technique: " + technique}
	}

	tlsConn := tls.Client(shaped, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, //nolint:gosec // closed rootless lab self-signed cert
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return spike2ProbeResult{Error: "handshake: " + err.Error()}
	}
	const msg = "desync-ping"
	if _, err := io.WriteString(tlsConn, msg); err != nil {
		return spike2ProbeResult{Error: "write: " + err.Error()}
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(tlsConn, buf); err != nil {
		return spike2ProbeResult{Error: "read: " + err.Error()}
	}
	if string(buf) != msg {
		return spike2ProbeResult{Error: "echo mismatch"}
	}
	st := tlsConn.ConnectionState()
	return spike2ProbeResult{
		OK:         true,
		TLSVersion: st.Version,
		LatencyMS:  float64(time.Since(start).Microseconds()) / 1000.0,
	}
}

// splitSNIConn mirrors sniffGuardDelayConn in sing-box-lx: keeps a single TLS
// record, splits the first ClientHello write at the midpoint of the SNI name,
// optionally sleeping between the two TCP writes.
type splitSNIConn struct {
	net.Conn
	delay   time.Duration
	written bool
}

func (c *splitSNIConn) Write(b []byte) (int, error) {
	if c.written || len(b) == 0 {
		return c.Conn.Write(b)
	}
	c.written = true
	sn := tf.IndexTLSServerName(b)
	if sn == nil || sn.Length == 0 {
		return c.Conn.Write(b)
	}
	if tc, ok := c.Conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	split := sn.Index + sn.Length/2
	n, err := c.Conn.Write(b[:split])
	if err != nil {
		return n, err
	}
	if c.delay > 0 {
		time.Sleep(c.delay)
	}
	m, err := c.Conn.Write(b[split:])
	return n + m, err
}

func mustGenerateSelfSignedCert(t *testing.T, dnsNames ...string) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
	return certPEM, keyPEM
}

// TestTLSFragmentZeroSplitDefect measures how often sing-box-lx's
// common/tlsfragment picks splitAt=0 via rand.Intn(len(label)), leaving the
// entire SNI hostname intact inside the second TLS record or write chunk.
func TestTLSFragmentZeroSplitDefect(t *testing.T) {
	const samples = 700
	sniBytes := []byte(spike2BlockedSNI)
	// Build a single minimal ClientHello via crypto/tls into a recorder conn.
	c1, c2 := net.Pipe()
	go func() {
		defer func() { _ = c1.Close() }()
		tc := tls.Client(c1, &tls.Config{
			ServerName:         spike2BlockedSNI,
			InsecureSkipVerify: true, //nolint:gosec // test fixture
		})
		_ = tc.Handshake()
	}()
	rawHello := make([]byte, 4096)
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := c2.Read(rawHello)
	_ = c2.Close()
	if err != nil {
		t.Fatalf("capture ClientHello: %v", err)
	}
	rawHello = rawHello[:n]
	sn := tf.IndexTLSServerName(rawHello)
	if sn == nil {
		t.Fatalf("could not parse SNI in captured ClientHello (%d bytes)", len(rawHello))
	}
	t.Logf("ClientHello len=%d sni=%q offset=%d sni_len=%d", len(rawHello), sn.ServerName, sn.Index, sn.Length)

	for _, tc := range []struct {
		name        string
		splitPacket bool
		splitRecord bool
	}{
		{"tls_record_fragment", false, true},
		{"tls_fragment", true, false},
		{"tls_fragment_and_record", true, true},
	} {
		intactInWrite := 0
		intactInRecord := 0
		for i := 0; i < samples; i++ {
			rec := &chunkRecorder{}
			conn := tf.NewConn(rec, context.Background(), tc.splitPacket, tc.splitRecord, time.Millisecond)
			if _, werr := conn.Write(rawHello); werr != nil {
				t.Fatalf("%s write: %v", tc.name, werr)
			}
			for _, ch := range rec.chunks {
				if bytes.Contains(ch, sniBytes) {
					intactInWrite++
					break
				}
			}
			stream := bytes.Join(rec.chunks, nil)
			if recordContains(stream, sniBytes) {
				intactInRecord++
			}
		}
		t.Logf("DEFECT %-23s samples=%d intact_in_single_write=%d (%.1f%%) intact_in_single_record=%d (%.1f%%)",
			tc.name, samples,
			intactInWrite, 100*float64(intactInWrite)/samples,
			intactInRecord, 100*float64(intactInRecord)/samples)
	}
}

type chunkRecorder struct {
	net.Conn
	chunks [][]byte
}

func (r *chunkRecorder) Write(b []byte) (int, error) {
	cp := make([]byte, len(b))
	copy(cp, b)
	r.chunks = append(r.chunks, cp)
	return len(b), nil
}

func recordContains(stream, needle []byte) bool {
	off := 0
	for off+5 <= len(stream) {
		ct := stream[off]
		if ct != 22 {
			break
		}
		rlen := int(stream[off+3])<<8 | int(stream[off+4])
		if off+5+rlen > len(stream) {
			break
		}
		if bytes.Contains(stream[off+5:off+5+rlen], needle) {
			return true
		}
		off += 5 + rlen
	}
	return false
}
