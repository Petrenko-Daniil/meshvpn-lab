package relay

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"
)

const (
	benchEnv         = "MESHVPN_RELAY_BENCH"
	benchHost        = "bench.example.test"
	benchSmallBytes  = 1024
	benchBulkBytes   = 4 * 1024 * 1024
	benchWarmupRuns  = 3
	benchLatencyRuns = 50
	benchBulkRuns    = 10
)

// startBenchServer serves a fixed number of zero-cost payload bytes requested
// as a big-endian uint32 right after the TLS handshake completes.
func startBenchServer(t *testing.T, dnsName string) (string, int, *x509.CertPool, func()) {
	t.Helper()
	cert, pool := makeSelfSignedCert(t, dnsName)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("bench tls listen: %v", err)
	}
	chunk := make([]byte, 64*1024)
	for i := range chunk {
		chunk[i] = byte(i)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				var hdr [4]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				rem := int(binary.BigEndian.Uint32(hdr[:]))
				for rem > 0 {
					n := min(rem, len(chunk))
					wn, err := c.Write(chunk[:n])
					if err != nil {
						return
					}
					rem -= wn
				}
			}()
		}
	}()
	addr := ln.Addr().String()
	port := ln.Addr().(*net.TCPAddr).Port
	return addr, port, pool, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func runBenchTransfer(addr string, pool *x509.CertPool, size int) (time.Duration, time.Duration, error) {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(size)) //nolint:gosec // bounded benchmark size

	start := time.Now()
	conn, err := tls.Dial("tcp", addr, &tls.Config{
		ServerName: benchHost,
		RootCAs:    pool,
		MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.Write(hdr[:]); err != nil {
		return 0, 0, err
	}
	var first [1]byte
	if _, err := io.ReadFull(conn, first[:]); err != nil {
		return 0, 0, err
	}
	ttfb := time.Since(start)
	if _, err := io.CopyN(io.Discard, conn, int64(size-1)); err != nil {
		return 0, 0, err
	}
	total := time.Since(start)
	return ttfb, total, nil
}

func TestLoopbackDirectVsRelayBench(t *testing.T) {
	if os.Getenv(benchEnv) != "1" {
		t.Skipf("set %s=1 to run loopback direct vs relay comparison", benchEnv)
	}

	directAddr, srvPort, pool, stopSrv := startBenchServer(t, benchHost)
	defer stopSrv()

	r := startTestRelay(t, Config{
		ListenAddr:     "127.0.0.1:0",
		AllowedDomains: []string{benchHost},
		AllowedClients: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		UpstreamPort:   srvPort,
		Resolver:       StaticResolver(map[string]netip.Addr{benchHost: netip.MustParseAddr("127.0.0.1")}),
	})
	relayAddr := r.Addr().String()

	t.Logf("| path | connect+TTFB (1 KiB) median | p95 | min-max | bulk (4 MiB) median Mbit/s | min-max Mbit/s |")
	t.Logf("|---|---|---|---|---|---|")
	for _, target := range []struct {
		name string
		addr string
	}{
		{"direct", directAddr},
		{"relay", relayAddr},
	} {
		for range benchWarmupRuns {
			if _, _, err := runBenchTransfer(target.addr, pool, benchSmallBytes); err != nil {
				t.Fatalf("%s warmup: %v", target.name, err)
			}
		}

		ttfbs := make([]time.Duration, 0, benchLatencyRuns)
		for i := range benchLatencyRuns {
			ttfb, _, err := runBenchTransfer(target.addr, pool, benchSmallBytes)
			if err != nil {
				t.Fatalf("%s latency run %d: %v", target.name, i, err)
			}
			ttfbs = append(ttfbs, ttfb)
		}
		slices.Sort(ttfbs)
		latMed := ttfbs[len(ttfbs)/2]
		latP95 := ttfbs[(len(ttfbs)*95)/100]
		latMin := ttfbs[0]
		latMax := ttfbs[len(ttfbs)-1]

		mbits := make([]float64, 0, benchBulkRuns)
		for i := range benchBulkRuns {
			_, total, err := runBenchTransfer(target.addr, pool, benchBulkBytes)
			if err != nil {
				t.Fatalf("%s bulk run %d: %v", target.name, i, err)
			}
			mbps := (float64(benchBulkBytes) * 8) / total.Seconds() / 1e6
			mbits = append(mbits, mbps)
		}
		slices.Sort(mbits)
		bulkMed := mbits[len(mbits)/2]
		bulkMin := mbits[0]
		bulkMax := mbits[len(mbits)-1]

		t.Logf("| %s | %.3f ms | %.3f ms | %.3f-%.3f ms | %.1f | %.1f-%.1f |",
			target.name,
			float64(latMed.Microseconds())/1000.0,
			float64(latP95.Microseconds())/1000.0,
			float64(latMin.Microseconds())/1000.0,
			float64(latMax.Microseconds())/1000.0,
			bulkMed, bulkMin, bulkMax)
	}
}
