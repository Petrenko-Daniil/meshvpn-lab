// Command s2kill is a conformance spike: it checks that a user
// removed through the Xray API loses its live connections within 2 s when
// the agent destroys the server-side sockets (core/drivers/xray/killsessions),
// using the in-memory session tracker (core/drivers/xray/sessions) fed from
// the Xray server's stdout. Nothing it reads from Xray is written anywhere.
//
// It starts the Xray server and client as child processes, a 1 MiB/s sink,
// and for each transport: opens a download through the client, removes the
// user via `xray api rmu`, verifies the download continues (removal alone
// does not cut it), then calls killsessions.Kill and measures how long data
// keeps arriving. Output contains counts and timings only, no addresses.
//
// It is a throwaway lab tool, not production code.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"sync/atomic"
	"time"

	"meshvpn.local/core/drivers/xray/killsessions"
	"meshvpn.local/core/drivers/xray/sessions"
)

// clientIP is the documentation address the test client sends from.
var clientIP = netip.MustParseAddr("198.51.100.7")

type tcase struct {
	name    string
	socks   string // client SOCKS inbound for this transport
	inbound string // server inbound tag
	port    uint16 // server inbound port
	user    string // email
}

func main() {
	xray := flag.String("xray", "/opt/meshvpn-spikes/s2/xray/xray", "xray binary")
	serverCfg := flag.String("server", "", "server config")
	clientCfg := flag.String("client", "", "client config")
	api := flag.String("api", "127.0.0.1:18085", "server API address")
	sinkAddr := flag.String("sink", "127.0.0.1:18080", "sink listen address")
	rate := flag.Int("rate", 1<<20, "sink bytes/s per connection")
	flag.Parse()

	cases := []tcase{
		{"vless-tcp", "127.0.0.1:18011", "vless-tcp", 18001, "u_tcp"},
		{"vless-reality-vision", "127.0.0.1:18012", "vless-reality", 18002, "u_reality"},
	}

	go runSink(*sinkAddr, *rate)

	tr := sessions.New(100000)
	srv := exec.Command(*xray, "run", "-c", *serverCfg)
	out, err := srv.StdoutPipe()
	if err != nil {
		log.Fatal(err)
	}
	srv.Stderr = io.Discard
	if err := srv.Start(); err != nil {
		log.Fatal(err)
	}
	go func() { _ = tr.Run(out) }()

	cli := exec.Command(*xray, "run", "-c", *clientCfg)
	cli.Stdout, cli.Stderr = io.Discard, io.Discard
	if err := cli.Start(); err != nil {
		_ = srv.Process.Kill()
		log.Fatal(err)
	}
	time.Sleep(2 * time.Second)

	fail := false
	for _, c := range cases {
		if !runCase(c, *xray, *api, *sinkAddr, tr) {
			fail = true
		}
	}
	_ = cli.Process.Kill()
	_ = srv.Process.Kill()
	if fail {
		os.Exit(1)
	}
}

func runCase(c tcase, xray, api, sink string, tr *sessions.Tracker) bool {
	fmt.Printf("== %s\n", c.name)
	conn, err := socksConnect(c.socks, sink)
	if err != nil {
		fmt.Printf("FAIL connect: %v\n", err)
		return false
	}
	defer func() { _ = conn.Close() }()
	var total, last atomic.Int64
	start := time.Now()
	go func() {
		buf := make([]byte, 32<<10)
		for {
			k, err := conn.Read(buf)
			if k > 0 {
				total.Add(int64(k))
				last.Store(int64(time.Since(start)))
			}
			if err != nil {
				return
			}
		}
	}()
	window := func(d time.Duration) float64 {
		b0 := total.Load()
		time.Sleep(d)
		return float64(total.Load()-b0) / d.Seconds() / (1 << 20)
	}
	fmt.Printf("rate before removal: %.2f MiB/s\n", window(3*time.Second))
	tracked := tr.Conns(c.user)
	fromClient := len(tracked) == 1 && tracked[0].Remote.Addr() == clientIP
	fmt.Printf("tracked conns for user: %d (tracker total %d), source is the test client address: %v\n", len(tracked), tr.Len(), fromClient)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	t0 := time.Now()
	outp, err := exec.CommandContext(ctx, xray, "api", "rmu", "--server="+api, "-tag="+c.inbound, c.user).CombinedOutput()
	fmt.Printf("api rmu: %v in %v (%d bytes output)\n", err, time.Since(t0).Round(time.Millisecond), len(outp))
	if err != nil {
		fmt.Printf("rmu output: %s\n", outp)
		return false
	}
	fmt.Printf("rate 2 s after removal, before kill: %.2f MiB/s\n", window(2*time.Second))

	conns := tr.Conns(c.user)
	targets := make([]killsessions.Target, 0, len(conns))
	for _, sc := range conns {
		if sc.Inbound == c.inbound {
			targets = append(targets, killsessions.Target{LocalPort: c.port, Remote: sc.Remote})
		}
	}
	tKill := time.Since(start)
	k0 := time.Now()
	res, err := killsessions.Kill(targets)
	kdur := time.Since(k0)
	fmt.Printf("kill: targets=%d %v err=%v in %v\n", len(targets), res, err, kdur.Round(time.Microsecond))
	tr.Forget(c.user)

	time.Sleep(5 * time.Second)
	lastByte := time.Duration(last.Load())
	stopAfter := lastByte - tKill // negative: last byte arrived before the kill returned
	idle := time.Since(start) - lastByte
	ok := err == nil && res.Killed > 0 && stopAfter <= 2*time.Second && idle >= 4*time.Second
	fmt.Printf("data stopped %v after kill (idle for %v at end); total %d bytes; PASS=%v\n",
		stopAfter.Round(time.Microsecond), idle.Round(time.Millisecond), total.Load(), ok)

	// A fresh connection for the removed user must fail too.
	if c2, err := socksConnect(c.socks, sink); err == nil {
		_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
		k, rerr := io.ReadFull(c2, make([]byte, 1024))
		fmt.Printf("new connection after removal: read %d bytes (%v)\n", k, rerr)
		_ = c2.Close()
	} else {
		fmt.Printf("new connection after removal: refused (%v)\n", err)
	}
	return ok
}

func runSink(addr string, rate int) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func(c net.Conn) {
			defer func() { _ = c.Close() }()
			buf := make([]byte, rate/20)
			tk := time.NewTicker(50 * time.Millisecond)
			defer tk.Stop()
			for range tk.C {
				if _, err := c.Write(buf); err != nil {
					return
				}
			}
		}(c)
	}
}

// socksConnect opens a TCP connection to an IPv4 target via SOCKS5 (no auth).
func socksConnect(proxy, target string) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxy, 5*time.Second)
	if err != nil {
		return nil, err
	}
	ap, err := netip.ParseAddrPort(target)
	if err != nil {
		return nil, err
	}
	ip := ap.Addr().As4()
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return nil, err
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep[:2]); err != nil {
		return nil, err
	}
	msg := append([]byte{5, 1, 0, 1}, ip[:]...)
	msg = append(msg, byte(ap.Port()>>8), byte(ap.Port()))
	if _, err := c.Write(msg); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(c, rep); err != nil {
		return nil, err
	}
	if rep[1] != 0 {
		return nil, fmt.Errorf("socks reply %s", strconv.Itoa(int(rep[1])))
	}
	return c, nil
}
