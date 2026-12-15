// Command s1xrayapi is the spike tool S1: it drives the Xray gRPC
// API (HandlerService, StatsService) to add/remove VLESS users in bulk and
// checks whether removing a user cuts that user's live connections.
//
// Subcommands:
//
//	add    -n N -start S -conc C    add users u<S>..u<S+N-1> via AlterInbound
//	rm     -n N -start S -conc C    remove the same users
//	count                           GetInboundUsersCount
//	stats  -pattern P               QueryStats timing (user>>> counters)
//	sink   -listen ADDR -rate BPS   TCP server streaming endless data
//	probe  -socks ADDR -target ADDR -email E ...  live-connection kill test
//
// It is a throwaway lab tool, not production code.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	hcmd "github.com/xtls/xray-core/app/proxyman/command"
	scmd "github.com/xtls/xray-core/app/stats/command"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/vless"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: s1xrayapi add|rm|count|stats|sink|probe [flags]")
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	api := fs.String("api", "127.0.0.1:10085", "Xray API address")
	tag := fs.String("tag", "vless-in", "inbound tag")
	n := fs.Int("n", 10000, "number of users")
	start := fs.Int("start", 0, "first user index")
	conc := fs.Int("conc", 1, "concurrent in-flight RPCs")
	pattern := fs.String("pattern", "user>>>", "stats name pattern")
	listen := fs.String("listen", "127.0.0.1:18080", "sink listen address")
	rate := fs.Int("rate", 1<<20, "sink bytes per second per connection")
	socks := fs.String("socks", "127.0.0.1:11080", "client SOCKS5 address")
	target := fs.String("target", "127.0.0.1:18080", "sink address as seen by the server")
	email := fs.String("email", "probe@s1", "probe user email")
	uuid := fs.String("uuid", "", "probe user uuid (re-added after the test)")
	after := fs.Duration("after", 3*time.Second, "remove user after this long")
	watch := fs.Duration("watch", 30*time.Second, "how long to watch after removal")
	_ = fs.Parse(args)

	switch cmd {
	case "sink":
		runSink(*listen, *rate)
		return
	}
	conn, err := grpc.NewClient(*api, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	h := hcmd.NewHandlerServiceClient(conn)
	s := scmd.NewStatsServiceClient(conn)
	ctx := context.Background()

	switch cmd {
	case "add", "rm":
		bulk(ctx, h, *tag, cmd == "add", *start, *n, *conc)
	case "count":
		r, err := h.GetInboundUsersCount(ctx, &hcmd.GetInboundUserRequest{Tag: *tag})
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(r.Count)
	case "stats":
		t0 := time.Now()
		r, err := s.QueryStats(ctx, &scmd.QueryStatsRequest{Pattern: *pattern}, grpc.MaxCallRecvMsgSize(256<<20))
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("stats: %d counters, %v\n", len(r.Stat), time.Since(t0))
	case "probe":
		probe(ctx, h, *tag, *socks, *target, *email, *uuid, *after, *watch)
	default:
		log.Fatalf("unknown command %q", cmd)
	}
}

// userUUID derives a stable UUID for user i so that add and rm agree.
func userUUID(i int) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(i))
	h := sha256.Sum256(append([]byte("meshvpn-s1/"), b[:]...))
	h[6] = h[6]&0x0f | 0x40
	h[8] = h[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

func addUser(ctx context.Context, h hcmd.HandlerServiceClient, tag, email, id string) error {
	_, err := h.AlterInbound(ctx, &hcmd.AlterInboundRequest{
		Tag: tag,
		Operation: serial.ToTypedMessage(&hcmd.AddUserOperation{User: &protocol.User{
			Email:   email,
			Account: serial.ToTypedMessage(&vless.Account{Id: id, Encryption: "none"}),
		}}),
	})
	return err
}

func rmUser(ctx context.Context, h hcmd.HandlerServiceClient, tag, email string) error {
	_, err := h.AlterInbound(ctx, &hcmd.AlterInboundRequest{
		Tag:       tag,
		Operation: serial.ToTypedMessage(&hcmd.RemoveUserOperation{Email: email}),
	})
	return err
}

func bulk(ctx context.Context, h hcmd.HandlerServiceClient, tag string, add bool, start, n, conc int) {
	var next, fails atomic.Int64
	next.Store(int64(start))
	end := int64(start + n)
	var wg sync.WaitGroup
	var firstErr atomic.Value
	t0 := time.Now()
	for w := 0; w < conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := next.Add(1) - 1
				if i >= end {
					return
				}
				email := "u" + strconv.FormatInt(i, 10) + "@s1"
				var err error
				if add {
					err = addUser(ctx, h, tag, email, userUUID(int(i)))
				} else {
					err = rmUser(ctx, h, tag, email)
				}
				if err != nil {
					fails.Add(1)
					firstErr.CompareAndSwap(nil, err.Error())
				}
			}
		}()
	}
	wg.Wait()
	d := time.Since(t0)
	op := "rm"
	if add {
		op = "add"
	}
	fmt.Printf("%s n=%d conc=%d time=%v rate=%.0f/s fails=%d first_err=%v\n",
		op, n, conc, d.Round(time.Millisecond), float64(n)/d.Seconds(), fails.Load(), firstErr.Load())
}

// runSink accepts TCP connections and streams zeros at a fixed rate,
// so a client sees a long-lived "download".
func runSink(addr string, rate int) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("sink on %s, %d B/s per conn", addr, rate)
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func(c net.Conn) {
			defer c.Close()
			buf := make([]byte, rate/20)
			tk := time.NewTicker(50 * time.Millisecond)
			defer tk.Stop()
			var sent int64
			for range tk.C {
				k, err := c.Write(buf)
				sent += int64(k)
				if err != nil {
					log.Printf("sink: %s closed after %d bytes: %v", c.RemoteAddr(), sent, err)
					return
				}
			}
		}(c)
	}
}

// socksConnect opens a TCP connection to target via a SOCKS5 proxy (no auth).
func socksConnect(proxy, target string) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxy, 5*time.Second)
	if err != nil {
		return nil, err
	}
	host, portS, _ := net.SplitHostPort(target)
	port, _ := strconv.Atoi(portS)
	ip := net.ParseIP(host).To4()
	req := []byte{5, 1, 0}
	if _, err := c.Write(req); err != nil {
		return nil, err
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep[:2]); err != nil {
		return nil, err
	}
	msg := append([]byte{5, 1, 0, 1}, ip...)
	msg = append(msg, byte(port>>8), byte(port))
	if _, err := c.Write(msg); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(c, rep); err != nil {
		return nil, err
	}
	if rep[1] != 0 {
		return nil, fmt.Errorf("socks reply %d", rep[1])
	}
	return c, nil
}

// probe opens a live download via the client SOCKS, removes the user via
// the API, and reports whether/when the download stops; then tries a fresh
// connection with the removed user.
func probe(ctx context.Context, h hcmd.HandlerServiceClient, tag, socks, target, email, id string, after, watch time.Duration) {
	c, err := socksConnect(socks, target)
	if err != nil {
		log.Fatal(err)
	}
	var total atomic.Int64
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 64<<10)
		for {
			k, err := c.Read(buf)
			total.Add(int64(k))
			if err != nil {
				done <- err
				return
			}
		}
	}()
	time.Sleep(after)
	before := total.Load()
	log.Printf("live conn: %d bytes before removal", before)
	if before == 0 {
		log.Fatal("no data flowing before removal; setup is broken")
	}
	tRm := time.Now()
	if err := rmUser(ctx, h, tag, email); err != nil {
		log.Fatalf("remove: %v", err)
	}
	log.Printf("user %s removed (RPC %v)", email, time.Since(tRm))
	tk := time.NewTicker(time.Second)
	deadline := time.After(watch)
	last := total.Load()
loop:
	for {
		select {
		case err := <-done:
			log.Printf("RESULT: live conn CLOSED %v after removal (err=%v, bytes after removal=%d)",
				time.Since(tRm).Round(time.Millisecond), err, total.Load()-before)
			break loop
		case <-tk.C:
			cur := total.Load()
			log.Printf("  t+%v: still open, +%d B in last 1s", time.Since(tRm).Round(time.Second), cur-last)
			last = cur
		case <-deadline:
			log.Printf("RESULT: live conn STILL OPEN %v after removal, %d bytes received after removal",
				watch, total.Load()-before)
			c.Close()
			break loop
		}
	}
	// New connection with the removed user.
	t1 := time.Now()
	c2, err := socksConnect(socks, target)
	if err != nil {
		log.Printf("RESULT: new conn failed at SOCKS stage: %v (%v)", err, time.Since(t1))
	} else {
		_ = c2.SetReadDeadline(time.Now().Add(10 * time.Second))
		k, err := io.ReadAtLeast(c2, make([]byte, 1024), 1)
		var ne net.Error
		switch {
		case err == nil:
			log.Printf("RESULT: new conn with removed user WORKS (%d bytes)", k)
		case errors.As(err, &ne) && ne.Timeout():
			log.Printf("RESULT: new conn got no data for 10 s (hung)")
		default:
			log.Printf("RESULT: new conn with removed user FAILED after %v: %v", time.Since(t1).Round(time.Millisecond), err)
		}
		c2.Close()
	}
	if id != "" {
		if err := addUser(ctx, h, tag, email, id); err != nil {
			log.Printf("re-add %s: %v", email, err)
		} else {
			log.Printf("re-added %s", email)
		}
	}
}
