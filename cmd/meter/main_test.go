package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// freeTCPAddr returns a loopback TCP address that was free a moment ago.
func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().String()
}

func freeUDPAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	return pc.LocalAddr().String()
}

func TestRunClientRequiresTarget(t *testing.T) {
	t.Parallel()
	err := runClient(context.Background(), []string{"-duration", "1s"})
	if err == nil || !strings.Contains(err.Error(), "-target is required") {
		t.Fatalf("runClient without -target: err = %v", err)
	}
}

func TestRunClientHelpIsFlagErrHelp(t *testing.T) {
	t.Parallel()
	err := runClient(context.Background(), []string{"-h"})
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("-h: err = %v, want flag.ErrHelp so main exits 0", err)
	}
}

func TestRunClientMissingEventsFileFails(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "no-events.jsonl")
	err := runClient(context.Background(), []string{"-target", "http://127.0.0.1:1", "-events", missing})
	if err == nil || !strings.Contains(err.Error(), "load events") {
		t.Fatalf("missing events file: err = %v", err)
	}
}

func TestRunServeRejectsUnknownFlag(t *testing.T) {
	t.Parallel()
	if err := runServe(context.Background(), []string{"-no-such-flag"}); err == nil {
		t.Fatal("unknown serve flag accepted")
	}
}

// TestLoopbackServeAndRunWritesReport starts the meter server and client on
// loopback only and checks that a JSON report carrying the label is written.
func TestLoopbackServeAndRunWritesReport(t *testing.T) {
	t.Parallel()
	httpAddr := freeTCPAddr(t)
	udpAddr := freeUDPAddr(t)

	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- runServe(ctx, []string{"-listen", httpAddr, "-udp", udpAddr})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-served:
			t.Logf("serve stopped: %v", err)
		case <-time.After(10 * time.Second):
			t.Error("serve did not stop after context cancel")
		}
	})

	// Wait until the HTTP side answers before starting the client.
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := http.Get("http://" + httpAddr + "/generate_204") //nolint:noctx // loopback readiness probe
		if err == nil {
			_ = resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("serve never became ready: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	out := filepath.Join(t.TempDir(), "report.json")
	err := runClient(context.Background(), []string{
		"-target", "http://" + httpAddr,
		"-udp", udpAddr,
		"-duration", "1s",
		"-interval", "100ms",
		"-timeout", "1s",
		"-hold-seconds", "1",
		"-label", "loopback-test",
		"-out", out,
	})
	if err != nil {
		t.Fatalf("runClient: %v", err)
	}

	raw, err := os.ReadFile(out) //nolint:gosec // test-created temp path
	if err != nil {
		t.Fatalf("report not written: %v", err)
	}
	var rep map[string]any
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("report is not JSON: %v\n%s", err, raw)
	}
	if rep["label"] != "loopback-test" {
		t.Fatalf("report label = %v, want loopback-test", rep["label"])
	}
}
