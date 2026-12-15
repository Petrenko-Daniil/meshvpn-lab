// Command meter runs the MeshVpn interruption meter server ("serve") or probe
// client ("run") to measure connectivity gaps during path switching.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"meshvpn.local/lab/meter"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(ctx, os.Args[2:])
	case "run":
		err = runClient(ctx, os.Args[2:])
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "meter: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, "Usage:\n")
	fmt.Fprintf(os.Stderr, "  meter serve -listen :18080 -udp :18081\n")
	fmt.Fprintf(os.Stderr, "  meter run -target http://HOST:18080 [-udp HOST:18081] [-proxy socks5://127.0.0.1:1080] -duration 120s -interval 200ms -out report.json [-label scenario]\n")
}

func runServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listenAddr := fs.String("listen", ":18080", "HTTP listen address")
	udpAddr := fs.String("udp", ":18081", "UDP echo listen address (empty to disable)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	return meter.Serve(ctx, meter.ServeConfig{
		HTTPAddr: *listenAddr,
		UDPAddr:  *udpAddr,
		Logger:   logger,
	})
}

func runClient(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	target := fs.String("target", "", "Target HTTP base URL (required, e.g. http://HOST:18080)")
	udpTarget := fs.String("udp", "", "Target UDP echo host:port")
	proxy := fs.String("proxy", "", "Proxy URL (socks5://... or http://...)")
	udpDirect := fs.Bool("udp-direct", false, "Run UDP echo directly even when -proxy is set")
	duration := fs.Duration("duration", 120*time.Second, "Measurement duration")
	interval := fs.Duration("interval", 200*time.Millisecond, "Probe interval for short and UDP streams")
	timeout := fs.Duration("timeout", 2*time.Second, "Per-request / dial / echo timeout")
	stall := fs.Duration("stall", 500*time.Millisecond, "Stall threshold for long stream")
	holdSeconds := fs.Int("hold-seconds", 30, "Duration parameter S for GET /hold")
	holdRate := fs.Int("hold-rate", 1024, "Byte rate B (bytes/s) for GET /hold")
	outPath := fs.String("out", "", "Write JSON report to file (or - for stdout)")
	shortPath := fs.String("short-path", "/generate_204", "Path probed by the short stream")
	shortStatus := fs.Int("short-status", http.StatusNoContent, "HTTP status that counts as short-probe success")
	label := fs.String("label", "", "Scenario label to include in report")
	eventsPath := fs.String("events", "", "Optional JSON lines file of external events to attach")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *target == "" {
		return errors.New("-target is required")
	}

	var events []json.RawMessage
	if *eventsPath != "" {
		var err error
		events, err = meter.LoadEvents(*eventsPath)
		if err != nil {
			return fmt.Errorf("load events: %w", err)
		}
	}

	rep, err := meter.Run(ctx, meter.RunConfig{
		Target:         *target,
		UDPTarget:      *udpTarget,
		Proxy:          *proxy,
		UDPDirect:      *udpDirect,
		Duration:       *duration,
		Interval:       *interval,
		Timeout:        *timeout,
		StallThreshold: *stall,
		HoldSeconds:    *holdSeconds,
		HoldRate:       *holdRate,
		ShortPath:      *shortPath,
		ShortStatus:    *shortStatus,
		Label:          *label,
		Events:         events,
		Clock:          meter.RealClock{},
	})
	if err != nil {
		return err
	}

	if *outPath != "" {
		if err := meter.WriteReportJSON(*outPath, rep); err != nil {
			return err
		}
	}

	summaryOut := os.Stdout
	if *outPath == "-" {
		summaryOut = os.Stderr
	}
	_, _ = fmt.Fprint(summaryOut, meter.FormatSummary(rep))
	return nil
}
