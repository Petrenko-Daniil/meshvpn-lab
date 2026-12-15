package meter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	defaultBytesCount  int64 = 64 * 1024
	defaultHoldSeconds       = 30.0
	defaultHoldRate          = 1024
	holdTickInterval         = 50 * time.Millisecond
	maxChunkSize             = 32 * 1024
)

// ServeConfig configures the meter target server.
type ServeConfig struct {
	HTTPAddr string
	UDPAddr  string
	Logger   *slog.Logger
}

// NewHandler builds the HTTP handler providing /generate_204, /bytes, and /hold.
func NewHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /generate_204", handleGenerate204)
	mux.HandleFunc("GET /bytes", handleBytes)
	mux.HandleFunc("GET /hold", handleHold)
	return mux
}

// Serve runs the HTTP and UDP echo target servers until ctx is canceled or a
// fatal listener error occurs.
func Serve(ctx context.Context, cfg ServeConfig) error {
	if cfg.HTTPAddr == "" && cfg.UDPAddr == "" {
		return errors.New("serve: at least one of HTTPAddr or UDPAddr must be set")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	var (
		httpLn net.Listener
		udpPC  net.PacketConn
		err    error
	)
	if cfg.HTTPAddr != "" {
		httpLn, err = net.Listen("tcp", cfg.HTTPAddr)
		if err != nil {
			return fmt.Errorf("serve: listen http %s: %w", cfg.HTTPAddr, err)
		}
		logger.Info("http target listening", "addr", httpLn.Addr().String())
	}
	if cfg.UDPAddr != "" {
		udpPC, err = net.ListenPacket("udp", cfg.UDPAddr)
		if err != nil {
			if httpLn != nil {
				_ = httpLn.Close()
			}
			return fmt.Errorf("serve: listen udp %s: %w", cfg.UDPAddr, err)
		}
		logger.Info("udp echo listening", "addr", udpPC.LocalAddr().String())
	}

	errCh := make(chan error, 2)
	var wg sync.WaitGroup

	var httpSrv *http.Server
	if httpLn != nil {
		httpSrv = &http.Server{
			Handler:           NewHandler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if serveErr := httpSrv.Serve(httpLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				errCh <- fmt.Errorf("serve http: %w", serveErr)
			}
		}()
	}

	if udpPC != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if serveErr := serveUDP(ctx, udpPC, logger); serveErr != nil {
				errCh <- fmt.Errorf("serve udp: %w", serveErr)
			}
		}()
	}

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errCh:
	}

	if httpSrv != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = httpSrv.Shutdown(shutCtx)
		cancel()
	}
	if udpPC != nil {
		_ = udpPC.Close()
	}
	wg.Wait()
	return runErr
}

func serveUDP(ctx context.Context, pc net.PacketConn, logger *slog.Logger) error {
	buf := make([]byte, 64*1024)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			logger.Warn("udp read error", "err", err)
			continue
		}
		if n > 0 {
			if _, werr := pc.WriteTo(buf[:n], addr); werr != nil && ctx.Err() == nil && !errors.Is(werr, net.ErrClosed) {
				logger.Warn("udp write error", "addr", addr.String(), "err", werr)
			}
		}
	}
}

func handleGenerate204(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func handleBytes(w http.ResponseWriter, r *http.Request) {
	n := defaultBytesCount
	if raw := r.URL.Query().Get("n"); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 0 {
			http.Error(w, "invalid n parameter", http.StatusBadRequest)
			return
		}
		n = parsed
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)

	rc := http.NewResponseController(w)
	_ = rc.Flush()

	chunk := bytes.Repeat([]byte("M"), min(int(n), 16*1024))
	remaining := n
	for remaining > 0 {
		select {
		case <-r.Context().Done():
			return
		default:
		}
		toWrite := int(min(remaining, int64(len(chunk))))
		if _, err := w.Write(chunk[:toWrite]); err != nil {
			return
		}
		if err := rc.Flush(); err != nil {
			return
		}
		remaining -= int64(toWrite)
	}
}

func handleHold(w http.ResponseWriter, r *http.Request) {
	seconds := defaultHoldSeconds
	if raw := r.URL.Query().Get("seconds"); raw != "" {
		parsed, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) || parsed <= 0 {
			http.Error(w, "invalid seconds parameter", http.StatusBadRequest)
			return
		}
		seconds = parsed
	}

	rate := defaultHoldRate
	if raw := r.URL.Query().Get("rate"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			http.Error(w, "invalid rate parameter", http.StatusBadRequest)
			return
		}
		rate = parsed
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)

	rc := http.NewResponseController(w)
	if err := rc.Flush(); err != nil {
		return
	}

	payload := bytes.Repeat([]byte("H"), maxChunkSize)
	writeChunk := func(size int) bool {
		for size > 0 {
			n := min(size, len(payload))
			if _, err := w.Write(payload[:n]); err != nil {
				return false
			}
			size -= n
		}
		return rc.Flush() == nil
	}

	// Send an initial chunk immediately so clients observe first bytes without waiting a tick.
	initial := max(rate/20, 1)
	if !writeChunk(initial) {
		return
	}

	dur := time.Duration(seconds * float64(time.Second))
	deadline := time.NewTimer(dur)
	defer deadline.Stop()

	ticker := time.NewTicker(holdTickInterval)
	defer ticker.Stop()

	var budget float64
	for {
		select {
		case <-r.Context().Done():
			return
		case <-deadline.C:
			return
		case <-ticker.C:
			budget += float64(rate) * holdTickInterval.Seconds()
			toWrite := int(budget)
			if toWrite <= 0 {
				continue
			}
			budget -= float64(toWrite)
			if !writeChunk(toWrite) {
				return
			}
		}
	}
}
