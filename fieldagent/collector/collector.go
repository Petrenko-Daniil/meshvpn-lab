// Package collector is the small server of the field test: it serves the
// signed manifest and binaries and stores reports. It holds no signing key, so
// taking it over does not let anyone run anything on testers' machines.
package collector

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"meshvpn.local/lab/fieldagent"
)

// Limits.
const (
	MaxReportBytes = 256 << 10
	maxTesterFiles = 5000
	maxTesterBytes = 50 << 20
)

var (
	nameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
	shaRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidName reports whether s can name a tester (it becomes a directory).
func ValidName(s string) bool { return nameRe.MatchString(s) }

// TokenHash is how a token is stored in the testers file.
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Server handles the three requests of the agent.
type Server struct {
	// Secret is the secret first path segment.
	Secret string
	// TestersFile has lines "name sha256(token)"; read on every request so
	// that testers can be added and removed without a restart.
	TestersFile string
	DataDir     string // manifest.json and bin/<sha256>, made by fieldsign
	ReportDir   string
}

func (s *Server) tester(r *http.Request) string {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return ""
	}
	want := []byte(TokenHash(token))
	b, err := os.ReadFile(s.TestersFile)
	if err != nil {
		log.Printf("testers file: %v", err)
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && ValidName(f[0]) && subtle.ConstantTimeCompare([]byte(f[1]), want) == 1 {
			return f[0]
		}
	}
	return ""
}

// ServeHTTP implements http.Handler. Everything unauthorized is a plain 404.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	secret, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if len(s.Secret) == 0 || subtle.ConstantTimeCompare([]byte(secret), []byte(s.Secret)) != 1 {
		http.NotFound(w, r)
		return
	}
	name := s.tester(r)
	if name == "" {
		http.NotFound(w, r)
		return
	}
	switch {
	case r.Method == http.MethodGet && rest == "manifest":
		s.serveFile(w, r, filepath.Join(s.DataDir, "manifest.json"))
	case r.Method == http.MethodGet && strings.HasPrefix(rest, "bin/") && shaRe.MatchString(rest[4:]):
		s.serveFile(w, r, filepath.Join(s.DataDir, "bin", rest[4:]))
	case r.Method == http.MethodPost && rest == "report":
		status := s.store(name, http.MaxBytesReader(w, r.Body, MaxReportBytes))
		w.WriteHeader(status)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) serveFile(w http.ResponseWriter, r *http.Request, path string) {
	f, err := os.Open(path) //nolint:gosec // fixed directory, hex name
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = f.Close() }()
	w.Header().Set("Content-Type", "application/octet-stream")
	// Range requests let an agent resume a download that was cut off.
	http.ServeContent(w, r, "", time.Time{}, f)
}

func (s *Server) store(name string, body io.Reader) int {
	b, err := io.ReadAll(body)
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return http.StatusRequestEntityTooLarge
		}
		return http.StatusInternalServerError
	}
	// Re-encode: only the known fields are kept.
	var rep fieldagent.Report
	if err := json.Unmarshal(b, &rep); err != nil || rep.V != 1 {
		return http.StatusBadRequest
	}
	b, err = json.Marshal(rep)
	if err != nil {
		return http.StatusBadRequest
	}
	dir := filepath.Join(s.ReportDir, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Printf("report: %v", err)
		return http.StatusInternalServerError
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return http.StatusInternalServerError
	}
	var size int64
	for _, e := range entries {
		if i, err := e.Info(); err == nil {
			size += i.Size()
		}
	}
	if len(entries) >= maxTesterFiles || size+int64(len(b)) > maxTesterBytes {
		return http.StatusInsufficientStorage
	}
	// The name is the content hash, so a repeated upload is stored once.
	path := filepath.Join(dir, fmt.Sprintf("%d-%s.json", rep.Time, TokenHash(string(b))[:16]))
	if err := os.WriteFile(path, b, 0o600); err != nil {
		log.Printf("report: %v", err)
		return http.StatusInternalServerError
	}
	return http.StatusOK
}

// HTTPServer wraps s with timeouts and header limits.
func HTTPServer(s *Server) *http.Server {
	return &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      10 * time.Minute, // a slow binary download
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    8 << 10,
		// TLS errors from scanners would log their addresses.
		ErrorLog: log.New(io.Discard, "", 0),
	}
}

// EchoUDP answers UDP probes until pc is closed. It replies only to datagrams
// of the probe's exact shape with the same bytes, so it cannot amplify.
func EchoUDP(pc net.PacketConn) error {
	buf := make([]byte, 64)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil || n != 32 || string(buf[:len(fieldagent.UDPMagic)]) != fieldagent.UDPMagic {
			continue
		}
		_, _ = pc.WriteTo(buf[:n], addr)
	}
}
