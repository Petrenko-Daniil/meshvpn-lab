package fieldagent

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"
)

// Files inside the agent directory.
const (
	configFile   = "config.json"
	stateFile    = "state.json"
	manifestFile = "manifest.json"
	logFile      = "agent.log"
	lockFile     = "run.lock"
	spoolDir     = "spool"

	maxLogBytes   = 1 << 20
	maxSpoolFiles = 200
)

type pending struct {
	Build  int    `json:"build"`
	SHA256 string `json:"sha256"`
	Starts int    `json:"starts"` // starts that have not finished
}

type state struct {
	LastSeq  uint64   `json:"last_seq"`
	LastHash string   `json:"last_hash"`
	RunSeq   uint64   `json:"run_seq"`
	LastRun  int64    `json:"last_run"`
	Day      string   `json:"day"`
	DayBytes int64    `json:"day_bytes"`
	Pending  *pending `json:"pending,omitempty"`
	BadSHA   []string `json:"bad_sha,omitempty"`
	Events   []string `json:"events,omitempty"` // for the next report
}

func (s *state) event(e string) {
	s.Events = append(s.Events, e)
	if len(s.Events) > 20 {
		s.Events = s.Events[len(s.Events)-20:]
	}
}

func loadState(dir string) (state, error) {
	var s state
	b, err := os.ReadFile(filepath.Join(dir, stateFile)) //nolint:gosec // own directory or operator path
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	// A damaged state must not silently reset rollback protection.
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("state file is damaged (reinstall to reset): %w", err)
	}
	return s, nil
}

func saveState(dir string, s state) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, stateFile), b)
}

func writeAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) //nolint:gosec // own directory or operator path
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	if err := errors.Join(werr, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// logf appends one line to the local log, keeping one rotated file.
func logf(dir string, now time.Time, format string, args ...any) {
	path := filepath.Join(dir, logFile)
	if st, err := os.Stat(path); err == nil && st.Size() > maxLogBytes {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // own directory or operator path
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	_, _ = fmt.Fprintf(f, "%s %s\n", now.Format(time.RFC3339), strconv.QuoteToGraphic(fmt.Sprintf(format, args...)))
}

// lock prevents overlapping runs. A lock older than twice the longest run is
// left over from a killed process.
func lock(dir string, now time.Time) (func(), error) {
	path := filepath.Join(dir, lockFile)
	if st, err := os.Stat(path); err == nil && now.Sub(st.ModTime()) > MaxProcessLife+MaxRunDuration {
		_ = os.Remove(path)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // own directory or operator path
	if err != nil {
		return nil, err
	}
	_ = f.Close()
	return func() { _ = os.Remove(path) }, nil
}

func spool(dir string, now time.Time, report []byte) error {
	d := filepath.Join(dir, spoolDir)
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	var suffix [4]byte
	_, _ = rand.Read(suffix[:])
	name := fmt.Sprintf("%020d-%s.json", now.Unix(), hex.EncodeToString(suffix[:]))
	if err := writeAtomic(filepath.Join(d, name), report); err != nil {
		return err
	}
	files := spooled(dir)
	for len(files) > maxSpoolFiles {
		_ = os.Remove(files[0])
		files = files[1:]
	}
	return nil
}

// spooled lists pending reports, oldest first.
func spooled(dir string) []string {
	m, _ := filepath.Glob(filepath.Join(dir, spoolDir, "*.json"))
	slices.Sort(m)
	return m
}
