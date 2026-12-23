package fieldagent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// maxStarts is how many unfinished starts a new binary gets before the
// previous one is restored.
const maxStarts = 3

const (
	// maxDownload leaves a slow link time to fetch a new binary.
	maxDownload = 2 * MaxRunDuration
	// MaxProcessLife ends a hung run (watchdog of the command).
	MaxProcessLife = 4 * MaxRunDuration
)

// Report is what a tester's machine sends. No host name, user name or local
// address: the collector knows the tester by the token only.
type Report struct {
	V        int      `json:"v"`
	Build    int      `json:"build"`
	Platform string   `json:"platform"`
	Seq      uint64   `json:"seq"`
	Time     int64    `json:"time"`
	Events   []string `json:"events,omitempty"`
	Results  []Result `json:"results"`
}

// Agent performs one scheduled cycle. The scheduler starts a new process each
// time, so a replaced binary takes effect on the next cycle.
type Agent struct {
	Dir      string
	Exe      string // the installed executable
	Build    int
	Platform string // "os/arch"
	Keys     []ed25519.PublicKey
	Now      func() time.Time
	// SelfCheck runs the replacement binary (ExecSelfCheck).
	SelfCheck    func(ctx context.Context, binary, manifest string) error
	AllowPrivate bool // tests only

	client *client
}

func (a *Agent) log(format string, args ...any) { logf(a.Dir, a.Now(), format, args...) }

// Run performs the cycle: crash guard, manifest, update or checks, upload.
func (a *Agent) Run(ctx context.Context) error {
	unlock, err := lock(a.Dir, a.Now())
	if err != nil {
		return fmt.Errorf("another run is active: %w", err)
	}
	defer unlock()
	cfg, err := LoadConfig(filepath.Join(a.Dir, configFile))
	if err != nil {
		return err
	}
	a.client = newClient(cfg)
	s, err := loadState(a.Dir)
	if err != nil {
		a.log("%v", err)
		return err
	}
	if rolledBack, err := a.guard(&s); err != nil || rolledBack {
		return err
	}
	err = a.cycle(ctx, &s)
	// Reached only if nothing panicked: the start counts as finished.
	if s.Pending != nil {
		s.Pending.Starts = 0
	}
	if err != nil {
		a.log("run failed: %v", err)
	}
	return errors.Join(err, saveState(a.Dir, s))
}

// guard counts starts of a not yet confirmed binary and restores the previous
// one when the new one keeps dying.
func (a *Agent) guard(s *state) (bool, error) {
	p := s.Pending
	if p == nil {
		return false, nil
	}
	if p.Build != a.Build {
		s.Pending = nil
		return false, nil
	}
	p.Starts++
	if p.Starts <= maxStarts {
		return false, saveState(a.Dir, *s)
	}
	if err := restore(a.Exe); err != nil {
		a.log("rollback from build %d failed: %v", a.Build, err)
		return false, nil
	}
	a.log("build %d did not run properly, restored the previous one", a.Build)
	s.Pending = nil
	s.BadSHA = append(s.BadSHA, p.SHA256)
	s.event(fmt.Sprintf("rolled_back:%d", a.Build))
	return true, saveState(a.Dir, *s)
}

// manifest returns the newest acceptable manifest: from the collector, or the
// cached one when the collector cannot be reached (which may itself be the
// thing being measured). fresh reports the former.
func (a *Agent) manifest(ctx context.Context, s *state) (m Manifest, fresh bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cache := filepath.Join(a.Dir, manifestFile)
	data, err := a.client.manifest(ctx)
	if err == nil {
		var hash string
		m, hash, err = Open(data, a.Keys, a.Now())
		switch {
		case err != nil:
		case m.Seq < s.LastSeq || (m.Seq == s.LastSeq && hash != s.LastHash):
			err = fmt.Errorf("manifest: sequence %d is not newer than %d (rollback refused)", m.Seq, s.LastSeq)
		default:
			s.LastSeq, s.LastHash = m.Seq, hash
			if err := writeAtomic(cache, data); err != nil {
				return m, false, err
			}
			return m, true, saveState(a.Dir, *s)
		}
	}
	a.log("no new manifest: %v", err)
	data, rerr := os.ReadFile(cache) //nolint:gosec // own directory
	if rerr != nil {
		return m, false, err
	}
	m, hash, rerr := Open(data, a.Keys, a.Now())
	if rerr != nil || hash != s.LastHash {
		return m, false, errors.Join(err, rerr)
	}
	return m, false, nil
}

func (a *Agent) cycle(ctx context.Context, s *state) error {
	m, fresh, err := a.manifest(ctx, s)
	if err != nil {
		a.flush(ctx)
		return err
	}
	if fresh {
		if s.Pending != nil {
			a.log("build %d confirmed", a.Build)
			s.Pending = nil
		}
		_ = os.Remove(sibling(a.Exe, "old"))
		_ = os.Remove(sibling(a.Exe, "bad"))
		updated, err := a.update(ctx, m, s)
		if err != nil {
			a.log("update failed: %v", err) // checks still run
		}
		if updated {
			return nil // the new binary takes over on the next cycle
		}
	}
	a.check(ctx, m, s)
	a.flush(ctx)
	return nil
}

func (a *Agent) update(ctx context.Context, m Manifest, s *state) (bool, error) {
	u := m.Update
	if u == nil || u.Build <= a.Build {
		return false, nil // never downgrade
	}
	art, ok := u.Artifacts[a.Platform]
	if !ok || slices.Contains(s.BadSHA, art.SHA256) {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, maxDownload)
	defer cancel()
	next := sibling(a.Exe, "new")
	a.log("downloading build %d (%d bytes)", u.Build, art.Size)
	if err := a.client.download(ctx, art, next); err != nil {
		return false, err
	}
	sctx, scancel := context.WithTimeout(ctx, time.Minute)
	defer scancel()
	if err := a.SelfCheck(sctx, next, filepath.Join(a.Dir, manifestFile)); err != nil {
		_ = os.Remove(next)
		s.BadSHA = append(s.BadSHA, art.SHA256)
		s.event(fmt.Sprintf("selfcheck_failed:%d", u.Build))
		return false, fmt.Errorf("build %d did not pass its self-check, kept build %d: %w", u.Build, a.Build, err)
	}
	prev := s.Pending
	s.Pending = &pending{Build: u.Build, SHA256: art.SHA256}
	if err := saveState(a.Dir, *s); err != nil {
		return false, err
	}
	if err := swap(a.Exe, next); err != nil {
		s.Pending = prev
		return false, err
	}
	a.log("updated from build %d to build %d", a.Build, u.Build)
	s.event(fmt.Sprintf("updated:%d", u.Build))
	return true, nil
}

func (a *Agent) check(ctx context.Context, m Manifest, s *state) {
	now := a.Now()
	// One minute of slack: the scheduler's period is not exact.
	since := now.Sub(time.Unix(s.LastRun, 0))
	if m.Seq == s.RunSeq && since >= 0 && since < time.Duration(m.IntervalSec)*time.Second-time.Minute {
		return
	}
	if day := now.UTC().Format(time.DateOnly); day != s.Day {
		s.Day, s.DayBytes = day, 0
	}
	// Record the attempt and charge the whole budget before running, so that
	// a killed run cannot be repeated without limit.
	budget := max(min(int64(MaxRunBytes), MaxDayBytes-s.DayBytes), 0)
	before := s.DayBytes
	s.LastRun, s.RunSeq, s.DayBytes = now.Unix(), m.Seq, before+budget
	if err := saveState(a.Dir, *s); err != nil {
		a.log("%v", err)
		return
	}
	a.log("running %d checks of manifest %d", len(m.Checks), m.Seq)
	res, used := (&Prober{AllowPrivate: a.AllowPrivate}).Run(ctx, m.Checks, budget)
	s.DayBytes = before + used
	for i, r := range res {
		c := m.Checks[i]
		target := c.Addr
		if c.URL != "" {
			target = c.URL
		}
		if c.Node != nil {
			target = fmt.Sprintf("%s via %s %s:%d", c.URL, c.Node.Protocol, c.Node.Server, c.Node.Port)
		}
		a.log("check %s %s %s sni=%q ok=%d/%d ms=%d bytes=%d %s", r.ID, r.Type, target, c.SNI, r.Successes, r.Attempts, r.MS, r.Bytes, r.detail)
	}
	body, err := json.Marshal(Report{
		V: 1, Build: a.Build, Platform: a.Platform, Seq: m.Seq, Time: now.Unix(), Events: s.Events, Results: res,
	})
	if err == nil {
		err = spool(a.Dir, now, body)
	}
	if err != nil {
		a.log("cannot store the report: %v", err)
		return
	}
	s.Events = nil
}

// flush uploads spooled reports, oldest first, until the collector fails.
func (a *Agent) flush(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	for _, path := range spooled(a.Dir) {
		body, err := os.ReadFile(path) //nolint:gosec // own directory
		if err != nil {
			continue
		}
		status, err := a.client.report(ctx, body)
		// 400 and 413 will never succeed: drop instead of blocking the queue.
		if err != nil || (status != 200 && status != 400 && status != 413) {
			a.log("report not sent, kept for later: status %d %v", status, err)
			return
		}
		_ = os.Remove(path)
		a.log("report sent (status %d)", status)
	}
}
