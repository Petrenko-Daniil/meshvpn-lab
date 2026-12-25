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

const (
	// maxStarts is how many unfinished starts a new binary gets before the
	// previous one is restored.
	maxStarts = 3
	// maxMisses is how many runs a new binary may finish without fetching a
	// manifest before the previous one is asked whether it can.
	maxMisses = 8
	// maxFails is how many self-checks a binary may fail (an antivirus may
	// hold a new file, the network may drop) before it is not tried again.
	maxFails = 5
)

const (
	// maxDownload leaves a slow link time to fetch a new binary.
	maxDownload = 2 * MaxRunDuration
	// MaxProcessLife ends a hung run (watchdog of the command).
	MaxProcessLife = 5 * MaxRunDuration
)

// Report is what a tester's machine sends. No host name, user name or local
// address: the collector knows the tester by the token only.
type Report struct {
	V          int      `json:"v"`
	Build      int      `json:"build"`
	Platform   string   `json:"platform"`
	Seq        uint64   `json:"seq"`
	Time       int64    `json:"time"`
	Events     []string `json:"events,omitempty"`
	Elevated   bool     `json:"elevated,omitempty"`     // extended install mode
	VPN        string   `json:"vpn,omitempty"`          // tun, none, or unknown
	RoutePlan  string   `json:"route_plan,omitempty"`   // no_tun, no_physical_default, binding_ready, or query_failed
	BindResult string   `json:"bind_result,omitempty"`  // accepted, failed, or skipped
	ProbePath  string   `json:"probe_path,omitempty"`   // local, physical, or unknown
	Bypass     string   `json:"probe_bypass,omitempty"` // direct (verified physical), failed, unknown, or not-attempted
	Results    []Result `json:"results"`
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
	SelfCheck func(ctx context.Context, binary, manifest string) error
	// NetCheck runs the previous binary (ExecNetCheck).
	NetCheck func(ctx context.Context, binary string) error
	// Guard is set in extended mode, where this process is elevated: nothing
	// is executed unless only administrators can write it.
	Guard        Guard
	AllowPrivate bool // tests only

	client *client
}

func (a *Agent) log(format string, args ...any) { logf(a.Dir, a.Now(), format, args...) }

// Run performs the cycle: crash guard, manifest, update or checks, upload.
func (a *Agent) Run(ctx context.Context) error {
	if a.Guard != nil {
		// Before anything is written: a directory others can write to is not
		// even a safe place for the log.
		if err := errors.Join(a.Guard.Verify(a.Dir), a.Guard.Verify(a.Exe)); err != nil {
			return fmt.Errorf("refusing to run elevated: %w", err)
		}
	}
	unlock, err := lock(filepath.Join(a.Dir, lockName))
	if err != nil {
		return fmt.Errorf("another run is active: %w", err)
	}
	defer unlock()
	cfg, err := LoadConfig(filepath.Join(a.Dir, configFile))
	if err != nil {
		a.log("%v", err)
		return err
	}
	s, err := loadState(a.Dir)
	if errors.Is(err, errDamagedState) {
		// Refusing would end updates for good. The replay protection of the
		// sequence number restarts, as on a new installation.
		a.log("%v: starting over", err)
		_ = os.Rename(filepath.Join(a.Dir, stateFile), filepath.Join(a.Dir, stateFile+".bad"))
		s.event("state_reset")
	} else if err != nil {
		a.log("%v", err)
		return err
	}
	a.client = newClient(cfg, s.Collectors)
	if rolledBack, err := a.guard(&s); err != nil || rolledBack {
		return err
	}
	fresh, err := a.cycle(ctx, &s)
	// Reached only if nothing panicked: the start counts as finished.
	if p := s.Pending; p != nil && p.Build == a.Build {
		p.Starts = 0
		a.judge(ctx, &s, fresh)
	} else if fresh && p == nil {
		cleanup(a.Exe)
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
	if !a.rollback(s, "did not run properly") {
		return false, nil
	}
	return true, saveState(a.Dir, *s)
}

// judge decides about a new binary after a finished run. It is healthy once it
// has itself fetched and verified a manifest. Without one the collector may
// simply be blocked, which must not cause a rollback: the previous binary is
// the control.
func (a *Agent) judge(ctx context.Context, s *state, fresh bool) {
	if fresh {
		a.log("build %d confirmed", a.Build)
		s.Pending = nil
		cleanup(a.Exe)
		return
	}
	s.Pending.Misses++
	if s.Pending.Misses < maxMisses {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	old := sibling(a.Exe, "old")
	if a.Guard != nil && a.Guard.Verify(old) != nil {
		return
	}
	if a.NetCheck == nil || a.NetCheck(ctx, old) != nil {
		return
	}
	// The previous binary gets through. Look once more before giving up.
	if _, fresh, _ := a.manifest(ctx, s); fresh {
		return
	}
	a.rollback(s, "cannot fetch manifests while the previous build can")
}

func (a *Agent) rollback(s *state, why string) bool {
	if err := restore(a.Exe); err != nil {
		a.log("rollback from build %d failed: %v", a.Build, err)
		return false
	}
	a.log("build %d %s, restored the previous one", a.Build, why)
	s.BadSHA = append(s.BadSHA, s.Pending.SHA256)
	s.Pending = nil
	s.event(fmt.Sprintf("rolled_back:%d", a.Build))
	return true
}

// manifest returns the newest acceptable manifest: from the collector, or the
// cached one when the collector cannot be reached (which may itself be the
// thing being measured). fresh reports the former.
func (a *Agent) manifest(ctx context.Context, s *state) (m Manifest, fresh bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cache := filepath.Join(a.Dir, manifestFile)
	var data []byte
	var hash string
	err = a.client.manifest(ctx, func(body []byte, serverTime time.Time) error {
		now := serverTime
		if now.IsZero() {
			now = a.Now()
		}
		got, h, err := Open(body, a.Keys, now)
		if err != nil {
			return err
		}
		if got.Seq < s.LastSeq || (got.Seq == s.LastSeq && h != s.LastHash) {
			return fmt.Errorf("manifest: sequence %d is not newer than %d (rollback refused)", got.Seq, s.LastSeq)
		}
		m, data, hash = got, body, h
		return nil
	})
	if err == nil {
		s.LastSeq, s.LastHash = m.Seq, hash
		if len(m.Collectors) > 0 {
			s.Collectors = m.Collectors
		}
		// A full disk must not keep an update from being tried.
		if err := writeAtomic(cache, data); err != nil {
			a.log("cannot cache the manifest: %v", err)
		}
		return m, true, saveState(a.Dir, *s)
	}
	a.log("no new manifest: %v", err)
	data, rerr := os.ReadFile(cache) //nolint:gosec // own directory
	if rerr != nil {
		return m, false, err
	}
	m, hash, rerr = Open(data, a.Keys, a.Now())
	if rerr != nil || hash != s.LastHash {
		return m, false, errors.Join(err, rerr)
	}
	return m, false, nil
}

func (a *Agent) cycle(ctx context.Context, s *state) (bool, error) {
	m, fresh, err := a.manifest(ctx, s)
	if err != nil {
		a.flush(ctx)
		return fresh, err
	}
	if fresh {
		// The update comes before the checks: a build whose checks crash can
		// still be replaced.
		updated, err := a.update(ctx, m, s)
		if err != nil {
			a.log("update failed: %v", err) // checks still run
		}
		if updated {
			return fresh, nil // the new binary takes over on the next cycle
		}
	}
	a.check(ctx, m, s, fresh)
	a.flush(ctx)
	return fresh, nil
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
	if a.Guard != nil {
		if err := errors.Join(a.Guard.Own(next), a.Guard.Verify(next)); err != nil {
			_ = os.Remove(next)
			return false, fmt.Errorf("cannot protect the new binary: %w", err)
		}
	}
	sctx, scancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer scancel()
	if err := a.SelfCheck(sctx, next, filepath.Join(a.Dir, manifestFile)); err != nil {
		_ = os.Remove(next)
		if s.FailSHA != art.SHA256 {
			s.FailSHA, s.Fails = art.SHA256, 0
			s.event(fmt.Sprintf("selfcheck_failed:%d", u.Build))
		}
		if s.Fails++; s.Fails >= maxFails {
			s.BadSHA = append(s.BadSHA, art.SHA256)
			s.event(fmt.Sprintf("update_abandoned:%d", u.Build))
		}
		return false, fmt.Errorf("build %d did not pass its self-check, kept build %d: %w", u.Build, a.Build, err)
	}
	prev := s.Pending
	s.Pending = &pending{Build: u.Build, SHA256: art.SHA256}
	if err := saveState(a.Dir, *s); err != nil {
		s.Pending = prev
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

func (a *Agent) check(ctx context.Context, m Manifest, s *state, fresh bool) {
	now := a.Now()
	// One minute of slack: the scheduler's period is not exact.
	since := now.Sub(time.Unix(s.LastRun, 0))
	// An unconfirmed build runs its checks at once, so that it is confirmed
	// only after they did not crash it; pending events are not held back.
	due := fresh && (s.Pending != nil || len(s.Events) > 0)
	if !due && m.Seq == s.RunSeq && since >= 0 && since < time.Duration(m.IntervalSec)*time.Second-time.Minute {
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
	p := &Prober{AllowPrivate: a.AllowPrivate}
	res, used := p.Run(ctx, m.Checks, budget)
	s.DayBytes = before + used
	a.log("route vpn=%s plan=%s bind=%s path=%s bypass=%s", p.VPN, p.RoutePlan, p.BindResult, p.ProbePath, p.Bypass)
	for i, r := range res {
		c := m.Checks[i]
		target := c.Addr
		if c.URL != "" {
			target = c.URL
		}
		if c.Node != nil {
			target = fmt.Sprintf("%s via %s %s:%d", c.URL, c.Node.Protocol, c.Node.Server, c.Node.Port)
		}
		a.log("check %s %s %s sni=%q ok=%d/%d ms=%d bytes=%d bind=%s path=%s %s", r.ID, r.Type, target, c.SNI, r.Successes, r.Attempts, r.MS, r.Bytes, r.BindResult, r.ProbePath, r.detail)
	}
	body, err := json.Marshal(Report{
		V: 1, Build: a.Build, Platform: a.Platform, Seq: m.Seq, Time: now.Unix(), Events: s.Events, Elevated: a.Guard != nil,
		VPN: p.VPN, RoutePlan: p.RoutePlan, BindResult: p.BindResult, ProbePath: p.ProbePath, Bypass: p.Bypass, Results: res,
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
