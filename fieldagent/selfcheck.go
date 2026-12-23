package fieldagent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// SelfCheck is run by a freshly downloaded binary before it replaces the old
// one. It must start, accept the very manifest that delivered it with its own
// pinned key, be the named build, read the tester's configuration and state,
// be able to lock, and fetch a manifest from the collector with its own code.
// A binary that cannot do the last could never be replaced again.
func SelfCheck(ctx context.Context, exe, manifest, platform string, build int, keys []ed25519.PublicKey, now time.Time) error {
	data, err := os.ReadFile(manifest) //nolint:gosec // own directory
	if err != nil {
		return err
	}
	// No clock check: the running agent already accepted it.
	m, _, err := verify(data, keys)
	if err != nil {
		return err
	}
	f, err := os.Open(exe) //nolint:gosec // itself
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if m.Update == nil || m.Update.Build != build || m.Update.Artifacts[platform].SHA256 != hex.EncodeToString(h.Sum(nil)) {
		return errors.New("selfcheck: binary does not match the manifest update")
	}
	dir := filepath.Dir(manifest)
	unlock, err := lock(filepath.Join(dir, "selfcheck.lock"))
	if err != nil {
		return fmt.Errorf("selfcheck: lock: %w", err)
	}
	unlock()
	return NetCheck(ctx, dir, keys, now)
}

// NetCheck fetches and verifies the collector's manifest with the
// configuration and state of the agent directory. It changes nothing.
func NetCheck(ctx context.Context, dir string, keys []ed25519.PublicKey, now time.Time) error {
	cfg, err := LoadConfig(filepath.Join(dir, configFile))
	if err != nil {
		return err
	}
	s, err := loadState(dir)
	if err != nil && !errors.Is(err, errDamagedState) {
		return err
	}
	return newClient(cfg, s.Collectors).manifest(ctx, func(data []byte, serverTime time.Time) error {
		if !serverTime.IsZero() {
			now = serverTime
		}
		m, _, err := Open(data, keys, now)
		if err != nil {
			return err
		}
		if m.Seq < s.LastSeq {
			return errors.New("netcheck: manifest is older than the last one")
		}
		return nil
	})
}
