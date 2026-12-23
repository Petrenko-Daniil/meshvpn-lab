package fieldagent

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"time"
)

// SelfCheck is run by a freshly downloaded binary before it replaces the old
// one: it must start, accept the very manifest that delivered it with its own
// pinned key (so that later updates still reach it), be the named build, and
// read the tester's configuration.
func SelfCheck(exe, manifest, configPath, platform string, build int, keys []ed25519.PublicKey, now time.Time) error {
	data, err := os.ReadFile(manifest) //nolint:gosec // own directory
	if err != nil {
		return err
	}
	m, _, err := Open(data, keys, now)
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
	_, err = LoadConfig(configPath)
	return err
}
