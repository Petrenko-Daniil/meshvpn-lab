package fieldagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// sibling returns exe with a suffix before the extension (Windows runs only
// files that end in .exe).
func sibling(exe, suffix string) string {
	ext := filepath.Ext(exe)
	if ext != ".exe" {
		ext = ""
	}
	return strings.TrimSuffix(exe, ext) + "-" + suffix + ext
}

// download stores the artifact next to the executable and verifies the signed
// size and SHA-256. Nothing else is done with a file that does not match.
func (c *client) download(ctx context.Context, a Artifact, dst string) (err error) {
	resp, err := c.do(ctx, http.MethodGet, "bin/"+a.SHA256, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("binary: status %d", resp.StatusCode)
	}
	_ = os.Remove(dst)
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700) //nolint:gosec // executable
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(dst)
		}
	}()
	h := sha256.New()
	n, cerr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, a.Size+1))
	if err := errors.Join(cerr, f.Sync(), f.Close()); err != nil {
		return err
	}
	if n != a.Size || hex.EncodeToString(h.Sum(nil)) != a.SHA256 {
		return errors.New("binary: size or SHA-256 mismatch")
	}
	return nil
}

// swap makes next the executable and keeps the previous one as "-old". A
// running executable may be renamed, but not overwritten, on Windows.
func swap(exe, next string) error {
	old := sibling(exe, "old")
	_ = os.Remove(old)
	if err := os.Rename(exe, old); err != nil {
		return err
	}
	if err := os.Rename(next, exe); err != nil {
		return errors.Join(err, os.Rename(old, exe))
	}
	return nil
}

// restore puts the previous executable back.
func restore(exe string) error {
	old, bad := sibling(exe, "old"), sibling(exe, "bad")
	if _, err := os.Stat(old); err != nil {
		return err
	}
	_ = os.Remove(bad)
	if err := os.Rename(exe, bad); err != nil {
		return err
	}
	if err := os.Rename(old, exe); err != nil {
		return errors.Join(err, os.Rename(bad, exe))
	}
	return nil
}

// ExecSelfCheck starts the verified replacement binary with its self-check.
// This is the only program the agent starts while running.
func ExecSelfCheck(ctx context.Context, binary, manifest string) error {
	cmd := exec.CommandContext(ctx, binary, "selfcheck", "-manifest", manifest) //nolint:gosec // signed, hash-verified replacement
	hideWindow(cmd)
	return cmd.Run()
}
