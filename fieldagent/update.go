package fieldagent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// stallTimeout ends a transfer that stopped delivering bytes (a connection
// frozen by a filter); the download then resumes on a new connection.
const stallTimeout = 30 * time.Second

// sibling returns exe with a suffix before the extension (Windows runs only
// files that end in .exe).
func sibling(exe, suffix string) string {
	ext := filepath.Ext(exe)
	if ext != ".exe" {
		ext = ""
	}
	return strings.TrimSuffix(exe, ext) + "-" + suffix + ext
}

// download stores the artifact at dst and verifies the signed size and
// SHA-256. What already arrived is kept for the next attempt.
func (c *client) download(ctx context.Context, a Artifact, dst string) error {
	dir := filepath.Dir(dst)
	part := filepath.Join(dir, "download-"+a.SHA256[:16]+".part")
	others, _ := filepath.Glob(filepath.Join(dir, "download-*.part"))
	for _, o := range others {
		if o != part {
			_ = os.Remove(o)
		}
	}
	size := func() int64 {
		st, err := os.Stat(part)
		if err != nil {
			return 0
		}
		return st.Size()
	}
	for {
		before := size()
		if before >= a.Size {
			break
		}
		err := c.fetch(ctx, a, part, before)
		if size() >= a.Size {
			break
		}
		if ctx.Err() != nil || size() <= before {
			return errors.Join(errors.New("binary: incomplete"), err, ctx.Err())
		}
	}
	if err := checkFile(part, a); err != nil {
		_ = os.Remove(part)
		return err
	}
	_ = os.Remove(dst)
	return os.Rename(part, dst)
}

// fetch appends to part what one connection delivers from offset on.
func (c *client) fetch(ctx context.Context, a Artifact, part string, offset int64) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stall := time.AfterFunc(stallTimeout, cancel)
	defer stall.Stop()
	resp, err := c.do(ctx, http.MethodGet, c.base, "bin/"+a.SHA256, nil, offset)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	mode := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	switch resp.StatusCode {
	case http.StatusPartialContent:
	case http.StatusOK:
		mode, offset = os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0
	default:
		return fmt.Errorf("binary: status %d", resp.StatusCode)
	}
	f, err := os.OpenFile(part, mode, 0o700) //nolint:gosec // executable
	if err != nil {
		return err
	}
	body := io.LimitReader(resp.Body, a.Size-offset+1)
	_, cerr := io.Copy(f, readerFunc(func(b []byte) (int, error) {
		n, err := body.Read(b)
		if n > 0 {
			stall.Reset(stallTimeout)
		}
		return n, err
	}))
	return errors.Join(cerr, f.Sync(), f.Close())
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(b []byte) (int, error) { return f(b) }

func checkFile(path string, a Artifact) error {
	f, err := os.Open(path) //nolint:gosec // own directory
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	if n != a.Size || hex.EncodeToString(h.Sum(nil)) != a.SHA256 {
		return errors.New("binary: size or SHA-256 mismatch")
	}
	return nil
}

// free removes path. A file that cannot be removed (on Windows: the image of a
// running process, which may still be renamed) is moved out of the way.
func free(exe, path string) error {
	err := os.Remove(path)
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	return os.Rename(path, sibling(exe, "stale-"+hex.EncodeToString(b[:])))
}

// cleanup removes what updates and rollbacks leave behind.
func cleanup(exe string) {
	for _, p := range []string{sibling(exe, "old"), sibling(exe, "bad"), sibling(exe, "new")} {
		_ = os.Remove(p)
	}
	stale, _ := filepath.Glob(sibling(exe, "stale-*"))
	for _, p := range stale {
		_ = os.Remove(p)
	}
}

// swap makes next the executable and keeps the previous one as "-old". A
// running executable may be renamed, but not overwritten, on Windows.
func swap(exe, next string) error {
	old := sibling(exe, "old")
	if err := free(exe, old); err != nil {
		return err
	}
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
	if err := free(exe, bad); err != nil {
		return err
	}
	if err := os.Rename(exe, bad); err != nil {
		return err
	}
	if err := os.Rename(old, exe); err != nil {
		return errors.Join(err, os.Rename(bad, exe))
	}
	return nil
}

// ExecSelfCheck starts the verified replacement binary with its self-check.
// Together with ExecNetCheck it is the only program the agent starts.
func ExecSelfCheck(ctx context.Context, binary, manifest string) error {
	cmd := exec.CommandContext(ctx, binary, "selfcheck", "-manifest", manifest) //nolint:gosec // signed, hash-verified replacement
	hideWindow(cmd)
	return cmd.Run()
}

// ExecNetCheck asks the previous binary whether it can fetch a manifest.
func ExecNetCheck(ctx context.Context, binary string) error {
	cmd := exec.CommandContext(ctx, binary, "netcheck") //nolint:gosec // the previous own binary
	hideWindow(cmd)
	return cmd.Run()
}
