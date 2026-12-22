package e2e_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDistSHA256SUMSVerify(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}

	rootDir, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	distScript := filepath.Join(rootDir, "tools", "dist.py")
	if _, err := os.Stat(distScript); err != nil {
		t.Fatalf("missing tools/dist.py: %v", err)
	}

	// Ensure `make dist` delegates to tools/dist.py.
	makefileRaw, err := os.ReadFile(filepath.Join(rootDir, "Makefile")) //nolint:gosec // workspace Makefile
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	if !strings.Contains(string(makefileRaw), "tools/dist.py") {
		t.Fatal("Makefile dist target does not reference tools/dist.py")
	}

	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	linuxBin := filepath.Join(binDir, "linux-amd64")
	winBin := filepath.Join(binDir, "windows-amd64")
	if err := os.MkdirAll(linuxBin, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(winBin, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"meshctl", "meshd", "meshvpn"} {
		if err := os.WriteFile(filepath.Join(linuxBin, name), []byte("#!/bin/sh\necho "+name+"\n"), 0o755); err != nil { //nolint:gosec // stub executable
			t.Fatal(err)
		}
	}
	for _, name := range []string{"meshctl.exe", "meshvpn.exe"} {
		if err := os.WriteFile(filepath.Join(winBin, name), []byte("stub-"+name+"\n"), 0o755); err != nil { //nolint:gosec // stub executable
			t.Fatal(err)
		}
	}

	const version = "v0.0.0-test"
	dist1 := filepath.Join(tmp, "dist1")
	dist2 := filepath.Join(tmp, "dist2")
	runDistScript(t, py, distScript, version, binDir, dist1)
	runDistScript(t, py, distScript, version, binDir, dist2)

	sumsPath := filepath.Join(dist1, "SHA256SUMS")
	sums1, err := os.ReadFile(sumsPath) //nolint:gosec // temp dir output
	if err != nil {
		t.Fatalf("read SHA256SUMS: %v", err)
	}
	sums2, err := os.ReadFile(filepath.Join(dist2, "SHA256SUMS")) //nolint:gosec // temp dir output
	if err != nil {
		t.Fatalf("read second SHA256SUMS: %v", err)
	}
	if !bytes.Equal(sums1, sums2) {
		t.Fatalf("non-reproducible SHA256SUMS:\nfirst:\n%s\nsecond:\n%s", sums1, sums2)
	}

	linuxArchiveName := "meshvpn-" + version + "-linux-amd64.tar.gz"
	winArchiveName := "meshvpn-" + version + "-windows-amd64.zip"
	entries := parseSHA256SUMS(t, string(sums1))
	if len(entries) != 2 {
		t.Fatalf("SHA256SUMS entry count = %d, want 2:\n%s", len(entries), sums1)
	}
	for _, name := range []string{linuxArchiveName, winArchiveName} {
		want, ok := entries[name]
		if !ok {
			t.Fatalf("SHA256SUMS missing %s:\n%s", name, sums1)
		}
		got := fileSHA256Hex(t, filepath.Join(dist1, name))
		if got != want {
			t.Fatalf("checksum mismatch for %s: got %s, want %s", name, got, want)
		}
	}

	// Verify with `sha256sum -c SHA256SUMS` as documented in PILOT.md.
	if shaBin, err := exec.LookPath("sha256sum"); err == nil {
		cmd := exec.Command(shaBin, "-c", "SHA256SUMS") //nolint:gosec // checks temp dist output
		cmd.Dir = dist1
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sha256sum -c SHA256SUMS failed: %v\n%s", err, out)
		}
	}

	// Verify Linux archive contents and executable modes.
	prefix := "meshvpn-" + version + "-linux-amd64/"
	tarEntries := readTarGzModes(t, filepath.Join(dist1, linuxArchiveName))
	for _, execFile := range []string{"meshctl", "meshd", "meshvpn", "install.sh", "uninstall.sh"} {
		mode, ok := tarEntries[prefix+execFile]
		if !ok {
			t.Fatalf("linux archive missing %s%s", prefix, execFile)
		}
		if mode&0o111 != 0o111 {
			t.Fatalf("linux archive entry %s%s mode = %04o, want executable", prefix, execFile, mode)
		}
	}
	if mode, ok := tarEntries[prefix+"meshvpn.service"]; !ok {
		t.Fatalf("linux archive missing %smeshvpn.service", prefix)
	} else if mode&0o111 != 0 {
		t.Fatalf("linux archive entry %smeshvpn.service mode = %04o, want non-executable", prefix, mode)
	}

	// Verify Windows archive contents.
	winPrefix := "meshvpn-" + version + "-windows-amd64/"
	zipEntries := readZipNames(t, filepath.Join(dist1, winArchiveName))
	for _, f := range []string{"meshctl.exe", "meshvpn.exe", "install.ps1", "uninstall.ps1"} {
		if !zipEntries[winPrefix+f] {
			t.Fatalf("windows archive missing %s%s", winPrefix, f)
		}
	}

	// Tampering with an archive must fail checksum verification.
	tamperDir := filepath.Join(tmp, "tamper")
	if err := os.MkdirAll(tamperDir, 0o750); err != nil {
		t.Fatal(err)
	}
	origTar, err := os.ReadFile(filepath.Join(dist1, linuxArchiveName)) //nolint:gosec // temp dir archive
	if err != nil {
		t.Fatal(err)
	}
	origTar[len(origTar)-1] ^= 0xff
	tamperedTar := filepath.Join(tamperDir, linuxArchiveName)
	if err := os.WriteFile(tamperedTar, origTar, 0o600); err != nil { //nolint:gosec // G703: temp dir archive
		t.Fatal(err)
	}
	if fileSHA256Hex(t, tamperedTar) == entries[linuxArchiveName] {
		t.Fatal("tampered archive unexpectedly matched original SHA-256")
	}
	if err := os.WriteFile(filepath.Join(tamperDir, "SHA256SUMS"), []byte(entries[linuxArchiveName]+"  "+linuxArchiveName+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if shaBin, err := exec.LookPath("sha256sum"); err == nil {
		cmd := exec.Command(shaBin, "-c", "SHA256SUMS") //nolint:gosec // negative verification test
		cmd.Dir = tamperDir
		if out, err := cmd.CombinedOutput(); err == nil {
			t.Fatalf("sha256sum -c unexpectedly passed on tampered archive:\n%s", out)
		}
	}
}

func runDistScript(t *testing.T, py, script, version, binDir, distDir string) {
	t.Helper()
	cmd := exec.Command(py, script, "--version", version, "--bin-dir", binDir, "--dist-dir", distDir) //nolint:gosec // runs workspace tools/dist.py
	cmd.Env = append(os.Environ(), "SOURCE_DATE_EPOCH=1700000000")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("dist.py failed: %v\n%s", err, out)
	}
}

func parseSHA256SUMS(t *testing.T, content string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 {
			t.Fatalf("malformed SHA256SUMS line: %q", line)
		}
		sum, name := parts[0], parts[1]
		if len(sum) != sha256.Size*2 {
			t.Fatalf("invalid SHA-256 length in line %q", line)
		}
		if _, err := hex.DecodeString(sum); err != nil {
			t.Fatalf("invalid SHA-256 hex in line %q: %v", line, err)
		}
		out[name] = sum
	}
	return out
}

func fileSHA256Hex(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // temp dir path
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func readTarGzModes(t *testing.T, path string) map[string]int64 {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // temp dir archive
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip open %s: %v", path, err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	modes := make(map[string]int64)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("tar read %s: %v", path, err)
		}
		modes[hdr.Name] = hdr.Mode & 0o777
	}
	return modes
}

func readZipNames(t *testing.T, path string) map[string]bool {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatalf("zip open %s: %v", path, err)
	}
	defer func() { _ = zr.Close() }()
	names := make(map[string]bool, len(zr.File))
	for _, f := range zr.File {
		names[f.Name] = true
	}
	return names
}
