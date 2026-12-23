package fieldagent

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestSleepHelper(*testing.T) {
	if os.Getenv("FIELDAGENT_SLEEP") == "1" {
		time.Sleep(time.Minute)
	}
}

// Windows forbids deleting or overwriting a running image but allows renaming
// it. The updater relies on that, also when the previous "-old" still runs.
func TestSwapRunningExecutable(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile(self) //nolint:gosec // itself
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "папка с пробелом")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "fieldagent.exe")
	write := func(path string) {
		t.Helper()
		if err := os.WriteFile(path, image, 0o700); err != nil { //nolint:gosec // executable
			t.Fatal(err)
		}
	}
	start := func() {
		t.Helper()
		cmd := exec.Command(exe, "-test.run=^TestSleepHelper$") //nolint:gosec // a copy of the test
		cmd.Env = append(os.Environ(), "FIELDAGENT_SLEEP=1")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	}
	write(exe)
	// Twice: the second swap finds the first process still running from "-old".
	for i := range 2 {
		start()
		next := sibling(exe, "new")
		write(next)
		if err := swap(exe, next); err != nil {
			t.Fatalf("swap %d of a running executable: %v", i+1, err)
		}
	}
	start()
	if err := restore(exe); err != nil {
		t.Fatalf("restore over a running executable: %v", err)
	}
	if _, err := os.Stat(exe); err != nil {
		t.Fatal(err)
	}
}
