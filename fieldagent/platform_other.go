//go:build !windows

package fieldagent

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

func hideWindow(*exec.Cmd) {}

// OpenConsole is needed on Windows only.
func OpenConsole() {}

// lock takes an advisory lock that ends with the process.
func lock(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // own directory or operator path
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // a file descriptor
		_ = f.Close()
		return nil, fmt.Errorf("lock: %w", err)
	}
	return func() { _ = f.Close() }, nil
}

var errWindowsOnly = errors.New("the extended mode exists on Windows only")

func systemDir() string { return "" }

// ExtendedDir is where the extended mode lives.
func ExtendedDir() (string, error) { return "", errWindowsOnly }

// Elevated reports whether the process has administrator rights.
func Elevated() bool { return false }

// SplitElevation reports whether the rights were raised through UAC.
func SplitElevation() bool { return false }

// CurrentSID is the SID of the process's user.
func CurrentSID() (string, error) { return "", errWindowsOnly }

// RunElevated starts exe again with administrator rights.
func RunElevated(string, ...string) error { return errWindowsOnly }

// MoveAway removes a running executable.
func MoveAway(string) error { return errWindowsOnly }

// NewGuard returns the access-list guard.
func NewGuard() Guard { return nil }
