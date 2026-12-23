//go:build !windows

package fieldagent

import "os/exec"

func hideWindow(*exec.Cmd) {}

// OpenConsole is needed on Windows only.
func OpenConsole() {}
