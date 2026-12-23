//go:build fieldloopback

// This file is only in the binaries that the end-to-end test builds. It must
// never be part of a release: the tag fieldloopback lets checks reach loopback
// and keeps the standard streams of the parent process.

package main

import (
	"os"
	"time"

	"meshvpn.local/lab/fieldagent"
)

// Set with -ldflags "-X main.crash=1" to build a release that dies mid-run.
var crash string

func openConsole() {}

func tune(a *fieldagent.Agent) {
	a.AllowPrivate = true
	if crash != "" {
		time.AfterFunc(2*time.Second, func() { os.Exit(2) })
	}
}
