//go:build !fieldloopback

package main

import "meshvpn.local/lab/fieldagent"

func openConsole() { fieldagent.OpenConsole() }

// tune changes nothing in a released binary (see hooks_loopback.go).
func tune(*fieldagent.Agent) {}
