package harness

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const nsEnv = "S10_IN_USERNS"

// InUserNS reports whether this process was re-executed inside the private
// user+network namespace.
func InUserNS() bool { return os.Getenv(nsEnv) == "1" }

// ReexecInUserNS re-runs the current binary inside `unshare -rn`: an
// unprivileged user namespace with its own network namespace. Inside it the
// process may use nftables on its private loopback, which gives real
// packet drops (and real TCP retransmissions) without root on the host.
// The host network is not touched.
func ReexecInUserNS() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	args := append([]string{"-rn", "--", self}, os.Args[1:]...)
	cmd := exec.Command("unshare", args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), nsEnv+"=1")
	return cmd.Run()
}

// SetupLoopback brings lo up inside the namespace and creates the nft table
// used by PacketDrop.
func SetupLoopback() error {
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		return fmt.Errorf("ip link set lo up: %v: %s", err, out)
	}
	return nft("add table inet s10\nadd chain inet s10 in { type filter hook input priority 0 ; }\n")
}

// PacketDrop drops every TCP packet to and from port on loopback (both
// directions), or removes the rule when on is false. Established
// connections see a silent stall with retransmissions: the freeze-tcp case.
// The rule sits in the input hook on purpose: a drop in the output hook
// fails the sender's transmit locally (EPERM), so the kernel keeps the
// segment unsent (tcpi_unacked stays 0, only tcpi_backoff grows) — unlike a
// loss on the wire. Dropping on input looks like real path loss.
func PacketDrop(port int, on bool) error {
	if !on {
		return nft("flush chain inet s10 in\n")
	}
	return nft(fmt.Sprintf("add rule inet s10 in tcp dport %d drop\nadd rule inet s10 in tcp sport %d drop\n", port, port))
}

func nft(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, out)
	}
	return nil
}
