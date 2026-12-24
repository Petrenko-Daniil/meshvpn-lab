# s12: Hysteria2 salamander obfs vs. entropy-whitelist DPI (issue #28)

Spike for the open question left by the 2026-12-23 loopback salamander
measurement: does salamander's unrecognizable, high-entropy UDP help against
real DPI, or does it get blocked as "unknown random UDP" under an
entropy-based / protocol-whitelist policy?

`main.go` runs one in-process Hysteria2 server + client round trip (`-mode
plain` or `-mode salamander`) bound to a real, non-loopback address, so that
`lab/censor/local.sh`'s nftables rules (which never see `127.0.0.1`) actually
see the handshake. It builds with `go build -tags with_quic` (same tag as
`engine/meshbox`'s test suite).

`run.sh [rounds] [scenario]` drives both modes through
`lab/censor/local.sh RULE=udp-whitelist` (default scenario `udp-whitelist`,
see `lab/censor/README.md`) using a rootless `pasta` user+network namespace,
and reports a pass/fail tally per mode. No real server, no owner action
needed: everything happens inside a disposable local namespace.

Measurement is written up in (git-ignored, internal)
`internal/research/2026-12-23-salamander.md`, section "24.12: udp-whitelist
censor-lab result".
