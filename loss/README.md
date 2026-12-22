# Loopback fault-injection benchmark (real client engine)

Package `lab/loss` runs the real client engine (`client/engine`, with the path
kernel and agent) against a real meshbox node on loopback. An in-process relay
sits between the client and the node. It needs no `tc`, no netem, no root, no
host-changing namespaces, no TUN, and no firewall.

> **Not a cross-transport comparison.** This harness injects **per-datagram
> drops** for Hysteria2 (QUIC over UDP) but only **whole new-connection resets**
> for VLESS-REALITY (TCP). The two sets of rows measure different fault models
> and **cannot be compared** against each other.

The test is gated and built with the tags `with_utls,with_quic,with_xhttp`:

```sh
MESHVPN_LOSS_BENCH=1 nice tools/agent-test lab ./loss/... -tags with_utls,with_quic,with_xhttp -v -count=1 -timeout 30m
```

Without the gate the benchmark test is skipped. A run takes about 30 seconds.
Two separate tables are printed at the end of the `-v` output (one per fault
model).

## Method

- **Stack:** one meshbox node (`server/engine` adapter, `server/node` daemon),
  an authority, and an enrolled device. The client is `client/engine` with
  `client/agent` and the path kernel. This follows `e2e/chaos_test.go`, reduced
  to one node. The path kernel timers are shortened as in the chaos test.
- **Transports (separate fault models, not comparable):**
  - Hysteria2 (QUIC over UDP) — per-datagram drop mode.
  - VLESS + REALITY + Vision (TCP) — new-connection reset mode.
  - XHTTP is not measured in this run.
- **Relay:** `relay_test.go`, loopback only. The client dials the relay port, the
  relay forwards to the node.
  - UDP mode drops each datagram in both directions with the configured
    probability. QUIC then sees real packet loss and runs its own recovery,
    though at ~0.1 ms loopback RTT.
  - TCP mode resets a newly accepted connection with the configured probability.
    It does **not** inject loss inside an established stream.
- **Levels:** 0, 1, 5 and 15 percent (meaning per-datagram drop probability for
  Hysteria2, and per-new-connection reset probability for VLESS-REALITY).
- **Connect:** 10 fresh proxied connections, each fetching 1 KiB through SOCKS.
  The table shows successes and the median time of the successful attempts.
- **Goodput:** 3 sequential downloads of 4 MiB through SOCKS, reported as the
  median Mbit/s with min and max. Runs that fail are listed in the error column.
- **Control:** a `direct` row per transport connects the client to the node with
  no relay. It separates relay overhead from injected faults.

## Why TCP segment loss cannot be modeled honestly here

A userspace loopback relay cannot measure real TCP loss recovery without
kernel-level impairment (`tc netem`, root, dedicated network namespaces, TUN,
or firewall rules):

- Dropping bytes inside a TCP stream corrupts TLS/REALITY framing instead of
  triggering retransmission. The OS kernel TCP stacks on client↔relay and
  relay↔node still run at ~0.1 ms RTT with no packet loss, no dupACKs, no
  SACKs, no ECN, and no congestion-window (`cwnd`) reduction.
- Adding a synthetic stall per lost MSS-sized chunk (1460 bytes) inside the
  relay would not be an honest model of TCP:
  - Real TCP cuts `cwnd` on loss events (multiplicative decrease in Reno/CUBIC,
    scaling roughly as `1/(RTT·√p)` under steady loss), whereas serial `1×RTT`
    stalls per lost segment scale as `1/(RTT·p)` and ignore pipelining/SACK
    coalescing of multiple drops in a single flight (off by nearly an order of
    magnitude at 1% loss and 50 ms RTT: ~2.8 Mbit/s Mathis vs ~23 Mbit/s
    serial stalls).
  - Adding fake `cwnd` pacing in Go would merely hardcode a textbook formula
    into the relay instead of measuring the transport.
  - SYN/FIN/ACK loss, tail-drop RTO exponential backoff, kernel buffer
    interaction, and Vision TLS splicing effects remain absent.
- Pairing a synthetic multi-millisecond TCP delay with Hysteria2 running over
  real ~0.1 ms loopback RTT would distort the numbers further; adding the same
  artificial base RTT to both would still leave real QUIC recovery next to a
  hardcoded TCP delay formula.

Because of this, `lab/loss` does **not** fake TCP segment loss. Meaningful
loss-recovery evaluation of VLESS-REALITY — or any valid comparison against
Hysteria2 — requires real packet loss and realistic RTT at the network layer
(for example `tc netem` in a privileged VM or container).

## Results

Run on 2026-12-22, loopback, `go test -count=1`, one client engine per row. Source: the `-v` output of the run. The two tables use different fault models and must not be read side by side.

### Hysteria2 (QUIC over UDP — per-datagram drop at ~0.1 ms loopback RTT)

| transport | datagram loss | connect ok | connect median | bulk | goodput Mbit/s median (min-max, runs) | bulk error | datagrams dropped |
|---|---|---|---|---|---|---|---|
| hysteria2 (direct control) | 0% | 9/10 | 102ms | 4096 KiB | 292.52 (240.69-300.63, 3 runs) | - | 0 |
| hysteria2 | 0% | 10/10 | 103ms | 4096 KiB | 276.56 (268.68-283.83, 3 runs) | - | 0 |
| hysteria2 | 1% | 10/10 | 104ms | 4096 KiB | 280.76 (277.94-285.48, 3 runs) | - | 98 |
| hysteria2 | 5% | 9/10 | 100ms | 4096 KiB | 277.79 (275.49-316.87, 3 runs) | - | 589 |
| hysteria2 | 15% | 9/10 | 104ms | 4096 KiB | 245.17 (214.09-273.47, 3 runs) | - | 1946 |

### VLESS-REALITY (TCP — new-connection reset only; NOT stream loss)

These rows do **not** measure per-segment TCP loss or goodput under packet loss.

| transport | conn reset prob | connect ok | connect median | bulk | goodput Mbit/s median (min-max, runs) | bulk error | conns reset |
|---|---|---|---|---|---|---|---|
| vless-reality (direct control) | 0% | 9/10 | 206ms | 4096 KiB | 161.10 (155.58-164.69, 3 runs) | - | 0 |
| vless-reality | 0% | 8/10 | 268ms | 4096 KiB | 128.57 (116.61-128.98, 3 runs) | - | 0 |
| vless-reality | 1% | 9/10 | 256ms | 4096 KiB | 132.23 (129.88-132.23, 2 runs) | SOCKS general failure on 1 of 3 runs | 0 |
| vless-reality | 5% | 8/10 | 263ms | 4096 KiB | 125.83 (125.39-125.83, 2 runs) | SOCKS general failure on 1 of 3 runs | 2 |
| vless-reality | 15% | 8/10 | 261ms | 4096 KiB | 126.05 (124.48-126.25, 3 runs) | - | 1 |

## Honest limits

- **Connect failures are not caused by the relay.** The direct control (no relay)
  also connected 9/10 times for both transports. The cause is in the harness or the
  engine's first connections, not in the relay fault injection. Not root-caused in
  this run. The connect column therefore shows no fault-rate effect.
- **Loopback RTT is about 0.1 ms.** QUIC recovers from a lost datagram within a
  fraction of a millisecond, so the goodput penalty of loss is far smaller than on
  a real path with tens of milliseconds of RTT. These numbers do not predict
  field throughput at 15 percent loss.
- **TCP segment loss is not measured and cannot be modeled honestly here.**
  The VLESS-REALITY relay resets whole new connections, not stream bytes. Only
  0 to 2 connections were reset per level, so the VLESS-REALITY rows show no
  loss effect and cannot be used to judge TCP throughput under loss or to
  compare VLESS-REALITY with Hysteria2.
- **Single host, single run per level.** Goodput ranges across the three
  downloads are shown. For Hysteria2, the direct control (292 Mbit/s median)
  sits about 6 percent above the relayed 0 percent row (277 Mbit/s), inside the
  run-to-run spread, so small differences between rows are noise.
- **SOCKS failures on VLESS-REALITY at 1 and 5 percent** appeared in one of
  three bulk runs each. Not investigated in this run.
- The XHTTP transport is not part of this benchmark.
