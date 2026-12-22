# Packet loss benchmark (real client engine)

Package `lab/loss` runs the real client engine (`client/engine`, with the path
kernel and agent) against a real meshbox node on loopback. An in-process lossy
relay sits between the client and the node. It needs no `tc`, no netem and no root.

The test is gated and built with the tags `with_utls,with_quic`:

```sh
MESHVPN_LOSS_BENCH=1 nice tools/agent-test lab ./loss/... -tags with_utls,with_quic,with_xhttp -v -count=1 -timeout 30m
```

Without the gate the test is skipped. A run takes about 30 seconds.
Table rows are printed at the end of the `-v` output.

## Method

- **Stack:** one meshbox node (`server/engine` adapter, `server/node` daemon),
  an authority, and an enrolled device. The client is `client/engine` with
  `client/agent` and the path kernel. This follows `e2e/chaos_test.go`, reduced
  to one node. The path kernel timers are shortened as in the chaos test.
- **Transports:** Hysteria2 (QUIC over UDP) and VLESS + REALITY + Vision (TCP).
  XHTTP is not measured in this run.
- **Relay:** `relay_test.go`, loopback only. The client dials the relay port, the
  relay forwards to the node.
  - UDP mode drops each datagram in both directions with the level probability.
    QUIC then recovers on its own, so the goodput is the real transport's behaviour.
  - TCP mode cannot drop bytes: a hole in a TCP stream breaks TLS, and the kernel
    retransmits below userspace. The relay instead resets a newly accepted
    connection with the level probability. This measures dial failure, not
    loss inside a stream.
- **Levels:** 0, 1, 5 and 15 percent.
- **Connect:** 10 fresh proxied connections, each fetching 1 KiB through SOCKS.
  The table shows successes and the median time of the successful attempts.
- **Goodput:** 3 sequential downloads of 4 MiB through SOCKS, reported as the
  median Mbit/s with min and max. Runs that fail are listed in the error column.
- **Control:** a `direct` row per transport connects the client to the node with
  no relay. It separates relay overhead from loss.

## Results

Run on 2026-12-22, loopback, `go test -count=1`, one client engine per row. Source: the `-v` output of the run.

| transport | loss | connect ok | connect median | bulk | goodput Mbit/s median (min-max, runs) | bulk error | relay drops |
|---|---|---|---|---|---|---|---|
| hysteria2 (direct control) | 0% | 9/10 | 102ms | 4096 KiB | 292.52 (240.69-300.63, 3 runs) | - | 0 |
| hysteria2 | 0% | 10/10 | 103ms | 4096 KiB | 276.56 (268.68-283.83, 3 runs) | - | 0 |
| hysteria2 | 1% | 10/10 | 104ms | 4096 KiB | 280.76 (277.94-285.48, 3 runs) | - | 98 |
| hysteria2 | 5% | 9/10 | 100ms | 4096 KiB | 277.79 (275.49-316.87, 3 runs) | - | 589 |
| hysteria2 | 15% | 9/10 | 104ms | 4096 KiB | 245.17 (214.09-273.47, 3 runs) | - | 1946 |
| vless-reality (direct control) | 0% | 9/10 | 206ms | 4096 KiB | 161.10 (155.58-164.69, 3 runs) | - | 0 |
| vless-reality | 0% | 8/10 | 268ms | 4096 KiB | 128.57 (116.61-128.98, 3 runs) | - | 0 |
| vless-reality | 1% | 9/10 | 256ms | 4096 KiB | 132.23 (129.88-132.23, 2 runs) | SOCKS general failure on 1 of 3 runs | 0 |
| vless-reality | 5% | 8/10 | 263ms | 4096 KiB | 125.83 (125.39-125.83, 2 runs) | SOCKS general failure on 1 of 3 runs | 2 |
| vless-reality | 15% | 8/10 | 261ms | 4096 KiB | 126.05 (124.48-126.25, 3 runs) | - | 1 |

## Honest limits

- **Connect failures are not caused by the relay.** The direct control (no relay)
  also connected 9/10 times for both transports. The cause is in the harness or the
  engine's first connections, not in the loss model. Not root-caused in this run.
  The connect column therefore shows no loss effect at all.
- **Loopback RTT is about 0.1 ms.** QUIC recovers from a lost datagram within a
  fraction of a millisecond, so the goodput penalty of loss is far smaller than on
  a real path with tens of milliseconds of RTT. These numbers do not predict
  field throughput at 15 percent loss.
- **TCP loss is not measured.** The VLESS relay drops whole new connections, not
  stream bytes. Only 0 to 2 connections were dropped per level, so the VLESS rows
  show no loss effect. Per-segment TCP loss would need kernel-level impairment (netem),
  which this benchmark deliberately does not use.
- **Single host, single run per level.** Goodput ranges across the three
  downloads are shown. The direct Hysteria2 control (292 Mbit/s median) sits about 6 percent above
  the relayed 0 percent row (277 Mbit/s), inside the run-to-run spread, so small
  differences between rows are noise.
- **SOCKS failures on VLESS at 1 and 5 percent** appeared in one of three bulk
  runs each. Not investigated in this run.
- The XHTTP transport is not part of this benchmark.
