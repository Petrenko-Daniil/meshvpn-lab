# Packet loss recovery benchmark

Package `lab/loss` measures how goodput and failover time degrade as packet loss
increases. It runs on loopback only, injects loss in-process, and needs neither
`tc`, netem nor root.

Run it with the gate set (without the gate the test is skipped):

```sh
MESHVPN_LOSS_BENCH=1 tools/agent-test lab ./loss/ -v -timeout 15m
```

The test prints one markdown row per run. Runs take about one minute in total.

## Method

- **Loss levels:** 0, 1, 5 and 15 percent. Each level applies independently to
  every datagram or segment in both directions of the relay (UDP) or to the
  client-to-server stream (TCP).
- **UDP ARQ (`udp-arq`):** a go-back-N sender with a 64-packet window, 1200-byte
  datagrams (8-byte sequence number), an 80 ms RTO, fast retransmit after three
  duplicate acknowledgements, and a NewReno-style recovery point. The receiver
  acknowledges every datagram with its in-order count. The payload is 4 MiB.
- **TCP model (`tcp-modelled`):** the kernel TCP stack cannot be made lossy from
  userspace. The relay therefore models each lost 1460-byte segment as a
  200 ms stall of the stream (head-of-line blocking plus an RTO). The 256 KiB
  payload runs over real loopback TCP. These numbers are a model, not a
  measurement of kernel TCP recovery.
- **Failover (`udp-failover`):** a primary relay with 1 percent loss and a clean
  backup relay. When one third of the payload has been delivered, the primary
  is taken down completely. The sender switches to the backup after 300 ms
  without progress.
  - `detect` is the time from outage to the switch decision.
  - `failover` is the time from outage to the first new acknowledgement on the
    backup path.
- **Goodput:** payload bytes divided by wall time from the first send to the
  last acknowledgement, in Mbit/s.

## Scope and limits

- This benchmark does not run the meshbox engine or the client transports
  (QUIC, Reality, AWG). Wiring the client engine needs a full server stack, which
  is what `e2e/chaos_test.go` already does. The UDP sender here is a minimal ARQ
  written for the benchmark, so its goodput shows how simple recovery behaves
  under loss, not how the production transports perform.
- The minimal ARQ has no SACK. Losses that occur inside an active recovery window
  wait for the RTO. This explains the low goodput at 5 and 15 percent.
- Single run per level on a shared development machine. Absolute numbers are
  machine-dependent. Read the table as the shape of the curve, not as a
  performance guarantee.

## Results

Run on 2026-12-22 on loopback, `go test -count=1` on the lab module, one run per row (final run of the benchmark).

| transport | loss | payload | elapsed | goodput Mbit/s | retransmits | detect | failover |
|---|---|---|---|---|---|---|---|
| udp-arq | 0% | 4095 KiB | 26ms | 1293.35 | 0 | - | - |
| tcp-modelled | 0% | 256 KiB | 55ms | 38.23 | 0 | - | - |
| udp-arq | 1% | 4095 KiB | 933ms | 35.96 | 33 | - | - |
| tcp-modelled | 1% | 256 KiB | 660ms | 3.18 | 0 | - | - |
| udp-arq | 5% | 4095 KiB | 12.92s | 2.60 | 201 | - | - |
| tcp-modelled | 5% | 256 KiB | 2.47s | 0.85 | 0 | - | - |
| udp-arq | 15% | 4095 KiB | 42.61s | 0.79 | 574 | - | - |
| tcp-modelled | 15% | 256 KiB | 5.08s | 0.41 | 0 | - | - |
| udp-failover | 1% primary, outage | 4095 KiB | 822ms | 40.79 | 26 | 301ms | 301ms |

An earlier run of the same test on the same machine gave, for example, 49 Mbit/s
at 1 percent UDP and 50 ms for the 1 percent TCP row. The TCP rows depend on
how many modelled stalls the random draw produces, so differences of several
times between runs are expected. Treat single rows as indicative only.

Observations:

- Goodput of the UDP ARQ falls steeply between 1 and 5 percent. Above about
  5 percent, most loss events fall inside an active recovery window and wait for
  the RTO, so the sender spends most of its time idle.
- The modelled TCP stall dominates from 5 percent upward. Its numbers say more
  about the model's 200 ms penalty than about TCP.
- Failover took about 300 ms, which is the configured no-progress threshold.
  The backup path carried traffic within one acknowledgement of the switch.
