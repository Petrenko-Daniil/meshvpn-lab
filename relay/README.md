# Transparent SNI relay prototype (ADR-0040)

Package `lab/relay` is a minimal, loopback-only transparent SNI relay prototype
for [ADR-0040](../../docs/adr/0040-central-routing-rules.md) §3.3 experiments.
It performs no DNS changes, no firewall rules, no TUN setup, and no external
network access.

## How it works

1. Accepts a TCP connection on a literal loopback address (`127.0.0.1` or `::1`).
2. Checks the peer IP against a non-empty loopback `ClientAllowlist` before
   reading any payload bytes.
3. Reads one or more TLS handshake records (bounded by `MaxClientHelloBytes`
   and `HandshakeTimeout`) until a complete `ClientHello` is reassembled,
   keeping the raw wire bytes verbatim.
4. Extracts and validates the `server_name` (`host_name`) extension (rejecting
   IP literals, duplicate extensions/entries, invalid DNS labels, and non-TLS
   traffic). If the Encrypted ClientHello (`0xfe0d`) extension is present, the
   relay increments `ECHSeen` and still only sees the outer SNI.
5. Checks the normalized SNI against a non-empty `DomainAllowlist` (exact names
   or strict `*.example.test` suffix wildcards; bare wildcards are rejected).
6. Resolves the SNI through an injected `Resolver` (such as `StaticResolver`)
   and fails closed unless every returned address is loopback.
7. Dials the resolved loopback IP and configured `UpstreamPort`, replays the
   captured `ClientHello` bytes verbatim (without terminating TLS), and splices
   both TCP directions with half-close support. When `IdleTimeout` is zero, Go's
   `io.Copy` between `*net.TCPConn` values can use `splice(2)` on Linux.

## Controls against open-proxy abuse

- `Config.ListenAddr` must be a literal loopback `ip:port` (no hostnames, no
  wildcards such as `0.0.0.0`).
- `Config.AllowedClients` must be non-empty and every prefix must lie strictly
  within loopback (`127.0.0.0/8` or `::1/128`).
- `Config.AllowedDomains` must be non-empty; `*`, `*.`, single-label wildcards
  (e.g. `*.com`), leading dots, and IP literals are rejected.
- `Config.Resolver` is required (no implicit fallback to system DNS), and every
  resolved IP must be loopback before dialing.
- Bounded `MaxClientHelloBytes`, `HandshakeTimeout`, `DialTimeout`, and
  `MaxConns` cap memory, stall duration, and concurrency.

## Running tests and benchmark

Unit and integration tests (loopback only, no root required):

```sh
GOMODCACHE=/home/abobus/go/pkg/mod tools/agent-test lab ./relay/... -v
```

Env-gated loopback comparison against direct TLS (skipped unless
`MESHVPN_RELAY_BENCH=1` is set):

```sh
GOMODCACHE=/home/abobus/go/pkg/mod MESHVPN_RELAY_BENCH=1 tools/agent-test lab ./relay/... -v
```

## Results

Run on 2026-12-22, loopback, Go TLS 1.3 (`TestLoopbackDirectVsRelayBench`,
3 warmup runs, 50 connect+TTFB runs, 10 bulk runs per path):

| path | connect+TTFB (1 KiB) median | p95 | min-max | bulk (4 MiB) median Mbit/s | min-max Mbit/s |
|---|---|---|---|---|---|
| direct | 0.766 ms | 1.037 ms | 0.658-1.222 ms | 10138.0 | 7491.4-12033.2 |
| relay | 0.829 ms | 0.991 ms | 0.705-1.150 ms | 9143.4 | 7046.4-11611.2 |

On loopback, the relay added ~0.063 ms to median connect+TTFB and showed ~9.8%
lower median bulk goodput, with overlapping min-max ranges across runs. These
numbers reflect local TCP socket splicing overhead only.

## Honest limits

- **Not an anti-DPI mechanism.** A transparent SNI relay does **not** protect
  against SNI-based filtering or active DPI: the real SNI still crosses the
  network in plaintext, traffic gains no additional tunnel encryption, and
  client-exposure risks remain (see ADR-0040 §3.3 and arXiv:2012.07944).
- **No conclusions about real censorship.** This prototype runs strictly on
  loopback with synthetic TLS traffic and makes zero claims about behavior
  under real censorship, ISP throttling, packet loss, or regional geo-blocking.
- **Loopback RTT hides network effects.** Loopback latency is sub-millisecond
  with effectively no loss or congestion. Absolute latency and throughput here
  do not predict WAN or cross-border relay performance.
- **Not a relay-vs-tunnel comparison.** The benchmark compares `relay` only
  against `direct` on loopback; it does not include a VPN tunnel path, which is
  required for the Stage 3 evaluation listed in ADR-0040 §3.3.
- **TCP TLS only.** UDP/QUIC and real-time voice protocols are unsupported.
- **ECH interferes with SNI routing.** When Encrypted ClientHello is present,
  only the outer SNI is visible (counted in `ECHSeen`).
- **Prototype scope.** No DNS steering, firewall/nftables integration, TUN
  interface, cryptographic client auth, upstream residential proxy chaining, or
  IP-reputation management is implemented.
- **Single-host microbenchmark.** Sample counts are small (50 connect+TTFB runs
  and 10 bulk runs per path) and subject to host scheduling noise.
