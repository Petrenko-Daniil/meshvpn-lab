# desync

Rootless network-namespace lab spikes for anti-DPI mark/`NFQUEUE` behavior
(Spike 1) and engine-native TLS desync techniques against SNI-based DPI
variants (Spike 2).

## Safety invariants

- Every `nft`, `ip`, and `iptables` command runs inside an unprivileged
  `unshare -Urn` user+network namespace.
- `AssertIsolatedNamespace()` compares `/proc/self/ns/net` and
  `/proc/self/ns/user` against the parent namespace identifiers and aborts if
  either matches.
- No third-party binaries, no `zapret2`, no external network traffic, no host
  firewall or routing changes.
- Uses only Go stdlib, `golang.org/x/sys/unix` (pure-Go `AF_NETLINK`
  `NFNL_SUBSYS_QUEUE` client), and existing workspace packages
  (`client/platform/linux/{killswitch,routes}`,
  `github.com/sagernet/sing-box/common/tlsfragment`).

## Running

From the umbrella repository root (or inside this worktree with `GOWORK`):

```sh
go test -tags desync -v -count=1 ./lab/desync -run '^TestSpike1FwmarkAndNFQueue$'
go test -tags desync -v -count=1 ./lab/desync -run '^TestSpike2NativeDesyncMatrix$'
```

## What is tested

- **Spike 1 (`spike1_test.go`)**
  - Renders current `killswitch.Render` and `routes.Render` output inside
    `unshare -Urn` and checks `0x4d56`, `0x4d57`, and `0x4d58` against
    `mark | 0x40000000`.
  - Verifies masked class matching (`0x000000ff`) with anti-loop bit 30
    (`0x40000000`) and overwrite-only failure (`0x40000000`).
  - Verifies `postrouting priority 10` hook ordering after `filter output`,
    `NF_REPEAT` + `NFQA_MARK` anti-loop, and `queue num <N>` (fail-closed)
    vs `queue num <N> bypass` (fail-open) before/after `SIGKILL` of the
    pure-Go consumer subprocess.
- **Spike 2 (`spike2_test.go`, `dpi.go`)**
  - 3-namespace `veth` topology mirroring `lab/censor/lib/topology.sh`
    (`client_ns <-> censor_ns <-> server_ns`) with a real Go `crypto/tls`
    server (TLS 1.2/1.3).
  - Tests `control_allowed`, `baseline`, `split_tcp_nodelay`,
    `split_delay_50ms`, `tls_fragment`, `tls_record_fragment`, and
    `tls_fragment_and_record` against:
    - `none` (sanity + latency baseline),
    - `naive_packet` (stateless per-packet substring scan),
    - `lab_censor_iptables` (the `iptables -m string --algo bm` rule from
      `lab/censor`),
    - `reassemble_tcp` (per-flow TCP stream reassembly, single TLS record),
    - `reassemble_tls` (per-flow TCP stream + multi-record TLS handshake
      reassembly).
