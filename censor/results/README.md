# Lab results matrix (`lab/censor/results`)

Record verification runs of transports against the `lab/censor` scenarios here
(e.g. `YYYY-MM-DD-<host>.md`).

## Cell format

Each cell in the matrix uses the compact form:

`<OUTCOME> (<bytes> B[, <notes>])`

- `OUTCOME`:
  - `PASS`: transport completed its intended operation despite the censor rule
    (or, for `traffic.py` self-checks, the scenario behaved as specified).
  - `FAIL`: transport stalled, timed out, or reset (or scenario check failed).
  - `N/A`: scenario does not apply to this transport (explain why).
- `bytes`: payload bytes successfully transferred by the test workload (e.g.
  `1048576 B`, `15928 B`, `0 B`).
- `notes` (optional): secondary connection behaviour, fallback port/IP status,
  RST/ICMP count, or run duration.

## Transport × Scenario matrix template

| Transport | `baseline` | `freeze-tcp` | `freeze-udp` | `ip-block` | `freeze-per-ip` | `sticky` | `sni-block` |
|---|---|---|---|---|---|---|---|
| `traffic.py` (stand check) | `PASS (1048576 B)` | `PASS (15928 B)` | `PASS (16000 B)` | `PASS (0 B target / 262144 B alt)` | `TBD` | `TBD` | `TBD` |
| Plain TCP / TLS | `TBD` | `TBD` | `N/A` | `TBD` | `TBD` | `TBD` | `TBD` |
| XHTTP | `TBD` | `TBD` | `N/A` | `TBD` | `TBD` | `TBD` | `TBD` |
| Mux (single-port) | `TBD` | `TBD` | `N/A` | `TBD` | `TBD` | `TBD` | `TBD` |
| Multi-port / Alt-IP | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` |

## Run metadata template

- **Date**: `YYYY-MM-DD`
- **Host / Kernel / nft**: e.g. `server-a` / `Ubuntu 24.04` / `kernel ...` / `nftables ...`
- **Git commit**: `<sha>`
- **Command**: `sudo ./run.sh <scenario>` (or transport harness command)
- **Anomalies / RST count**: `<details>`

## 2026-12-24 — `traffic.py` stand check, `freeze-per-ip` / `sticky` / `sni-block` (rootless)

Closed the three `Pending` rows from the main README's scenario table (were
never actually run before). `run.sh` needs root (real netns); this sandbox
had no passwordless sudo, so all three ran via rootless `local.sh` (`pasta`
user+netns), targeting loopback addresses instead of a separate server netns.

| Transport | `freeze-per-ip` | `sticky` | `sni-block` |
|---|---|---|---|
| `traffic.py` (stand check) | `PASS (16384 B trigger stall; 0 B both re-probes; 1048576 B control)` | `PASS (16384 B trigger stall; 0 B same ip:port; 16384 B alt port, stalls on its own threshold)` | `PASS (85/85 B allowed; 0 B blocked after connect)` |

- **Date**: 2026-12-24
- **Host / Kernel / nft**: dev machine / Linux 7.2.3-zen1-3-zen / nftables v1.1.7
- **Git commit**: see `lab` submodule bump in the umbrella repo for this change
- **Command**:
  `lab/censor/local.sh run --scenario freeze-per-ip --target-ip 127.0.0.1 --at 0 -- bash test-freeze-per-ip.sh`
  (analogous invocations for `sticky` and `sni-block`; test scripts start
  `lib/traffic.py` servers on loopback and drive `tcp-client`/`tls-client`
  probes, with the client bound to a distinct loopback source address via the
  new `tcp-client --bind` / `tls-client --bind` option)
- **Harness fixes needed** (not a MeshVPN transport finding — these scenarios
  drive `lib/traffic.py` generic TCP/TLS stand-ins, not the real client):
  1. `local.sh` had no `RULE=sticky` renderer at all (only `freeze-per-ip`);
     added, mirroring `run.sh`'s `(ip, port)` dynamic-set logic across the
     `output`/`input` hooks.
  2. Both `freeze-per-ip` and `sticky` rules, as first written for
     `local.sh`, added the **wrong** address to the dynamic set in rootless
     mode: client and server share one loopback device, so a single packet of
     a flow passes through both the `output` and `input` hooks, and without a
     `ct direction` qualifier the threshold-triggered `add` could pick up the
     client's own source address instead of the server's. Fixed by qualifying
     the `output` hook's add with `ct direction original` and the `input`
     hook's with `ct direction reply`. Confirmed via a before/after nft-set
     dump and tcpdump trace while debugging.
  3. `lib/traffic.py`'s `tcp-client`/`tls-client` had no way to choose a
     source address, which rootless loopback testing needs to tell "the
     client" apart from "the target"/"the control address" (all loopback
     addresses otherwise collapse to the one the kernel picks by default).
     Added `--bind IP`.
- **Anomalies / RST count**: none (no RST/ICMP observed in any probe; `sticky`
  alt-port result intentionally stalls at ~16 KB rather than completing a full
  transfer — the scenario's own `run.sh` check only requires it to connect and
  receive `EXPECT_MIN_BYTES..EXPECT_MAX_BYTES`, since the alt-port flow trips
  its own independent per-flow threshold once it too crosses 17000 B; it is
  not frozen outright the way `freeze-per-ip`'s alt port is).
