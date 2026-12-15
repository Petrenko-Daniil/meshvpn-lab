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
