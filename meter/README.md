# `lab/meter` — MeshVpn Interruption Meter

`meter` measures how long connectivity through a VPN client is interrupted when switching paths under censorship (packet blocking or flow freezing).

## Modes

### 1. Target server (`serve`)

Run on a reachable test node:

```bash
go run ./cmd/meter serve -listen :18080 -udp :18081
```

Endpoints:
- `GET /generate_204` — returns `204 No Content`.
- `GET /bytes?n=N` — streams `N` bytes (default `65536`) using flushed HTTP chunks.
- `GET /hold?seconds=S&rate=B` — streams `B` bytes/s (default `1024`) for `S` seconds (default `30`), flushing every 50ms.
- UDP echo on `-udp`.

### 2. Probe runner (`run`)

Run against the target (directly or via a VPN proxy):

```bash
go run ./cmd/meter run \
  -target http://HOST:18080 \
  -udp HOST:18081 \
  -proxy socks5://127.0.0.1:1080 \
  -duration 120s \
  -interval 200ms \
  -out report.json \
  -label censor-switch
```

Key flags:
- `-proxy`: `socks5://...` or `http://...` proxy for HTTP `short` and `long` streams. When set, UDP probes are skipped and noted in the report unless `-udp-direct` is passed.
- `-timeout`: per-request / dial / echo timeout (default `2s`).
- `-stall`: long-stream stall threshold (default `500ms`).
- `-events`: optional JSON Lines file of external scenario events copied into `events` in the JSON report.

## Gap Definitions

- **Success**: HTTP `204` on `/generate_204` (`short`), matching sequence echo reply (`udp`), or `n > 0` bytes read from `/hold` (`long`).
- **Gap**: elapsed time between consecutive successes exceeding `max(3*interval, 600ms)` for `short`/`udp`, or `-stall` for `long`.

## Tests

```bash
go test -race ./meter/...
```
