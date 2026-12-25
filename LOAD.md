# Authority Load Test Report (1,000 Devices)

In-process loopback load test results and bottleneck analysis for a single MeshVPN
`server/authority.Server` serving **1,000 devices** (1,000 active users, 1 device
per user, up to 4 entry/exit nodes, optional 1,000 AmneziaWG leases).

## Test Harness and Environment

- **Test suite:** `load/authority_1k_test.go` (build tag `loadtest`, loopback
  `127.0.0.1:0` random ports, TLS 1.3 with pinned Ed25519 leaf certs, injected
  deterministic `env.Clock`, no external hosts, no TUN/nft/ip/systemd).
- **Runtime:** Go `1.27.5` (`linux/amd64`), `GOMAXPROCS=4`, `-p 2`, `nice -n 19`.
- **Storage note:** `t.TempDir()` is on `tmpfs` (`/tmp`), so `fsync` / `SyncDir`
  in `storage.SQLite` and `persistFirstSeq` runs at RAM speed rather than disk
  I/O latency; disk-backed behavior is noted where relevant.

### Reproduction

```sh
# From an umbrella checkout (go.work includes ./lab):
GOMAXPROCS=4 go test -p 2 -tags loadtest -v -run TestAuthority1kLoad ./lab/load

# With CPU, memory, and mutex profiling:
GOMAXPROCS=4 go test -p 2 -tags loadtest -run TestAuthority1kLoad/BundleFetchConcurrency \
  -cpuprofile /tmp/fetch-cpu.prof -memprofile /tmp/fetch-mem.prof \
  -mutexprofile /tmp/fetch-mutex.prof ./lab/load
```

---

## Measured Numbers

### 1. Enrollment (1,000 Devices)

| Scenario | Scope | Wall | Throughput | p50 | p95 | p99 | max |
|---|---|---:|---:|---:|---:|---:|---:|
| Admin `POST /v1/ops` (`MemStore`, high limits) | 2,000 ops (1k users + 1k devs) | 650 ms | 3,075.5 ops/s | 299 µs | 401 µs | 549 µs | 3.14 ms |
| Admin `POST /v1/ops` first 200 vs last 200 (`MemStore`) | 200 ops each | — | — | 309 µs / 301 µs | 416 µs / 366 µs | 620 µs / 440 µs | — |
| Admin `POST /v1/ops` (`storage.SQLite` WAL, `tmpfs`) | 200 ops (100 devs) | 91 ms | 2,193.7 ops/s | 391 µs | 458 µs | 535 µs | 1.56 ms |
| Client PoP enrollment, fresh TLS 1.3 per device (`DataDir=""`, `c=16`) | 1,000 devices | 885 ms | 1,129.9 dev/s | 12.04 ms | 19.22 ms | 126.16 ms | 138.30 ms |
| Client PoP enrollment, pooled TLS + `DataDir` (`persistFirstSeq`, `c=16`, `tmpfs`) | 1,000 devices (`first_seq.json` = 66,243 B) | 381 ms | 2,627.7 dev/s | 5.81 ms | 10.34 ms | 13.07 ms | 15.43 ms |
| Full `enroll.Manager.Enroll` interleaved with writes (user+device `PutOp` per enroll) | 50 devices (on 1k store) | 788 ms | **63.4 dev/s** | **15.22 ms** | 17.22 ms | 18.25 ms | 18.25 ms |

Key observations:
- Pure sequential `POST /v1/ops` scales **O(1) per op** (`first200` p50 `309 µs` vs `last200` p50 `301 µs`) because `SubmitAndCommitOp` runs `oplog.Evaluator.Status(op)` on only the new op and defers state materialization.
- **Interleaving writes with device enrollments collapses throughput by ~18x** (`1,129.9` -> `63.4` devices/s, p50 `15.22 ms`): each new op invalidates `MemStore` digests, `authoritySnapshot` (re-deriving 3,000 HMAC tokens + `compile.FromOplog`), and `cachedBundleCompiler`.
- With `DataDir` set (production `meshd`), every new device's first `GetBundle` runs `persistFirstSeq`, cloning and JSON-marshaling the entire `firstSeq` + `firstIssuedAt` maps (growing to `66,243 B` at 1,000 devices = ~33 MiB marshaled across 1,000 enrollments) plus atomic temp-file `fsync` + `SyncDir` under `s.metaMu`. Even on `tmpfs`, `persistFirstSeq` produced **9.32% (`1,547 ms`)** of all mutex delay across the full suite; on real SSD/NVMe/EBS (`1–5 ms` per `fsync` + `SyncDir`), 1,000 serialized enrollments would stall for **2–10+ seconds** in disk sync alone.

---

### 2. Bundle Size and Build Time (1,000 Devices)

#### Wire Sizes

| Topology (1,000 devices) | Device `GetBundleResponse` | Device `NetworkBundle` | `SealedView` | `DeviceCreds` | `Chain` (3 AUMs) | Node `GetBundleResponse` | Node `NodeSlots` (`bytes/slot`) | Sub `singbox` / `xray` / `links` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `1node-noAWG` (2 endpoints) | 1,766 B | 1,685 B | 548 B | 241 B | 666 B | 39,691 B | 37,007 B (37.0 B) | 2,370 / 2,086 / 592 B |
| `4nodes-noAWG` (8 endpoints) | 3,471 B | 3,390 B | 1,805 B | 688 B | 666 B | 41,521 B | 37,007 B (37.0 B) | 5,952 / 6,274 / 2,364 B |
| `4nodes-withAWG` (12 endpoints, 1k leases on node 0) | 4,216 B | 4,135 B | 2,461 B | 777 B | 666 B | 53,361 B | 48,007 B (48.0 B) | 5,952 / 6,274 / 2,364 B |

- **Device bundles** are **O(nodes × endpoints)** and independent of device count `N` (~3.5–4.2 KiB for 4 nodes).
- **Node bundles** grow linearly with active device slots (`37.0 B/slot` without AWG, `48.0 B/slot` with AWG IPv4 lease):
  - At 1,000 devices: `41.5 KiB` (no AWG) / `53.4 KiB` (with AWG) — well below `bundleSizeWarnBytes` (4 MiB) and `MaxGetBundleResponseBytes` (8 MiB).
  - Linear projection to limits: 4 MiB warning at **~113k devices** (no AWG) / **~87k devices** (with AWG); 8 MiB hard cap at **~226k devices** (no AWG) / **~174k devices** (with AWG).

#### Build & Invalidation Timings (1,000 Devices)

| Operation | `1node-noAWG` (2,005 ops) | `4nodes-noAWG` (2,008 ops) | `4nodes-withAWG` (3,009 ops) |
|---|---:|---:|---:|
| Cold `OplogStateSnapshot` (`oplog.NewReplay`) | 109.57 ms | 105.35 ms | 152.75 ms |
| Incremental `OplogStateSnapshot` (+1 op, `Replay.Update`) | 207 µs | 240 µs | 262 µs |
| `OpsDigest` rebuild (`refreshOpsCacheLocked`) | 1.16–2.27 ms | 1.46–1.65 ms | 2.30–2.45 ms |
| `StateDigest` rebuild (`oplog.State.Encode` + BLAKE2b) | 2.03–2.81 ms | 2.37–2.58 ms | 3.74–4.31 ms |
| `compile.FromOplog` | 2.65 ms | 2.59 ms | 6.22 ms |
| `compile.NewBundleCompiler` | 502 µs | 402 µs | 386 µs |
| Cold HTTP device `GetBundle` (builds `authoritySnapshot` + `BundleCompiler`) | 10.99 ms | 12.23 ms | 14.61 ms |
| Post-1-op-write HTTP device `GetBundle` (full rebuild) | 6.95 ms | 10.41 ms | 11.33 ms |
| Warm `BundleCompiler.Compile` (p50 / mean / p95) | 10 µs / 12 µs / 24 µs | 34 µs / 37 µs / 55 µs | **183 µs / 202 µs / 233 µs** |
| Uncached `compile.DeviceBundle` (p50 / mean) | 265 µs / 290 µs | 288 µs / 343 µs | **1.36 ms / 1.52 ms** |
| `DefaultCompiler.CompileBundle` device (p50 / mean, incl. 2x `crypto.Seal`) | 335 µs / 352 µs | 378 µs / 396 µs | **568 µs / 621 µs** |
| `NetworkBundle.Sign` + `Encode` device (p50 / mean) | 37 µs / 44 µs | 39 µs / 41 µs | 43 µs / 47 µs |
| Cold HTTP node `GetBundle` (includes `nodeCandidateOps` full decode) | **60.79 ms** | **62.07 ms** | **87.56 ms** |
| Warm HTTP node `GetBundle` (p50 / mean / p95) | 4.55 ms / 4.69 ms / 5.39 ms | 4.69 ms / 4.87 ms / 5.82 ms | **7.68 ms / 8.19 ms / 11.89 ms** |

---

### 3. Bundle Fetch Concurrency (1,000 Devices, Pooled TLS, High Rate Limits)

Topology: `4nodes-noAWG` (and `4nodes-withAWG` where noted); `GOMAXPROCS=4`.

| Workload | Concurrency | Wall (1,000 reqs) | Throughput | Challenge p50 / p99 | GetBundle p50 / p99 | Total p50 / p99 / max |
|---|---:|---:|---:|---:|---:|---:|
| PoP `BundleOK` + `bundle.Verify` | `c=1` | 2,361 ms | 423.6 req/s | 315 µs / 483 µs | 699 µs / 953 µs | 1.02 ms / 1.40 ms / 2.38 ms |
| PoP `BundleOK` + `bundle.Verify` | `c=4` | 509 ms | 1,965.9 req/s | 232 µs / 1.32 ms | 546 µs / 1.59 ms | 0.79 ms / 2.59 ms / 4.38 ms |
| PoP `BundleOK` + `bundle.Verify` | `c=16` | 496 ms | 2,017.0 req/s | 2.80 ms / 9.31 ms | 3.17 ms / 9.27 ms | 6.33 ms / 14.75 ms / 18.86 ms |
| PoP `BundleOK` + `bundle.Verify` | `c=64` | 528 ms | 1,893.2 req/s | 13.77 ms / 47.60 ms | 14.19 ms / 46.26 ms | 30.09 ms / 75.55 ms / 105.29 ms |
| PoP `BundleOK` + `bundle.Verify` (**with AWG**) | `c=1` | 2,744 ms | 364.4 req/s | 317 µs / 447 µs | 946 µs / 1.24 ms | 1.27 ms / 1.62 ms / 2.29 ms |
| PoP `BundleOK` + `bundle.Verify` (**with AWG**) | `c=4` | 630 ms | 1,586.2 req/s | 243 µs / 1.43 ms | 804 µs / 2.45 ms | 1.08 ms / 3.37 ms / 6.55 ms |
| PoP `BundleOK` + `bundle.Verify` (**with AWG**) | `c=16` | 586 ms | 1,707.2 req/s | 2.62 ms / 10.78 ms | 4.20 ms / 15.97 ms | 7.45 ms / 20.55 ms / 25.10 ms |
| PoP `BundleNotModified` (steady-state poll) | `c=1` | 655 ms | 1,527.1 req/s | 289 µs / 412 µs | 132 µs / 212 µs | 423 µs / 568 µs / 1.52 ms |
| PoP `BundleNotModified` (steady-state poll) | `c=4` | 144 ms | 6,956.5 req/s | 230 µs / 578 µs | 99 µs / 393 µs | 342 µs / 923 µs / 2.15 ms |
| PoP `BundleNotModified` (steady-state poll) | `c=16` | 136 ms | 7,366.0 req/s | 933 µs / 3.84 ms | 800 µs / 2.85 ms | 1.83 ms / 5.12 ms / 7.35 ms |
| PoP `BundleNotModified` (steady-state poll) | `c=64` | 136 ms | 7,334.4 req/s | 3.62 ms / 19.36 ms | 3.18 ms / 11.25 ms | 7.30 ms / 23.51 ms / 27.92 ms |
| Subscription `GET /v1/sub?format=singbox` | `c=1` | 375 ms | 2,669.8 req/s | — | — | 349 µs / 745 µs / 1.95 ms |
| Subscription `GET /v1/sub?format=singbox` | `c=4` | 118 ms | 8,498.2 req/s | — | — | 400 µs / 1.47 ms / 3.72 ms |
| Subscription `GET /v1/sub?format=singbox` | `c=16` | 94 ms | 10,583.4 req/s | — | — | 1.12 ms / 5.27 ms / 6.46 ms |
| **Thundering herd after 1 `SubmitOp`** (`c=64`) | `c=64` | 54 ms (64 reqs) | 1,185 req/s | **26.92 ms / 34.79 ms** | 16.44 ms / 28.57 ms | **43.90 ms / 52.97 ms / 52.97 ms** |

Note: `BundleNotModified` is **3.6x faster** than `BundleOK` (`7,366` vs `2,017` req/s at `c=16`), yet still spends **~70% of its latency** in `/v1/bundle/challenge` (`crypto.Seal` X25519 + `OpsDigest` lock) even when nothing changed.

---

### 4. Memory (1,000 Devices, 4 Nodes with 1,000 AWG Leases)

Measured with `runtime.ReadMemStats` after double `runtime.GC()` at each steady-state milestone:

| Milestone | `HeapAlloc` | Delta vs prev | `HeapInuse` | `HeapObjects` | Goroutines |
|---|---:|---:|---:|---:|---:|
| 0. Baseline | 1.0 MiB | — | 3.7 MiB | 10,923 | 3 |
| 1. Test `loadDevice` structs (1k) | 1.4 MiB | +0.4 MiB | 4.2 MiB | 16,220 | 3 |
| 2. `MemStore` populated (3,009 ops: 1k users + 1k devs + 1k AWG leases) | 7.8 MiB | **+6.4 MiB** (~6.5 KiB/dev) | 13.9 MiB | 75,743 | 3 |
| 3. After `OplogStateSnapshot` + `StateDigest` + `OpsDigest` | 16.2 MiB | **+8.4 MiB** (~8.6 KiB/dev) | 20.9 MiB | 121,962 | 3 |
| 4. After `authoritySnapshot` (3k tokens + `compile.State`) + `BundleCompiler` | 18.3 MiB | +2.1 MiB (~2.1 KiB/dev) | 23.2 MiB | 144,618 | 7 |
| 5. After node `GetBundle` (`nodeOpCache`) | 18.4 MiB | +0.1 MiB | 23.4 MiB | 144,651 | 7 |
| 6. After 1,000 concurrent PoP fetches (pre-GC peak / post-GC) | 31.5 / 19.5 MiB | +13.1 / +1.1 MiB | 36.1 / 25.7 MiB | 253,909 / 150,947 | 52 |
| 7. With 1,000 simultaneous pending challenges in `pop.Store` | 19.9 MiB | +0.4 MiB (~400 B/chal) | 28.3 MiB | 157,954 | 52 |
| 8. After challenge purge + client/server `Close` | 19.0 MiB | -0.9 MiB | 24.3 MiB | 149,478 | **3** (no leak) |

- **Total retained server memory for 1,000 devices (with AWG leases): ~18 MiB live heap** (~18 KiB/device).
- **Per-request allocation churn during 1,000 PoP bundle fetches:** `361.1 MiB` total allocated (`TotalAlloc` delta across client + server) = **`369.7 KiB` per 4.2 KiB bundle fetch** (~88x wire size).

---

### 5. Rate Limiter Behaviour Under Single-IP NAT (`DefaultRateLimits`)

All 1,000 distinct authenticated devices share one source IP (`127.0.0.1`) against unmodified `csync.DefaultRateLimits()` (`GetBundleChallengePreAuth: RatePerMin=120, Burst=30`; `GetBundle: 30/min, Burst=5`; `GetSubscription: 30/min, Burst=5`; `SubmitOpAdmin: 60/min, Burst=20`):

| Scenario | Observed Result |
|---|---|
| **5A. Simultaneous 1,000-device burst** on PoP bundle fetch | **30 HTTP 200, 970 HTTP 429** on `/v1/bundle/challenge` (`Retry-After: 1s`). **97% immediate failure** despite every device holding a valid `bundle_token`. |
| **5B-i. Polite sequential drain** of 1,000 devices behind 1 NAT IP | **485 simulated seconds (8.08 min)** to complete 1 bundle per device (`effectiveRate = 2.06/s`, `485` 429s). |
| **5B-ii. Retry storm** (100 devices retrying every `Retry-After: 1s`) | 100/100 completed in 35 sim seconds, but generated **1,360 attempts (`1,260` HTTP 429s = 13.6x amplification)**; per-device completion p50=10s, p95=33s, max=35s. |
| **5C. Single noisy/unauth neighbor behind same NAT** (3 invalid req/s = 180/min) | **0/30 honest authenticated devices succeeded; 30/30 received HTTP 429 (100% starvation / self-DoS)**. |
| **5D. Contrast: `GET /v1/sub/{token}`** (1,000-device burst AFTER exhausting per-IP limit with 20 invalid probes) | `badFlood429 = 15/20`, yet **1,000/1,000 honest devices got HTTP 200 (0 HTTP 429s)**. |
| **5E. mTLS Node `GetBundle` behind same NAT IP** (after 30 device fetches) | **HTTP 429** (`Retry-After: 1s`) — node sync is blocked by device traffic on the shared IP. |
| **5F. Admin `SubmitOp` bulk enrollment** (`DefaultRateLimits`) | First 50 ops: **20 HTTP 200, 30 HTTP 429** (`Burst=20`, `60/min` → ~33 min to provision 1,000 users + 1,000 devices). |

---

## Bottlenecks and Hot Spots (`file:line`)

Ranked by severity and measured impact:

### 1. [Critical — Production NAT Outage] Unconditional Pre-Auth Per-IP Rate Limit on `GetBundleChallenge` and `GetBundle`

- **Hot spots:**
  - `server/authority/server.go:859` (`handleGetBundleChallenge` charges `"ip:<src>"` against `EndpointGetBundleChallengePreAuth` **before** calling `authenticateDeviceBearer` at `server/authority/server.go:866`).
  - `server/authority/server.go:945` (`handleGetBundle` charges `"bundle-ip:<src>"` against `EndpointGetBundleChallengePreAuth` **before** calling `authenticateRequestWithDevice` at `server/authority/server.go:951`).
  - `core/sync/limits.go:108` (`GetBundleChallengePreAuth: RateLimitRule{RatePerMin: 120, Burst: 30}` = 2 req/s, burst 30).
- **Evidence:** 970/1,000 authenticated devices fail immediately on a NAT burst; 1,000 devices take **8.08 minutes** minimum to drain; a single misbehaving client at 3 req/s causes **100% starvation** of all honest devices behind the NAT; and an mTLS node behind the same IP/proxy is also 429'd.
- **Root cause:** The comment at `server/authority/server.go:856-857` predates the O(1) keyed token index (`server/authority/token_index.go:240-262`). `handleGetSubscription` (`server/authority/server.go:1306-1357`) already solved this correctly by authenticating via O(1) `matchSubToken` first and charging the per-IP limit only on failure (`rejectSubscription`, `server/authority/server.go:1286-1297`), which delivered **1,000/1,000 HTTP 200** under the identical NAT burst and invalid-token flood.
- **Fix direction:** Move the per-IP `GetBundleChallengePreAuth` charge to the failure path (invalid/missing bearer token or unknown mTLS cert), matching `handleGetSubscription`, while keeping per-device/per-node post-auth rate limiting (`server.go:872`, `server.go:967`).

### 2. [High — 89.5% of Steady-State Mutex Contention] `MemStore.OpsDigest` Exclusive Write Lock on Every Read + Redundant `snapshotKey` Calls

- **Hot spots:**
  - `core/sync/store.go:878-885` (`MemStore.OpsDigest` takes `s.mu.Lock()` unconditionally even when `!s.dirtyOps`).
  - `server/authority/token_index.go:304-325` (`snapshotKey` calls `OpsDigest()` at line 309 and `StateDigest()` at line 313).
  - `server/authority/token_index.go:345-359` (`snapshot` calls `snapshotKey` at line 348 and then immediately calls `snapshotMatchesKey` at line 357 — calling `OpsDigest()` **twice** per `snapshot()` hit!).
  - `server/authority/server.go:866`, `server/authority/server.go:951`, `server/authority/server.go:1098`, `server/authority/server.go:1186`, `server/authority/server.go:1188` (each PoP bundle fetch invokes `OpsDigest()` **7 times** across `challenge` + `getBundle`).
- **Evidence:** In the `BundleFetchConcurrency` mutex profile (`7,755 ms` total delay), **`6,944 ms` (`89.54%`)** is spent unlocking `MemStore.mu` inside `MemStore.OpsDigest`. Because `OpsDigest` acquires a write lock on an `RWMutex`, it forces a global lock convoy that stalls all concurrent `RLock` readers (`ChainHead`, `OplogStateSnapshot`, `StateDigest`, `OpCount`, `ChainPath`).
- **Fix direction:** Fast-path `MemStore.OpsDigest()` under `s.mu.RLock()` when `!s.dirtyOps` (same pattern already used by `OplogStateSnapshot` at `core/sync/store.go:1395` and `StateDigest` at `core/sync/store.go:1416`); remove the redundant back-to-back `snapshotMatchesKey` check on cache hit in `Server.snapshot()`.

### 3. [High — 47.5% of Full-Suite Mutex Delay & Write-Path Collapse] `StateDigest` Lock Hold + O(N) `authoritySnapshot` Rebuild on Every Op Write

- **Hot spots:**
  - `core/sync/store.go:1415-1441` (`MemStore.StateDigest` holds `s.mu.Lock()` across `ensureOplogStateLocked` and `cachedState.Digest()` -> `core/oplog/log.go:437-455` full CBOR encode + BLAKE2b over all entities).
  - `core/sync/store.go:754-815` (`refreshOpsCacheLocked` sorts all `op_hashes` and recomputes all `AuthorFrontiers` and `OpsDigest` from scratch after every write).
  - `server/authority/token_index.go:121-225` (`buildAuthoritySnapshot` runs `compile.FromOplog` and re-derives `SubToken` + `BundleToken` HMAC-SHA256 for **all** active users and devices on every single op mutation).
  - `server/authority/default_compiler.go:121-166` (`cachedBundleCompiler` keys on `*compile.State` pointer, rebuilding `compile.NewBundleCompiler` on every op mutation).
- **Evidence:**
  - Interleaving writes with enrollments drops throughput **18x** (`1,130` → `63.4` devices/s, p50 `15.22 ms`).
  - A 64-client thundering herd right after 1 `SubmitOp` spikes challenge p50 to **26.92 ms** (max `34.79 ms`) and total p50 to **43.90 ms**.
  - `StateDigest` accounts for **`7,886 ms` (`47.49%`)** of total mutex delay across the full suite.
  - Cold `oplog.NewReplay` takes **105–153 ms** (`core/oplog/replay.go:40-54`, dominated by `ed25519consensus.Verify` at `core/oplog/log.go:269` for every op on startup).
- **Fix direction:** Maintain token indexes (`bundleTokens`, `subTokens`) and `compile.State` incrementally from `Replay.Update`'s `touched` entity set (`core/oplog/replay.go:108-131`) instead of rebuilding all N entries on every op; compute `State.Digest()` outside `MemStore.mu.Lock()` on the immutable `*oplog.State`.

### 4. [High — 14% Mutex Delay, 8x AWG Slowdown] Global Mutex in `cachedBundleCompiler.compile` + Wasted X25519 in `creds.Derive(AWG)`

- **Hot spots:**
  - `server/authority/default_compiler.go:74-78` (`cachedBundleCompiler.compile` holds `e.mu.Lock()` across the entire `BundleCompiler.Compile(devID)` call for both `GetBundle` at line `375` and `GetSubscription` at line `452`).
  - `core/compile/view.go:242` calls `creds.Derive(raw, proto, "")` -> `core/creds/protocols.go:111-114` -> `AWGKeyPair` (`core/creds/protocols.go:132-146`), which performs a full **X25519 scalar basepoint multiplication** (`ecdh.X25519().NewPrivateKey(priv)` at line `141`) to compute `PublicKey` — even though `compileSlot` (`core/compile/view.go:250-266`) **discards `PublicKey`** and even discards the entire entry at line `258` (`if !ok { continue }`) when the device has no AWG lease on that node!
- **Evidence:** Enabling AWG endpoints increases `bc.Compile` p50 **5.4x–7.8x** (`24–34 µs` → `183–187 µs`, mean `202 µs`), all serialized under `cachedBundleCompiler.mu`. In the combined mutex profile, `cachedBundleCompiler.compile` caused **`2,324 ms` (`14.00%`)** of total mutex wait; throughput at `c=16` drops from `2,017` to `1,707` req/s (and will hit a hard ceiling at `~4,950` compiles/s regardless of core count).
- **Fix direction:** (1) Pre-populate `nodeKeys` and `awgBooks` during `NewBundleCompiler` (or guard only those two maps with an `RWMutex`) so `BundleCompiler.Compile` is lock-free and parallel across cores; (2) check `book.lookup(...)` *before* deriving AWG credentials and skip computing the unused X25519 `PublicKey` in device bundle compilation.

### 5. [High — Production Disk I/O Bottleneck] O(N²) Serialized `persistFirstSeq` on Every New Device Enrollment

- **Hot spots:**
  - `server/authority/server.go:1214-1238` (on every first bundle for a new audience, clones full `s.firstSeq` and `s.firstIssuedAt` maps and calls `s.persistFirstSeq` synchronously in the HTTP request path).
  - `server/authority/server.go:1937-1990` (`persistFirstSeq` holds `s.metaMu.Lock()` across `json.Marshal` + `writeFileAtomic0600` (`CreateTemp`, `Chmod`, `Write`, `tmp.Sync()`, `Close`, `Rename`, `privfile.SyncDir`)).
- **Evidence:** At 1,000 devices, `first_seq.json` reaches **66,243 bytes** (~33 MiB marshaled and written across 1,000 enrollments). Even on `tmpfs`, `persistFirstSeq` caused **`1,547 ms` (`9.32%`)** of total mutex contention across the full suite; on real ext4/NVMe/EBS, 1,000 serialized `fsync` + `SyncDir` pairs cap onboarding at ~100–500 devices/s.
- **Fix direction:** Store `first_seq` in the existing SQLite database (batched/debounced) or coalesce concurrent `persistFirstSeq` flushes asynchronously rather than rewriting the entire JSON file synchronously per device.

### 6. [Medium — CPU Ceiling & Client Overhead] 6 Server X25519 Scalar Multiplications per Fetch + Repeated `BoxPrivateKey.Public()` on Client

- **Hot spots:**
  - `core/crypto/sealedbox.go:145-171` (`crypto.Seal` / `sealWithEphemeral` performs 2 X25519 scalar mults per seal). Each PoP bundle fetch calls `crypto.Seal` **3 times** on the server: `pop.Store.Issue` (`core/pop/store.go:136`), `bundle.SealDeviceView` (`server/authority/default_compiler.go:393`), and `bundle.SealDeviceCreds` (`server/authority/default_compiler.go:397`) = **6 X25519 ops/fetch** (`19.11%` of total CPU in `Fetch` profile).
  - `core/crypto/sealedbox.go:191-205` (`crypto.Open` calls `sk.Public()` at line `205` -> `BoxPrivateKey.Public()` at `core/crypto/sealedbox.go:120-127`, recomputing `X25519(sk, basepoint)` on every single decrypt — **`11.66%` of total CPU**, 3 redundant basepoint mults per fetch!).
- **Evidence:** `curve25519.X25519` accounts for **`41.95%` (`5.29 s` of `12.61 s`)** of total CPU samples in `BundleFetchConcurrency`.
- **Fix direction:** Cache/accept precomputed `rpk` in `crypto.Open` (or store `(sk, pk)` on a keypair type) to cut client `Open` X25519 cost in half; consider caching/reusing a per-fetch ephemeral or single-box view+creds only if a future ADR revises wire format (not needed for v1).

### 7. [Medium — Memory Allocation Churn & Double CBOR Encode] `core/cbor` Reflection + `withoutField23` Re-Marshal

- **Hot spots:**
  - `core/bundle/codec.go:39-46` & `core/bundle/codec.go:114-143` (`b.Sign()` calls `b.Encode()`, then `withoutField23` unmarshals the entire bundle into `map[uint64]cbor.RawMessage`, deletes key 23, and re-marshals it; `serveGetBundle` at `server/authority/server.go:1208` then calls `b.Encode()` again — **3 full CBOR marshals + 1 unmarshal** per signed bundle).
  - `core/cbor/cbor.go:108,126,174,180,254` (`cbor.Unmarshal` / `cbor.Marshal` reflection allocations).
- **Evidence:** `1,000` PoP bundle fetches allocated **`361.1 MiB`** (`369.7 KiB/fetch`, ~88x the 4.2 KiB wire payload). In `BundleFetchConcurrency` `alloc_space` (`1,908 MB` total), `cbor.Unmarshal` accounts for `33.84%` (`645.6 MB`) and `fxamacker/cbor.(*encMode).Marshal` accounts for `19.85%` (`378.8 MB`).
- **Fix direction:** In `NetworkBundle.Unsigned()`, marshal a shallow copy with `Signatures: nil` (`omitempty`) directly instead of encode → unmarshal-to-map → delete → re-encode.

### 8. [Medium — Node Sync & Cold Start] `nodeCandidateOps` Cold Decode, Per-Fetch `NodeSlots` Rebuild, and Linear Entity Scan in Node mTLS Auth

- **Hot spots:**
  - `server/authority/server.go:1630-1695` (`nodeCandidateOps` decodes every op in the store on first node fetch: **61–88 ms** cold latency for 2k–3k ops; worse, if `DefaultCompiler.Snapshots != nil`, `server.go:1174` falls back to `s.rawOps()` and `filterNodeOps` at `server/authority/default_compiler.go:316` re-decodes **all** user/device ops on **every** node bundle fetch!).
  - `core/compile/slots.go:103-155` (`compile.NodeSlots` rebuilds `newIndex(st)`, `activeSlots(st, x)`, `resolveAWG`, and 1,000 `creds.UID` calls on every node fetch: **4.7–8.2 ms** warm latency per node fetch).
  - `server/authority/server.go:1547-1575` (`authenticateRequestWithDevice` linearly scans all `ost.Entities` — all 1,000+ users, 1,000+ devices, 1,000+ leases — on every mTLS node request instead of O(1) lookup by `creds.NodeID(edPub)`!).
- **Fix direction:** Look up mTLS nodes directly via `ost.Entities[oplog.EntityKey{Type: oplog.EntityNode, ID: string(derivedID)}]` (O(1) instead of O(N)); use `nodeCandidateOps` even when `Snapshots != nil` (gateway seats don't require raw user ops in `NodeOps`); cache `activeSlots` / `awgAddrs` across node bundle fetches.

### 9. [Low-Medium — Retained Memory Duplication] ~18 MiB Heap for 1,000 Devices (~18 KiB/device)

- **Hot spots:**
  - `core/sync/store.go:177-190` (`MemStore` retains raw bytes in both `opSet` (`oplog.Set.ops`) and `ops` (`opEntry.copies`), plus decoded `*oplog.Op` structs: `+6.4 MiB`).
  - `core/oplog/replay.go:25-36` & `core/oplog/log.go:296-305` (`Replay` retains `acc` + `State.Entities` + `State.Winners`, where each `FieldWinner` holds full `Fields` map copies: `+8.4 MiB`).
- **Projection:** At 1,000 devices, `~18 MiB` live heap is modest and completely safe; at 50,000 devices with AWG leases (~150k ops), linear scaling projects **~900 MiB** live heap (with ~1.8 GiB GC headroom at `GOGC=100`).
