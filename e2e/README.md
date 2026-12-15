# E2E fixture (lab/e2e)

Stock, version-pinned servers that client engines are tested against.
One declarative file describes the lab hosts; one command brings
the fixture up, reports its state or removes it.

| Inbound | Engine | Port (default) | Notes |
|---|---|---|---|
| VLESS + REALITY + Vision (`xtls-rprx-vision`) | Xray | 18443/tcp | |
| VLESS + XHTTP + REALITY, server `mode: auto` | Xray | 18444/tcp | the client picks `stream-up` or `packet-up` |
| Hysteria2 (self-signed cert, pinned by clients) | sing-box | 18445/udp | |
| HTTP sink (`/ping`, `/bytes/<n>`, `POST /upload`) | python3 | 127.0.0.1:18480 | target for proxied test traffic |

Pinned versions: `fixture/versions.env`, checksums: `fixture/SHA256SUMS` (Xray `v26.11.9`,
sing-box `v1.14.9`). REALITY behaviour changed in Xray 26.9.8 (sing-box issue
#4520), so the Xray version is part of every compatibility result; bump it
only together with a new compatibility run.

Why Hysteria2 as the UDP protocol (and not AWG): every candidate client base
(upstream sing-box, sing-box-lx, sing-box-extended) ships a Hysteria2 client,
so the upstream build stays a reference point; AWG exists only in the forks.
The server side is a stock sing-box binary in userspace, while an AWG server
would need the amneziawg kernel module (DKMS) on the lab host.

## Usage

```sh
cp lab/e2e/fixture/servers.example.yaml .private/e2e/servers.yaml   # fill in real hosts
lab/e2e/deploy.sh up            # all servers in the file, or: up <host>
lab/e2e/deploy.sh status
lab/e2e/deploy.sh down          # removes units, /opt/meshvpn-lab/e2e, our ufw rules and the local client params
                                # (alias: --uninstall)
```

`up` is idempotent: binaries are uploaded only when their checksum differs,
configs and units are replaced (and the service restarted) only when their
content changed; a second `up` prints `up: ok` and nothing else.

Env: `E2E_FIXTURE` (default `.private/e2e/servers.yaml` of the main checkout),
`MVL_SSH_CONFIG` (default `.private/ssh_config`), `E2E_CACHE` (download cache,
default `.cache/e2e`, git-ignored).

## What it creates on a host

- `/opt/meshvpn-lab/e2e/` — `bin/` (xray, sing-box), `etc/` (rendered configs,
  0600), `state/` (credentials and the Hysteria2 key pair, 0700),
  `params.env`, `versions.env`, `remote.sh`, `sink.py`.
- systemd units `meshvpn-lab-e2e-{xray,hy2,sink}.service`: `DynamicUser`,
  `ProtectSystem=strict`, `CPUQuota`/`MemoryMax` from the fixture file,
  configs passed via `LoadCredential`.
- Firewall: nothing by default. With `firewall: ufw` in the server block
  (for hosts with a ufw default-drop input policy and existing services),
  `up` appends `ufw allow <port>/<proto> comment meshvpn-e2e` for the three
  public ports (v4 and v6 rules; the sink stays on loopback) and `down`
  deletes exactly the rules with that comment on those ports. Other rules
  are never reordered, reloaded or reset; a port already opened by a foreign
  rule is left alone.
- Nothing else: no sysctls, no interfaces.

Before installing, `remote.sh` refuses to continue if a fixture port is held by
a process outside the `meshvpn-lab-e2e-*` units, or if the host has less than
512 MiB RAM available or 1 GiB free on `/opt`.

## Credentials

Generated on the host at the first `up` after a `down` (Xray UUID, REALITY
x25519 key pair and short id, random XHTTP path, Hysteria2 password and
self-signed certificate). They stay in `/opt/meshvpn-lab/e2e/state`; `deploy.sh`
copies what a client needs to `.private/e2e/<name>/client.json` (0600). Nothing
secret is ever written to tracked files. `down` destroys them.

## Adding a host

1. Add a `Host` entry to `.private/ssh_config` and a server block to
   `.private/e2e/servers.yaml` (copy an example block).
2. Read-only inventory first (`ss -tulpn`, `nft list ruleset`, `free`, `df`);
   if the host has a firewall, the fixture ports need rules in `inet meshvpn` (or `firewall: ufw`).
3. `lab/e2e/deploy.sh up <host>`, then run the compatibility matrix against it
   (`lab/spikes/s6-client-engine/matrix.sh <host>`).

When deploying onto hosts carrying other services, verify active services and listening ports before and after changes (`ss -tulpn`, `ufw status numbered`), using a separate private fixture file if needed (`E2E_FIXTURE=.private/e2e/servers.multi.yaml`).

## Fault scenarios

`scenarios/*.env` describe baseline faults declaratively (censor rule from
`lab/censor/scenarios`, fault time, duration, acceptance limits).

```sh
lab/e2e/run-scenario.sh ip-block --client-cmd "$PWD/lab/e2e/baseline-client.sh"
```

`run-scenario.sh` starts the rootless local censor (`lab/censor/local.sh`), runs
the client command inside it with `MESHVPN_E2E_SOCKS=127.0.0.1:<port>` (the
client must serve SOCKS5 there), runs `lab/meter` (short probes to the fixture
sink `/ping` every 200 ms) and a bulk probe (256 KiB downloads) through it,
applies the fault at `FAULT_AT` and checks: short gap p95 <= 3 s, every outage
(including one still open at the end) <= 5 s, and for `freeze-tcp` a completed
bulk download at least every 10 s. Exit 0 GREEN, 1 RED, 2 error. Reports land in
`--out` (default: a new temp dir).

Addressing: the censored address defaults to `public_addr` of `--server`;
set `E2E_TARGET_IP` to whatever the client actually dials (a server reached
through an intermediate node). `baseline-client.sh` honours `E2E_SERVER_ADDR`
/ `E2E_SERVER_PORT` / `E2E_SNI` for the same reason. If the test host already
runs an unrelated VPN/proxy that captures flows, foreign SNIs may hang outside the lab censor; the baseline client therefore uses the first `extra_server_names` entry.

`baseline-client.sh` is stock Xray with a single REALITY-Vision outbound and no
switching; its config is generated from `.private/` into a temp dir. Typical baseline results on a single fixture:

| Scenario | Baseline result |
|---|---|
| `ip-block` | RED: outage open until the end, 30.5 s |
| `sni-block` | RED: outage open until the end, 30.5 s |
| `freeze-tcp` | RED: short probes unaffected (< 16 KB each), bulk downloads stop for 31 s |
| `recover` | RED: one 15.2 s gap (waits out the 15 s block) |

### Several servers and repeated runs

`run-scenario.sh --servers server-a,server-b` exports `E2E_SERVERS` to the client
(`meshvpn-client.sh` then builds one path set per server, ids `<server>.<path>`).
Scenario key `TARGET`: `all` (sni-block, freeze-tcp) censors every server
address, `active` (ip-block, recover) only the server behind the client's TCP
primary at the fault time (tracked from the client's switch log and handed to
`lab/censor/local.sh --target-file`). The censor runs in the rootless pasta
namespace: the host firewall and LAN SSH are never touched, the rules die with
the run.

Each run writes `meta.json` (scenario, servers, scripts commit, binary
revision and sha256) and `run.json` (`summarize.py run`: switch time, worst
short outage, longest bulk stall, switches after the lift). On a client host:

```sh
# controller: install lab/ of HEAD, the binary, the meter and client params on the client test host
E2E_FIXTURE=.private/e2e/servers.multi.yaml lab/e2e/client-sync.sh <client-host> --bin /tmp/meshvpn
# client test host (~/meshvpn-e2e/bench): 10 runs per scenario, one lab lock per run
lab/e2e/matrix.sh --out out/m1 --runs 10 --servers server-a,server-b --lock ~/meshvpn-e2e/.lab.lock
python3 lab/e2e/summarize.py table out/m1/*/run-*     # p50/p95/max per scenario
```

`meshvpn-client.sh` runs our client (`meshvpn run`) with paths built from the
fixture (`meshvpn fixture-config`). First field results (sni-block GREEN; freeze-tcp GREEN only without the alternative-SNI paths; ip-block
and recover need a second server address).

## System-wide client: `meshvpn up`

`meshvpn-tun.sh` runs `meshvpn up` (TUN, kill switch, DNS redirect, IPv6 block) on a real
test host with sudo, not in the rootless censor, and checks with `leakcheck.sh` that nothing
leaves the physical interface outside the engine's entry endpoints: in steady state, while
the primary entry is blackholed (forced path switch), and after `kill -9`; then `meshvpn
down`. `meshvpn-unit.sh` does the same for the systemd unit (start, SIGKILL with
Restart=on-failure, clean stop). Both arm a transient `meshvpn-deadman-*` timer that runs
`meshvpn down` first, and must run under the lab lock:

```sh
flock ~/meshvpn-e2e/.lab.lock lab/e2e/meshvpn-tun.sh --out DIR
flock ~/meshvpn-e2e/.lab.lock lab/e2e/meshvpn-unit.sh --unit-file client/packaging/systemd/meshvpn.service
```

`leakcheck.sh --lan CIDR` and the reply direction of connections opened from outside (the
SSH session driving the test) are counted apart (`lan=`, `replies=`); DNS and IPv6 never
are.
