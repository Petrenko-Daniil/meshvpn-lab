# Censorship emulation stand (lab/censor)

Verification layer 4 from `docs/adr/0002-verification-first.md`: replay state-DPI
censorship behaviours (packet drops, flow freezing, SNI drops/resets) against
real traffic in a closed, disposable topology.

```
mvl-client [mvl-c0]──veth──[mvl-c1] mvl-censor [mvl-s1]──veth──[mvl-s0] mvl-server
10.213.1.2                 10.213.1.1        10.213.2.1          10.213.2.2 (target)
                                                                 10.213.2.3 (other)
```

- Three network namespaces joined by plain veth pairs. **No Linux bridge**: on
  hosts with Docker, `br_netfilter` and Docker's FORWARD policy would otherwise
  see lab traffic.
- All addresses, routes, sysctls (`ip_forward`, `nf_conntrack_acct`) and the
  nftables table `inet mvl_censor` (plus `iptables` FORWARD rules for
  `sni-block`) live inside the lab namespaces. The host netns, its firewall
  and Docker are never touched.
- `mvl-server` already configures two addresses on `mvl-s0`: `10.213.2.2`
  (`SERVER_IP`) and `10.213.2.3` (`SERVER_ALT_IP`). `ip-block` and
  `freeze-per-ip` use `SERVER_ALT_IP` as the unblocked negative control.
- TSO/GSO/GRO are disabled on every veth so the censor sees wire-sized packets
  (otherwise a single 64 KB aggregate overshoots any byte threshold).
- Setup and teardown are idempotent; `run.sh` always tears down on exit.

## Egress mode (real client engines against the host's public address)

```
mvl-client ── mvl-censor ──[mvl-e0]──veth──[mvl-e1] host netns: public address (lab/e2e fixture)
```

`TOPOLOGY=egress` adds one veth pair into the host netns (`mvl-e1`,
`10.213.3.1/30`; censor side `mvl-e0`, `10.213.3.2/30`). `mvl-censor` routes
the client to it and masquerades the client in its own table `ip mvl_egress`.
The host only gets an address on `mvl-e1`: packets to its own public address
are delivered locally, replies go back over the connected /30. No
`ip_forward`, NAT or firewall change in the host netns, so the client reaches
**only addresses local to the host** — the `lab/e2e` fixture on the host's public
address — not the internet beyond it. A true hairpin through the provider would
need forwarding and NAT in the host netns, which host isolation rules forbid. The censor rules see the real public address as the destination
(`TARGET=public`, auto-detected from the default route; override with
`MVL_PUBLIC_IP`). Teardown removes `mvl-e1` together with the namespaces.

With `CHECK=external` the command after `--` runs inside `mvl-client` and
brings its own traffic; `run.sh` prints its output, reports RST/ICMP seen by
the client as info and exits with the command's exit code. Scenario keys can
be overridden on the command line:

```sh
sudo ./run.sh egress-sni-block BLOCKED_SNI=<reality server_name> -- <command...>
```

Compatibility tests use this to run sing-box based clients behind the censor
(`lab/spikes/s6-client-engine/censor.sh`).

## Local rootless mode (`local.sh`)

For a developer machine without root: `local.sh` runs a command inside a
user + network namespace created by `pasta` (passt), which gives the namespace
real upstream connectivity through userspace sockets of the calling user. The
censor rules are applied inside that namespace to its own traffic (nftables
`output`/`input` hooks, `iptables` for `sni-block`, `tc netem` on the
namespace uplink). Nothing changes in the host netns; the rules die with the
namespace. Needs `pasta`, `nft`, `iptables` (nft backend, `xt_string`), `tc`,
unprivileged user namespaces.

```sh
lab/censor/local.sh check          # self-test against public hosts, prints PASS/FAIL per rule
lab/censor/local.sh run --scenario freeze-tcp FREEZE_DIRECTION=reply FREEZE_THRESHOLD=17000 \
    --target-ip 192.0.2.10 --at 10 --clear-after 30 --events /tmp/ev.jsonl -- <client and meter...>
lab/censor/local.sh rules --scenario ip-block --target-ip 192.0.2.10   # print the nft ruleset only
```

- Scenario files are the same as for `run.sh`; topology/check keys (`TOPOLOGY`,
  `TARGET`, `CHECK`, `EXPECT*`, ...) are ignored, the target comes from
  `--target-ip` (repeatable, comma list). Supported `RULE`s: `none`, `freeze`,
  `freeze-per-ip`, `sticky`, `ip-block`, `sni-block`, `udp-whitelist`
  (local-only, below). Local-only key `NETEM` (`tc netem` arguments, e.g.
  `NETEM="delay 300ms loss 5%"`).
- `RULE=sticky` mirrors `run.sh`'s `(ip, port)` dynamic-set freeze, rendered
  across `local.sh`'s `output`/`input` hooks instead of one `forward` chain.
  Rootless mode has no separate client/server netns: client and server share
  one loopback device, so every packet of a flow (the client's own data *and*
  the server's replies) passes through **both** hooks as it loops back.
  Without a direction qualifier, the dynamic-set `add` could key off whichever
  side's packet happened to trip the threshold on that hook, occasionally
  freezing the client's own source address instead of the server's; both the
  `freeze-per-ip` and `sticky` rules use `ct direction original` (output hook)
  / `ct direction reply` (input hook) to pin each hook to the packet direction
  it represents. Exercising this in a loopback-only test also needs the
  client to bind a source address distinct from the target address (so the
  client's own loopback identity cannot alias a frozen target IP) — `tcp-client`
  and `tls-client` in `lib/traffic.py` take `--bind IP` for this.
- `RULE=udp-whitelist` (local-only, scenario `udp-whitelist`) approximates an
  entropy-based / protocol-whitelist DPI policy: instead of matching a known
  bad signature, it blocks a UDP flow toward `--target-ip` unless its first
  packet (conntrack `new`) falls in the QUIC v1 long-header byte range
  (`0xc0-0xff`, i.e. "looks like a recognized protocol handshake"). nftables
  cannot compute entropy or run a general classifier in-kernel, so this
  single first-byte range check is the closest feasible in-kernel proxy for
  that policy class; a real entropy/whitelist classifier would need a
  userspace helper bridged via `NFQUEUE`. Used by
  `lab/spikes/s12-salamander-dpi` (issue #28) to compare plain Hysteria2
  (QUIC-looking Initial, passes) against salamander-obfuscated Hysteria2
  (uniformly random first byte, mostly blocked) under this policy.
- `freeze` without `--target-ip` freezes every non-loopback flow; `sni-block`
  without it matches any destination (`SNI_PORT=any` by default here).
- `--at N` applies the rules N s after the command started, `--clear-after M`
  removes them M s later (recovery), `--events FILE` appends JSON Lines
  (`censor-apply`, `censor-clear`) usable as `meter run -events`.
- Exit code is the command's. Loopback traffic is never censored, so a client
  and `meter` talking over `127.0.0.1` inside the namespace work as usual.
- The self-test uses `speed.cloudflare.com` (large body) and `www.google.com`
  (control); override with `MVL_CHECK_HOST`, `MVL_CHECK_URL`, `MVL_CONTROL_HOST`.

Verified (rootless `local.sh`): `check` PASS — blocked SNI
hangs while the real SNI answers; download frozen at ~9.5–10 KB of body (reply
IP bytes > 17000) vs 1 MB without the rule; IP-blocked host unreachable while
the control host answers; netem `delay 300ms` raises TCP connect 0.07 s ->
0.73 s. Caveat: if the host runs an existing VPN or transparent proxy, foreign
SNIs may hang even without local rules — the self-test checks the no-rule
control first.

## Running

The stand needs root and `ip`, `nft`, `iptables`, `ethtool`, `tcpdump`,
`python3` on the lab host (Ubuntu 24.04). From the repo:

```sh
lab/censor/deploy.sh                                        # copy to <host>:/opt/meshvpn-lab/censor
lab/censor/deploy.sh baseline freeze-tcp ip-block           # copy and run scenarios
lab/censor/deploy.sh freeze-per-ip sticky sni-block         # run multi-flow/SNI scenarios
```

`deploy.sh` reads `MVL_SSH_CONFIG` (default `.private/ssh_config`),
`MVL_HOST` (target host alias) and `MVL_DIR` (default `/opt/meshvpn-lab`).
On the lab host: `sudo ./run.sh <name>` or `sudo ./run.sh path/to/file.env`.
Exit code 0 means the scenario behaved as specified, 1 means it did not,
2 means a usage or scenario-file error.

## Scenarios

| Scenario | Rule in mvl-censor | Check / Expected outcome | Status |
|---|---|---|---|
| `baseline` | none | 1 MiB TCP stream arrives intact (`PASS`, 1048576 bytes) | PASS: 1048576 bytes |
| `freeze-tcp` | `ct original ip daddr <server> ct reply bytes > 17000 drop` | Stream stalls with 14–20 KB received, no RST | PASS: 15928 bytes (11×1448), stall after 5 s, 0 RST |
| `freeze-udp` | same, `meta l4proto udp` | 1000-byte datagrams stop at 14–20 KB | PASS: 16 datagrams / 16000 bytes |
| `ip-block` | `ip daddr <server> drop`, `ip saddr <server> drop` | Target connect times out; control IP `10.213.2.3` transfers fully | PASS: connect timeout 3 s; 262144/262144 via 10.213.2.3 |
| `freeze-per-ip` | `set frozen_ip { type ipv4_addr; flags dynamic,timeout; }` + `ct reply bytes > 17000 add @frozen_ip { ... timeout 120s }` + drop `ip saddr`/`daddr @frozen_ip` | Flow 1 stalls at 14–20 KB; new flows to same IP (port 8443 and 8444) time out with 0 bytes; control IP `10.213.2.3` transfers fully | PASS (rootless `local.sh`): trigger 16384 B (stall); same ip:port and alt port both connect-timeout (0 B); control IP full 1048576/1048576 B |
| `sticky` | `set frozen_ip_port { type ipv4_addr . inet_service; flags dynamic,timeout; }` + `ct reply bytes > 17000 add @frozen_ip_port { ... timeout 120s }` | Flow 1 to `:8443` stalls at 14–20 KB; second flow to `:8443` times out; flow to `:8444` on same IP transfers fully | PASS (rootless `local.sh`): trigger 16384 B (stall); same ip:port connect-timeout (0 B); alt port `:8444` connects and receives 16384 B before itself stalling (own independent 17000 B threshold) rather than being blocked outright — this is the spec's actual `EXPECT_MIN/MAX_BYTES` check, not a full 1 MiB transfer |
| `egress-baseline` | none, `TOPOLOGY=egress`, `CHECK=external` | control for external commands | active |
| `egress-sni-block` | `sni-block` on any port (`SNI_PORT=any`) toward the public address | external command | active |
| `egress-freeze-tcp` / `egress-freeze-udp` | `freeze` (reply bytes > 17000) toward the public address, TCP / UDP | external command | active |
| `sni-block` | `iptables -A FORWARD -p tcp -d <server> --dport 8443 -m string --algo bm --string blocked.example.test -j CONNMARK --set-mark 1` + `connmark --mark 1 -j DROP` (fallback: direct `-j DROP`) | TLS ClientHello with `allowed.example.test` is echoed completely; ClientHello with `blocked.example.test` stalls/resets with 0 echoed bytes after TCP connect | PASS (rootless `local.sh`): allowed SNI echoed 85/85 B; blocked SNI connected, stalled with 0 B echoed |

Every run also captures RST and ICMP packets at the client interface; any such
packet fails the scenario (the TSPU drops silently). A scenario that expects a
stall fails when run without rules (checked by hand), so the checks are not
vacuous.

Why the reply direction: field observations report "~25 packets / ~16 KB payload"
toward the client. Counting IP bytes server → client with a 17000 threshold
lets 11 full segments (15928 payload bytes) through; counting both directions
mixes in ACK overhead and depends on the client's ACK pattern.

Why `iptables -m string --algo bm` for `sni-block`: nftables `@th` / `@ih`
payload expressions match at fixed bit offsets, which is fragile across varying
TLS ClientHello layouts, and mainline nftables lacks a general Boyer–Moore
substring scan. Using `iptables -m string --algo bm` (paired with `connmark` to
drop the whole flow) inside `mvl-censor` avoids a userspace `NFQUEUE` helper
while keeping all rules isolated inside the disposable `mvl-censor` namespace.

## Traffic generator (`lib/traffic.py`)

`lib/traffic.py` uses Python stdlib only and supports:

- `tcp-server` / `tcp-client`: multi-threaded TCP stream server and probe client.
- `udp-server` / `udp-client`: fixed-size UDP datagram stream server and client.
- `echo-server` / `tls-client`: multi-threaded TCP echo server and fake TLS
  ClientHello client (`--sni <hostname>` inserts the SNI into a static,
  well-formed ClientHello byte template and reads the echoed reply).

## Adding a scenario

Create `scenarios/<name>.env`. It is `KEY=VALUE` data: `run.sh` parses it and
never executes it; unknown keys are rejected.

| Key | Values | Default | Meaning |
|---|---|---|---|
| `DESCRIPTION` | text | | printed in the header |
| `RULE` | `none`, `freeze`, `freeze-per-ip`, `sticky`, `ip-block`, `sni-block` | `none` | rule set to render in `mvl-censor` |
| `TARGET` | `server`, `server-alt`, `public` | `server` | censored address (`10.213.2.2` / `.3`, or the host's public IPv4 with `TOPOLOGY=egress`); the other one is the control |
| `TOPOLOGY` | `closed`, `egress` | `closed` | `egress` adds the veth to the host netns (see Egress mode) |
| `SNI_PORT` | port or `any` | `8443` | destination port matched by `sni-block` |
| `PROTO` | `tcp`, `udp` | `tcp` | protocol of the rule and of the traffic |
| `FREEZE_METRIC` | `bytes`, `packets` | `bytes` | conntrack counter compared with the threshold |
| `FREEZE_DIRECTION` | `both`, `original`, `reply` | `both` | which direction's counter (`reply` = server → client) |
| `FREEZE_THRESHOLD` | integer | `16384` | packets/flows are frozen once the counter exceeds this |
| `FREEZE_SECONDS` | integer | `120` | dynamic set timeout for `freeze-per-ip` and `sticky` |
| `ALT_PORT` | integer | `8444` | second server port used by `freeze-per-ip` and `sticky` |
| `BLOCKED_SNI` | hostname | `blocked.example.test` | SNI string dropped by `sni-block` |
| `ALLOWED_SNI` | hostname | `allowed.example.test` | SNI string allowed by `sni-block` |
| `CHECK` | `stream`, `reachability`, `freeze-per-ip`, `sticky`, `sni-block`, `external` | `stream` | verification workflow executed by `run.sh` (`external`: the command after `--`) |
| `TOTAL_BYTES` | integer | `1048576` | bytes the server sends per connection (UDP: rounded down to 1000-byte datagrams) |
| `STALL_SECONDS` | number | `5` | no data for this long counts as a stall |
| `CONNECT_TIMEOUT` | number | `3` | TCP connect timeout |
| `EXPECT` | `complete`, `stall`, `blocked` | `complete` | expected outcome |
| `EXPECT_MIN_BYTES`, `EXPECT_MAX_BYTES` | integer | `0` | window for `EXPECT=stall` / trigger flow |

A new kind of censorship (throttling, UDP blackhole, whitelist) needs a new
`RULE` value: add a branch to `render_rules` in `run.sh` and, if needed, a new
mode in `lib/traffic.py`.

## Results tracking

Record transport × scenario runs using the matrix template in
`results/README.md`.

## Open issues / next steps

- Not yet emulated: UDP throttling (`tc` in `mvl-censor`), UDP blackhole by
  port, whitelists, CIDR blocks (`ip daddr <cidr>`).
- Real transports: `lab/spikes/s6-client-engine` runs sing-box based
  clients behind the egress scenarios; other scenarios (`freeze-per-ip`,
  `sticky`, `ip-block`) have no egress variant yet.
- IPv4 only.
