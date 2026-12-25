# Field-test agent

A small program for consenting testers (umbrella issue #29): it runs network
checks sent by the team, reports the results and updates itself. It is not part
of the VPN client, does not enable a VPN and changes no network setting: no
TUN device, system proxy, route, DNS or firewall change. Only the requests of a
`tunnel` check go through a tunnel, which lives inside the process.

| Piece | Where | Runs on |
|---|---|---|
| Agent `fieldagent` | `cmd/fieldagent` | testers' machines (Windows; Linux for tests) |
| Collector `fieldcollector` | `cmd/fieldcollector` | a server of the team |
| Release tool `fieldsign` | `cmd/fieldsign` | an offline machine holding the release key |

## Safety model

* The agent acts only on a manifest with a valid ed25519 signature of the
  release key pinned at build time. The collector holds no signing key: taking
  it over allows withholding or repeating an unexpired manifest, not running
  anything new.
* The manifest sequence number only grows; a manifest lives at most 30 days.
  A fresh installation has no history, so it accepts any unexpired manifest.
  Expiry of a downloaded manifest is judged by the collector's clock, so that a
  wrong clock on the tester's machine does not end updates.
* Checks are typed probes. There is no shell, command or raw engine
  configuration. New behaviour ships as a signed binary.
* Probes refuse loopback, private, link-local and carrier-NAT destinations, so
  the agent cannot be used to look into a tester's home network.
* A tunnel check only asks the node for a public IP literal (`addr`, or the URL
  host), never a name the node would resolve, and no download follows redirects.
  Team nodes must not override that destination from the sniffed SNI or Host.
* The only programs a running agent starts are its own replacement, after its
  signed size and SHA-256 match, and its own previous binary (`netcheck`).
  Installation and removal additionally call the OS scheduler (`schtasks.exe`,
  `systemctl --user`) with fixed arguments; removal on Windows may continue in a
  temporary copy of the agent (not in extended mode).
* Files are written inside the agent directory only. Exceptions: the Linux
  systemd user units, `install.log` next to the downloaded executable during
  installation (steps and errors, never the tester token), and that temporary
  uninstall copy.
* Reports contain build, platform, sequence, time, update events and check
  results with a fixed set of error classes, plus aggregate address-free
  routing diagnostics: whether an active TUN was detected (`vpn`: `tun`,
  `none`, or `unknown`), the route plan (`route_plan`: `no_tun`,
  `no_physical_default`, `binding_ready`, or `query_failed`), whether socket
  binding was accepted (`bind_result`: `accepted`, `failed`, or `skipped`),
  the observed probe path (`probe_path`: `local`, `physical`, or `unknown`),
  and the summary `probe_bypass` (`direct` only when verified `physical`,
  `failed`, `unknown`, or `not-attempted`). Individual check results also
  carry `bind_result` and `probe_path`. No adapter names, interface indexes,
  local addresses, or process names are reported. The tester is identified by
  the token only. The collector does not store client addresses.
* If a TUN is carrying default traffic, network checks try to bind both to
  the physical default-gateway interface and to its local IPv4/IPv6 address.
  This makes the checks describe the tester's ISP connection; the ISP can see
  those probe connections. This applies to `tcp`, `tls`, `udp`, `quic`,
  `https`, and the node connection for `tunnel` checks (`bind_interface` plus
  `inet4_bind_address`/`inet6_bind_address`). Binding is best effort and uses
  no administrator rights. If the physical route cannot be selected or binding
  fails, checks fall back safely to the normal route and report binding as
  failed. The observed path (`local`, `physical`, or `unknown`) is determined
  from observable facts (socket local address, OS route lookup, interface
  forwarding/weak-host-send state, and TCP connect RTT relative to UDP echo
  RTT), never from `setsockopt` acceptance alone. Manifests, reports, and
  updates always use the normal route.

## Updates

Only a higher build number is installed. An interrupted download is resumed.
Before the swap the new binary must pass `selfcheck`: it starts, verifies the
same manifest with its own pinned key, has the announced build number, reads the
configuration and state, can lock, and fetches a manifest from the collector
with its own code. After five failures that binary is not tried again.

After the swap the new build is confirmed by the first run in which it fetched a
manifest itself and finished its checks. The previous binary is restored if

* the new one dies or hangs in three runs without finishing one, or
* it finished eight runs without a manifest while the previous binary
  (`netcheck`) can fetch one. If neither can, the collector is taken to be
  blocked and nothing changes.

Keeping testers reachable across releases:

* The manifest envelope is frozen. Unknown fields of the payload are ignored; a
  check with an unknown type or field is reported as `unsupported` and skipped.
  Neither blocks the update in the same manifest.
* `collectors` in the signed manifest, and `fallback_urls` in the tester file,
  add addresses (full URLs) that are tried after the primary one. Each must
  present the pinned certificate and accept the tester's token.

## Extended mode (Windows, optional)

Chosen at installation, with a second consent (`разрешаю`). It lets later signed
builds do things that need administrator rights, such as routing all traffic in
a test; the current build does not. The task runs with the user's highest
rights. Program, state and update staging live in
`%ProgramFiles%\MeshVPNFieldTest`, owned by the administrators group and writable
only by administrators and SYSTEM; the installing user may read. The agent
verifies this before it runs or starts anything, and refuses otherwise. It is
only offered to a user who is an administrator. In this mode the release key is
an administrator key to every such machine.

## Compiled-in limits

| | |
|---|---|
| Checks per manifest / attempts per check | 50 / 10 |
| Concurrent checks | 4 |
| Timeout per attempt / per run | 30 s / 5 min |
| Downloaded per check / run / day (UTC) | 20 / 50 / 500 MiB |
| Run interval | 15 min to 24 h |

Byte limits count downloaded payload, not handshakes or the agent update
(at most 100 MiB).

## Check types

See [checks.example.json](checks.example.json). `count` repeats a check.

| Type | Fields | Measures |
|---|---|---|
| `tcp` | `addr` | TCP connect |
| `tls` | `addr`, `sni`, `alpn` | TLS handshake; certificate hash and validity are reported, not enforced |
| `udp` | `addr` | echo of a 32-byte datagram (`fieldcollector serve -udp-echo-port`) |
| `quic` | `addr`, `sni`, `alpn` (default `h3`) | QUIC handshake |
| `https` | `url`, `max_bytes`, `addr` (dial override), `sni`, `insecure` | download; partial byte count is kept on failure |
| `tunnel` | `node` (hysteria2 also `obfs_password`, salamander), `url`, `max_bytes`, `addr` (`ip:port`, required if the URL host is a name), `insecure` | download through a `vless`, `trojan`, `hysteria2` or `shadowsocks` node |

A tunnel check carries the node credential to every tester: use dedicated test
credentials and rotate them.

## Build

From the umbrella repository root. Keep the output outside the repository.

```sh
OUT=$HOME/fieldtest && mkdir -p $OUT
go build -o $OUT/ ./lab/cmd/fieldsign ./lab/cmd/fieldcollector

# once, on the offline machine; back the key file up
$OUT/fieldsign keygen -key $OUT/release.key     # prints the public key

PUB=...      # the printed public key
BUILD=1      # integer, raise it for every release
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -tags with_utls,with_quic \
  -ldflags "-s -w -H=windowsgui -X main.releaseKeys=$PUB -X main.build=$BUILD" \
  -o $OUT/fieldagent.exe ./lab/cmd/fieldagent
```

For Linux drop `GOOS=windows` and `-H=windowsgui`. To rotate the release key,
first ship a build with `releaseKeys=OLD,NEW` signed by the old key.

Losing the key means testers must reinstall; leaking it means whoever holds it
and can serve a manifest to testers can run code on their machines.

## Deploy the collector

Copy `fieldcollector` to the server and, as an unprivileged user:

```sh
fieldcollector init -dir ~/fieldtest -host 192.0.2.10 -port 18443
fieldcollector serve -dir ~/fieldtest -udp-echo-port 18444
```

Open the TCP port (and the UDP port if used) in the firewall without touching
other rules. Ports are restricted to 18000-18999. `init` creates a self-signed
certificate, a secret URL path and an empty tester list; agents pin that exact
certificate (valid three years; the pin does not check the date), so keep the
directory. Run `serve` under a service manager.

## Publish checks and updates

```sh
$OUT/fieldsign sign -key $OUT/release.key -in checks.json -out $OUT/data -valid 72h
# with an update:
$OUT/fieldsign sign -key $OUT/release.key -in checks.json -out $OUT/data \
  -build 2 -artifact windows/amd64=$OUT/fieldagent.exe
```

Copy the binaries first and the manifest last, so it never names a missing file:

```sh
rsync -a $OUT/data/bin/ server:fieldtest/data/bin/
rsync -a $OUT/data/manifest.json server:fieldtest/data/
```

Sign again before the manifest expires, or testers stop running checks. Keep
`-build`/`-artifact` in later manifests while some testers may still be on an
older build.

## Testers

For each person, on the server: `fieldcollector add-tester -dir ~/fieldtest -name t01`.
Send `invites/t01/fieldtest.json` and `fieldagent.exe` privately, then delete
the invite. To revoke a tester, delete their line in `testers`.

Tester steps (Windows):

1. Put both files into one folder and double-click `fieldagent.exe`. The program
   is not code-signed, so SmartScreen may ask: "More info", "Run anyway".
   If `fieldtest.json` is missing, a browser-renamed copy is accepted only when
   exactly one file in the folder matches `fieldtest*.json` or
   `fieldtest.json.txt`.
2. Read the Russian description and type `да` to agree. Anything else cancels.
3. Nothing else. A per-user task `MeshVPNFieldTest` is started once immediately
   after registration (a failure of that immediate start is non-fatal) and then
   runs every 15 minutes, no administrator rights (normal mode). Program and
   log: `%LOCALAPPDATA%\MeshVPNFieldTest\`. Installation steps and errors
   (never the tester token) are also written to `install.log` next to the
   downloaded `fieldagent.exe`.
4. To remove: double-click the downloaded file again and choose `1`.

Linux: `./fieldagent install`, `./fieldagent uninstall` (systemd user timer;
directory `~/.local/share/meshvpn-fieldtest`). Checks run while the user's
systemd instance runs.

Reports arrive in `reports/<tester>/*.json` on the collector. Unsent reports are
kept on the tester's machine (newest 200).

## Tests

`fieldagent/e2e_windows_test.go` (build tag `fielde2e`, run by the Windows CI)
installs through the real Task Scheduler and goes through update, rollback and
uninstall in both modes. It builds the agent with the tag `fieldloopback`, which
must never be used for a release.

## Known limits

* Not yet run on a tester's Windows machine; antivirus and SmartScreen behaviour
  is unknown. The UAC prompt and the console windows are not covered by CI.
* A power cut between the two renames of an update leaves no executable; the
  tester has to reinstall.
* Tasks of a logged-on user only: nothing runs while nobody is logged on.
* With one collector address, blocking it stops checks after the manifest
  expires and stops updates until it is reachable again.
* No rate limiting in the collector beyond token authentication, size limits and
  a per-tester storage quota.
