# Field-test agent

A small program for consenting testers (umbrella issue #29): it runs network
checks sent by the team, reports the results and updates itself. It is not part
of the VPN client, does not enable a VPN and changes no network setting.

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
* Checks are typed probes. There is no shell, command or raw engine
  configuration. New behaviour ships as a signed binary.
* Probes refuse loopback, private, link-local and carrier-NAT destinations, so
  the agent cannot be used to look into a tester's home network.
* A tunnel check only asks the node for a public IP literal (`addr`, or the URL
  host), never a name the node would resolve, and no download follows redirects.
  Team nodes must not override that destination from the sniffed SNI or Host.
* The only program a running agent starts is its own replacement, after its
  signed size and SHA-256 match. Installation and removal additionally call the
  OS scheduler (`schtasks.exe`, `systemctl --user`) with fixed arguments; removal
  on Windows may continue in a temporary copy of the agent.
* Files are written inside the agent directory only. Exceptions: the Linux
  systemd user units and that temporary uninstall copy.
* Reports contain build, platform, sequence, time, update events and check
  results with a fixed set of error classes. The tester is identified by the
  token only. The collector does not store client addresses.

Updates: only a higher build number is installed. Before the swap the new binary
must pass `selfcheck` (starts, verifies the same manifest with its own pinned
key, has the announced build number, reads the configuration). After the swap,
if it dies or hangs in three runs without finishing one, the previous binary is
restored. A rejected or rolled-back binary is not tried again.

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
| `tunnel` | `node`, `url`, `max_bytes`, `addr` (`ip:port`, required if the URL host is a name), `insecure` | download through a `vless`, `trojan`, `hysteria2` or `shadowsocks` node |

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
2. Read the Russian description and type `да` to agree. Anything else cancels.
3. Nothing else. A per-user task `MeshVPNFieldTest` runs it every 15 minutes, no
   administrator rights. Program and log: `%LOCALAPPDATA%\MeshVPNFieldTest\`.
4. To remove: double-click the downloaded file again and choose `1`.

Linux: `./fieldagent install`, `./fieldagent uninstall` (systemd user timer;
directory `~/.local/share/meshvpn-fieldtest`). Checks run while the user's
systemd instance runs.

Reports arrive in `reports/<tester>/*.json` on the collector. Unsent reports are
kept on the tester's machine (newest 200).

## Known limits

* Not yet run on a real Windows machine; antivirus behaviour is unknown.
* A power cut between the two renames of an update leaves no executable; the
  tester has to reinstall.
* The collector is one address: if it is blocked, agents repeat the cached
  manifest until it expires and keep the reports, but get no updates.
* No rate limiting in the collector beyond token authentication, size limits and
  a per-tester storage quota.
