# Windows client: manual acceptance

A five-minute checklist for the Windows client (`client/platform/windows`) once the
Windows test VM exists. Until then the code is only cross-compiled and unit-tested
on Linux; this list is the first real run. Record the results in the pull request or issue that tracks the Windows client.

Design of what is checked: `docs/CLIENT.md` §11.5.

## Setup (once)

- Windows 10/11 x64 VM, isolated from the developer PC's own tunnel.
- Admin PowerShell. Copy `bin/windows-amd64/meshvpn.exe` (from `make build`) to
  `C:\Program Files\MeshVPN\` and a path config to `C:\ProgramData\MeshVPN\paths.json`
  (at least two paths with different entries; entries are IP literals).
- Leak monitor on the VM's physical adapter, started before the checklist. Either:
  - pktmon (built in): `pktmon start --capture --comp nics --pkt-size 0 -f C:\leak.etl`, and at
    the end `pktmon stop; pktmon etl2pcap C:\leak.etl -o C:\leak.pcapng`, then open it in
    Wireshark; or
  - Wireshark on the host side of the VM bridge (preferred: it also sees what the VM's own
    stack would hide).
- Wireshark display filter for a leak: `!(ip.addr in {<entry1> <entry2>}) && !arp && !(ip.dst == 255.255.255.255) && !(ip.src == 0.0.0.0) && !(ip.dst in {224.0.0.0/4}) && !(ipv6.dst in {ff00::/8})`
  plus the LAN prefix if `--lan` allows it. **Pass = zero matching packets** (DHCP and
  neighbour discovery are expected and excluded above).

## Checklist (≈ 5 minutes)

| # | Step | Pass when |
|---|------|-----------|
| 1 | `meshvpn service install --log-level info` then `meshvpn service start` | Service `MeshVPN` is Running; `C:\ProgramData\MeshVPN\meshvpn.log` has `kill switch installed` then `up` |
| 2 | Browse to a site, `curl https://ifconfig.me` | Exit IP is the path's exit, not the VM's ISP address |
| 3 | `Resolve-DnsName example.com`; `nslookup example.com 8.8.8.8`; `Get-DnsClientServerAddress` | Answers arrive; the leak capture shows no UDP/TCP 53 or 853 on the physical adapter; the TUN `mvtun0` lists only `198.18.0.3` |
| 4 | `curl -6 https://ifconfig.co` (on a network with IPv6) | Fails quickly; no IPv6 packet except ND/DHCPv6 in the capture |
| 5 | Switch path: block the active entry (on the VM host: drop traffic to its IP), keep a download running | The log shows a switch; the download continues or reconnects; no packet to anything but the entries |
| 6 | Crash: `taskkill /F /IM meshvpn.exe` | During the restart gap (5 s) `curl https://example.com` fails, capture stays clean; after the restart the service is Running again and traffic flows (the filters were taken over) |
| 7 | `wfp` state while running: `netsh wfp show filters` (writes `filters.xml`) | Filters named `MeshVPN ...` exist in the `MeshVPN` sublayer |
| 8 | `meshvpn service stop` | Network open without the tunnel; `netsh wfp show filters` has no `MeshVPN` filters; `route print` has no `/32` routes to the entries and no `0.0.0.0/1` |
| 9 | Crash again then clean up by hand: `meshvpn service start`, `taskkill /F /IM meshvpn.exe`, `meshvpn service stop`, `meshvpn down` | After `down`: network open, no `MeshVPN` filters, no entry routes, `C:\ProgramData\MeshVPN\routes.json` gone |
| 10 | `meshvpn service uninstall` | Service gone; network open |

Optional (not part of the five minutes): reboot with the service installed but stopped after
a crash — the host must stay closed until `meshvpn service start` or `meshvpn down`
(persistent WFP filters survive a reboot by design).

## Known gaps to watch

- Netsh messages are matched in English for "not found"; on a localised Windows check that
  `down` still succeeds (it ignores route deletion errors).
- A change of the default gateway (another Wi-Fi) does not move the entry routes: the client
  fails closed until restart. Note how it behaves.
- The service reports Running before the tunnel is attached; a start failure shows up as a
  restart loop in the log.
