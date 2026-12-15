#!/usr/bin/env bash
# The systemd unit of the client (client/packaging/systemd/meshvpn.service)
# on a real test host: Type=notify start, SIGKILL -> the kill switch
# stays and Restart=on-failure re-adopts it, clean stop -> everything is
# removed by ExecStopPost. The unit is installed as a transient copy
# (/run/systemd/system/meshvpn-e2e.service, binary and paths in
# /run/meshvpn-e2e) and removed at the end.
#
#   flock ~/meshvpn-e2e/.lab.lock lab/e2e/meshvpn-unit.sh --unit-file FILE
#
# Env: MESHVPN_BIN, E2E_FIXTURE, E2E_SERVER, E2E_CLIENT_JSON as in
# meshvpn-tun.sh. Exit: 0 all checks passed, 1 a check failed, 2 setup error.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
main_root="$(cd "$(git -C "$here" rev-parse --path-format=absolute --git-common-dir)/.." && pwd)"
private="$main_root/.private"
server="${E2E_SERVER:-server-a}"
fixture="${E2E_FIXTURE:-$private/e2e/servers.yaml}"
client_json="${E2E_CLIENT_JSON:-$private/e2e/$server/client.json}"
bin="${MESHVPN_BIN:-$here/../../bin/meshvpn}"
unit_file="$here/../../client/packaging/systemd/meshvpn.service"
ping_url="${E2E_PING_URL:-https://www.google.com/generate_204}"
leak="$here/leakcheck.sh"
unit=meshvpn-e2e
dir=/run/meshvpn-e2e

die() { echo "meshvpn-unit: $*" >&2; exit 2; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --unit-file) unit_file="${2:?}"; shift 2 ;;
    *) die "unknown argument $1" ;;
  esac
done
[[ -x "$bin" && -f "$unit_file" ]] || die "need the meshvpn binary and the unit file"
sudo -n true 2>/dev/null || die "needs passwordless sudo"
fail=0
check() { if [[ "$2" == 0 ]]; then echo "CHECK ok   $1"; else echo "CHECK FAIL $1"; fail=1; fi; }
fetch() { curl -sS -o /dev/null --max-time "${1:-6}" -w '%{http_code}' "$ping_url" 2>/dev/null || true; }

deadman="meshvpn-deadman-$RANDOM"
sudo systemd-run --quiet --on-active=8min --unit="$deadman" /bin/sh -c \
  "systemctl stop $unit; '$bin' down; rm -f /run/systemd/system/$unit.service; systemctl daemon-reload; nft delete table inet meshvpn_leakcheck; exit 0"
echo "deadman: $deadman.timer armed for 8min"
cleanup() {
  set +e
  sudo systemctl stop "$unit" 2>/dev/null
  sudo "$bin" down
  sudo "$leak" stop
  sudo rm -f "/run/systemd/system/$unit.service"; sudo systemctl daemon-reload
  sudo systemctl reset-failed "$unit" 2>/dev/null
  sudo rm -rf "$dir"
  sudo systemctl stop "$deadman.timer" 2>/dev/null
  sudo systemctl reset-failed "$deadman.service" 2>/dev/null
}
trap cleanup EXIT

eval "$(python3 "$here/fixture/fixture.py" "$fixture" env "$server")"
sudo install -d -m 0700 "$dir"
"$bin" fixture-config "$client_json" --sni "$REALITY_SNI" | sudo install -m 0600 /dev/stdin "$dir/paths.json"
sudo install -m 0755 "$bin" "$dir/meshvpn"
sed -e "s#/usr/bin/meshvpn#$dir/meshvpn#g" -e "s#/etc/meshvpn/paths.json#$dir/paths.json#" "$unit_file" |
  sudo install -m 0644 /dev/stdin "/run/systemd/system/$unit.service"
sudo systemctl daemon-reload
mapfile -t allow < <(sudo cat "$dir/paths.json" | python3 -c '
import json, sys
for p in json.load(sys.stdin)["paths"]:
    o = p["outbound"]
    proto = "udp" if o["type"] in ("hysteria", "hysteria2", "tuic") else "tcp"
    addr, port = o["server"], o["server_port"]
    print("--allow"); print(f"{addr}:{port}/{proto}")')
mapfile -t lan < <(ip -4 -o addr show | awk '$2 != "lo" && $2 != "mvtun0" {print "--lan\n" $4}' |
  python3 -c '
import ipaddress, sys
for l in sys.stdin:
    l = l.strip()
    print(l if l == "--lan" else ipaddress.ip_interface(l).network)')

t0=$(date +%s.%N)
rc=0; sudo systemctl start "$unit" || rc=$?
check "start (Type=notify, $(awk -v a="$(date +%s.%N)" -v b="$t0" 'BEGIN {printf "%.1f", a - b}') s to READY)" $rc
# Counted from READY: before it the host's own traffic is not the client's.
# Geo-split is on by default: its marked direct packets are not leaks.
sudo "$leak" start --tun mvtun0 "${allow[@]}" "${lan[@]}" --direct-mark 0x4d57
r="$(fetch)"; check "active, HTTPS through the TUN ($r)" "$([[ "$(systemctl is-active "$unit")" == active && "$r" == 204 ]]; echo $?)"
pid1="$(systemctl show -p MainPID --value "$unit")"
sudo systemctl kill -s KILL "$unit"; sleep 0.3
rc=0; sudo nft list table inet meshvpn_client >/dev/null 2>&1 || rc=1; check "SIGKILL: kill switch stays" $rc
r="$(fetch 1)"; check "SIGKILL: no traffic while restarting ($r)" "$([[ "$r" != 204 ]]; echo $?)"
for _ in $(seq 1 30); do [[ "$(systemctl is-active "$unit")" == active ]] && break; sleep 0.5; done
pid2="$(systemctl show -p MainPID --value "$unit")"
sleep 2
r="$(fetch)"
check "Restart=on-failure re-adopted the kill switch (pid $pid1 -> $pid2, restarts=$(systemctl show -p NRestarts --value "$unit"), HTTPS $r)" \
  "$([[ "$pid1" != "$pid2" && "$r" == 204 ]]; echo $?)"
c="$(sudo "$leak" read)"; echo "leakcheck READY..restart: $c"
check "0 leaks through SIGKILL and restart" "$([[ "$c" == "leaks=0 "* && "$c" == *" dns=0 ipv6=0 "* ]]; echo $?)"
rc=0; sudo systemctl stop "$unit" || rc=$?
check "clean stop (Result=$(systemctl show -p Result --value "$unit"))" $rc
rc=0; sudo nft list table inet meshvpn_client >/dev/null 2>&1 && rc=1; check "stop: kill switch removed" $rc
rc=0; ip rule | grep -q 0x4d56 && rc=1; check "stop: policy rules removed" $rc
r="$(fetch)"; check "stop: direct internet works ($r)" "$([[ "$r" == 204 ]]; echo $?)"
echo "result: $([[ $fail == 0 ]] && echo PASS || echo FAIL)"
exit "$fail"
