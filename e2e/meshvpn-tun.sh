#!/usr/bin/env bash
# System-wide e2e for `meshvpn up`: TUN, kill switch, DNS, IPv6,
# a forced path switch and kill -9, with leakcheck.sh counting every packet
# that leaves outside the tunnel. Runs ON the test host (a real Linux
# machine with sudo, e.g. a spare client host), not in the rootless censor: the
# client changes the host's routing and firewall.
#
#   lab/e2e/meshvpn-tun.sh [--out DIR] [--deadman 10min]
#
# Hold the lab lock around it: flock ~/meshvpn-e2e/.lab.lock lab/e2e/meshvpn-tun.sh
#
# Safety: before anything is applied a transient systemd timer
# (meshvpn-deadman-*) is armed that runs `meshvpn down` and removes the
# block and leakcheck tables, so the host recovers even if the session
# that drives the test is lost. Replies to connections opened from the
# LAN (the SSH session) stay allowed by `up` (--inbound-replies, --lan).
#
# Phases (each followed by a leakcheck read):
#   steady   traffic through the TUN only (no proxy settings): curl, bulk
#            download, DNS to a LAN resolver and to a public one, IPv6 tries
#   switch   the primary path is blackholed (inbound packets from the entry's
#            TCP port dropped) while a bulk download and 1 s requests run
#   kill9    meshvpn is killed with SIGKILL: nothing may leave, the kill
#            switch must stay
#   down     `meshvpn down` opens the network again
#
# Env: MESHVPN_BIN (default bin/meshvpn next to lab/), E2E_FIXTURE,
# E2E_SERVER, E2E_CLIENT_JSON as in meshvpn-client.sh; E2E_BULK_URL,
# E2E_PING_URL (public URLs fetched through the tunnel); E2E_PATHS (a ready
# paths.json instead of fixture-config), E2E_EXIT_IP (expected egress, default
# the fixture public_addr), E2E_BLOCKED_PREFIX (path id prefix of the blocked
# TCP entry, default reality).
# Exit: 0 all checks passed, 1 a check failed, 2 setup error.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
main_root="$(cd "$(git -C "$here" rev-parse --path-format=absolute --git-common-dir)/.." && pwd)"
private="$main_root/.private"
server="${E2E_SERVER:-server-a}"
fixture="${E2E_FIXTURE:-$private/e2e/servers.yaml}"
client_json="${E2E_CLIENT_JSON:-$private/e2e/$server/client.json}"
bin="${MESHVPN_BIN:-$here/../../bin/meshvpn}"
bulk_url="${E2E_BULK_URL:-https://speed.cloudflare.com/__down?bytes=25000000}"
ping_url="${E2E_PING_URL:-https://www.google.com/generate_204}"
leak="$here/leakcheck.sh"
tun=mvtun0
out="" deadman_after=10min

die() { echo "meshvpn-tun: $*" >&2; exit 2; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) out="${2:?}"; shift 2 ;;
    --deadman) deadman_after="${2:?}"; shift 2 ;;
    *) die "unknown argument $1" ;;
  esac
done
[[ -x "$bin" ]] || die "no meshvpn binary at $bin"
bin="$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")"
sudo -n true 2>/dev/null || die "needs passwordless sudo"
out="${out:-$(mktemp -d "${TMPDIR:-/tmp}/meshvpn-tun.XXXXXX")}"
mkdir -p "$out"; chmod 700 "$out"
work="$(mktemp -d "${TMPDIR:-/tmp}/meshvpn-tun-work.XXXXXX")"; chmod 700 "$work"
summary="$out/summary.txt"; : >"$summary"
fail=0
say() { echo "$*" | tee -a "$summary"; }
check() { # name, condition result (0 = ok)
  if [[ "$2" == 0 ]]; then say "CHECK ok   $1"; else say "CHECK FAIL $1"; fail=1; fi
}

# --- paths ---------------------------------------------------------------------
eval "$(python3 "$here/fixture/fixture.py" "$fixture" env "$server")"
if [[ -n "${E2E_PATHS:-}" ]]; then cp "$E2E_PATHS" "$work/paths.json"
else "$bin" fixture-config "$client_json" --sni "$REALITY_SNI" >"$work/paths.json"; fi
chmod 600 "$work/paths.json"
# Entry endpoints as leakcheck --allow arguments, and the TCP entry to block.
mapfile -t allow < <(python3 - "$work/paths.json" <<'PY'
import json, sys
seen = set()
for p in json.load(open(sys.argv[1]))["paths"]:
    o = p["outbound"]
    if o["type"] == "wireguard":  # AWG / WireGuard endpoint: peers carry the address
        eps = [(q["address"], q["port"], "udp") for q in o.get("peers", [])]
    else:
        proto = "udp" if o["type"] in ("hysteria", "hysteria2", "tuic") else "tcp"
        eps = [(o["server"], o["server_port"], proto)]
    for a, port, proto in eps:
        a = f"[{a}]" if ":" in a else a
        e = f"{a}:{port}/{proto}"
        if e not in seen:
            seen.add(e); print(e)
PY
)
[[ ${#allow[@]} -gt 0 ]] || die "no endpoints in paths"
block=""
for e in "${allow[@]}"; do [[ "$e" == */tcp && "$e" != \[* ]] && { block="${e%/tcp}"; break; }; done
[[ -n "$block" ]] || die "no IPv4 TCP entry to block"
block_addr="${block%:*}" block_port="${block##*:}"
# Path ids of the blocked entry start with this prefix (fixture ids: reality*).
blocked_prefix="${E2E_BLOCKED_PREFIX:-reality}"
# Private subnets of this host, the same set `up --lan auto` allows.
mapfile -t lan < <(ip -4 -o addr show | awk -v t="$tun" '$2 != "lo" && $2 != t {print $4}' |
  python3 -c '
import ipaddress, sys
priv = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")]
for l in sys.stdin:
    n = ipaddress.ip_interface(l.strip()).network
    if any(n.subnet_of(p) for p in priv): print(n)' | sort -u)
lan_args=(); for l in "${lan[@]}"; do lan_args+=(--lan "$l"); done
allow_args=(); for e in "${allow[@]}"; do allow_args+=(--allow "$e"); done
phys="$(ip -4 route get "$block_addr" | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1); exit}')"
lan_dns="$(ip -4 route show default | awk '{print $3; exit}')" # the LAN gateway as a DNS target
say "host: phys=$phys lan_subnets=${#lan[@]} endpoints=${#allow[@]} binary=$("$bin" --help | head -1)"

# --- safety net ------------------------------------------------------------------
deadman="meshvpn-deadman-$RANDOM"
sudo systemd-run --quiet --on-active="$deadman_after" --unit="$deadman" /bin/sh -c \
  "'$bin' down; nft delete table inet meshvpn_e2e_block; nft delete table inet meshvpn_leakcheck; exit 0"
say "deadman: $deadman.timer armed for $deadman_after"
pidfile="$work/meshvpn.pid"
cleanup() {
  set +e
  [[ -n "${bulk_pid:-}" ]] && kill "$bulk_pid" 2>/dev/null
  if [[ -s "$pidfile" && -z "${killed:-}" ]]; then
    p="$(cat "$pidfile")"
    sudo kill -TERM "$p" 2>/dev/null && sleep 3
    sudo kill -KILL "$p" 2>/dev/null
  fi
  sudo nft delete table inet meshvpn_e2e_block 2>/dev/null
  sudo "$bin" down
  sudo "$leak" stop
  sudo systemctl stop "$deadman.timer" 2>/dev/null
  sudo systemctl reset-failed "$deadman.service" 2>/dev/null
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 143' TERM INT

counters() { sudo "$leak" read | tee -a "$summary"; }
leaks_of() { sed -n 's/.*leaks=\([0-9]*\).* dns=\([0-9]*\) ipv6=\([0-9]*\).*/\1 \2 \3/p' <<<"$1"; }
zero_leaks() { # phase
  local c; c="$(counters)"
  read -r l d v <<<"$(leaks_of "$c")"
  check "$1: 0 leaks (leaks=$l dns=$d ipv6=$v)" "$([[ "$l" == 0 && "$d" == 0 && "$v" == 0 ]]; echo $?)"
}
fetch() { curl -sS -o /dev/null --max-time "${2:-8}" -w '%{http_code} %{time_total}s %{size_download}B\n' "$1"; }

# --- up --------------------------------------------------------------------------
# The counter starts as soon as the kill switch is in (polled every 20 ms):
# what the host sent before that is not the client's leak.
sudo sh -c 'echo $$ >"$1"; exec "$2" up --paths "$3" --explain-log "$4" >"$5" 2>&1' _ \
  "$pidfile" "$bin" "$work/paths.json" "$out/explain.json" "$out/up.log" &
for _ in $(seq 1 1000); do grep -q '"msg":"kill switch installed"' "$out/up.log" 2>/dev/null && break; sleep 0.02; done
# Geo-split is on by default: its marked direct packets are not leaks.
sudo "$leak" start --tun "$tun" "${allow_args[@]}" "${lan_args[@]}" --direct-mark 0x4d57
for _ in $(seq 1 40); do grep -q '"msg":"up"' "$out/up.log" 2>/dev/null && break; sleep 0.5; done
grep -q '"msg":"up"' "$out/up.log" || { cat "$out/up.log" >&2; die "meshvpn up did not come up"; }
say "up: pid $(cat "$pidfile"), $(grep -o '"dns":"[a-z-]*"' "$out/up.log" | head -1)"
sudo nft list table inet meshvpn_client >"$out/killswitch.nft"
ip rule >"$out/ip-rule.txt"

# --- steady ------------------------------------------------------------------------
say "== steady"
r="$(fetch "$ping_url" || true)"; say "ping url: $r"; check "steady: HTTPS through the TUN" "$([[ "$r" == 204* ]]; echo $?)"
# One retry: the first lookup of a name may hit a cold upstream of a local
# caching resolver whose connections are just moving into the tunnel.
r="$(fetch "$bulk_url" 60 || fetch "$bulk_url" 60 || true)"; say "bulk: $r"; check "steady: bulk download" "$([[ "$r" == 200* ]]; echo $?)"
exit_ip="$(curl -sS --max-time 8 https://api.ipify.org || true)"
check "steady: egress address is the fixture server's" "$([[ -n "$exit_ip" && "$exit_ip" == "${E2E_EXIT_IP:-$PUBLIC_ADDR}" ]]; echo $?)"
for ns in "$lan_dns" 9.9.9.9; do
  a="$(dig +short +time=3 +tries=1 @"$ns" example.com A | head -1 || true)"
  [[ "$ns" == "$lan_dns" ]] && label="LAN gateway" || label="public"
  check "steady: DNS to the $label resolver answered through the tunnel" "$([[ "$a" =~ ^[0-9.]+$ ]]; echo $?)"
done
a="$(dig +short +time=3 +tries=1 @"$lan_dns" example.com AAAA | head -1 || true)"
check "steady: AAAA answers are empty (IPv6 blocked)" "$([[ -z "$a" ]]; echo $?)"
ping -6 -c 2 -W 1 "ff02::1%$phys" >/dev/null 2>&1 || true
curl -6 -sS -o /dev/null --max-time 3 "https://[2606:4700:4700::1111]/" 2>/dev/null || true
zero_leaks steady

# --- switch ------------------------------------------------------------------------
say "== switch (blackhole tcp $block_port of the primary entry)"
curl -sS -o /dev/null --max-time 45 --limit-rate 1M -w 'bulk-during-switch %{http_code} %{size_download}B %{time_total}s\n' \
  "$bulk_url" >"$out/bulk-switch.txt" 2>&1 &
bulk_pid=$!
sleep 3
sudo nft -f - <<NFT
table inet meshvpn_e2e_block {
	chain input {
		type filter hook input priority -10; policy accept;
		ip saddr $block_addr tcp sport $block_port drop
	}
}
NFT
t0=$(date +%s.%N); ok=0 bad=0; first_ok=""
block_at="$(date +%FT%T.%N)"; say "block at $(date +%T.%3N)"
for _ in $(seq 1 25); do
  if r="$(fetch "$ping_url" 3)" && [[ "$r" == 204* ]]; then
    ok=$((ok + 1)); [[ -z "$first_ok" ]] && first_ok="$(awk -v a="$(date +%s.%N)" -v b="$t0" 'BEGIN {printf "%.1f", a - b}')"
  else bad=$((bad + 1)); fi
  sleep 1
done
wait "$bulk_pid" || true; bulk_pid=""
say "requests during block: ok=$ok failed=$bad first_ok_after=${first_ok:-never}s; $(cat "$out/bulk-switch.txt")"
grep '"msg":"switch"' "$out/up.log" | cut -c1-220 >"$out/switches.txt" || true
# The TCP class must have left the blocked (Reality, TCP) entry after the
# block started and stay off it.
after="$(python3 - "$out/up.log" "$block_at" "$blocked_prefix" <<'PY'
import json, sys
from datetime import datetime
t0 = datetime.fromisoformat(sys.argv[2][:26])
prefix = sys.argv[3]
first, last, at_block = None, None, None
for line in open(sys.argv[1], errors="replace"):
    if not line.startswith("{"):
        continue
    e = json.loads(line)
    if e.get("msg") != "switch" or e.get("key") != "tcp":
        continue
    t = datetime.fromisoformat(e["time"][:26])
    if t < t0:
        at_block = e["to"]
    last = e["to"]
    if t >= t0 and first is None and e["from"].startswith(prefix):
        first = f'{(t - t0).total_seconds():.1f}s {e["from"]} -> {e["to"]} ({e["reason"]})'
if first is None and at_block and not at_block.startswith(prefix):
    first = f"none needed: tcp was on {at_block} when the block started"
print(f"{first or 'none'}|{last}")
PY
)"
say "tcp switch after the block: ${after%%|*}; tcp primary at the end: ${after##*|}"
check "switch: the kernel moved off the blocked entry" "$([[ "${after%%|*}" != none && "${after##*|}" != "$blocked_prefix"* ]]; echo $?)"
check "switch: traffic continued during the block" "$([[ $ok -ge 15 ]]; echo $?)"
zero_leaks switch
sudo nft delete table inet meshvpn_e2e_block

# --- kill -9 -----------------------------------------------------------------------
say "== kill -9"
pid="$(cat "$pidfile")"
sudo kill -KILL "$pid"; sleep 1; killed=1
check "kill9: process gone" "$(! sudo kill -0 "$pid" 2>/dev/null; echo $?)"
rc=0; sudo nft list table inet meshvpn_client >/dev/null 2>&1 || rc=1; check "kill9: kill switch stays" $rc
rc=0; ip rule | grep -q 0x4d56 || rc=1; check "kill9: policy rules stay" $rc
r="$(fetch "$ping_url" 4 2>&1 || true)"; say "https after kill: $r"
check "kill9: no internet without the tunnel" "$([[ "$r" != 204* ]]; echo $?)"
dig +short +time=2 +tries=1 @"$lan_dns" example.com >/dev/null 2>&1 || true
dig +short +time=2 +tries=1 @9.9.9.9 example.com >/dev/null 2>&1 || true
ping -c 2 -W 1 1.1.1.1 >/dev/null 2>&1 || true
ping -6 -c 2 -W 1 "ff02::1%$phys" >/dev/null 2>&1 || true
sleep 5
zero_leaks kill9
sudo nft list counters table inet meshvpn_client >"$out/killswitch-counters.txt" 2>&1 || true

# --- down --------------------------------------------------------------------------
say "== down"
rc=0; sudo "$bin" down || rc=$?; check "down: exit 0" $rc
rc=0; sudo "$bin" down || rc=$?; check "down: idempotent" $rc
rc=0; sudo nft list table inet meshvpn_client >/dev/null 2>&1 && rc=1; check "down: kill switch removed" $rc
rc=0; ip rule | grep -q 0x4d56 && rc=1; check "down: policy rules removed" $rc
r="$(fetch "$ping_url" 8 || true)"; check "down: direct internet works again ($r)" "$([[ "$r" == 204* ]]; echo $?)"

say "result: $([[ $fail == 0 ]] && echo PASS || echo FAIL)"
exit "$fail"
