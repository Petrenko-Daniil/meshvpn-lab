#!/usr/bin/env bash
# Geo-split e2e for `meshvpn up` (docs/CLIENT.md §11.6): a Russian
# destination leaves the physical interface directly (with the engine's
# direct fwmark), a foreign one only through the TUN, the name of a foreign
# host never leaves in plaintext outside the tunnel, and after kill -9
# nothing leaves at all. leakcheck.sh counts every packet that leaves.
#
#   lab/e2e/meshvpn-geo.sh host [--paths FILE] [--out DIR] [--deadman 5min]
#       ON a real test host with sudo (a client host): about one minute.
#       Stop the meshvpn unit first. --paths defaults to
#       /etc/meshvpn/paths.json.
#   lab/e2e/meshvpn-geo.sh netns BIN
#       Rootless (`unshare -rn`, no host changes): the real binary against
#       dummy links, a fake entry and test lists; checks the routing
#       decisions by counters. Needs nft, ip, python3.
#
# Host checks use their own nft probe table (inet meshvpn_geo_probe) that
# counts packets to the two test addresses by interface and mark, and, if
# tcpdump is present, a capture of port 53 on the physical interface that
# must not contain the unique foreign test name.
#
# Env (host): MESHVPN_BIN (default bin/meshvpn next to lab/), GEO_RU_HOST
# (default ya.ru), GEO_INTL_URL (default https://www.google.com/generate_204),
# GEO_DNS (domestic resolver, default 77.88.8.8).
# Exit: 0 all checks passed, 1 a check failed, 2 setup error.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
leak="$here/leakcheck.sh"
data="$here/../../client/engine/geosplit/data"
mark=0x4d57
tun=mvtun0

die() { echo "meshvpn-geo: $*" >&2; exit 2; }
fail=0
say() { echo "$*" | tee -a "${summary:-/dev/null}"; }
check() { if [[ "$2" == 0 ]]; then say "CHECK ok   $1"; else say "CHECK FAIL $1"; fail=1; fi; }
field() { sed -n "s/.*[ ^]$1=\([0-9]*\).*/\1/p" <<<" $2"; } # name, leakcheck line

# dnsq NAME SERVER: one A query over UDP, answer ignored (python: no dig needed).
dnsq() {
  python3 -I -c '
import socket, struct, sys
name, server = sys.argv[1], sys.argv[2]
q = struct.pack(">HHHHHH", 0x4d56, 0x100, 1, 0, 0, 0)
q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
try:
    s.sendto(q, (server, 53)); s.recv(512)
except OSError:
    pass' "$1" "$2"
}

# ---------------------------------------------------------------------------
netns_inner() { # runs inside unshare -rn
  local bin="$1" work="$2"
  cd "$work"
  ip link set lo up
  ip link add mvwan0 type dummy; ip addr add 192.0.2.1/24 dev mvwan0; ip link set mvwan0 up
  ip route add default via 192.0.2.254 dev mvwan0 onlink
  mkdir -p geo run stub
  printf '203.0.113.0/24\n' >geo/ru-cidr.txt
  printf 'ru\n' >geo/ru-domains.txt
  printf '#!/bin/sh\nexit 1\n' >stub/resolvectl; chmod +x stub/resolvectl # never reach the host's resolved
  cat >paths.json <<'JSON'
{"version":0,"probe":{"target":"10.255.0.1:80"},"paths":[{"id":"p1","entry":"n1","transport":"socks","prior_ms":100,"udp":false,
 "outbound":{"type":"socks","server":"192.0.2.10","server_port":1080}}]}
JSON
  PATH="$work/stub:$PATH" RUNTIME_DIRECTORY="$work/run" \
    "$bin" up --paths paths.json --lan off --geo-dir geo --geo-dns 198.51.100.53 >up.log 2>&1 &
  local pid=$!
  for _ in $(seq 1 100); do grep -q '"msg":"up"' up.log && break; sleep 0.1; done
  grep -q '"msg":"up"' up.log || { cat up.log; die "up did not come up"; }
  "$leak" start --tun "$tun" --allow 192.0.2.10:1080/tcp --direct-mark "$mark" --direct 203.0.113.0/24 --direct-dns 198.51.100.53
  tcp() { timeout 2 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null || true; }
  local c0 c1
  c0="$("$leak" read)"; tcp 203.0.113.5 443; c1="$("$leak" read)"
  check "netns: IP-list destination left directly (direct $(field direct "$c0") -> $(field direct "$c1"))" \
    "$([[ $(field direct "$c1") -gt $(field direct "$c0") ]]; echo $?)"
  c0="$c1"; tcp 1.1.1.1 443; c1="$("$leak" read)"
  check "netns: foreign destination not direct" \
    "$([[ $(field direct_other "$c1") == 0 ]]; echo $?)"
  c0="$c1"; dnsq mv-geo-test.example.com 9.9.9.9; c1="$("$leak" read)"
  check "netns: foreign name not sent to the domestic resolver" "$([[ $(field direct_dns "$c1") == 0 ]]; echo $?)"
  c0="$c1"; dnsq mv-geo-test.ru 9.9.9.9; c1="$("$leak" read)"
  check "netns: list name resolved by the domestic resolver" "$([[ $(field direct_dns "$c1") -gt 0 ]]; echo $?)"
  check "netns: 0 leaks ($c1)" "$([[ $(field leaks "$c1") == 0 ]]; echo $?)"
  kill -KILL "$pid"; wait "$pid" 2>/dev/null || true
  c0="$("$leak" read)"
  tcp 203.0.113.5 443; dnsq mv-geo-test.ru 9.9.9.9; dnsq mv-geo-test.example.com 9.9.9.9
  c1="$("$leak" read)"
  check "kill9: nothing direct, 0 leaks ($c1)" \
    "$([[ $(field leaks "$c1") == 0 && $(field direct "$c1") == $(field direct "$c0") && $(field direct_dns "$c1") == $(field direct_dns "$c0") ]]; echo $?)"
  exit "$fail"
}

netns_mode() {
  local bin="${1:-}"
  [[ -x "$bin" ]] || die "netns mode needs the meshvpn binary"
  for c in unshare nft ip python3; do command -v "$c" >/dev/null || { echo "netns: SKIP (no $c)"; exit 0; }; done
  local work rc=0
  work="$(mktemp -d)"
  bin="$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")"
  timeout 120 unshare -rn bash -c 'source "$1"; netns_inner "$2" "$3"' _ "${BASH_SOURCE[0]}" "$bin" "$work" || rc=$?
  rm -rf "$work"
  echo "result: $([[ $rc == 0 ]] && echo PASS || echo FAIL)"
  exit "$rc"
}

# ---------------------------------------------------------------------------
host_mode() {
  local paths=/etc/meshvpn/paths.json out="" deadman_after=5min
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --paths) paths="${2:?}"; shift 2 ;;
      --out) out="${2:?}"; shift 2 ;;
      --deadman) deadman_after="${2:?}"; shift 2 ;;
      *) die "unknown argument $1" ;;
    esac
  done
  local bin="${MESHVPN_BIN:-$here/../../bin/meshvpn}"
  local ru_host="${GEO_RU_HOST:-ya.ru}" intl_url="${GEO_INTL_URL:-https://www.google.com/generate_204}"
  local geo_dns="${GEO_DNS:-77.88.8.8}"
  [[ -x "$bin" ]] || die "no meshvpn binary at $bin"
  bin="$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")"
  sudo -n true 2>/dev/null || die "needs passwordless sudo"
  sudo test -r "$paths" || die "cannot read $paths"
  systemctl is-active --quiet meshvpn 2>/dev/null && die "stop the meshvpn unit first (systemctl stop meshvpn)"
  out="${out:-$(mktemp -d "${TMPDIR:-/tmp}/meshvpn-geo.XXXXXX")}"; mkdir -p "$out"; chmod 700 "$out"
  work="$(mktemp -d "${TMPDIR:-/tmp}/meshvpn-geo-work.XXXXXX")"; chmod 700 "$work"
  summary="$out/summary.txt"; : >"$summary"
  mkdir -p "$work/geo"; cp "$data/ru-cidr.txt" "$data/ru-domains.txt" "$work/geo/"
  mapfile -t allow < <(sudo cat "$paths" | python3 -I -c '
import json, sys
seen = set()
for p in json.load(sys.stdin)["paths"]:
    o = p["outbound"]
    proto = "udp" if o["type"] in ("hysteria", "hysteria2", "tuic") else "tcp"
    a = o["server"]; a = f"[{a}]" if ":" in a else a
    e = "%s:%s/%s" % (a, o["server_port"], proto)
    if e not in seen:
        seen.add(e); print("--allow"); print(e)')
  local lan_args=()
  while read -r n; do lan_args+=(--lan "$n"); done < <(ip -4 -o addr show | awk -v t="$tun" '$2 != "lo" && $2 != t {print $4}' |
    python3 -I -c '
import ipaddress, sys
priv = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")]
for l in sys.stdin:
    n = ipaddress.ip_interface(l.strip()).network
    if any(n.subnet_of(p) for p in priv): print(n)' | sort -u)
  local phys
  phys="$(ip -4 route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1); exit}')"
  local label="mvgeo$RANDOM$RANDOM"
  local intl_name="$label.example.com" ru_name="$label.$ru_host"

  deadman="meshvpn-deadman-$RANDOM"
  sudo systemd-run --quiet --on-active="$deadman_after" --unit="$deadman" /bin/sh -c \
    "'$bin' down; nft delete table inet meshvpn_leakcheck; nft delete table inet meshvpn_geo_probe; pkill -f 'tcpdump -i $phys -n -s 0 -w $work'; exit 0"
  pidfile="$work/meshvpn.pid"
  cleanup() {
    set +e
    [[ -n "${dump_pid:-}" ]] && sudo kill "$dump_pid" 2>/dev/null
    if [[ -s "$pidfile" && -z "${killed:-}" ]]; then sudo kill -TERM "$(cat "$pidfile")"; sleep 3; fi
    sudo "$bin" down; sudo "$leak" stop; sudo nft delete table inet meshvpn_geo_probe 2>/dev/null
    sudo systemctl stop "$deadman.timer" 2>/dev/null; sudo systemctl reset-failed "$deadman.service" 2>/dev/null
    sudo rm -rf "$work"
  }
  trap cleanup EXIT
  trap 'exit 143' TERM INT

  if command -v tcpdump >/dev/null; then
    sudo tcpdump -i "$phys" -n -s 0 -w "$work/dns.pcap" port 53 2>/dev/null & dump_pid=$!
  else
    say "note: no tcpdump, the plaintext-name check falls back to counters"
  fi
  sudo sh -c 'echo $$ >"$1"; exec "$2" up --paths "$3" --geo-dir "$4" --geo-dns "$5" >"$6" 2>&1' _ \
    "$pidfile" "$bin" "$paths" "$work/geo" "$geo_dns" "$out/up.log" &
  for _ in $(seq 1 500); do grep -q '"msg":"kill switch installed"' "$out/up.log" 2>/dev/null && break; sleep 0.02; done
  sudo "$leak" start --tun "$tun" "${allow[@]}" "${lan_args[@]}" --direct-mark "$mark" \
    --direct-file "$work/geo/ru-cidr.txt" --direct-dns "$geo_dns"
  for _ in $(seq 1 40); do grep -q '"msg":"up"' "$out/up.log" 2>/dev/null && break; sleep 0.5; done
  grep -q '"msg":"up"' "$out/up.log" || { cat "$out/up.log" >&2; die "meshvpn up did not come up"; }
  ip rule >"$out/ip-rule.txt"; sudo nft list table inet meshvpn_client >"$out/killswitch.nft"

  local ru_ip intl_ip intl_host
  intl_host="$(sed -E 's|^[a-z]+://([^/:]+).*|\1|' <<<"$intl_url")"
  ru_ip="$(getent ahostsv4 "$ru_host" | awk '{print $1; exit}')"
  intl_ip="$(getent ahostsv4 "$intl_host" | awk '{print $1; exit}')"
  [[ -n "$ru_ip" && -n "$intl_ip" ]] || die "could not resolve $ru_host / $intl_host through the client"
  say "phys=$phys ru=$ru_host/$ru_ip intl=$intl_host/$intl_ip label=$label"
  sudo nft -f - <<NFT
table inet meshvpn_geo_probe
delete table inet meshvpn_geo_probe
table inet meshvpn_geo_probe {
	counter ru_direct {}
	counter ru_other {}
	counter intl_tun {}
	counter intl_out {}
	chain postrouting {
		type filter hook postrouting priority 1001; policy accept;
		ip daddr $ru_ip oifname "$phys" meta mark $mark counter name "ru_direct"
		# The app's own packets enter the TUN (the split is in the engine,
		# docs/CLIENT.md §11.6); anything else not on $phys is a wrong path.
		ip daddr $ru_ip oifname != { "$phys", "$tun" } counter name "ru_other"
		ip daddr $intl_ip oifname "$tun" counter name "intl_tun"
		ip daddr $intl_ip oifname != "$tun" counter name "intl_out"
	}
}
NFT
  probe() { sudo nft list counter inet meshvpn_geo_probe "$1" | awk '/packets/ {print $2}'; }
  fetch() { curl -sS -o /dev/null --max-time "${3:-8}" --resolve "$2" -w '%{http_code}' "$1" 2>/dev/null || true; }

  say "== geo-split up"
  local r
  r="$(fetch "https://$ru_host/" "$ru_host:443:$ru_ip")"; say "ru https: $r"
  check "ru: $ru_host answered" "$([[ "$r" != 000 ]]; echo $?)"
  check "ru: left $phys directly with mark $mark (ru_direct=$(probe ru_direct), elsewhere=$(probe ru_other))" \
    "$([[ $(probe ru_direct) -gt 0 && $(probe ru_other) == 0 ]]; echo $?)"
  r="$(fetch "$intl_url" "$intl_host:443:$intl_ip")"; say "intl https: $r"
  check "intl: answered through the tunnel" "$([[ "$r" == 2* ]]; echo $?)"
  check "intl: only via $tun (tun=$(probe intl_tun), outside=$(probe intl_out))" \
    "$([[ $(probe intl_tun) -gt 0 && $(probe intl_out) == 0 ]]; echo $?)"
  local c0 c1
  c0="$(sudo "$leak" read)"
  dnsq "$intl_name" 9.9.9.9; dnsq "$intl_name" "$geo_dns"
  c1="$(sudo "$leak" read)"
  check "dns: foreign name not sent directly (direct_dns $(field direct_dns "$c0") -> $(field direct_dns "$c1"), may count background lookups)" \
    "$([[ -n "${dump_pid:-}" || $(field direct_dns "$c1") == $(field direct_dns "$c0") ]]; echo $?)"
  dnsq "$ru_name" 9.9.9.9
  c1="$(sudo "$leak" read)"; say "leakcheck up: $c1"
  check "up: 0 leaks" "$([[ $(field leaks "$c1") == 0 && $(field dns "$c1") == 0 && $(field ipv6 "$c1") == 0 ]]; echo $?)"

  say "== kill -9"
  local pid ru0
  pid="$(cat "$pidfile")"; sudo kill -KILL "$pid"; sleep 1; killed=1
  ru0="$(probe ru_direct)"
  r="$(fetch "https://$ru_host/" "$ru_host:443:$ru_ip" 4)"; say "ru https after kill: $r"
  r2="$(fetch "$intl_url" "$intl_host:443:$intl_ip" 4)"; say "intl https after kill: $r2"
  check "kill9: no traffic at all (ru $r, intl $r2)" "$([[ "$r" == 000 && "$r2" == 000 ]]; echo $?)"
  dnsq "$label-k.example.com" 9.9.9.9; dnsq "$label-k.$ru_host" "$geo_dns"
  sleep 2
  c1="$(sudo "$leak" read)"; say "leakcheck kill9: $c1"
  check "kill9: nothing direct, 0 leaks" \
    "$([[ $(field leaks "$c1") == 0 && $(probe ru_direct) == "$ru0" && $(probe intl_out) == 0 ]]; echo $?)"

  if [[ -n "${dump_pid:-}" ]]; then
    sleep 1; sudo kill "$dump_pid"; wait "$dump_pid" 2>/dev/null || true; dump_pid=""
    local seen_intl seen_ru
    seen_intl="$(sudo tcpdump -r "$work/dns.pcap" -n -A 2>/dev/null | grep -c "$label.example" || true)"
    seen_ru="$(sudo tcpdump -r "$work/dns.pcap" -n -A 2>/dev/null | grep -c "$label\.$(cut -d. -f1 <<<"$ru_host")" || true)"
    check "dns capture on $phys: foreign test name never in plaintext ($seen_intl), list name went direct ($seen_ru)" \
      "$([[ "$seen_intl" == 0 && "$seen_ru" -gt 0 ]]; echo $?)"
  fi
  say "result: $([[ $fail == 0 ]] && echo PASS || echo FAIL)"
  exit "$fail"
}

[[ "${BASH_SOURCE[0]}" == "$0" ]] || return 0 # sourced by netns mode
case "${1:-}" in
  netns) shift; netns_mode "$@" ;;
  host) shift; host_mode "$@" ;;
  ""|-h|--help) sed -n '2,26p' "${BASH_SOURCE[0]}"; exit 2 ;;
  *) die "unknown mode $1 (host|netns)" ;;
esac
