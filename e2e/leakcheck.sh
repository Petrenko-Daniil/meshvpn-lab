#!/usr/bin/env bash
# Leak counter for milestone A: "0 packets outside the tunnel during
# path switching and after kill -9" (docs/CLIENT.md §11.1).
#
#   leakcheck.sh start --tun IF [--allow ADDR:PORT/PROTO]... [--lan CIDR]... [--table NAME] [--log]
#                      [--direct-mark MARK [--direct CIDR]... [--direct-file FILE] [--direct-dns ADDR]]
#   leakcheck.sh read  [--table NAME]     print "leaks=N leak_bytes=B link=K dns=D ipv6=V lan=L replies=R
#                                          direct=X direct_other=Y direct_dns=Z"
#   leakcheck.sh check [--table NAME]     like read; exit 1 if leaks > 0
#   leakcheck.sh stop  [--table NAME]     remove the counter table
#   leakcheck.sh selftest                 prove the counter in `unshare -rn`
#
# Run it in the network namespace of the client under test (e.g. inside the
# rootless lab censor, or `nsenter`). It installs its own nft table
# (default inet meshvpn_leakcheck), independent of the client's kill switch:
# a postrouting chain at priority 1000 sees only packets that really leave
# (after every filter, including the kill switch) and counts each one that
# goes neither to loopback, nor into the TUN, nor to an allowed entry
# endpoint. DHCP and IPv6 ND are counted apart as "link" traffic. IPv6
# endpoints use the bracket form [2001:db8::1]:443/tcp.
#
# For a client on a real host (`meshvpn up`), two more classes are
# counted apart and are not leaks: "replies" (the reply direction of
# connections opened from outside, e.g. the SSH session that drives the
# test) and "lan" (IPv4 to a --lan prefix). DNS (53/853) and IPv6 are never
# exempted by --lan: "dns" and "ipv6" are the subsets of "leaks" for them.
#
# Exit: 0 ok, 1 leaks seen (check), 2 usage or nft error.
set -euo pipefail

table=meshvpn_leakcheck
tun=""
log=0
allow=()
lan=()
direct=()
direct_mark=""
direct_dns=""

die() { echo "leakcheck: $*" >&2; exit 2; }

cmd="${1:-}"; [ -n "$cmd" ] || die "usage: leakcheck.sh start|read|check|stop|selftest"
shift
while [ $# -gt 0 ]; do
  case "$1" in
    --tun) tun="${2:?}"; shift 2 ;;
    --allow) allow+=("${2:?}"); shift 2 ;;
    --lan) lan+=("${2:?}"); shift 2 ;;
    --table) table="${2:?}"; shift 2 ;;
    --direct-mark) direct_mark="${2:?}"; shift 2 ;;
    --direct) direct+=("${2:?}"); shift 2 ;;
    --direct-file)
      [ -r "${2:?}" ] || die "cannot read --direct-file $2"
      mapfile -t -O "${#direct[@]}" direct < <(sed 's/#.*//; s/[[:space:]]//g; /^$/d; /:/d' "$2")
      shift 2 ;;
    --direct-dns) direct_dns="${2:?}"; shift 2 ;;
    --log) log=1; shift ;;
    *) die "unknown argument $1" ;;
  esac
done
[[ "$table" =~ ^[a-zA-Z][a-zA-Z0-9_]{0,31}$ ]] || die "bad table name"

render() {
  [[ "$tun" =~ ^[a-zA-Z0-9_.-]{1,15}$ ]] || die "--tun IF is required"
  local e4=() e6=() a addr port proto
  for a in "${allow[@]}"; do
    if [[ "$a" =~ ^\[([0-9a-fA-F:]+)\]:([0-9]+)/(tcp|udp)$ ]]; then
      e6+=("${BASH_REMATCH[1]} . ${BASH_REMATCH[3]} . ${BASH_REMATCH[2]}")
    elif [[ "$a" =~ ^([0-9.]+):([0-9]+)/(tcp|udp)$ ]]; then
      addr="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[2]}"; proto="${BASH_REMATCH[3]}"
      e4+=("$addr . $proto . $port")
    else
      die "bad --allow $a (want ADDR:PORT/tcp|udp)"
    fi
  done
  local l4=()
  for a in "${lan[@]}"; do
    [[ "$a" =~ ^[0-9.]+/[0-9]+$ ]] || die "bad --lan $a (want an IPv4 CIDR)"
    l4+=("$a")
  done
  for a in "${direct[@]}"; do
    [[ "$a" =~ ^[0-9.]+(/[0-9]+)?$ ]] || die "bad --direct $a (want an IPv4 CIDR)"
  done
  local geo=""
  if [ -n "$direct_mark" ]; then
    [[ "$direct_mark" =~ ^(0x[0-9a-fA-F]{1,8}|[0-9]{1,10})$ ]] || die "bad --direct-mark"
    if [ -n "$direct_dns" ]; then
      [[ "$direct_dns" =~ ^[0-9.]+$ ]] || die "bad --direct-dns (want an IPv4 address)"
      geo+=$'\t\t'"meta mark $direct_mark ip daddr $direct_dns meta l4proto { tcp, udp } th dport 53 counter name \"direct_dns\" return"$'\n'
    fi
    geo+=$'\t\t'"meta mark $direct_mark meta l4proto { tcp, udp } th dport { 53, 853 } counter name \"dns\" goto leak"$'\n'
    geo+=$'\t\t'"meta mark $direct_mark ip daddr @direct4 counter name \"direct\" return"$'\n'
    geo+=$'\t\t'"meta mark $direct_mark meta nfproto ipv4 counter name \"direct_other\" return"
  fi
  local j4 j6 jl jd
  j4="$(IFS=,; echo "${e4[*]:-}")"
  j6="$(IFS=,; echo "${e6[*]:-}")"
  jl="$(IFS=,; echo "${l4[*]:-}")"
  jd="$(IFS=,; echo "${direct[*]:-}")"
  local logstmt=""
  [ "$log" = 1 ] && logstmt='log prefix "meshvpn-leak: " level warn'
  cat <<NFT
table inet $table
delete table inet $table
table inet $table {
	counter leaks {}
	counter link {}
	counter dns {}
	counter ipv6 {}
	counter lan {}
	counter replies {}
	counter direct {}
	counter direct_other {}
	counter direct_dns {}
	set allowed4 {
		type ipv4_addr . inet_proto . inet_service
		${j4:+elements = { $j4 \}}
	}
	set allowed6 {
		type ipv6_addr . inet_proto . inet_service
		${j6:+elements = { $j6 \}}
	}
	set lan4 {
		type ipv4_addr
		flags interval
		${jl:+elements = { $jl \}}
	}
	set direct4 {
		type ipv4_addr
		flags interval
		auto-merge
		${jd:+elements = { $jd \}}
	}
	chain leak {
		$logstmt counter name "leaks"
	}
	chain postrouting {
		type filter hook postrouting priority 1000; policy accept;
		oifname "lo" return
		oifname "$tun" return
		ip daddr . meta l4proto . th dport @allowed4 return
		ip6 daddr . meta l4proto . th dport @allowed6 return
		udp sport 68 udp dport 67 counter name "link" return
		udp sport 546 udp dport 547 counter name "link" return
		icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, mld2-listener-report } counter name "link" return
		ct direction reply counter name "replies" return
$geo
		meta l4proto { tcp, udp } th dport { 53, 853 } counter name "dns" goto leak
		meta nfproto ipv6 counter name "ipv6" goto leak
		ip daddr @lan4 counter name "lan" return
		goto leak
	}
}
NFT
}

counter() { # name -> "packets bytes"
  nft list counter inet "$table" "$1" | awk '/packets/ {print $2, $4}'
}

read_counters() {
  local l k d v n r x o s
  l="$(counter leaks)" || die "table inet $table not installed"
  k="$(counter link)"; d="$(counter dns)"; v="$(counter ipv6)"; n="$(counter lan)"; r="$(counter replies)"
  x="$(counter direct)"; o="$(counter direct_other)"; s="$(counter direct_dns)"
  echo "leaks=${l% *} leak_bytes=${l#* } link=${k% *} dns=${d% *} ipv6=${v% *} lan=${n% *} replies=${r% *}" \
    "direct=${x% *} direct_other=${o% *} direct_dns=${s% *}"
}

selftest() {
  command -v unshare >/dev/null || { echo "selftest: SKIP (no unshare)"; return 0; }
  local self
  self="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
  local geo_tmp rc=0
  geo_tmp="$(mktemp -d)"
  TMPDIR_GEO="$geo_tmp" timeout 60 unshare -rn bash -euo pipefail -c '
    self="$1"
    ip link set lo up
    ip link add mvwan0 type dummy; ip addr add 192.0.2.1/24 dev mvwan0; ip link set mvwan0 up
    ip link add mvtun0 type dummy; ip addr add 198.51.100.1/24 dev mvtun0; ip link set mvtun0 up
    "$self" start --tun mvtun0 --allow 192.0.2.10:443/udp --allow "[2001:db8::10]:443/tcp" --lan 192.0.2.128/25
    echo x > /dev/udp/198.51.100.20/9999   # into the TUN: not a leak
    echo x > /dev/udp/192.0.2.10/443       # allowed endpoint: not a leak
    echo x > /dev/udp/127.0.0.1/9999       # loopback: not a leak
    echo x > /dev/udp/192.0.2.200/9999     # LAN: counted apart, not a leak
    out="$("$self" read)"; echo "clean phase: $out"
    [ "${out%% *}" = "leaks=0" ] || { echo "selftest: FAIL (false positive)"; exit 1; }
    echo x > /dev/udp/192.0.2.50/9999      # leak
    echo x > /dev/udp/192.0.2.10/444       # wrong port: leak
    echo x > /dev/udp/192.0.2.200/53       # DNS to the LAN: leak
    out="$("$self" read)"; echo "leak phase: $out"
    [ "${out%% *}" = "leaks=3" ] || { echo "selftest: FAIL (missed leaks)"; exit 1; }
    [[ "$out" == *" dns=1 "* && "$out" == *" lan=1 "* ]] || { echo "selftest: FAIL (classes)"; exit 1; }
    if "$self" check >/dev/null; then echo "selftest: FAIL (check passed with leaks)"; exit 1; fi
    "$self" stop
    # Geo-split classes: marked packets (SO_MARK) to the IP list, elsewhere
    # and to the domestic resolver are not leaks; marked DNS elsewhere,
    # and unmarked packets to the IP list, are.
    command -v python3 >/dev/null || { echo "geo part: SKIP (no python3)"; exit 0; }
    ip route add default dev mvwan0
    printf "# list\n203.0.113.0/25\n203.0.113.128/25 # merged\n2001:db8::/32\n" >"$TMPDIR_GEO/cidr.txt"
    "$self" start --tun mvtun0 --direct-mark 0x4d57 --direct-file "$TMPDIR_GEO/cidr.txt" --direct-dns 192.0.2.53
    send() { python3 -I -c "
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
if int(sys.argv[3], 0): s.setsockopt(socket.SOL_SOCKET, 36, int(sys.argv[3], 0))  # SO_MARK
s.sendto(b\"x\", (sys.argv[1], int(sys.argv[2])))" "$@"; }
    send 203.0.113.5 9999 0x4d57    # IP list: direct
    send 198.18.200.1 9999 0x4d57   # domain match elsewhere: direct_other
    send 192.0.2.53 53 0x4d57       # domestic resolver: direct_dns
    out="$("$self" read)"; echo "geo clean phase: $out"
    [[ "${out%% *}" == "leaks=0" && "$out" == *" direct=1 direct_other=1 direct_dns=1" ]] || { echo "selftest: FAIL (geo classes)"; exit 1; }
    send 192.0.2.60 53 0x4d57       # another resolver: leak
    send 203.0.113.5 853 0x4d57     # DoT: leak
    send 203.0.113.5 9999 0         # unmarked to the IP list: leak
    send 203.0.113.5 9999 0x4d58    # other mark: leak
    out="$("$self" read)"; echo "geo leak phase: $out"
    [[ "${out%% *}" == "leaks=4" && "$out" == *" dns=2 "* ]] || { echo "selftest: FAIL (geo leaks)"; exit 1; }
    "$self" stop
  ' _ "$self" || rc=1
  rm -rf "$geo_tmp"
  [ "$rc" = 0 ] || return 1
  echo "selftest: PASS"
}

case "$cmd" in
  start) render | nft -f - || die "nft failed" ;;
  read) read_counters ;;
  check)
    out="$(read_counters)"; echo "$out"
    [ "${out%% *}" = "leaks=0" ] || exit 1 ;;
  stop) nft delete table inet "$table" 2>/dev/null || true ;;
  selftest) selftest || exit 1 ;;
  *) die "unknown command $cmd" ;;
esac
