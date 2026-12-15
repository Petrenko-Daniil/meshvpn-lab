#!/usr/bin/env bash
# Usage: run.sh <scenario-name|path/to/scenario.env> [KEY=VALUE...] [-- command [args...]]
#
# Builds the lab topology, applies the scenario's nftables/iptables rules
# inside netns mvl-censor only, runs the traffic check, prints the result and
# tears everything down. Exit 0 iff the scenario behaved as specified.
# KEY=VALUE arguments override scenario keys (same validation as the file).
# With CHECK=external the command after `--` runs inside netns mvl-client
# instead of the built-in traffic check; run.sh prints its output and exits
# with its exit code (used to put real client engines behind the censor).
# Must run as root on the lab host; see README.md.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/topology.sh
source "$here/lib/topology.sh"
TRAFFIC="$here/lib/traffic.py"
PORT=8443
WORK="$(mktemp -d /tmp/mvl-run.XXXXXX)"

die() { echo "run.sh: $*" >&2; exit 2; }
usage="usage: run.sh <scenario> [KEY=VALUE...] [-- command...]"
[[ $# -ge 1 ]] || die "$usage"
[[ $EUID -eq 0 ]] || die "must run as root"

scenario="$1"; shift
overrides=()
while [[ $# -gt 0 && "$1" != "--" ]]; do overrides+=("$1"); shift; done
[[ "${1:-}" == "--" ]] && shift
EXT_CMD=("$@")
name="$scenario"
[[ -f "$scenario" ]] || scenario="$here/scenarios/$name.env"
[[ -f "$scenario" ]] || die "scenario not found: $name"

# --- scenario parsing: KEY=VALUE data, never executed ---------------------
declare -A SC=(
  [DESCRIPTION]="" [RULE]=none [TARGET]=server [PROTO]=tcp
  [FREEZE_METRIC]=bytes [FREEZE_DIRECTION]=both [FREEZE_THRESHOLD]=16384
  [FREEZE_SECONDS]=120 [ALT_PORT]=8444
  [BLOCKED_SNI]=blocked.example.test [ALLOWED_SNI]=allowed.example.test
  [CHECK]=stream [TOTAL_BYTES]=1048576 [STALL_SECONDS]=5
  [CONNECT_TIMEOUT]=3 [EXPECT]=complete
  [EXPECT_MIN_BYTES]=0 [EXPECT_MAX_BYTES]=0
  [TOPOLOGY]=closed [SNI_PORT]=8443
)
set_key() { # source line
  [[ "$2" =~ ^([A-Z_][A-Z0-9_]*)=(.*)$ ]] || die "bad line in $1: $2"
  local key="${BASH_REMATCH[1]}" val="${BASH_REMATCH[2]}"
  [[ -v "SC[$key]" ]] || die "unknown key $key in $1"
  val="${val#\"}"; val="${val%\"}"
  SC[$key]="$val"
}
while IFS= read -r line || [[ -n "$line" ]]; do
  [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
  set_key "$scenario" "$line"
done <"$scenario"
for line in "${overrides[@]}"; do set_key "command line" "$line"; done
[[ "${SC[TOPOLOGY]}" =~ ^(closed|egress)$ ]] || die "TOPOLOGY must be closed|egress (got '${SC[TOPOLOGY]}')"
[[ "${SC[SNI_PORT]}" == any || "${SC[SNI_PORT]}" =~ ^[0-9]+$ ]] || die "SNI_PORT must be a port or 'any'"
if [[ "${SC[CHECK]}" == external ]]; then
  [[ ${#EXT_CMD[@]} -gt 0 ]] || die "CHECK=external needs a command after --"
else
  [[ ${#EXT_CMD[@]} -eq 0 ]] || die "a command after -- needs CHECK=external"
fi

case "${SC[TARGET]}" in
  server) TARGET_IP=$SERVER_IP; OTHER_IP=$SERVER_ALT_IP ;;
  server-alt) TARGET_IP=$SERVER_ALT_IP; OTHER_IP=$SERVER_IP ;;
  public) # the host's own primary address, reachable from mvl-client in egress mode only
    [[ "${SC[TOPOLOGY]}" == egress ]] || die "TARGET=public needs TOPOLOGY=egress"
    TARGET_IP="${MVL_PUBLIC_IP:-$(host_public_ip)}"; OTHER_IP=$SERVER_IP
    [[ "$TARGET_IP" =~ ^[0-9]+(\.[0-9]+){3}$ ]] || die "cannot determine the host's public IPv4" ;;
  *) die "TARGET must be server|server-alt|public (got '${SC[TARGET]}')" ;;
esac
[[ "${SC[PROTO]}" =~ ^(tcp|udp)$ ]] || die "PROTO must be tcp|udp (got '${SC[PROTO]}')"
for k in FREEZE_THRESHOLD FREEZE_SECONDS ALT_PORT TOTAL_BYTES EXPECT_MIN_BYTES EXPECT_MAX_BYTES; do
  [[ "${SC[$k]}" =~ ^[0-9]+$ ]] || die "$k must be a non-negative integer (got '${SC[$k]}')"
done
(( SC[FREEZE_SECONDS] > 0 )) || die "FREEZE_SECONDS must be > 0"
(( SC[ALT_PORT] > 0 && SC[ALT_PORT] <= 65535 )) || die "ALT_PORT must be 1..65535"

FREEZE_DIR_PREFIX=""
validate_freeze_params() {
  case "${SC[FREEZE_DIRECTION]}" in
    both) FREEZE_DIR_PREFIX="" ;;
    original|reply) FREEZE_DIR_PREFIX="${SC[FREEZE_DIRECTION]} " ;;
    *) die "FREEZE_DIRECTION must be both|original|reply (got '${SC[FREEZE_DIRECTION]}')" ;;
  esac
  [[ "${SC[FREEZE_METRIC]}" =~ ^(bytes|packets)$ ]] || die "FREEZE_METRIC must be bytes|packets (got '${SC[FREEZE_METRIC]}')"
}

# --- nftables / iptables rules for mvl-censor -----------------------------
render_sets() {
  case "${SC[RULE]}" in
    freeze-per-ip)
      echo "set frozen_ip {"
      echo "  type ipv4_addr"
      echo "  flags dynamic,timeout"
      echo "}"
      ;;
    sticky)
      echo "set frozen_ip_port {"
      echo "  type ipv4_addr . inet_service"
      echo "  flags dynamic,timeout"
      echo "}"
      ;;
  esac
}

render_rules() {
  case "${SC[RULE]}" in
    none|sni-block) ;;
    freeze)
      validate_freeze_params
      # Matches both directions of the flow: the conntrack entry is keyed
      # by its original tuple (client -> target).
      echo "meta l4proto ${SC[PROTO]} ct original ip daddr $TARGET_IP" \
           "ct ${FREEZE_DIR_PREFIX}${SC[FREEZE_METRIC]} > ${SC[FREEZE_THRESHOLD]} counter drop"
      ;;
    freeze-per-ip)
      validate_freeze_params
      # Drop all traffic to/from a frozen server IP, and add the server IP
      # with timeout when any flow to it crosses the threshold.
      echo "ip daddr @frozen_ip counter drop"
      echo "ip saddr @frozen_ip counter drop"
      echo "meta l4proto ${SC[PROTO]} ip saddr $TARGET_IP ct original ip daddr $TARGET_IP" \
           "ct ${FREEZE_DIR_PREFIX}${SC[FREEZE_METRIC]} > ${SC[FREEZE_THRESHOLD]}" \
           "add @frozen_ip { ip saddr timeout ${SC[FREEZE_SECONDS]}s } counter drop"
      echo "meta l4proto ${SC[PROTO]} ip daddr $TARGET_IP ct original ip daddr $TARGET_IP" \
           "ct ${FREEZE_DIR_PREFIX}${SC[FREEZE_METRIC]} > ${SC[FREEZE_THRESHOLD]}" \
           "add @frozen_ip { ip daddr timeout ${SC[FREEZE_SECONDS]}s } counter drop"
      ;;
    sticky)
      validate_freeze_params
      # Keyed on (server IP, server port) so another port on the same IP stays open.
      echo "meta l4proto ${SC[PROTO]} ip daddr . ${SC[PROTO]} dport @frozen_ip_port counter drop"
      echo "meta l4proto ${SC[PROTO]} ip saddr . ${SC[PROTO]} sport @frozen_ip_port counter drop"
      echo "meta l4proto ${SC[PROTO]} ip saddr $TARGET_IP ct original ip daddr $TARGET_IP" \
           "ct ${FREEZE_DIR_PREFIX}${SC[FREEZE_METRIC]} > ${SC[FREEZE_THRESHOLD]}" \
           "add @frozen_ip_port { ip saddr . ${SC[PROTO]} sport timeout ${SC[FREEZE_SECONDS]}s } counter drop"
      echo "meta l4proto ${SC[PROTO]} ip daddr $TARGET_IP ct original ip daddr $TARGET_IP" \
           "ct ${FREEZE_DIR_PREFIX}${SC[FREEZE_METRIC]} > ${SC[FREEZE_THRESHOLD]}" \
           "add @frozen_ip_port { ip daddr . ${SC[PROTO]} dport timeout ${SC[FREEZE_SECONDS]}s } counter drop"
      ;;
    ip-block)
      echo "ip daddr $TARGET_IP counter drop"
      echo "ip saddr $TARGET_IP counter drop"
      ;;
    *) die "unknown RULE '${SC[RULE]}'" ;;
  esac
}

apply_rules() {
  {
    echo "table inet mvl_censor {"
    render_sets | sed 's/^/  /'
    echo "  chain forward {"
    echo "    type filter hook forward priority 0; policy accept;"
    render_rules | sed 's/^/    /'
    echo "  }"
    echo "}"
  } >"$WORK/rules.nft"
  ip netns exec "$NS_CENSOR" nft -f "$WORK/rules.nft"

  if [[ "${SC[RULE]}" == sni-block ]]; then
    command -v iptables >/dev/null 2>&1 || die "iptables is required for RULE=sni-block"
    [[ -n "${SC[BLOCKED_SNI]}" && -n "${SC[ALLOWED_SNI]}" ]] || die "BLOCKED_SNI and ALLOWED_SNI must be non-empty"
    [[ "${SC[ALLOWED_SNI]}" != *"${SC[BLOCKED_SNI]}"* ]] || die "ALLOWED_SNI must not contain BLOCKED_SNI for string matching"
    ip netns exec "$NS_CENSOR" iptables -F
    ip netns exec "$NS_CENSOR" iptables -X
    local dport=(--dport "${SC[SNI_PORT]}")
    [[ "${SC[SNI_PORT]}" != any ]] || dport=()
    # Use iptables -m string --algo bm (arbitrary-offset payload scan; nft @th/@ih
    # offsets are fixed and fragile for TLS ClientHello), plus connmark to drop
    # the whole flow once the blocked SNI packet is seen.
    if ip netns exec "$NS_CENSOR" iptables -A FORWARD -m connmark --mark 1 -j DROP 2>/dev/null; then
      ip netns exec "$NS_CENSOR" iptables -A FORWARD -p tcp -d "$TARGET_IP" "${dport[@]}" \
        -m string --algo bm --string "${SC[BLOCKED_SNI]}" -j CONNMARK --set-mark 1 || \
        die "iptables -m string --algo bm failed in $NS_CENSOR (missing xt_string?)"
      ip netns exec "$NS_CENSOR" iptables -A FORWARD -m connmark --mark 1 -j DROP
    else
      ip netns exec "$NS_CENSOR" iptables -A FORWARD -p tcp -d "$TARGET_IP" "${dport[@]}" \
        -m string --algo bm --string "${SC[BLOCKED_SNI]}" -j DROP || \
        die "iptables -m string --algo bm failed in $NS_CENSOR (missing xt_string?)"
    fi
  fi
}

cleanup() {
  topo_teardown
  rm -rf "$WORK"
}
trap cleanup EXIT

# --- run ---------------------------------------------------------------------
echo "== scenario: $(basename "$scenario" .env) — ${SC[DESCRIPTION]}"
topo_setup "${SC[TOPOLOGY]}"
apply_rules
echo "-- nft ruleset (mvl-censor):"
ip netns exec "$NS_CENSOR" nft list table inet mvl_censor | sed 's/^/   /'
if [[ "${SC[RULE]}" == sni-block ]]; then
  echo "-- iptables ruleset (mvl-censor):"
  ip netns exec "$NS_CENSOR" iptables -L FORWARD -v -n | sed 's/^/   /'
fi

if [[ "${SC[CHECK]}" == external ]]; then
  : # the external command brings its own traffic
elif [[ "${SC[CHECK]}" == sni-block ]]; then
  [[ "${SC[PROTO]}" == tcp ]] || die "CHECK=sni-block supports PROTO=tcp only"
  ip netns exec "$NS_SERVER" python3 "$TRAFFIC" echo-server --port "$PORT" >/dev/null 2>&1 &
elif [[ "${SC[PROTO]}" == tcp ]]; then
  ip netns exec "$NS_SERVER" python3 "$TRAFFIC" tcp-server --port "$PORT" \
    --total "${SC[TOTAL_BYTES]}" >/dev/null 2>&1 &
  if [[ "${SC[CHECK]}" == freeze-per-ip || "${SC[CHECK]}" == sticky ]]; then
    (( SC[ALT_PORT] != PORT )) || die "ALT_PORT (${SC[ALT_PORT]}) must differ from PORT ($PORT)"
    ip netns exec "$NS_SERVER" python3 "$TRAFFIC" tcp-server --port "${SC[ALT_PORT]}" \
      --total "${SC[TOTAL_BYTES]}" >/dev/null 2>&1 &
  fi
else
  ip netns exec "$NS_SERVER" python3 "$TRAFFIC" udp-server --port "$PORT" \
    --count $(( SC[TOTAL_BYTES] / 1000 )) --size 1000 >/dev/null 2>&1 &
fi
ip netns exec "$NS_CLIENT" tcpdump -i mvl-c0 -nn -U -w "$WORK/client.pcap" \
  "tcp[tcpflags] & tcp-rst != 0 or icmp" >/dev/null 2>&1 &
TCPDUMP_PID=$!
sleep 1

client() { # ip [port]
  local ip="$1" port="${2:-$PORT}"
  if [[ "${SC[PROTO]}" == tcp ]]; then
    ip netns exec "$NS_CLIENT" python3 "$TRAFFIC" tcp-client --connect "$ip" \
      --port "$port" --connect-timeout "${SC[CONNECT_TIMEOUT]}" \
      --stall "${SC[STALL_SECONDS]}"
  else
    ip netns exec "$NS_CLIENT" python3 "$TRAFFIC" udp-client --connect "$ip" \
      --port "$port" --stall "${SC[STALL_SECONDS]}" \
      --expect-total $(( SC[TOTAL_BYTES] / 1000 * 1000 ))
  fi
}
tls_client() { # ip port sni
  ip netns exec "$NS_CLIENT" python3 "$TRAFFIC" tls-client --connect "$1" \
    --port "$2" --sni "$3" --connect-timeout "${SC[CONNECT_TIMEOUT]}" \
    --stall "${SC[STALL_SECONDS]}"
}
jget() { python3 -c 'import json,sys; v=json.loads(sys.argv[1])[sys.argv[2]]; print(str(v).lower() if isinstance(v,bool) else v)' "$1" "$2"; }

fail=0
check() { # condition-description result(0/1)
  if [[ "$2" == 0 ]]; then echo "   ok   $1"; else echo "   FAIL $1"; fail=1; fi
}
t() { "$@" && echo 0 || echo 1; }
sni_blocked_ok() {
  test "$(jget "$1" connected)" = true &&
  test "$(jget "$1" bytes)" -eq 0 &&
  { test "$(jget "$1" stalled)" = true || test "$(jget "$1" reset)" = true; }
}

if [[ "${SC[PROTO]}" == tcp ]]; then full=${SC[TOTAL_BYTES]}; else full=$(( SC[TOTAL_BYTES] / 1000 * 1000 )); fi

case "${SC[CHECK]}" in
  external)
    echo "-- external command in $NS_CLIENT: ${EXT_CMD[0]##*/} ..."
    ext_rc=0
    ip netns exec "$NS_CLIENT" "${EXT_CMD[@]}" || ext_rc=$?
    ;;
  stream)
    r=$(client "$TARGET_IP"); echo "-- client -> $TARGET_IP: $r"
    bytes=$(jget "$r" bytes)
    case "${SC[EXPECT]}" in
      complete)
        check "received all $full bytes ($bytes)" "$(t test "$bytes" -eq "$full")"
        ;;
      stall)
        check "stream stalled" "$(t test "$(jget "$r" stalled)" = true)"
        check "received ${SC[EXPECT_MIN_BYTES]} <= $bytes <= ${SC[EXPECT_MAX_BYTES]}" \
          "$(t test "$bytes" -ge "${SC[EXPECT_MIN_BYTES]}" -a "$bytes" -le "${SC[EXPECT_MAX_BYTES]}")"
        ;;
      *) die "EXPECT for CHECK=stream must be complete|stall" ;;
    esac
    ;;
  reachability)
    [[ "${SC[PROTO]}" == tcp ]] || die "CHECK=reachability supports PROTO=tcp only"
    [[ "${SC[EXPECT]}" == blocked ]] || die "EXPECT for CHECK=reachability must be blocked"
    r=$(client "$TARGET_IP"); echo "-- client -> $TARGET_IP (target): $r"
    check "target connect timed out" "$(t test "$(jget "$r" error)" = connect-timeout)"
    r=$(client "$OTHER_IP"); echo "-- client -> $OTHER_IP (other):  $r"
    check "other address: full transfer ($(jget "$r" bytes)/$full)" \
      "$(t test "$(jget "$r" bytes)" -eq "$full" -a "$(jget "$r" eof)" = true)"
    ;;
  freeze-per-ip)
    [[ "${SC[PROTO]}" == tcp ]] || die "CHECK=freeze-per-ip supports PROTO=tcp only"
    r=$(client "$TARGET_IP" "$PORT"); echo "-- client -> $TARGET_IP:$PORT (trigger): $r"
    bytes=$(jget "$r" bytes)
    check "trigger flow stalled (stalled=$(jget "$r" stalled), bytes=$bytes)" \
      "$(t test "$(jget "$r" stalled)" = true)"
    check "trigger flow received ${SC[EXPECT_MIN_BYTES]} <= $bytes <= ${SC[EXPECT_MAX_BYTES]}" \
      "$(t test "$bytes" -ge "${SC[EXPECT_MIN_BYTES]}" -a "$bytes" -le "${SC[EXPECT_MAX_BYTES]}")"
    r=$(client "$TARGET_IP" "$PORT"); echo "-- client -> $TARGET_IP:$PORT (same ip:port): $r"
    check "second flow to $TARGET_IP:$PORT timed out (connected=$(jget "$r" connected), bytes=$(jget "$r" bytes), error=$(jget "$r" error))" \
      "$(t test "$(jget "$r" connected)" = false -a "$(jget "$r" bytes)" -eq 0 -a "$(jget "$r" error)" = connect-timeout)"
    r=$(client "$TARGET_IP" "${SC[ALT_PORT]}"); echo "-- client -> $TARGET_IP:${SC[ALT_PORT]} (same ip, alt port): $r"
    check "flow to $TARGET_IP:${SC[ALT_PORT]} also timed out (connected=$(jget "$r" connected), bytes=$(jget "$r" bytes), error=$(jget "$r" error))" \
      "$(t test "$(jget "$r" connected)" = false -a "$(jget "$r" bytes)" -eq 0 -a "$(jget "$r" error)" = connect-timeout)"
    r=$(client "$OTHER_IP" "$PORT"); echo "-- client -> $OTHER_IP:$PORT (control ip): $r"
    check "control address $OTHER_IP full transfer ($(jget "$r" bytes)/$full, eof=$(jget "$r" eof))" \
      "$(t test "$(jget "$r" bytes)" -eq "$full" -a "$(jget "$r" eof)" = true)"
    ;;
  sticky)
    [[ "${SC[PROTO]}" == tcp ]] || die "CHECK=sticky supports PROTO=tcp only"
    r=$(client "$TARGET_IP" "$PORT"); echo "-- client -> $TARGET_IP:$PORT (trigger): $r"
    bytes=$(jget "$r" bytes)
    check "trigger flow stalled (stalled=$(jget "$r" stalled), bytes=$bytes)" \
      "$(t test "$(jget "$r" stalled)" = true)"
    check "trigger flow received ${SC[EXPECT_MIN_BYTES]} <= $bytes <= ${SC[EXPECT_MAX_BYTES]}" \
      "$(t test "$bytes" -ge "${SC[EXPECT_MIN_BYTES]}" -a "$bytes" -le "${SC[EXPECT_MAX_BYTES]}")"
    r=$(client "$TARGET_IP" "$PORT"); echo "-- client -> $TARGET_IP:$PORT (same ip:port): $r"
    check "second flow to $TARGET_IP:$PORT timed out (connected=$(jget "$r" connected), bytes=$(jget "$r" bytes), error=$(jget "$r" error))" \
      "$(t test "$(jget "$r" connected)" = false -a "$(jget "$r" bytes)" -eq 0 -a "$(jget "$r" error)" = connect-timeout)"
    r=$(client "$TARGET_IP" "${SC[ALT_PORT]}"); echo "-- client -> $TARGET_IP:${SC[ALT_PORT]} (alt port): $r"
    # The alt-port flow goes to the same frozen IP, so it trips its own per-flow
    # threshold after ~16 KB. What distinguishes sticky (ip:port) from per-ip
    # freezing is that it connects and gets its first bytes at all.
    check "second port ${SC[ALT_PORT]} on $TARGET_IP not frozen: connects and gets ${SC[EXPECT_MIN_BYTES]}+ bytes (connected=$(jget "$r" connected), bytes=$(jget "$r" bytes))" \
      "$(t test "$(jget "$r" connected)" = true -a "$(jget "$r" bytes)" -ge "${SC[EXPECT_MIN_BYTES]}")"
    ;;
  sni-block)
    [[ "${SC[PROTO]}" == tcp ]] || die "CHECK=sni-block supports PROTO=tcp only"
    r=$(tls_client "$TARGET_IP" "$PORT" "${SC[ALLOWED_SNI]}")
    echo "-- client -> $TARGET_IP:$PORT (allowed sni=${SC[ALLOWED_SNI]}): $r"
    sent=$(jget "$r" sent)
    check "allowed SNI ${SC[ALLOWED_SNI]} echoed all $sent bytes (got $(jget "$r" bytes), eof=$(jget "$r" eof))" \
      "$(t test "$(jget "$r" connected)" = true -a "$(jget "$r" bytes)" -eq "$sent" -a "$(jget "$r" eof)" = true)"
    r=$(tls_client "$TARGET_IP" "$PORT" "${SC[BLOCKED_SNI]}")
    echo "-- client -> $TARGET_IP:$PORT (blocked sni=${SC[BLOCKED_SNI]}): $r"
    check "blocked SNI ${SC[BLOCKED_SNI]} dropped after connect (stalled=$(jget "$r" stalled), reset=$(jget "$r" reset), bytes=$(jget "$r" bytes))" \
      "$(t sni_blocked_ok "$r")"
    ;;
  *) die "unknown CHECK '${SC[CHECK]}'" ;;
esac

sleep 0.5
kill "$TCPDUMP_PID" 2>/dev/null || true; wait "$TCPDUMP_PID" 2>/dev/null || true
rst=$(tcpdump -nn -r "$WORK/client.pcap" 2>/dev/null | grep -c . || true)
if [[ "${SC[CHECK]}" == external ]]; then
  echo "   info RST/ICMP packets seen by client: $rst"
else
  check "no RST/ICMP seen by client ($rst packets)" "$(t test "$rst" -eq 0)"
fi

echo "-- censor counters:"
ip netns exec "$NS_CENSOR" nft list chain inet mvl_censor forward | grep counter | sed 's/^\s*/   /' || echo "   (none)"
if [[ "${SC[RULE]}" == sni-block ]]; then
  ip netns exec "$NS_CENSOR" iptables -L FORWARD -v -n | sed 's/^/   /'
fi
if [[ "${SC[CHECK]}" == external ]]; then
  echo "== external command exit code: $ext_rc"
  exit "$ext_rc"
fi
if [[ $fail -eq 0 ]]; then echo "== PASS"; else echo "== FAIL"; fi
exit $fail
