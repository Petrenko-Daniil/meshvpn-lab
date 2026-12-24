#!/usr/bin/env bash
# Rootless local censor.
#
# Runs a command inside a pasta(1)-backed user + network namespace that has
# real upstream connectivity, and applies the censor's nftables / iptables /
# tc rules to that namespace's own egress (output hook) and ingress (input
# hook). No root, no sudo, the host netns and its firewall are never touched:
# the rules exist only in the private namespace and die with it.
#
#   local.sh run --scenario <name|file> [options] [KEY=VALUE...] -- <cmd...>
#   local.sh rules --scenario <name|file> [options] [KEY=VALUE...]   # print, do not apply
#   local.sh check                                                    # self-test against public hosts
#
# Options:
#   --target-ip IP[,IP...]  censored destination(s); repeatable. Required for
#                           ip-block and freeze-per-ip; optional for freeze
#                           (default: every non-loopback flow) and sni-block.
#   --target-file FILE      read the censored IPv4 list (comma or newline
#                           separated) from FILE at the moment the rules are
#                           applied, e.g. "the server the client uses right
#                           now"; falls back to --target-ip if FILE is
#                           missing or empty then.
#   --at N                  apply the rules N seconds after the command starts
#                           (default 0: before it starts).
#   --clear-after M         remove the rules M seconds after they were applied.
#   --events FILE           append JSON Lines events (censor-apply/clear) to FILE.
#
# Scenarios are the same KEY=VALUE files as for run.sh (lab/censor/scenarios).
# Keys that only make sense for the netns topology of run.sh (TOPOLOGY,
# TARGET, CHECK, EXPECT*, ...) are ignored. Local-only key: NETEM (arguments
# for `tc qdisc ... netem` on the namespace uplink, e.g. "delay 300ms loss 5%").
#
# RULE=udp-whitelist approximates an entropy-based / protocol-whitelist DPI
# policy: it does not match a specific protocol signature (unlike ip-block or
# sni-block) but instead blocks a UDP flow toward --target-ip unless its
# first packet looks like a recognized protocol. "Recognized" here is coarse:
# the first payload byte falls in the QUIC v1 long-header range (0xc0-0xff),
# which is what a plain (non-obfuscated) Hysteria2/QUIC handshake's Initial
# packet looks like (see docs/adr and the 2026-12-23 salamander measurement).
# nftables cannot compute Shannon entropy or do general pattern classification
# in-kernel; this single-byte range check on the first (ct state new) packet
# of each remote ip:port is the closest feasible proxy without a userspace
# nfqueue classifier. It only inspects the literal first packet(s) seen
# before any reply (conntrack "new"), not every packet, so it must not also
# penalize plain Hysteria2's later 1-RTT short-header packets (0x40-0x7f).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SELF="$HERE/$(basename "${BASH_SOURCE[0]}")"
TABLE=mvl_local

die() { echo "local.sh: $*" >&2; exit 2; }
log() { echo "local.sh: $*" >&2; }

usage() { sed -n '2,32p' "$SELF" | sed 's/^# \{0,1\}//'; exit 2; }

# --- scenario parsing -------------------------------------------------------
declare -A SC=(
  [DESCRIPTION]="" [RULE]=none [PROTO]=tcp [FREEZE_METRIC]=bytes
  [FREEZE_DIRECTION]=both [FREEZE_THRESHOLD]=16384 [FREEZE_SECONDS]=120
  [SNI_PORT]=any [BLOCKED_SNI]=blocked.example.test [ALLOWED_SNI]=allowed.example.test
  [NETEM]=""
  [WHITELIST_MIN_BYTE]=0xc0 [WHITELIST_TIMEOUT]=120
)
IGNORED_KEYS=" TOPOLOGY TARGET CHECK TOTAL_BYTES STALL_SECONDS CONNECT_TIMEOUT EXPECT EXPECT_MIN_BYTES EXPECT_MAX_BYTES ALT_PORT "

set_key() { # KEY=VALUE
  local k="${1%%=*}" v="${1#*=}"
  [[ "$1" == *=* && "$k" =~ ^[A-Z_]+$ ]] || die "bad KEY=VALUE '$1'"
  v="${v%\"}"; v="${v#\"}"
  if [[ "$IGNORED_KEYS" == *" $k "* ]]; then return 0; fi
  [[ -v "SC[$k]" ]] || die "unknown scenario key '$k'"
  SC[$k]="$v"
}

load_scenario() { # name-or-path
  local f="$1"
  [[ -f "$f" ]] || f="$HERE/scenarios/$1.env"
  [[ -f "$f" ]] || die "scenario '$1' not found"
  local line
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%%#*}"
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [[ -z "$line" ]] || set_key "$line"
  done <"$f"
}

# --- rule rendering ---------------------------------------------------------
TARGETS=""   # comma-separated IPv4 list

dir_prefix() {
  case "${SC[FREEZE_DIRECTION]}" in
    both) echo "" ;;
    original|reply) echo "${SC[FREEZE_DIRECTION]} " ;;
    *) die "FREEZE_DIRECTION must be both|original|reply" ;;
  esac
}

render_nft() {
  local p="${SC[PROTO]}" thr="${SC[FREEZE_THRESHOLD]}" m="${SC[FREEZE_METRIC]}" d
  [[ "$p" =~ ^(tcp|udp)$ ]] || die "PROTO must be tcp|udp"
  [[ "$m" =~ ^(bytes|packets)$ ]] || die "FREEZE_METRIC must be bytes|packets"
  [[ "$thr" =~ ^[0-9]+$ ]] || die "FREEZE_THRESHOLD must be an integer"
  d="$(dir_prefix)"
  local match="ct original ip daddr != 127.0.0.0/8"
  [[ -z "$TARGETS" ]] || match="ct original ip daddr @targets"
  echo "table inet $TABLE {"
  [[ -z "$TARGETS" ]] || printf '  set targets { type ipv4_addr; elements = { %s }; }\n' "$TARGETS"
  [[ "${SC[RULE]}" != freeze-per-ip ]] || echo "  set frozen_ip { type ipv4_addr; flags dynamic,timeout; }"
  [[ "${SC[RULE]}" != sticky ]] || echo "  set frozen_ip_port { type ipv4_addr . inet_service; flags dynamic,timeout; }"
  [[ "${SC[RULE]}" != udp-whitelist ]] || echo "  set unknown_udp { type ipv4_addr . inet_service; flags dynamic,timeout; }"
  local chain hook addr
  for chain in out in; do
    if [[ $chain == out ]]; then hook=output addr=daddr; else hook=input addr=saddr; fi
    echo "  chain $chain {"
    echo "    type filter hook $hook priority 0; policy accept;"
    # On a real (non-loopback) topology "out" only ever sees the client's own
    # egress and "in" only the server's replies. In local.sh's rootless mode
    # client and server share one loopback device, so EVERY packet of a flow
    # (both the client's own data and the server's replies) passes through
    # BOTH the output and input hooks as it loops back. Without a direction
    # qualifier, a dynamic-set "add" keyed on "ip $addr" of whichever packet
    # happens to trip the threshold would, on this one device, sometimes add
    # the *client's own* source address instead of the server's (e.g. the
    # client's own outbound ACKs revisit the "in" hook too): ct direction
    # pins each chain to the packet direction it is meant to represent.
    local cdir; [[ $chain == out ]] && cdir=original || cdir=reply
    case "${SC[RULE]}" in
      none|sni-block) ;;
      freeze)
        echo "    meta l4proto $p $match ct ${d}${m} > $thr counter drop" ;;
      freeze-per-ip)
        [[ -n "$TARGETS" ]] || die "freeze-per-ip needs --target-ip"
        echo "    ip $addr @frozen_ip counter drop"
        echo "    meta l4proto $p $match ct direction $cdir ct ${d}${m} > $thr add @frozen_ip { ip $addr timeout ${SC[FREEZE_SECONDS]}s } counter drop" ;;
      sticky)
        [[ -n "$TARGETS" ]] || die "sticky needs --target-ip"
        local rport; [[ $chain == out ]] && rport=dport || rport=sport
        echo "    ip $addr . $p $rport @frozen_ip_port counter drop"
        echo "    meta l4proto $p $match ct direction $cdir ct ${d}${m} > $thr add @frozen_ip_port { ip $addr . $p $rport timeout ${SC[FREEZE_SECONDS]}s } counter drop" ;;
      ip-block)
        [[ -n "$TARGETS" ]] || die "ip-block needs --target-ip"
        echo "    ip $addr @targets counter drop" ;;
      udp-whitelist)
        [[ -n "$TARGETS" ]] || die "udp-whitelist needs --target-ip"
        local rport; [[ $chain == out ]] && rport=dport || rport=sport
        echo "    ip $addr . udp $rport @unknown_udp counter drop"
        echo "    ip $addr @targets meta l4proto udp ct state new @th,64,8 < ${SC[WHITELIST_MIN_BYTE]} add @unknown_udp { ip $addr . udp $rport timeout ${SC[WHITELIST_TIMEOUT]}s } counter drop" ;;
      *) die "RULE '${SC[RULE]}' is not supported in local mode" ;;
    esac
    echo "  }"
  done
  echo "}"
}

uplink() { ip -o -4 route show default | awk '{print $5; exit}'; }

# Late target binding (--target-file): re-read the list right before applying.
resolve_targets() {
  [[ -n "${MVL_TARGET_FILE:-}" ]] || return 0
  local t=""
  [[ -s "$MVL_TARGET_FILE" ]] && t="$(tr '\n' ',' <"$MVL_TARGET_FILE" | tr -d ' ' | sed 's/,,*/,/g; s/^,//; s/,$//')"
  if [[ -n "$t" && "$t" =~ ^[0-9.,]+$ ]]; then TARGETS="$t"
  else log "target file empty or invalid at apply time; using --target-ip (${TARGETS:-none})"; fi
}

apply_rules() {
  resolve_targets
  render_nft | nft -f - || die "nft failed"
  if [[ "${SC[RULE]}" == sni-block ]]; then
    local dst=() dport=()
    [[ -z "$TARGETS" ]] || dst=(-d "$TARGETS")
    [[ "${SC[SNI_PORT]}" == any ]] || dport=(--dport "${SC[SNI_PORT]}")
    # Same technique as run.sh: Boyer-Moore substring match on the ClientHello,
    # connmark to drop the whole flow afterwards (both directions).
    iptables -A OUTPUT -m connmark --mark 0x4d56 -j DROP
    iptables -A OUTPUT -p tcp "${dst[@]}" "${dport[@]}" -m string --algo bm \
      --string "${SC[BLOCKED_SNI]}" -j CONNMARK --set-mark 0x4d56
    iptables -A OUTPUT -m connmark --mark 0x4d56 -j DROP
    iptables -A INPUT -m connmark --mark 0x4d56 -j DROP
  fi
  if [[ -n "${SC[NETEM]}" ]]; then
    local dev; dev="$(uplink)"
    # shellcheck disable=SC2086 # NETEM is a word list of tc arguments
    tc qdisc replace dev "$dev" root netem ${SC[NETEM]}
  fi
}

clear_rules() {
  nft delete table inet "$TABLE" 2>/dev/null || true
  iptables -F OUTPUT 2>/dev/null || true
  iptables -F INPUT 2>/dev/null || true
  local dev; dev="$(uplink)"
  [[ -z "$dev" ]] || tc qdisc del dev "$dev" root 2>/dev/null || true
}

event() { # name
  [[ -n "${MVL_EVENTS:-}" ]] || return 0
  printf '{"time":"%s","event":"%s","rule":"%s","targets":"%s"}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)" "$1" "${SC[RULE]}" "$TARGETS" >>"$MVL_EVENTS"
}

# --- inside the namespace ---------------------------------------------------
inner() { # -- cmd...
  [[ "${1:-}" == -- ]] && shift
  local at="${MVL_AT:-0}" clear_after="${MVL_CLEAR_AFTER:-}"
  ip link set lo up
  local sched=""
  if [[ "$at" == 0 ]]; then
    apply_rules; event censor-apply; log "rules applied (${SC[RULE]})"
    if [[ -n "$clear_after" ]]; then
      ( sleep "$clear_after"; clear_rules; event censor-clear; log "rules cleared" ) &
      sched=$!
    fi
  else
    (
      sleep "$at"; apply_rules; event censor-apply; log "rules applied (${SC[RULE]}) at T+${at}s"
      if [[ -n "$clear_after" ]]; then sleep "$clear_after"; clear_rules; event censor-clear; log "rules cleared"; fi
    ) &
    sched=$!
  fi
  local rc=0
  "$@" || rc=$?
  if [[ -n "$sched" ]]; then kill "$sched" 2>/dev/null || true; wait "$sched" 2>/dev/null || true; fi
  return "$rc"
}

# --- self-test --------------------------------------------------------------
# Public hosts used by `check`; override for networks where they are not reachable.
CHECK_HOST="${MVL_CHECK_HOST:-speed.cloudflare.com}"         # must serve a large body
CHECK_URL="${MVL_CHECK_URL:-https://speed.cloudflare.com/__down?bytes=1000000}"
CONTROL_HOST="${MVL_CONTROL_HOST:-www.google.com}"

tls_probe() { # host sni -> prints "ok" or "hang" or "err"
  local rc=0
  timeout 5 openssl s_client -connect "$1:443" -servername "$2" </dev/null >/dev/null 2>&1 || rc=$?
  case $rc in 0|1) echo ok ;; 124) echo hang ;; *) echo "err($rc)" ;; esac
}

download() { # url ip -> bytes received within 8 s (host pinned to ip)
  curl -4 -s -o /dev/null -m 8 --resolve "$CHECK_HOST:443:$2" -w '%{size_download}' "$1" 2>/dev/null || true
}

http_ok() { # host ip -> http code or 000 (host pinned to ip)
  curl -4 -s -o /dev/null -m 5 --resolve "$1:443:$2" -w '%{http_code}' "https://$1/" 2>/dev/null || true
}

ip4() { getent ahostsv4 "$1" | awk '{print $1; exit}'; }

check_inner() {
  local fails=0 r1 r2 n tip cip
  ok() { echo "  PASS $*"; }
  bad() { echo "  FAIL $*"; fails=$((fails + 1)); }

  echo "[sni-block] BLOCKED_SNI=blocked-sni.example.org, any destination"
  r1="$(tls_probe "$CHECK_HOST" blocked-sni.example.org)"
  [[ "$r1" == ok ]] && ok "without rule, foreign SNI gets a TLS answer ($r1)" || bad "control without rule: $r1"
  SC[RULE]=sni-block SC[BLOCKED_SNI]=blocked-sni.example.org TARGETS=""
  apply_rules
  r1="$(tls_probe "$CHECK_HOST" blocked-sni.example.org)"
  r2="$(tls_probe "$CHECK_HOST" "$CHECK_HOST")"
  [[ "$r1" == hang ]] && ok "blocked SNI hangs ($r1)" || bad "blocked SNI: $r1"
  [[ "$r2" == ok ]] && ok "allowed SNI $CHECK_HOST answers ($r2)" || bad "allowed SNI: $r2"
  clear_rules

  echo "[freeze-tcp] reply bytes > 17000 to $CHECK_HOST"
  tip="$(ip4 "$CHECK_HOST")"; [[ -n "$tip" ]] || { bad "cannot resolve $CHECK_HOST"; return 1; }
  n="$(download "$CHECK_URL" "$tip")"
  [[ "${n:-0}" -gt 100000 ]] && ok "without rule: $n bytes" || bad "control without rule: ${n:-0} bytes"
  SC[RULE]=freeze SC[FREEZE_DIRECTION]=reply SC[FREEZE_THRESHOLD]=17000 TARGETS="$tip"
  apply_rules
  n="$(download "$CHECK_URL" "$tip")"
  [[ "${n:-0}" -lt 17000 ]] && ok "download stalls at $n body bytes (< 17000; TLS/HTTP headers take the rest)" \
    || bad "freeze: got $n bytes"
  clear_rules

  echo "[ip-block] $CHECK_HOST blocked, $CONTROL_HOST control"
  cip="$(ip4 "$CONTROL_HOST")"
  SC[RULE]=ip-block TARGETS="$tip"
  apply_rules
  r1="$(http_ok "$CHECK_HOST" "$tip")"; r2="$(http_ok "$CONTROL_HOST" "$cip")"
  [[ "$r1" == 000 ]] && ok "$CHECK_HOST ($tip) unreachable" || bad "$CHECK_HOST answered $r1"
  [[ "$r2" != 000 ]] && ok "$CONTROL_HOST ($cip) answers HTTP $r2" || bad "$CONTROL_HOST unreachable"
  clear_rules

  echo "[netem] delay 300ms"
  local t0 t1
  t0="$(curl -s -o /dev/null -m 5 -w '%{time_connect}' "https://$CONTROL_HOST/" || true)"
  SC[RULE]=none SC[NETEM]="delay 300ms"; apply_rules
  t1="$(curl -s -o /dev/null -m 5 -w '%{time_connect}' "https://$CONTROL_HOST/" || true)"
  clear_rules
  awk -v a="$t0" -v b="$t1" 'BEGIN{exit !(b - a > 0.25)}' && ok "TCP connect ${t0}s -> ${t1}s" || bad "netem: connect ${t0}s -> ${t1}s"

  [[ $fails -eq 0 ]] && echo "check: PASS" || echo "check: FAIL ($fails)"
  return $((fails > 0))
}

# --- host side --------------------------------------------------------------
enter_ns() { # args for the inner invocation
  command -v pasta >/dev/null || die "pasta (passt) is required"
  # pasta exits when the command exits; -q keeps its banner out of the output.
  exec pasta --config-net -q -- "$SELF" "$@"
}

main() {
  local cmd="${1:-}"; shift || true
  case "$cmd" in
    __inner)
      # Re-parse what the host side exported.
      local kv; while IFS= read -r kv; do [[ -z "$kv" ]] || SC[${kv%%=*}]="${kv#*=}"; done <<<"${MVL_SC:-}"
      TARGETS="${MVL_TARGETS:-}"
      inner "$@" ;;
    __check) check_inner ;;
    check) enter_ns __check ;;
    run|rules)
      local scenario="" at=0 clear_after="" events="" target_file=""
      local overrides=()
      while [[ $# -gt 0 ]]; do
        case "$1" in
          --scenario) scenario="${2:?}"; shift 2 ;;
          --target-ip) TARGETS="${TARGETS:+$TARGETS,}${2:?}"; shift 2 ;;
          --target-file) target_file="$(realpath -m "${2:?}")"; shift 2 ;;
          --at) at="${2:?}"; shift 2 ;;
          --clear-after) clear_after="${2:?}"; shift 2 ;;
          --events) events="${2:?}"; shift 2 ;;
          --) shift; break ;;
          *=*) overrides+=("$1"); shift ;;
          *) die "unknown argument '$1'" ;;
        esac
      done
      [[ -n "$scenario" ]] || die "--scenario is required"
      load_scenario "$scenario"
      local o; for o in "${overrides[@]}"; do set_key "$o"; done
      [[ "$at" =~ ^[0-9]+$ ]] || die "--at must be an integer"
      [[ -z "$clear_after" || "$clear_after" =~ ^[0-9]+$ ]] || die "--clear-after must be an integer"
      [[ -z "$TARGETS" || "$TARGETS" =~ ^[0-9.,]+$ ]] || die "--target-ip must be IPv4 literals"
      if [[ $cmd == rules ]]; then render_nft; exit 0; fi
      [[ $# -gt 0 ]] || die "no command after --"
      local k s=""; for k in "${!SC[@]}"; do s+="$k=${SC[$k]}"$'\n'; done
      export MVL_SC="$s" MVL_TARGETS="$TARGETS" MVL_AT="$at" MVL_CLEAR_AFTER="$clear_after" MVL_TARGET_FILE="$target_file"
      [[ -z "$events" ]] || export MVL_EVENTS="$(realpath -m "$events")"
      log "scenario=$scenario rule=${SC[RULE]} targets=${TARGETS:-any} at=${at}s clear_after=${clear_after:-never}"
      enter_ns __inner -- "$@" ;;
    *) usage ;;
  esac
}

main "$@"
