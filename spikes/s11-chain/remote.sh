#!/usr/bin/env bash
# Runs on the lab host as root, from /opt/meshvpn-s11. Everything stays in the
# safe zone: netns mv-s11x, veth mv-s11a/mv-s11b, units meshvpn-s11-*, ports 185xx.
#   remote.sh up | down | netem <one-way-ms> | status
set -euo pipefail
B=/opt/meshvpn-s11
NS=mv-s11x
LIM=(-p CPUQuota=100% -p MemoryMax=256M)
units=(meshvpn-s11-entry meshvpn-s11-exit meshvpn-s11-sinkx meshvpn-s11-udpx meshvpn-s11-sinke meshvpn-s11-udpe)

down() {
  for u in "${units[@]}"; do systemctl stop "$u" 2>/dev/null || true; systemctl reset-failed "$u" 2>/dev/null || true; done
  ip link del mv-s11a 2>/dev/null || true
  ip netns del $NS 2>/dev/null || true
}

up() {
  down
  for p in 18500 18581 18591 18598 18599; do
    if ss -Htuln "sport = :$p" | grep -q .; then echo "port $p busy" >&2; exit 1; fi
  done
  chmod 600 $B/hy2.key
  $B/bin/xray run -test -c $B/exit.json >/dev/null
  ip netns add $NS
  ip link add mv-s11a type veth peer name mv-s11b
  ip link set mv-s11b netns $NS
  ip addr add 10.78.0.1/30 dev mv-s11a
  ip link set mv-s11a up
  ip -n $NS addr add 10.78.0.2/30 dev mv-s11b
  ip -n $NS link set mv-s11b up
  ip -n $NS link set lo up
  ip -n $NS link add mv-s11ov type dummy
  ip -n $NS addr add 10.77.0.2/32 dev mv-s11ov
  ip -n $NS link set mv-s11ov up
  local nsp=(-p NetworkNamespacePath=/run/netns/$NS)
  systemd-run -q --unit meshvpn-s11-sinkx "${LIM[@]}" "${nsp[@]}" python3 $B/sink.py --listen 10.77.0.2 --port 18580
  systemd-run -q --unit meshvpn-s11-udpx "${LIM[@]}" "${nsp[@]}" python3 $B/udpecho.py 10.77.0.2 18590
  systemd-run -q --unit meshvpn-s11-exit "${LIM[@]}" "${nsp[@]}" $B/bin/xray run -c $B/exit.json
  systemd-run -q --unit meshvpn-s11-sinke "${LIM[@]}" python3 $B/sink.py --listen 127.0.0.1 --port 18581
  systemd-run -q --unit meshvpn-s11-udpe "${LIM[@]}" python3 $B/udpecho.py 127.0.0.1 18591
  systemd-run -q --unit meshvpn-s11-entry "${LIM[@]}" $B/bin/xray run -c $B/entry.json
  sleep 2
  link link-reality
  status
}

link() { # select the entry->exit edge transport
  $B/bin/xray api bo --server=127.0.0.1:18599 -b edge-exit "$1"
}

netem() { # one-way delay per direction on the inter-node veth; 0 removes it
  local ms="$1"
  tc qdisc del dev mv-s11a root 2>/dev/null || true
  ip netns exec $NS tc qdisc del dev mv-s11b root 2>/dev/null || true
  if [[ "$ms" != 0 ]]; then
    tc qdisc add dev mv-s11a root netem delay "${ms}ms"
    ip netns exec $NS tc qdisc add dev mv-s11b root netem delay "${ms}ms"
  fi
}

# Block (1) / unblock (0) one link port inside the exit netns: emulates the
# old edge transport dying. nft table inet meshvpn lives in the exit netns only.
blocklink() {
  local port="$1" on="$2"
  ip netns exec $NS nft delete table inet meshvpn 2>/dev/null || true
  if [[ "$on" == 1 ]]; then
    ip netns exec $NS nft -f - <<NFT
table inet meshvpn {
  chain input { type filter hook input priority 0; policy accept; tcp dport $port drop; udp dport $port drop; }
}
NFT
  fi
}

status() {
  for u in "${units[@]}"; do printf '%s %s\n' "$u" "$(systemctl is-active "$u" || true)"; done
  ip -br link | grep mv- || true
  ip netns | grep mv || true
  ss -Htuln | grep -E ':185[0-9][0-9]' || true
  ip netns exec $NS ss -Htuln 2>/dev/null || true
  $B/bin/xray api bi --server=127.0.0.1:18599 edge-exit 2>/dev/null | head -20 || true
}

case "${1:-}" in
  up) up ;;
  down) down; rm -rf $B ;;
  link) link "$2" ;;
  netem) netem "$2" ;;
  blocklink) blocklink "$2" "$3" ;;
  status) status ;;
  *) echo "usage: remote.sh up|down|link TAG|netem MS|blocklink PORT 0|1|status" >&2; exit 2 ;;
esac
