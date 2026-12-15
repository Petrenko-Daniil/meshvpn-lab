#!/usr/bin/env bash
# Builds/removes the lab topology:
#
#   mvl-client [c0]──veth──[c1] mvl-censor [s1]──veth──[s0] mvl-server
#                                      [e0]
#                                       │  egress mode only
#                                      [e1] host netns (local addresses only)
#
# Plain veth pairs, no Linux bridge. In the default (closed) mode nothing is
# configured in the host netns (the veth peers are moved into the namespaces
# right after creation).
# Egress mode (`topo_setup egress`) adds one veth into the host netns so the
# client can reach the host's own public address (e.g. the lab/e2e fixture):
# the host end gets a /30 address and nothing else — no forwarding, no NAT,
# no firewall change in the host. mvl-censor masquerades the client behind
# its egress address in its own nftables table. Only addresses local to the
# host are reachable, not the internet beyond it (that would need ip_forward
# and NAT in the host netns, which the lab must not touch).
# Idempotent: `setup` tears down first, `teardown` ignores missing parts.
set -euo pipefail

NS_CLIENT=mvl-client
NS_CENSOR=mvl-censor
NS_SERVER=mvl-server

# Private ranges, visible only inside the lab namespaces.
CLIENT_IP=10.213.1.2
CENSOR_CLIENT_IP=10.213.1.1
CENSOR_SERVER_IP=10.213.2.1
SERVER_IP=10.213.2.2      # "suspicious" target address
SERVER_ALT_IP=10.213.2.3  # second address in the server ns, never targeted
EGRESS_HOST_IP=10.213.3.1    # host end of the egress veth (mvl-e1)
EGRESS_CENSOR_IP=10.213.3.2  # censor end (mvl-e0); client traffic is masqueraded to it

# Primary IPv4 of the host (source of its default route): the "public" target.
host_public_ip() {
  ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1
}

topo_teardown() {
  local ns
  for ns in "$NS_CLIENT" "$NS_CENSOR" "$NS_SERVER"; do
    if ip netns list | grep -qw "$ns"; then
      # Kill leftovers (traffic tools, tcpdump) before deleting the ns.
      ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null || true
      ip netns del "$ns"
    fi
  done
  # Deleting a netns destroys its veth ends and their peers; these are
  # only for the case where setup died between `link add` and `set netns`.
  local l
  for l in mvl-c0 mvl-c1 mvl-s0 mvl-s1 mvl-e0 mvl-e1; do
    ip link del "$l" 2>/dev/null || true
  done
}

no_offload() { # ns ifname
  ip netns exec "$1" ethtool -K "$2" tso off gso off gro off \
    tx-checksumming off rx-checksumming off >/dev/null 2>&1 || true
}

topo_setup() { # [closed|egress]
  local mode="${1:-closed}"
  [[ "$mode" == closed || "$mode" == egress ]] || { echo "topo_setup: bad mode $mode" >&2; return 2; }
  topo_teardown
  ip netns add "$NS_CLIENT"
  ip netns add "$NS_CENSOR"
  ip netns add "$NS_SERVER"

  ip link add mvl-c0 type veth peer name mvl-c1
  ip link set mvl-c0 netns "$NS_CLIENT"
  ip link set mvl-c1 netns "$NS_CENSOR"
  ip link add mvl-s0 type veth peer name mvl-s1
  ip link set mvl-s0 netns "$NS_SERVER"
  ip link set mvl-s1 netns "$NS_CENSOR"

  local ns
  for ns in "$NS_CLIENT" "$NS_CENSOR" "$NS_SERVER"; do
    ip -n "$ns" link set lo up
  done

  ip -n "$NS_CLIENT" addr add "$CLIENT_IP/24" dev mvl-c0
  ip -n "$NS_CLIENT" link set mvl-c0 up
  ip -n "$NS_CLIENT" route add default via "$CENSOR_CLIENT_IP"

  ip -n "$NS_CENSOR" addr add "$CENSOR_CLIENT_IP/24" dev mvl-c1
  ip -n "$NS_CENSOR" addr add "$CENSOR_SERVER_IP/24" dev mvl-s1
  ip -n "$NS_CENSOR" link set mvl-c1 up
  ip -n "$NS_CENSOR" link set mvl-s1 up
  ip netns exec "$NS_CENSOR" sysctl -qw net.ipv4.ip_forward=1
  # Per-flow byte/packet counters for `ct bytes` / `ct packets` matching.
  ip netns exec "$NS_CENSOR" sysctl -qw net.netfilter.nf_conntrack_acct=1 2>/dev/null || true

  ip -n "$NS_SERVER" addr add "$SERVER_IP/24" dev mvl-s0
  ip -n "$NS_SERVER" addr add "$SERVER_ALT_IP/24" dev mvl-s0
  ip -n "$NS_SERVER" link set mvl-s0 up
  ip -n "$NS_SERVER" route add default via "$CENSOR_SERVER_IP"

  # The censor must see wire-sized packets, not 64 KB GSO/GRO aggregates,
  # otherwise "freeze after N bytes" overshoots by a whole aggregate.
  no_offload "$NS_CLIENT" mvl-c0
  no_offload "$NS_CENSOR" mvl-c1
  no_offload "$NS_CENSOR" mvl-s1
  no_offload "$NS_SERVER" mvl-s0

  if [[ "$mode" == egress ]]; then
    ip link add mvl-e1 type veth peer name mvl-e0
    ip link set mvl-e0 netns "$NS_CENSOR"
    ip addr add "$EGRESS_HOST_IP/30" dev mvl-e1
    ip link set mvl-e1 up
    ip -n "$NS_CENSOR" addr add "$EGRESS_CENSOR_IP/30" dev mvl-e0
    ip -n "$NS_CENSOR" link set mvl-e0 up
    ip -n "$NS_CENSOR" route add default via "$EGRESS_HOST_IP"
    printf '%s\n' 'table ip mvl_egress {' '  chain post {' \
      '    type nat hook postrouting priority srcnat; policy accept;' \
      '    oifname "mvl-e0" masquerade' '  }' '}' | ip netns exec "$NS_CENSOR" nft -f -
    ethtool -K mvl-e1 tso off gso off gro off tx-checksumming off rx-checksumming off >/dev/null 2>&1 || true
    no_offload "$NS_CENSOR" mvl-e0
  fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  case "${1:-}" in
    setup) topo_setup "${2:-closed}" ;;
    teardown) topo_teardown ;;
    *) echo "usage: $0 setup [closed|egress] | teardown" >&2; exit 2 ;;
  esac
fi
