#!/usr/bin/env bash
# Runs the plain-vs-salamander Hysteria2 round trip N times each through
# lab/censor/local.sh RULE=udp-whitelist (issue #28), rootless (pasta user
# netns), and prints a pass/fail tally per mode.
#
#   ./run.sh [rounds] [scenario]
#
# Needs: `go build -tags with_quic` to have produced ./s12 (see README in
# this directory), `pasta`, `nft`, unprivileged user namespaces.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
rounds="${1:-20}"
scenario="${2:-udp-whitelist}"

[[ -x "$here/s12" ]] || {
  echo "run.sh: building ./s12 (go build -tags with_quic)" >&2
  (cd "$root" && go build -tags with_quic -o "$here/s12" "./lab/spikes/s12-salamander-dpi/")
}

# Non-loopback address assigned to the pasta namespace (mirrors the host's
# own default-route address); local.sh/nftables never censor 127.0.0.1.
bind_ip="$(pasta --config-net -q -- bash -c \
  "ip -o -4 addr show | awk '\$2!=\"lo\"{print \$4}' | cut -d/ -f1" 2>/dev/null)"
[[ -n "$bind_ip" ]] || { echo "run.sh: could not determine a non-loopback bind IP via pasta" >&2; exit 1; }
echo "run.sh: scenario=$scenario bind=$bind_ip rounds=$rounds" >&2

for mode in plain salamander; do
  pass=0 fail=0
  for i in $(seq 1 "$rounds"); do
    if "$root/lab/censor/local.sh" run --scenario "$scenario" --target-ip "$bind_ip" \
         -- "$here/s12" -mode="$mode" -bind="$bind_ip" -timeout=3s >/dev/null 2>&1; then
      pass=$((pass + 1))
    else
      fail=$((fail + 1))
    fi
  done
  echo "mode=$mode pass=$pass fail=$fail (/$rounds)"
done
