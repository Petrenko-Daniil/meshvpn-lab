#!/usr/bin/env bash
# S6 under lab/censor egress scenarios: every cell runs in netns mvl-client
# on the lab host, behind mvl-censor, against the host's public fixture address.
#   censor.sh [--server NAME] [--rounds N] [--bases "..."] [scenario...]
# Default scenarios: egress-baseline egress-sni-block egress-freeze-tcp egress-freeze-udp.
# egress-sni-block gets BLOCKED_SNI = the fixture's REALITY server_name.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
main_root="$(cd "$(git -C "$root" rev-parse --git-common-dir)/.." && pwd)"
server=server-a rounds=2 bases="lx ext-pq up"
while [[ $# -gt 0 && "$1" == --* ]]; do
  case "$1" in
    --server) server="$2"; shift 2 ;;
    --rounds) rounds="$2"; shift 2 ;;
    --bases) bases="$2"; shift 2 ;;
    *) echo "censor.sh: unknown option $1" >&2; exit 2 ;;
  esac
done
scenarios=("$@")
[[ ${#scenarios[@]} -gt 0 ]] || scenarios=(egress-baseline egress-sni-block egress-freeze-tcp egress-freeze-udp)
cj="$main_root/.private/e2e/$server/client.json"
sni="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["reality"]["server_name"])' "$cj")"

"$root/lab/censor/deploy.sh" >/dev/null
date_tag="$(date -u +%Y%m%d-%H%M)"
for sc in "${scenarios[@]}"; do
  extra=()
  [[ "$sc" == egress-sni-block ]] && extra=(--set "BLOCKED_SNI=$sni")
  "$here/matrix.sh" --server "$server" --where lab --censor "$sc" "${extra[@]}" \
    --rounds "$rounds" --bases "$bases" --tag "lab-$sc-$date_tag"
done
