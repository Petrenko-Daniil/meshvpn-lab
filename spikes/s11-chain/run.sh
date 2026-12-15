#!/usr/bin/env bash
# S11 measurement matrix from the client host. Needs `deploy.sh up` and
# `deploy.sh client-up`. Usage: run.sh OUT.jsonl [NETEM_ONE_WAY_MS...]  (default: 0 15)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="$1"; shift
delays=("${@:-0 15}"); [[ $# -eq 0 ]] && delays=(0 15)
main_root="$(cd "$(git -C "$here" rev-parse --git-common-dir)/.." && pwd)"
ssh_cfg="${MVL_SSH_CONFIG:-$main_root/.private/ssh_config}"
CLIENT="${S11_CLIENT:-client-host}"
N="${S11_N:-30}"
DL=$((16 << 20)); UP=$((8 << 20))
cl() { timeout 290 ssh -F "$ssh_cfg" "$CLIENT" "cd /tmp/meshvpn-s11 && $*" </dev/null; }
rec() { # label json
  python3 -c 'import json,sys; d=json.loads(sys.argv[2]); print(json.dumps({"case": sys.argv[1], **(d if isinstance(d, dict) else {"r": d})}))' "$1" "$2" | tee -a "$out"
}
measure() { # label socks host port_http port_udp
  local l="$1" s="$2" h="$3" ph="$4" pu="$5"
  cl "python3 probe.py rtt $s $h $ph 3" >/dev/null || true   # warm-up
  rec "$l rtt" "$(cl "python3 probe.py rtt $s $h $ph $N")"
  rec "$l dl16M" "$(cl "python3 probe.py dl $s $h $ph $DL")"
  rec "$l up8M" "$(cl "python3 probe.py up $s $h $ph $UP")"
  rec "$l udp" "$(cl "python3 probe.py udp $s $h $pu 64,1200,1400,1472,2000,8000 20" || echo '{"error":"udp failed"}')"
}
for d in "${delays[@]}"; do
  "$here/deploy.sh" r netem "$d"
  measure "netem=${d}ms 1hop" 18601 127.0.0.1 18581 18591
  for link in ${S11_LINKS:-link-reality link-xhttp link-wg link-hy2}; do
    "$here/deploy.sh" r link "$link" >/dev/null
    measure "netem=${d}ms 2hop $link" 18602 10.77.0.2 18580 18590
  done
done
"$here/deploy.sh" r netem 0
"$here/deploy.sh" r link link-reality >/dev/null
