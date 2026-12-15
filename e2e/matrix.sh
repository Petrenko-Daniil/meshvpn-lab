#!/usr/bin/env bash
# Repeated e2e scenario runs: N runs per scenario, round-robin over
# the scenarios (so slow drifts of the network spread over every cell), then a
# summary table (summarize.py).
#
#   matrix.sh --out ROOT [--runs N] [--scenarios a,b,...] [--servers A,B]
#             [--lock FILE] [--client-cmd CMD]
#
#   --runs       runs per scenario (default 10)
#   --scenarios  default: sni-block,freeze-tcp,ip-block,recover
#   --servers    fixture servers the client knows (default server-a,server-b)
#   --lock       flock(1) file taken around every single run, so other users
#                of the host interleave between runs (default: no lock)
#   --client-cmd default: meshvpn-client.sh next to this script
#
# Runs already finished in ROOT (run.json present) are skipped, so an
# interrupted matrix resumes. Results: ROOT/<scenario>/run-<i>/,
# ROOT/progress.log, ROOT/summary.md. Env as for run-scenario.sh
# (E2E_FIXTURE, E2E_BUILD_INFO, MESHVPN_BIN, METER, ...); E2E_RUN_TIMEOUT caps one
# run in seconds (default 300; soak needs ~1000).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
die() { echo "matrix.sh: $*" >&2; exit 2; }

root="" runs=10 scenarios=sni-block,freeze-tcp,ip-block,recover servers=server-a,server-b lock=""
client_cmd="$here/meshvpn-client.sh"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) root="${2:?}"; shift 2 ;;
    --runs) runs="${2:?}"; shift 2 ;;
    --scenarios) scenarios="${2:?}"; shift 2 ;;
    --servers) servers="${2:?}"; shift 2 ;;
    --lock) lock="${2:?}"; shift 2 ;;
    --client-cmd) client_cmd="${2:?}"; shift 2 ;;
    *) die "unknown argument $1" ;;
  esac
done
[[ -n "$root" ]] || die "--out is required"
[[ "$runs" =~ ^[0-9]+$ && "$runs" -ge 1 ]] || die "--runs must be a positive integer"
mkdir -p "$root"
# curl honours NO_PROXY even with -x; a desktop proxy setup must not leak in.
unset NO_PROXY no_proxy http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy

locked() { if [[ -n "$lock" ]]; then flock "$lock" "$@"; else "$@"; fi; }

for i in $(seq 1 "$runs"); do
  for sc in ${scenarios//,/ }; do
    d="$root/$sc/run-$i"
    [[ ! -s "$d/run.json" ]] || continue
    rm -rf "$d"; mkdir -p "$d"
    rc=0
    MESHVPN_EXPLAIN_LOG="$d/explain.json" locked timeout "${E2E_RUN_TIMEOUT:-300}" "$here/run-scenario.sh" "$sc" \
      --servers "$servers" --client-cmd "$client_cmd" --out "$d" >"$d/result.txt" 2>&1 || rc=$?
    echo "$(date -u +%H:%M:%S) $sc run-$i rc=$rc $(grep -E '^(GREEN|RED)$' "$d/result.txt" | tail -1)" | tee -a "$root/progress.log"
    # A run that died before writing run.json (rc 2) still counts as ERROR.
    sleep 2
  done
done
python3 "$here/summarize.py" table "$root"/*/run-* >"$root/summary.md"
cat "$root/summary.md"
