#!/usr/bin/env bash
# Run the field cells on the client host and print ONE markdown table.
#
#   lab/field/run-all.sh [--runs N] [--cells "c1 c2 ..."] [--deploy [UMBRELLA_DIR]]
#
# Default cells: bundle sni-block ip-block freeze-tcp recover awg chain tun-leak,
# 10 runs each (tun-leak: min(N,3)). --deploy runs deploy.sh first (otherwise
# the lab tree is still re-synced, so harness fixes apply). Raw logs:
# $FIELD_OUT/<date>/<stamp>/ (outside git); the table is also written there
# as table.md.
#
# Metric per cell: censor scenarios = worst short-probe outage per run
# (freeze-tcp: longest bulk stall), awg/chain = time from start to the first
# sink /ping. Targets: short-probe gap p95 <= 3 s per run (run-scenario.sh
# limits), no leaks (tun-leak).
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

runs=10 cells="bundle sni-block ip-block freeze-tcp recover awg chain tun-leak" deploy=0 umb=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --runs) runs="${2:?}"; shift 2 ;;
    --cells) cells="${2:?}"; shift 2 ;;
    --deploy) deploy=1; shift; [[ $# -gt 0 && "$1" != -* ]] && { umb="$1"; shift; } ;;
    *) die "unknown argument $1" ;;
  esac
done
if (( deploy )); then
  "$field_here/deploy.sh" ${umb:+"$umb"} >&2 || die "deploy failed"
else
  tar -C "$field_lab" --exclude=.git -cf - . | fssh "$FIELD_CLIENT_HOST" \
    "set -e; cd ~/$FIELD_CLIENT_DIR; rm -rf lab.new; mkdir lab.new; tar -C lab.new -xf -; rm -rf lab; mv lab.new lab"
fi

stamp="$(date +%Y%m%d-%H%M%S)"
dest="$FIELD_OUT/$(date +%F)/$stamp"; mkdir -p "$dest"
renv="FIELD_ENTRIES='$FIELD_ENTRIES' FIELD_CHAIN_EXIT_IP='${FIELD_CHAIN_EXIT_IP:-}' FIELD_CLIENT_STATE='${FIELD_CLIENT_STATE:?}' FIELD_SINK_PORT='${FIELD_SINK_PORT:-18490}' FIELD_PASTA_DIR='${FIELD_PASTA_DIR:-meshvpn-e2e/bin}'"
echo "run-all: $stamp cells=[$cells] runs=$runs -> $dest" >&2
rc=0
for c in $cells; do
  n=$runs; [[ $c == tun-leak && $n -gt 3 ]] && n=3
  # One ssh per cell keeps a lost connection from costing the whole run.
  # shellcheck disable=SC2029
  fssh "$FIELD_CLIENT_HOST" "cd ~/$FIELD_CLIENT_DIR && $renv lab/field/cells.sh out/$stamp $n $c" \
    >>"$dest/cells.out" 2>&1 || rc=$?
done
# Fetch raw logs (everything under out/<stamp>), then drop them on the client.
fssh "$FIELD_CLIENT_HOST" "cd ~/$FIELD_CLIENT_DIR/out && tar -cf - $stamp && rm -rf $stamp" | tar -C "$dest/.." -xf - ||
  echo "run-all: fetching logs failed" >&2
fssh "$FIELD_CLIENT_HOST" "cat ~/$FIELD_CLIENT_DIR/BUILD_INFO" >"$dest/BUILD_INFO" 2>/dev/null || true

python3 - "$dest/cells.tsv" "$dest/BUILD_INFO" <<'PY' | tee "$dest/table.md"
import sys, statistics
from collections import OrderedDict
rows = OrderedDict()
try:
    lines = open(sys.argv[1]).read().splitlines()
except FileNotFoundError:
    lines = []
for l in lines:
    c, run, v, m, note = (l.split("\t") + [""] * 5)[:5]
    rows.setdefault(c, []).append((v, m, note))
def pct(xs, q):
    xs = sorted(xs); return xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))]
metric = {"freeze-tcp": "bulk stall", "awg": "t to sink", "chain": "t to sink"}
try:
    print("build: " + open(sys.argv[2]).read().strip())
except OSError:
    pass
print()
print("| cell | runs | GREEN/RED/ERR | metric p50/p95/max, s | verdict | note (first non-GREEN or last) |")
print("|---|---|---|---|---|---|")
for c, rs in rows.items():
    g = sum(v == "GREEN" for v, _, _ in rs); r = sum(v == "RED" for v, _, _ in rs); e = len(rs) - g - r
    ms = [int(m) for _, m, _ in rs if m.strip().lstrip("-").isdigit()]
    mtxt = (f"{metric.get(c, 'short outage')} {pct(ms, .5)/1000:.1f}/{pct(ms, .95)/1000:.1f}/{max(ms)/1000:.1f}" if ms else "-")
    verdict = "GREEN" if g == len(rs) and rs else "RED"
    note = next((n for v, _, n in rs if v != "GREEN"), rs[-1][2])
    print(f"| {c} | {len(rs)} | {g}/{r}/{e} | {mtxt} | **{verdict}** | {note[:140]} |")
PY
echo "raw: $dest" >&2
exit $rc
