#!/usr/bin/env bash
# S11 (c): switch the entry->exit link transport while the client runs a
# short-request stream and back-to-back downloads through the overlay address.
#   switch.sh graceful OUT.json   reality -> xhttp (t=10s) -> wg (t=20s), old links stay up
#   switch.sh kill     OUT.json   $S11_FROM (default reality); at t=10s switch to xhttp AND drop the old
#                                 link port at the exit (old transport dies)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mode="$1"; out="$2"
main_root="$(cd "$(git -C "$here" rev-parse --git-common-dir)/.." && pwd)"
ssh_cfg="${MVL_SSH_CONFIG:-$main_root/.private/ssh_config}"
CLIENT="${S11_CLIENT:-client-host}"
r() { "$here/deploy.sh" r "$@" >/dev/null; date +%s.%N; }
FROM="${S11_FROM:-link-reality}"; FROM_PORT="${S11_FROM_PORT:-18520}"
r link "$FROM" >/dev/null; r blocklink "$FROM_PORT" 0 >/dev/null
timeout 60 ssh -F "$ssh_cfg" "$CLIENT" "cd /tmp/meshvpn-s11 && timeout 50 python3 probe.py stream 18602 10.77.0.2 18580 30 200 ${S11_DL:-$((16 << 20))}" >"$out.tmp" </dev/null &
pid=$!
t0=$(date +%s.%N)
sleep 10
if [[ "$mode" == graceful ]]; then
  t1=$(r link link-xhttp); sleep 10; t2=$(r link link-wg)
else
  t1=$(r link link-xhttp); r blocklink "$FROM_PORT" 1 >/dev/null; t2=$(date +%s.%N)
fi
wait "$pid" || true
r blocklink "$FROM_PORT" 0 >/dev/null; r link link-reality >/dev/null
python3 - "$out.tmp" "$t0" "$t1" "$t2" "$mode" >"$out" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); t0 = float(sys.argv[2])
d["mode"] = sys.argv[5]
d["switch_at_s"] = [round(float(sys.argv[3]) - t0, 2), round(float(sys.argv[4]) - t0, 2)]
d["note"] = "switch_at_s are local-clock offsets from launching the client stream (ssh setup ~0.3-1 s skew)"
json.dump(d, sys.stdout)
PY
rm -f "$out.tmp"
python3 - "$out" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
p = d["pings"]; bad = [x for x in p if x[1] is None or x[2] != 200]
ok = sorted(x[1] for x in p if x[1] is not None)
print("mode", d["mode"], "switch_at", d["switch_at_s"])
print("pings", len(p), "failed", len(bad), bad[:5], "p50", ok[len(ok)//2] if ok else None, "max", ok[-1] if ok else None)
for x in d["downloads"]:
    print("dl", {k: x.get(k) for k in ("start", "end", "mbit_s", "complete", "error", "stalls")})
PY
