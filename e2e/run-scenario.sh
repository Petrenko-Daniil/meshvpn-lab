#!/usr/bin/env bash
# E2E scenario runner.
#
#   run-scenario.sh <scenario|file> --client-cmd '<cmd>' [--server NAME | --servers A,B] [--out DIR]
#
# --servers: the client knows paths to several fixture servers (the
# client command reads E2E_SERVERS, exported here). Scenario key TARGET picks
# whom the censor hits: "all" (default) every listed server's address,
# "active" only the server the client's TCP primary uses at T+FAULT_AT (read
# from the client's switch log; the paths are named "<server>.<path>").
#
# Runs, inside the rootless local censor (lab/censor/local.sh):
#   1. the client command, which must expose a SOCKS5 port on
#      $MESHVPN_E2E_SOCKS (127.0.0.1:<port>, chosen by this script);
#   2. lab/meter through that port against the fixture sink
#      (http://127.0.0.1:<port_sink> as seen from the server);
#   3. the censor fault at T+FAULT_AT (optionally lifted after CLEAR_AFTER).
# Then checks the acceptance limits of the path-switching milestone on the short stream:
# gap p95 <= ACCEPT_SHORT_P95_MS and every outage (closed gaps and the gap still
# open at the end of the run) <= ACCEPT_SHORT_MAX_MS.
#
# Exit: 0 GREEN, 1 RED, 2 error (bad input, client never came up, no fault).
#
# Env:
#   E2E_FIXTURE    servers.yaml (default: <main checkout>/.private/e2e/servers.yaml)
#   E2E_TARGET_IP  censored IPv4 address(es), comma list (default: public_addr
#                  of --server; set it when the client reaches the server via
#                  an intermediate node, i.e. to the address the client dials)
#   E2E_SNI        SNI substituted for BLOCKED_SNI=@client
#   METER          meter binary (default: built from lab/cmd/meter into --out)
#   E2E_BUILD_INFO KEY=VALUE file describing the binary and scripts under test
#                  (written by client-sync.sh); copied into meta.json. Without
#                  it the git commit of this tree is recorded.
# Besides report.json the run leaves meta.json (what was tested) and run.json
# (metrics for summarize.py).
# Real hosts are read at run time only; nothing from .private is written into
# the repository. Reports go to --out (default: a new temp dir).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
lab="$(cd "$here/.." && pwd)"
main_root="$(cd "$(git -C "$here" rev-parse --path-format=absolute --git-common-dir)/.." && pwd)"
fixture="${E2E_FIXTURE:-$main_root/.private/e2e/servers.yaml}"

die() { echo "run-scenario: $*" >&2; exit 2; }

scenario="" client_cmd="" server=server-a servers="" out=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --client-cmd) client_cmd="${2:?}"; shift 2 ;;
    --server) server="${2:?}"; shift 2 ;;
    --servers) servers="${2:?}"; shift 2 ;;
    --out) out="${2:?}"; shift 2 ;;
    -*) die "unknown option $1" ;;
    *) [[ -z "$scenario" ]] || die "one scenario only"; scenario="$1"; shift ;;
  esac
done
[[ -n "$scenario" && -n "$client_cmd" ]] || die "usage: run-scenario.sh <scenario> --client-cmd '<cmd>' [--server NAME] [--out DIR]"

# --- scenario file (KEY=VALUE data, parsed, never sourced) ---------------------
declare -A S=([DESCRIPTION]="" [CENSOR_SCENARIO]="" [CENSOR_OVERRIDES]="" [FAULT_AT]=10
  [CLEAR_AFTER]="" [DURATION]=40 [ACCEPT_SHORT_P95_MS]=3000 [ACCEPT_SHORT_MAX_MS]=5000
  [ACCEPT_BULK_MAX_MS]="" [TARGET]=all)
sfile="$scenario"; [[ -f "$sfile" ]] || sfile="$here/scenarios/$scenario.env"
[[ -f "$sfile" ]] || die "scenario '$scenario' not found"
while IFS= read -r line || [[ -n "$line" ]]; do
  line="${line%%#*}"; line="${line#"${line%%[![:space:]]*}"}"; line="${line%"${line##*[![:space:]]}"}"
  [[ -n "$line" ]] || continue
  k="${line%%=*}" v="${line#*=}"; v="${v%\"}"; v="${v#\"}"
  [[ "$line" == *=* && -v "S[$k]" ]] || die "$sfile: bad line '$line'"
  S[$k]="$v"
done <"$sfile"
for k in FAULT_AT DURATION ACCEPT_SHORT_P95_MS ACCEPT_SHORT_MAX_MS; do
  [[ "${S[$k]}" =~ ^[0-9]+$ ]] || die "$k must be an integer"
done
[[ "${S[TARGET]}" =~ ^(all|active)$ ]] || die "TARGET must be all|active"

# --- fixture ------------------------------------------------------------------
[[ -f "$fixture" ]] || die "fixture file $fixture not found (set E2E_FIXTURE)"
if [[ -n "$servers" ]]; then server="${servers%%,*}"; export E2E_SERVERS="$servers"; fi
eval "$(python3 "$here/fixture/fixture.py" "$fixture" env "$server")"
# <label>=<IPv4> for every server of --servers.
ipmap=""
for s in ${servers//,/ }; do
  a="$(python3 "$here/fixture/fixture.py" "$fixture" env "$s" | sed -n "s/^PUBLIC_ADDR=//p" | tr -d "'")"
  ip="$(getent ahostsv4 "$a" | awk '{print $1; exit}')"
  [[ "$ip" =~ ^[0-9.]+$ ]] || die "cannot resolve the IPv4 of server $s"
  ipmap+="${ipmap:+,}$s=$ip"
done
target_ip="${E2E_TARGET_IP:-}"
if [[ -z "$target_ip" ]]; then
  if [[ -n "$servers" && "${S[TARGET]}" == all ]]; then
    target_ip="$(tr ',' '\n' <<<"$ipmap" | cut -d= -f2 | paste -sd,)"
  else
    target_ip="$(getent ahostsv4 "$PUBLIC_ADDR" | awk '{print $1; exit}')"
  fi
fi
[[ "$target_ip" =~ ^[0-9.,]+$ ]] || die "cannot determine the target IPv4 (set E2E_TARGET_IP)"
active=0
[[ -z "$servers" || "${S[TARGET]}" != active || -n "${E2E_TARGET_IP:-}" ]] || active=1
sni="${E2E_SNI:-${EXTRA_SERVER_NAMES%%,*}}"; sni="${sni:-$REALITY_SNI}"

overrides=()
for o in ${S[CENSOR_OVERRIDES]}; do overrides+=("${o//@client/$sni}"); done

# --- work dir, meter ------------------------------------------------------------
out="${out:-$(mktemp -d "${TMPDIR:-/tmp}/meshvpn-e2e.XXXXXX")}"
mkdir -p "$out"
meter="${METER:-}"
if [[ -z "$meter" ]]; then
  meter="$out/meter"
  (cd "$lab" && timeout 200 go build -o "$meter" ./cmd/meter) || die "meter build failed"
fi
port=$((20000 + RANDOM % 20000))
export MESHVPN_E2E_SOCKS="127.0.0.1:$port"
rm -f "$out/events.jsonl" "$out/report.json" "$out/target" "$out/run.json"

# --- what is under test (reproducibility) --------------------------------------
python3 - "$out/meta.json" "${E2E_BUILD_INFO:-}" "$here" "$(basename "$sfile" .env)" \
  "${servers:-$server}" "${S[TARGET]}" "${S[FAULT_AT]}" "${S[CLEAR_AFTER]}" "${S[DURATION]}" \
  "${MESHVPN_BIN:-}" <<'PY'
import hashlib, json, os, subprocess, sys, time
out, info, here, scenario, servers, target, fault_at, clear_after, duration, binary = sys.argv[1:]
m = {"scenario": scenario, "servers": servers.split(","), "target": target,
     "fault_at_s": int(fault_at), "clear_after_s": int(clear_after) if clear_after else None,
     "duration_s": int(duration), "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
if info and os.path.isfile(info):
    for line in open(info):
        if "=" in line:
            k, v = line.rstrip("\n").split("=", 1)
            m[k.lower()] = v
else:
    def git(*a):
        try:
            return subprocess.run(["git", "-C", here, *a], capture_output=True, text=True, timeout=10).stdout.strip()
        except Exception:
            return ""
    m["scripts_commit"] = git("rev-parse", "HEAD")
    m["scripts_dirty"] = bool(git("status", "--porcelain", "--", "."))
if binary and os.path.isfile(binary):
    m["binary_sha256"] = hashlib.sha256(open(binary, "rb").read()).hexdigest()
json.dump(m, open(out, "w"), indent=2)
PY

# Inner script: runs inside the censor namespace. Positional args only, so no
# fixture value is ever written to a file.
inner="$out/inner.sh"
cat >"$inner" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
client_cmd="$1" meter="$2" sink="$3" duration="$4" out="$5" label="$6" ipmap="${7:-}"
setsid bash -c "$client_cmd" >"$out/client.log" 2>&1 &
cpid=$!
if [[ -n "$ipmap" ]]; then
  # TARGET=active: keep $out/target = IPv4 of the server behind the current
  # TCP primary ("<server>.<path>" in the last tcp switch of the client log);
  # the censor reads it when it applies the rules.
  (
    last=""
    while kill -0 $cpid 2>/dev/null; do
      to="$(grep -h '"msg":"switch"' "$out/client.log" 2>/dev/null | grep '"key":"tcp"' | tail -1 | sed -n 's/.*"to":"\([^".]*\)\..*/\1/p')"
      if [[ -n "$to" && "$to" != "$last" ]]; then
        ip="$(tr ',' '\n' <<<"$ipmap" | sed -n "s/^$to=//p")"
        [[ -z "$ip" ]] || { echo "$ip" >"$out/target.new"; mv "$out/target.new" "$out/target"; last="$to"; }
      fi
      sleep 0.1
    done
  ) &
fi
trap 'kill -- -$cpid 2>/dev/null; kill $cpid 2>/dev/null; wait $cpid 2>/dev/null' EXIT
up=0
for _ in $(seq 1 50); do
  if curl -s -o /dev/null -m 2 -x "socks5h://$MESHVPN_E2E_SOCKS" "$sink/ping"; then up=1; break; fi
  kill -0 $cpid 2>/dev/null || break
  sleep 0.2
done
if [[ $up != 1 ]]; then echo "inner: client did not come up on $MESHVPN_E2E_SOCKS" >&2; exit 3; fi
echo "inner: client up, meter for ${duration}s" >&2
# Bulk probe: 256 KiB downloads (above the ~16 KB freeze threshold), one at a
# time, each with 5 s budget; "<ms since start> ok|fail" per attempt.
(
  start=$(date +%s%3N)
  while (( $(date +%s%3N) - start < duration * 1000 )); do
    if curl -s -o /dev/null -m 5 -x "socks5h://$MESHVPN_E2E_SOCKS" "$sink/bytes/262144"; then r=ok; else r=fail; fi
    echo "$(( $(date +%s%3N) - start )) $r"
    sleep 1
  done
) >"$out/bulk.log" 2>/dev/null &
bpid=$!
trap 'kill $bpid 2>/dev/null; kill -- -$cpid 2>/dev/null; kill $cpid 2>/dev/null; wait $cpid 2>/dev/null' EXIT
timeout $((duration + 30)) "$meter" run -target "$sink" -proxy "socks5://$MESHVPN_E2E_SOCKS" \
  -short-path /ping -short-status 200 -duration "${duration}s" -interval 200ms -timeout 2s \
  -label "$label" -out "$out/report.json" >"$out/meter.log" 2>&1
EOF
chmod +x "$inner"

clear_args=()
[[ -z "${S[CLEAR_AFTER]}" ]] || clear_args=(--clear-after "${S[CLEAR_AFTER]}")
active_ipmap=""
if (( active )); then clear_args+=(--target-file "$out/target"); active_ipmap="$ipmap"; fi
echo "run-scenario: $scenario — ${S[DESCRIPTION]}" >&2
echo "run-scenario: censor=${S[CENSOR_SCENARIO]} at T+${S[FAULT_AT]}s clear_after=${S[CLEAR_AFTER]:-never} duration=${S[DURATION]}s servers=${servers:-$server} target=${S[TARGET]} out=$out" >&2
rc=0
timeout $((S[DURATION] + 120)) "$lab/censor/local.sh" run --scenario "${S[CENSOR_SCENARIO]}" \
  --target-ip "$target_ip" --at "${S[FAULT_AT]}" "${clear_args[@]}" --events "$out/events.jsonl" \
  "${overrides[@]}" -- "$inner" "$client_cmd" "$meter" "http://127.0.0.1:$PORT_SINK" "${S[DURATION]}" \
  "$out" "$(basename "$sfile" .env)" "$active_ipmap" || rc=$?
[[ $rc == 0 ]] || { echo "run-scenario: inner run failed (rc=$rc), see $out/client.log $out/meter.log" >&2; exit 2; }
[[ -s "$out/report.json" ]] || die "no meter report"
grep -q censor-apply "$out/events.jsonl" 2>/dev/null || die "fault was never applied (run shorter than FAULT_AT?)"

verdict=0
python3 - "$out/report.json" "${S[ACCEPT_SHORT_P95_MS]}" "${S[ACCEPT_SHORT_MAX_MS]}" "${S[FAULT_AT]}" \
  "$out/bulk.log" "${S[ACCEPT_BULK_MAX_MS]}" "${S[DURATION]}" <<'EOF' || verdict=$?
import json, sys
r = json.load(open(sys.argv[1]))
p95_lim, max_lim, fault_at = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
bulk_lim, duration_ms = sys.argv[6], int(sys.argv[7]) * 1000
bulk_ok = [0] + [int(t) for t, res in (l.split() for l in open(sys.argv[5]) if l.strip()) if res == "ok"]
bulk_worst = max(b - a for a, b in zip(bulk_ok, bulk_ok[1:] + [duration_ms]))
print(f"bulk 256KiB: ok={len(bulk_ok) - 1} longest stretch without a completed download={bulk_worst}ms")
s = r["streams"]["short"]
before = [g for g in s.get("gaps") or [] if g["end_ms"] < fault_at * 1000]
open_gap = s.get("open_gap_ms", 0)
worst = max(s["max_gap_ms"], open_gap)
print(f"short: attempts={s['total_attempts']} ok={s['successes']} avail={s['availability_pct']}% "
      f"gaps={s['gap_count']} p95={s['p95_gap_ms']:.0f}ms max={s['max_gap_ms']}ms open_at_end={open_gap}ms")
if s["successes"] == 0:
    print("ERROR: no successful probe at all; the client or the fixture is broken")
    sys.exit(2)
ok = s["p95_gap_ms"] <= p95_lim and worst <= max_lim
print(("pass" if ok else "fail") + f" short: need p95<={p95_lim}ms and every outage<={max_lim}ms (worst {worst}ms)")
if bulk_lim:
    bok = bulk_worst <= int(bulk_lim)
    print(("pass" if bok else "fail") + f" bulk: need a completed download at least every {bulk_lim}ms (worst {bulk_worst}ms)")
    ok = ok and bok
print("GREEN" if ok else "RED")
if before:
    print(f"note: {len(before)} gap(s) before the fault (T+{fault_at}s): unstable baseline path")
sys.exit(0 if ok else 1)
EOF
python3 "$here/summarize.py" run "$out" "$verdict" >/dev/null || echo "run-scenario: summarize.py failed" >&2
exit "$verdict"
