#!/usr/bin/env bash
# Field cells, run ON the client host from ~/$FIELD_CLIENT_DIR (deploy.sh puts
# the binaries in bin/ and this lab tree in lab/). run-all.sh drives it.
#
#   lab/field/cells.sh OUT_DIR RUNS CELL...
#
# Cells:
#   bundle      what the enrolled bundle itself gives the client: probe target,
#               chain paths, AWG path (one run, no traffic)
#   sni-block ip-block freeze-tcp recover
#               lab/e2e scenarios against our network: every path of the
#               bundle, entries relabelled "<label>.<id>" (FIELD_ENTRIES), the
#               meshd probe sink (127.0.0.1:FIELD_SINK_PORT seen from the exit)
#               as the meter target
#   awg         AWG paths only: fresh `meshvpn run`, sink /ping, 1 MiB, egress
#   chain       chain paths only (CandidatePath with an exit): sink /ping and
#               egress address == FIELD_CHAIN_EXIT_IP
#   tun-leak    lab/e2e/meshvpn-tun.sh (`meshvpn up`, kill switch, forced
#               switch, kill -9) with leakcheck, all bundle paths
# Each cell appends one line to OUT_DIR/cells.tsv:
#   cell <TAB> run <TAB> verdict(GREEN|RED|ERROR) <TAB> metric_ms <TAB> note
# Env (from run-all.sh): FIELD_ENTRIES, FIELD_CHAIN_EXIT_IP, FIELD_CLIENT_STATE,
# FIELD_SINK_PORT, FIELD_PASTA_DIR. Addresses stay in the environment and in
# OUT_DIR (outside git).
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
base="$(cd "$here/../.." && pwd)"           # ~/$FIELD_CLIENT_DIR
bin="$base/bin"
out="${1:?OUT_DIR}"; runs="${2:?RUNS}"; shift 2
mkdir -p "$out"; out="$(cd "$out" && pwd)"
state="$HOME/${FIELD_CLIENT_STATE:?}"
sink="127.0.0.1:${FIELD_SINK_PORT:-18490}"
export PATH="$bin:$HOME/${FIELD_PASTA_DIR:-meshvpn-e2e/bin}:$PATH"
unset NO_PROXY no_proxy http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy
tsv="$out/cells.tsv"
row() { printf '%s\t%s\t%s\t%s\t%s\n' "$@" >>"$tsv"; }

# --- prep: fresh bundle, paths files, fixture -------------------------------------
prep="$out/prep"; mkdir -p "$prep"; chmod 700 "$prep"
"$bin/meshvpn" bundle update --state-dir "$state" >"$prep/bundle-update.log" 2>&1 || true
"$bin/meshvpn" paths dump --state-dir "$state" >"$prep/bundle.json" 2>"$prep/dump.err" ||
  { echo "cells: paths dump failed: $(head -c 200 "$prep/dump.err")" >&2; exit 2; }
python3 - "$prep" "$FIELD_ENTRIES" "$sink" "${FIELD_SINK_PORT:-18490}" <<'PY' || exit 2
import json, sys, os
prep, entries, sink, sink_port = sys.argv[1:]
labels = dict(e.split("=", 1) for e in entries.split(","))      # label -> IPv4
b = json.load(open(f"{prep}/bundle.json"))
def label_of(p):
    s = json.dumps(p["outbound"] if "outbound" in p else p)
    for lab, ip in labels.items():
        if f'"{ip}"' in s:
            return lab
    return "unknown"
info = {"probe_target": b.get("probe", {}).get("target", ""),
        "paths": [p["id"] for p in b["paths"]],
        "chain": [p["id"] for p in b["paths"] if p.get("exit")],
        "awg": [p["id"] for p in b["paths"] if p.get("transport") == "awg"]}
json.dump(info, open(f"{prep}/bundle-info.json", "w"), indent=1)
probe = b.get("probe") or {}
if not probe.get("target"):
    # The view carries no ProbeSink: use meshd's sink the field nodes enable.
    probe = {"target": sink, "light_path": "/generate_204", "deep_path": "/bytes/%d"}
def write(name, keep):
    ps = []
    for p in b["paths"]:
        if keep(p):
            q = dict(p); q["id"] = f"{label_of(p)}.{p['id']}"; ps.append(q)
    # The first TCP entry of the first server leads (meshvpn-tun.sh blocks it).
    lead = entries.split(",")[0].split("=", 1)[0]
    ps.sort(key=lambda q: (not q["id"].startswith(lead + "."), q.get("transport") != "reality-vision", q["id"]))
    d = dict(b); d["probe"] = probe; d["paths"] = ps
    with open(f"{prep}/{name}.json", "w") as f:
        json.dump(d, f, indent=1)
    os.chmod(f"{prep}/{name}.json", 0o600)
    return len(ps)
write("all", lambda p: True)
write("awg", lambda p: p.get("transport") == "awg")
write("chain", lambda p: bool(p.get("exit")))
sni = next((p["outbound"].get("tls", {}).get("server_name") for p in b["paths"]
            if p.get("transport") == "reality-vision" and "outbound" in p), "") or "www.example.com"
with open(f"{prep}/fixture.yaml", "w") as f:
    f.write("servers:\n")
    for lab, ip in sorted(labels.items()):
        f.write(f"  - name: {lab}\n    ssh_host: {lab}\n    public_addr: {ip}\n"
                f"    reality_target: {sni}:443\n    reality_sni: {sni}\n    hy2_sni: unused.example\n"
                f"    port_reality_vision: 18101\n    port_xhttp: 18102\n    port_hysteria2: 18103\n"
                f"    port_sink: {sink_port}\n    cpu_quota: 50%\n    memory_max: 256M\n")
PY
servers="$(tr ',' '\n' <<<"$FIELD_ENTRIES" | cut -d= -f1 | sort | paste -sd,)"
lead="${FIELD_ENTRIES%%=*}"   # its reality path leads the paths files
build_info="$base/BUILD_INFO"

# client command for run-scenario.sh: meshvpn run on the prepared paths.
client_cmd() { echo "exec $bin/meshvpn run --paths $1 --listen \$MESHVPN_E2E_SOCKS --explain-log \$PWD/explain.json"; }

# --- cells ---------------------------------------------------------------------------
cell_bundle() {
  python3 - "$prep/bundle-info.json" "$tsv" <<'PY'
import json, sys
i = json.load(open(sys.argv[1]))
bad = []
if not i["probe_target"]: bad.append("view has no ProbeSink (probe target empty)")
if not i["chain"]: bad.append("no chain paths")
if not i["awg"]: bad.append("no AWG path")
v = "RED" if bad else "GREEN"
note = "; ".join(bad) or f"{len(i['paths'])} paths, {len(i['chain'])} chain, {len(i['awg'])} awg"
open(sys.argv[2], "a").write(f"bundle\t1\t{v}\t\t{note}\n")
PY
}

cell_scenario() { # scenario
  local sc="$1" i rc d
  for i in $(seq 1 "$runs"); do
    d="$out/$sc/run-$i"; mkdir -p "$d"
    rc=0
    ( cd "$d" && E2E_FIXTURE="$prep/fixture.yaml" METER="$bin/meter" E2E_BUILD_INFO="$build_info" \
        MESHVPN_BIN="$bin/meshvpn" timeout 300 "$base/lab/e2e/run-scenario.sh" "$sc" \
        --client-cmd "$(client_cmd "$prep/all.json")" --servers "$servers" --out "$d" ) >"$d/runner.log" 2>&1 || rc=$?
    python3 - "$d" "$rc" "$sc" "$i" "$tsv" <<'PY'
import json, os, sys
d, rc, sc, i, tsv = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
v = {0: "GREEN", 1: "RED"}.get(rc, "ERROR")
m, note = "", ""
try:
    r = json.load(open(f"{d}/run.json"))
    m = r.get("bulk_worst_ms") if sc == "freeze-tcp" else r.get("short_worst_ms")
    note = f"switch_ms={r.get('switch_ms')} short_p95={r.get('short', {}).get('p95_ms')} bulk_worst={r.get('bulk_worst_ms')} flaps={r.get('flaps_after_clear')}"
except Exception as e:
    tail = open(f"{d}/runner.log", errors="replace").read().strip().splitlines()[-1:] if os.path.exists(f"{d}/runner.log") else []
    note = "no run.json: " + (tail[0][:160] if tail else str(e))
open(tsv, "a").write(f"{sc}\t{i}\t{v}\t{'' if m is None else m}\t{note}\n")
PY
  done
}

# One fresh `meshvpn run` per attempt on PATHS: time to the first sink /ping,
# then 1 MiB from the sink and the public egress address.
cell_direct() { # name paths expected_egress
  local name="$1" paths="$2" want="$3" i pid t0 t ok code big ip v d port=18091
  [[ "$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["paths"]))' "$paths")" != 0 ]] ||
    { row "$name" 0 RED "" "no $name paths in the bundle"; return; }
  for i in $(seq 1 "$runs"); do
    d="$out/$name/run-$i"; mkdir -p "$d"
    "$bin/meshvpn" run --paths "$paths" --listen "127.0.0.1:$port" --explain-log "$d/explain.json" >"$d/client.log" 2>&1 &
    pid=$!; t0=$(date +%s%3N); ok=0
    for _ in $(seq 1 40); do
      code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 -x "socks5h://127.0.0.1:$port" "http://$sink/ping" 2>/dev/null)"
      [[ "$code" == 200 ]] && { ok=1; break; }; sleep 0.25
    done
    t=$(( $(date +%s%3N) - t0 ))
    big="$(curl -s -o /dev/null -w '%{http_code}/%{size_download}' --max-time 10 -x "socks5h://127.0.0.1:$port" "http://$sink/bytes/1048576" 2>/dev/null)"
    ip="$(curl -s --max-time 8 -x "socks5h://127.0.0.1:$port" https://1.1.1.1/cdn-cgi/trace 2>/dev/null | sed -n 's/^ip=//p')"
    kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    v=GREEN
    [[ $ok == 1 && "$big" == 200/1048576 ]] || v=RED
    [[ -z "$want" || "$ip" == "$want" ]] || v=RED
    local eg=other e
    for e in ${FIELD_ENTRIES//,/ }; do [[ "$ip" == "${e#*=}" ]] && eg="${e%%=*}"; done
    [[ -z "$ip" ]] && eg=none
    row "$name" "$i" "$v" "$([[ $ok == 1 ]] && echo "$t")" "sink_ping=$ok bytes=$big egress=$eg"
  done
}

cell_tun_leak() {
  local i rc d n
  sudo -n true 2>/dev/null || { row tun-leak 0 ERROR "" "no passwordless sudo"; return; }
  for i in $(seq 1 "$runs"); do
    d="$out/tun-leak/run-$i"; mkdir -p "$d"; rc=0
    E2E_FIXTURE="$prep/fixture.yaml" E2E_SERVER="$lead" E2E_PATHS="$prep/all.json" \
      E2E_EXIT_IP="${FIELD_CHAIN_EXIT_IP:-}" E2E_BLOCKED_PREFIX="$lead." MESHVPN_BIN="$bin/meshvpn" \
      timeout 600 flock "$base/.lab.lock" "$base/lab/e2e/meshvpn-tun.sh" --out "$d" >"$d/runner.log" 2>&1 || rc=$?
    sudo -n chown -R "$(id -u):$(id -g)" "$d" 2>/dev/null   # up writes some files as root
    n="$(grep -c 'CHECK FAIL' "$d/runner.log" 2>/dev/null)"
    row tun-leak "$i" "$([[ $rc == 0 ]] && echo GREEN || { [[ $rc == 1 ]] && echo RED || echo ERROR; })" "" \
      "failed_checks=${n:-?} $(grep -m3 'CHECK FAIL' "$d/runner.log" 2>/dev/null | sed 's/.*CHECK FAIL //' | cut -c1-80 | paste -sd'|')"
  done
}

for c in "$@"; do
  case "$c" in
    bundle) cell_bundle ;;
    sni-block|ip-block|freeze-tcp|recover) cell_scenario "$c" ;;
    awg) cell_direct awg "$prep/awg.json" "" ;;
    chain) cell_direct chain "$prep/chain.json" "${FIELD_CHAIN_EXIT_IP:-}" ;;
    tun-leak) cell_tun_leak ;;
    *) row "$c" 0 ERROR "" "unknown cell" ;;
  esac
  echo "cell $c done" >&2
done
