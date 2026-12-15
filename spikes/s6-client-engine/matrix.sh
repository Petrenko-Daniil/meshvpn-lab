#!/usr/bin/env bash
# S6 matrix: client base x transport against the lab/e2e fixture.
#
#   matrix.sh [options]
#     --server NAME       fixture server (default server-a); params from .private/e2e/NAME/client.json
#     --where local|lab|ssh:LABEL
#                         run clients on this machine (default), on the lab host
#                         (host netns, or the censor's client netns with --censor),
#                         or on any client host from .private/ssh_config (e.g. ssh:client-host;
#                         files go to ~/.cache/meshvpn-s6 there)
#     --bind IF           bind the proxy outbound to interface IF (bypass a VPN already
#                         running on the client host)
#     --censor SCENARIO   lab only: run each cell inside lab/censor/run.sh SCENARIO
#                         (an egress-* scenario; the censor sits between client and fixture)
#     --set KEY=VALUE     extra scenario override passed to run.sh (repeatable)
#     --sni NAME          override the REALITY server_name (must be in the fixture's list)
#     --hy2-sni NAME      override the Hysteria2 server_name
#     --rounds N          repeat the whole matrix N times (default 3)
#     --bases "lx ext up ext-pq" (ext-pq = sb-ext with support_x25519mlkem768) --transports "reality-vision xhttp-stream-up xhttp-packet-up hysteria2"
#     --quick             cold connect + 1 MiB download only
#     --tag NAME          results/NAME.jsonl (default: <where>[-<censor>]-<date>)
#     --cleanup           remove /opt/meshvpn-lab/s6 from the lab host and exit
# Engines come from build.sh ($S6_CACHE/bin/sb-<base>).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
main_root="$(cd "$(git -C "$root" rev-parse --git-common-dir)/.." && pwd)"
private="$main_root/.private"
cache="${S6_CACHE:-$root/.cache/s6}"
ssh_cfg="${MVL_SSH_CONFIG:-$private/ssh_config}"
LAB_DIR=/opt/meshvpn-lab/s6
CENSOR_DIR=/opt/meshvpn-lab/censor

server=server-a where=local censor="" rounds=3 quick="" tag="" sni="" hy2sni="" bind=""
bases="lx ext up"
transports="reality-vision xhttp-stream-up xhttp-packet-up hysteria2"
sets=()
die() { echo "matrix.sh: $*" >&2; exit 2; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) server="$2"; shift 2 ;;
    --where) where="$2"; shift 2 ;;
    --censor) censor="$2"; shift 2 ;;
    --set) sets+=("$2"); shift 2 ;;
    --sni) sni="$2"; shift 2 ;;
    --bind) bind="$2"; shift 2 ;;
    --hy2-sni) hy2sni="$2"; shift 2 ;;
    --rounds) rounds="$2"; shift 2 ;;
    --bases) bases="$2"; shift 2 ;;
    --transports) transports="$2"; shift 2 ;;
    --quick) quick=--quick; shift ;;
    --tag) tag="$2"; shift 2 ;;
    --cleanup) cleanup=1; shift ;;
    *) die "unknown option $1" ;;
  esac
done
[[ "$where" =~ ^(local|lab|ssh:[A-Za-z0-9_.-]+)$ ]] || die "--where must be local|lab|ssh:LABEL"
[[ -z "$censor" || "$where" == lab ]] || die "--censor needs --where lab"
cj="$private/e2e/$server/client.json"
host="$(python3 "$root/lab/e2e/fixture/fixture.py" "${E2E_FIXTURE:-$private/e2e/servers.yaml}" env "$server" | sed -n "s/^SSH_HOST=//p" | tr -d "'")"
if [[ "$where" == ssh:* ]]; then
  # A client host (not the fixture server): same remote cell as lab, own directory.
  host="${where#ssh:}"; where=lab; LAB_DIR='~/.cache/meshvpn-s6'; client_host=1
fi
genflags=""; [[ -n "$bind" ]] && genflags="--bind-interface $bind"
rsh() { timeout 600 ssh -F "$ssh_cfg" "$host" "$@"; }

if [[ -n "${cleanup:-}" ]]; then rsh "rm -rf $LAB_DIR" </dev/null; echo "removed $LAB_DIR"; exit 0; fi
[[ -f "$cj" ]] || die "$cj missing: run lab/e2e/deploy.sh up $server"

# Client params with SNI overrides applied (kept next to client.json, 0600).
params="$private/e2e/$server/client.s6.json"
python3 - "$cj" "$sni" "$hy2sni" >"$params" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))
if sys.argv[2]: c["reality"]["server_name"] = sys.argv[2]
if sys.argv[3]: c["hysteria2"]["server_name"] = sys.argv[3]
print(json.dumps(c))
PY
chmod 0600 "$params"
sink_port="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["ports"]["sink"])' "$params")"

date_tag="$(date -u +%Y%m%d-%H%M)"
[[ -n "$tag" ]] || tag="${client_host:+$host-}$where${censor:+-$censor}-$date_tag"
mkdir -p "$here/results"
out="$here/results/$tag.jsonl"
echo "results: ${out#"$root"/}"

if [[ "$where" == lab ]]; then
  rsh "install -d -m 0700 $LAB_DIR $LAB_DIR/bin $LAB_DIR/state" </dev/null
  for b in $(printf '%s\n' $bases | sed 's/-pq$//' | sort -u); do
    lsum="$(sha256sum "$cache/bin/sb-$b" | cut -d' ' -f1)"
    rsum="$(rsh "sha256sum $LAB_DIR/bin/sb-$b 2>/dev/null | cut -d' ' -f1" </dev/null || true)"
    [[ "$lsum" == "$rsum" ]] || timeout 900 scp -q -F "$ssh_cfg" "$cache/bin/sb-$b" "$host:$LAB_DIR/bin/sb-$b"
  done
  rsh "cat > $LAB_DIR/probe.py" <"$here/probe.py"
  rsh "cat > $LAB_DIR/genconf.py" <"$here/genconf.py"
  rsh "umask 077; cat > $LAB_DIR/state/client.json" <"$params"
fi

port=21080
for round in $(seq 1 "$rounds"); do
  for variant in $bases; do
    b="${variant%-pq}"; pq=""; [[ "$variant" == *-pq ]] && pq=--reality-pq
    for t in $transports; do
      label="$variant/$t"
      meta="\"round\":$round,\"base\":\"$variant\",\"transport\":\"$t\",\"where\":\"$where\",\"censor\":\"${censor:-none}\",\"server\":\"$server\""
      if [[ "$where" == local ]]; then
        cfg="$(mktemp "${TMPDIR:-/tmp}/s6-cfg.XXXXXX")"
        python3 "$here/genconf.py" "$params" "$t" "$port" $pq $genflags >"$cfg"
        if ! err="$("$cache/bin/sb-$b" check -c "$cfg" 2>&1)"; then
          line="{\"label\":\"$label\",\"start\":\"config-rejected\",\"engine_last_error\":$(python3 -c 'import json,sys,re; print(json.dumps(re.sub(r"\x1b\[[0-9;]*m","",sys.argv[1]).splitlines()[-1][-200:]))' "$err")}"
        else
          line="$(python3 "$here/probe.py" --bin "$cache/bin/sb-$b" --config "$cfg" --port "$port" \
            --sink-port "$sink_port" --label "$label" $quick)"
        fi
        rm -f "$cfg"
      else
        remote_cell="cfg=\$(mktemp /tmp/s6-cfg.XXXXXX); python3 $LAB_DIR/genconf.py $LAB_DIR/state/client.json $t $port $pq $genflags > \$cfg;
          if ! err=\$($LAB_DIR/bin/sb-$b check -c \$cfg 2>&1); then
            python3 -c 'import json,sys,re; print(json.dumps({\"label\":sys.argv[1],\"start\":\"config-rejected\",\"engine_last_error\":re.sub(r\"\x1b\[[0-9;]*m\",\"\",sys.argv[2]).splitlines()[-1][-200:]}))' '$label' \"\$err\";
          else"
        probe="python3 $LAB_DIR/probe.py --bin $LAB_DIR/bin/sb-$b --config \$cfg --port $port --sink-port $sink_port --label '$label' $quick"
        if [[ -n "$censor" ]]; then
          ov=""; for s in "${sets[@]}"; do ov+=" '$s'"; done
          remote_cell+=" $CENSOR_DIR/run.sh $censor$ov -- $probe > \$cfg.out 2>&1; grep '^{' \$cfg.out | tail -1 || { tail -5 \$cfg.out >&2; echo '{\"label\":\"$label\",\"start\":\"censor-run-failed\"}'; }; rm -f \$cfg.out;"
        else
          remote_cell+=" $probe;"
        fi
        remote_cell+=" fi; rm -f \$cfg"
        line="$(rsh "$remote_cell" </dev/null | tail -1)"
      fi
      line="${line#\{}"
      echo "{$meta,${line}" | python3 "$here/scrub.py" "$params" | tee -a "$out" | python3 -c '
import json, sys
r = json.loads(sys.stdin.read())
print("%-26s r%s start=%-6s connect=%-5s hs=%s/%sms dl1m=%s up1m=%s dl16m=%s(%s Mbit/s) rss=%s/%s MiB err=%s" % (
    r["label"], r["round"], r.get("start"), r.get("connect_ok"), r.get("handshake_cold_ms"), r.get("handshake_warm_ms"),
    r.get("dl_1m_ok"), r.get("up_1m_ok"), r.get("dl_16m_ok"), (r.get("dl_16m") or {}).get("mbps"),
    r.get("rss_mib"), r.get("rss_peak_mib"), r.get("engine_last_error", "")[-90:]))'
    done
  done
done
