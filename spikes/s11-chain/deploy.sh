#!/usr/bin/env bash
# S11 chain spike: deploy to the lab host (entry+exit) and start the client on the client host.
#   deploy.sh up | down | client-up | client-down | r <remote.sh args...>
# Secrets and real addresses: <main checkout>/.private/s11/ (params.json, generated configs).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
main_root="$(cd "$(git -C "$root" rev-parse --git-common-dir)/.." && pwd)"
priv="$main_root/.private/s11"
ssh_cfg="${MVL_SSH_CONFIG:-$main_root/.private/ssh_config}"
HOST="${S11_HOST:-server-a}"
CLIENT="${S11_CLIENT:-client-host}"
XRAY_LOCAL="${S11_XRAY:-$HOME/.cache/meshvpn-s10/xray-v26.11.9/xray}"  # stock Xray v26.11.9
B=/opt/meshvpn-s11
LB=/tmp/meshvpn-s11

retry() { local i; for i in 1 2 3; do "$@" && return 0; echo "retry $i: $*" >&2; sleep $((i * 10)); done; return 1; }
rsh() { local h="$1"; shift; retry timeout 300 ssh -F "$ssh_cfg" "$h" "$@"; }

params() {
  mkdir -p "$priv"; chmod 700 "$priv"
  [[ -f "$priv/params.json" ]] && return 0
  local host
  host="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["server"])' "$main_root/.private/e2e/$HOST/client.json")"
  python3 - "$XRAY_LOCAL" "$host" > "$priv/params.json" <<'PY'
import json, subprocess, sys
x, host = sys.argv[1], sys.argv[2]
def kp(cmd):
    out = subprocess.run([x, cmd], capture_output=True, text=True, timeout=10).stdout
    d = dict(l.split(": ", 1) for l in out.strip().splitlines())
    return d["PrivateKey"], d["Password (PublicKey)"]
p = {"public_host": host,
     "uuid": subprocess.run([x, "uuid"], capture_output=True, text=True).stdout.strip(),
     "sid": subprocess.run(["openssl", "rand", "-hex", "4"], capture_output=True, text=True).stdout.strip()}
for n in ("entry", "exit", "link"):
    p[n + "_priv"], p[n + "_pub"] = kp("x25519")
for n in ("wg_entry", "wg_exit"):
    p[n + "_priv"], p[n + "_pub"] = kp("wg")
json.dump(p, sys.stdout, indent=2)
PY
}

case "${1:-}" in
  up)
    params
    python3 "$here/genconf.py" "$priv/params.json" "$priv/conf"
    "$XRAY_LOCAL" run -test -c "$priv/conf/entry.json" >/dev/null
    rsh "$HOST" "install -d -m 0700 $B $B/bin && cp -f /opt/meshvpn-lab/e2e/bin/xray $B/bin/xray"
    for f in "$here/remote.sh" "$here/udpecho.py" "$root/lab/e2e/fixture/sink.py" "$priv/conf/entry.json" "$priv/conf/exit.json" "$priv/hy2.crt" "$priv/hy2.key"; do
      timeout 120 scp -q -F "$ssh_cfg" "$f" "$HOST:$B/"
    done
    rsh "$HOST" "bash $B/remote.sh up"
    ;;
  down) rsh "$HOST" "test -x $B/remote.sh && bash $B/remote.sh down || true" ;;
  r) shift; rsh "$HOST" "bash $B/remote.sh $*" ;;
  client-up)
    rsh "$CLIENT" "mkdir -p $LB"
    timeout 120 scp -q -F "$ssh_cfg" "$XRAY_LOCAL" "$priv/conf/client.json" "$here/probe.py" "$CLIENT:$LB/"
    rsh "$CLIENT" "cd $LB; test -f xray.pid && kill \$(cat xray.pid) 2>/dev/null; setsid ./xray run -c client.json >xray.log 2>&1 </dev/null & echo \$! > $LB/xray.pid; sleep 1; cat $LB/xray.pid; cat $LB/xray.log"
    ;;
  client-down)
    rsh "$CLIENT" "test -f $LB/xray.pid && kill \$(cat $LB/xray.pid) 2>/dev/null; sleep 0.5; rm -rf $LB; pgrep -af meshvpn-s11 || true"
    ;;
  *) echo "usage: deploy.sh up|down|r ARGS|client-up|client-down" >&2; exit 2 ;;
esac
