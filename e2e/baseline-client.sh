#!/usr/bin/env bash
# Baseline client for e2e scenarios: stock Xray with ONE outbound
# (VLESS + REALITY + Vision to the fixture) and a SOCKS inbound on
# $MESHVPN_E2E_SOCKS. It has no second path and no switching logic, so the
# fault scenarios are expected to be RED on it. The config, which contains
# the fixture credentials, is written to a temp dir outside the repo and
# removed on exit.
#
# Env:
#   MESHVPN_E2E_SOCKS  127.0.0.1:port to listen on (set by run-scenario.sh)
#   E2E_FIXTURE        servers.yaml (default: <main checkout>/.private/e2e/servers.yaml)
#   E2E_SERVER         server name in the fixture (default server-a)
#   E2E_CLIENT_JSON    credentials (default: <main checkout>/.private/e2e/$E2E_SERVER/client.json)
#   E2E_SERVER_ADDR    address to dial instead of public_addr (e.g. an intermediate node)
#   E2E_SERVER_PORT    port to dial instead of port_reality_vision
#   E2E_SNI            REALITY serverName (default: first extra_server_names, else client.json)
#   XRAY               xray binary (default ~/.cache/meshvpn-s10/xray-v26.11.9/xray)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
main_root="$(cd "$(git -C "$here" rev-parse --path-format=absolute --git-common-dir)/.." && pwd)"
private="$main_root/.private"
server="${E2E_SERVER:-server-a}"
fixture="${E2E_FIXTURE:-$private/e2e/servers.yaml}"
client_json="${E2E_CLIENT_JSON:-$private/e2e/$server/client.json}"
xray="${XRAY:-$HOME/.cache/meshvpn-s10/xray-v26.11.9/xray}"
: "${MESHVPN_E2E_SOCKS:?MESHVPN_E2E_SOCKS is not set}"
[[ -x "$xray" ]] || { echo "baseline-client: xray not found at $xray (set XRAY)" >&2; exit 2; }

eval "$(python3 "$here/fixture/fixture.py" "$fixture" env "$server")"
work="$(mktemp -d "${TMPDIR:-/tmp}/meshvpn-e2e-client.XXXXXX")"
chmod 700 "$work"
child=""
cleanup() { [[ -z "$child" ]] || kill "$child" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT
trap 'exit 143' TERM INT

python3 - "$client_json" "$work/config.json" <<EOF
import json, sys
c = json.load(open(sys.argv[1]))
extra = [n for n in "${EXTRA_SERVER_NAMES:-}".split(",") if n]
sni = "${E2E_SNI:-}" or (extra[0] if extra else c["reality"]["server_name"])
host, port = "${MESHVPN_E2E_SOCKS}".rsplit(":", 1)
cfg = {
  "log": {"loglevel": "warning"},
  "inbounds": [{"listen": host, "port": int(port), "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False}}],
  "outbounds": [{
    "protocol": "vless",
    "settings": {"vnext": [{"address": "${E2E_SERVER_ADDR:-$PUBLIC_ADDR}",
                            "port": int("${E2E_SERVER_PORT:-$PORT_REALITY_VISION}"),
                            "users": [{"id": c["uuid"], "encryption": "none",
                                       "flow": "xtls-rprx-vision"}]}]},
    "streamSettings": {"network": "tcp", "security": "reality",
                       "realitySettings": {"serverName": sni, "fingerprint": "chrome",
                                           "publicKey": c["reality"]["public_key"],
                                           "shortId": c["reality"]["short_id"]}}}],
}
with open(sys.argv[2], "w") as f:
    json.dump(cfg, f)
EOF
chmod 600 "$work/config.json"
"$xray" run -c "$work/config.json" &
child=$!
wait "$child"
