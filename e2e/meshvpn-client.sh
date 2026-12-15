#!/usr/bin/env bash
# MeshVPN client for e2e scenarios: `meshvpn run` with paths built
# from the fixture client.json (`meshvpn fixture-config`): Reality-Vision on
# every known SNI (the censored one first, so it starts as the primary) and
# Hysteria2. The path config, which contains the fixture credentials, is
# written to a temp dir outside the repo and removed on exit.
#
#   lab/e2e/run-scenario.sh sni-block --client-cmd "$PWD/lab/e2e/meshvpn-client.sh"
#
# Env:
#   MESHVPN_E2E_SOCKS    127.0.0.1:port to listen on (set by run-scenario.sh)
#   MESHVPN_BIN          meshvpn binary (default: built from client/ with
#                        -tags with_utls,with_quic into the temp dir)
#   MESHVPN_EXPLAIN_LOG  keep the kernel snapshot here (default: temp dir, removed)
#   MESHVPN_TRANSPORTS   fixture transports (default: meshvpn's default)
#   MESHVPN_RUN_ARGS     extra `meshvpn run` flags (word list)
#   MESHVPN_ALT_SNI      1 (default): extra Reality paths on the other SNIs; 0: censored SNI only
#   E2E_FIXTURE, E2E_SERVER, E2E_CLIENT_JSON, E2E_SERVER_ADDR, E2E_SNI: as in
#   baseline-client.sh. E2E_SERVER_ADDR may be a comma list (one path set per
#   address, e.g. IPv4 and IPv6).
#   E2E_SERVERS          comma list of fixture servers, e.g. server-a,server-b:
#                        one path set per server (client.json from
#                        .private/e2e/<name>/), ids prefixed "<name>.", entry =
#                        <name>, priors +20 ms per position so the first server
#                        starts as the primary. Overrides E2E_SERVER;
#                        E2E_CLIENT_JSON and E2E_SERVER_ADDR are then ignored.
#   MESHVPN_PATHS_OUT    also keep the generated path config here (0600; it
#                        contains credentials: give a private location)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
main_root="$(cd "$(git -C "$here" rev-parse --path-format=absolute --git-common-dir)/.." && pwd)"
private="$main_root/.private"
server="${E2E_SERVER:-server-a}"
fixture="${E2E_FIXTURE:-$private/e2e/servers.yaml}"
client_json="${E2E_CLIENT_JSON:-$private/e2e/$server/client.json}"
: "${MESHVPN_E2E_SOCKS:?MESHVPN_E2E_SOCKS is not set}"

work="$(mktemp -d "${TMPDIR:-/tmp}/meshvpn-e2e-client.XXXXXX")"
chmod 700 "$work"
child=""
cleanup() {
  if [[ -n "$child" ]]; then
    kill -TERM "$child" 2>/dev/null || true
    wait "$child" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 143' TERM INT

bin="${MESHVPN_BIN:-}"
if [[ -z "$bin" ]]; then
  bin="$work/meshvpn"
  (cd "$repo/client" && timeout 300 go build -tags with_utls,with_quic -o "$bin" ./cmd/meshvpn)
fi

# Path set of one fixture server: Reality-Vision on every SNI (the censored
# one first: E2E_SNI, else the first extra name, as in run-scenario.sh; then
# the other extra names, then the main one) and the other transports.
paths_for() { # name client.json addr-list out
  local EXTRA_SERVER_NAMES REALITY_SNI first n a args
  eval "$(python3 "$here/fixture/fixture.py" "$fixture" env "$1" | grep -E '^(EXTRA_SERVER_NAMES|REALITY_SNI)=')"
  first="${E2E_SNI:-${EXTRA_SERVER_NAMES%%,*}}"; first="${first:-$REALITY_SNI}"
  args=(--sni "$first")
  if [[ "${MESHVPN_ALT_SNI:-1}" == 1 ]]; then
    for n in ${EXTRA_SERVER_NAMES//,/ } "$REALITY_SNI"; do
      [[ -z "$n" || "$n" == "$first" ]] || args+=(--sni "$n")
    done
  fi
  for a in ${3:+${3//,/ }}; do args+=(--server "$a"); done
  [[ -z "${MESHVPN_TRANSPORTS:-}" ]] || args+=(--transports "$MESHVPN_TRANSPORTS")
  (umask 077; "$bin" fixture-config "$2" "${args[@]}" >"$4")
}

if [[ -n "${E2E_SERVERS:-}" ]]; then
  parts=()
  for s in ${E2E_SERVERS//,/ }; do
    paths_for "$s" "$private/e2e/$s/client.json" "" "$work/paths.$s.json"
    parts+=("$s" "$work/paths.$s.json")
  done
  # Merge: one file, ids unique per server, entry = server label.
  (umask 077; python3 - "${parts[@]}" >"$work/paths.json") <<'PY'
import json, sys
args = sys.argv[1:]
out = None
for k, (name, fn) in enumerate(zip(args[::2], args[1::2])):
    f = json.load(open(fn))
    if out is None:
        out = {key: val for key, val in f.items() if key != "paths"}
        out["paths"] = []
    elif f["probe"] != out["probe"]:
        sys.exit(f"merge: probe settings of {name} differ from the first server")
    for p in f["paths"]:
        p["id"] = f"{name}.{p['id']}"
        p["entry"] = name
        p["prior_ms"] += 20 * k
        out["paths"].append(p)
json.dump(out, sys.stdout, indent=2)
PY
else
  paths_for "$server" "$client_json" "${E2E_SERVER_ADDR:-}" "$work/paths.json"
fi
chmod 600 "$work/paths.json"
if [[ -n "${MESHVPN_PATHS_OUT:-}" ]]; then (umask 077; cp "$work/paths.json" "$MESHVPN_PATHS_OUT"); fi

"$bin" run --paths "$work/paths.json" --listen "$MESHVPN_E2E_SOCKS" \
  --explain-log "${MESHVPN_EXPLAIN_LOG:-$work/explain.json}" ${MESHVPN_RUN_ARGS:-} &
child=$!
wait "$child"
