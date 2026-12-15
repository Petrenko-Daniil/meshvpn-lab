#!/usr/bin/env bash
# S10 bench runner: builds the prototype, fetches a pinned Xray release into a
# cache outside the repo, runs the scenarios. No root needed; `-userns` uses
# an unprivileged user+net namespace (unshare -rn) for packet-level drops.
#
#   ./run.sh smoke
#   ./run.sh -userns -repeat 5 -out results/raw run blackhole freeze reset latency drop
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cache="${S10_CACHE:-$HOME/.cache/meshvpn-s10}"
xray_version="${S10_XRAY_VERSION:-v26.11.9}"
xray="$cache/xray-$xray_version/xray"

if [[ ! -x "$xray" ]]; then
  mkdir -p "$cache/xray-$xray_version"
  url="https://github.com/XTLS/Xray-core/releases/download/$xray_version/Xray-linux-64.zip"
  for i in 1 2 3 4; do
    if timeout 300 curl -fsSL -o "$cache/xray-$xray_version/xray.zip" "$url"; then break; fi
    echo "download failed, retry $i" >&2; sleep $((i * 5))
  done
  (cd "$cache/xray-$xray_version" && unzip -o -q xray.zip xray && rm -f xray.zip)
fi

mkdir -p "$here/.bin"
(cd "$here" && GOWORK=off go build -tags with_utls -o .bin/s10 ./cmd/s10)
exec "$here/.bin/s10" -xray "$xray" "$@"
