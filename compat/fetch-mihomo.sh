#!/usr/bin/env bash
# Fetches the pinned upstream mihomo (Clash.Meta) release used by lab/compat
# into a cache outside the repository and prints the binary path. The gzip
# asset is verified against a pinned SHA-256 before it is unpacked.
#
#   lab/compat/fetch-mihomo.sh     # prints the path; exit 1 when unavailable
#
# Cache: ${MESHVPN_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/meshvpn}/mihomo-<version>/mihomo
set -euo pipefail

MIHOMO_VERSION=v1.19.35
# SHA2-256 of mihomo-linux-amd64-v1.19.35.gz from the GitHub release assets
# (public checksum, not a secret: gitleaks mistakes hex digests for tokens).
MIHOMO_SHA256=1230ba33f77f9da3a79583a4ebaacf12c4fb61884a4e9f178e96ced3f685f72a # gitleaks:allow

cache="${MESHVPN_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/meshvpn}"
dir="$cache/mihomo-$MIHOMO_VERSION"
bin="$dir/mihomo"
if [[ -x "$bin" && -f "$dir/.sha256" && "$(cat "$dir/.sha256")" == "$MIHOMO_SHA256" ]]; then
  echo "$bin"
  exit 0
fi

mkdir -p "$dir"
tmp="$(mktemp -d "$dir/.fetch.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
asset="mihomo-linux-amd64-$MIHOMO_VERSION.gz"
url="https://github.com/MetaCubeX/mihomo/releases/download/$MIHOMO_VERSION/$asset"
ok=0
for i in 1 2 3; do
  if timeout 300 curl -fsSL -o "$tmp/mihomo.gz" "$url"; then ok=1; break; fi
  echo "fetch-mihomo: download failed, retry $i" >&2
  sleep $((i * 3))
done
if [[ "$ok" -ne 1 ]]; then
  echo "fetch-mihomo: cannot download $url (offline?)" >&2
  exit 1
fi
got="$(sha256sum "$tmp/mihomo.gz" | cut -d' ' -f1)"
if [[ "$got" != "$MIHOMO_SHA256" ]]; then
  echo "fetch-mihomo: checksum mismatch: got $got, want $MIHOMO_SHA256" >&2
  exit 1
fi
gzip -dc "$tmp/mihomo.gz" >"$tmp/mihomo"
chmod 0755 "$tmp/mihomo"
mv -f "$tmp/mihomo" "$bin"
echo "$MIHOMO_SHA256" >"$dir/.sha256"
echo "$bin"
