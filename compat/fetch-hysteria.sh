#!/usr/bin/env bash
# Fetches the pinned Hysteria2 CLI release used by lab/compat into a cache
# outside the repository and prints the binary path. The binary is verified
# against a pinned SHA-256.
#
#   lab/compat/fetch-hysteria.sh   # prints the path; exit 1 when unavailable
#
# Cache: ${MESHVPN_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/meshvpn}/hysteria-<version>/hysteria
set -euo pipefail

HYSTERIA_VERSION=v2.14.1
# SHA2-256 of hysteria-linux-amd64 from the app/v2.14.1 release (public
# checksum, not a secret: gitleaks mistakes hex digests for tokens).
HYSTERIA_SHA256=365d2ad2c8c3c5318930ed85f9ed2c204154af4159da327d44253f66fc200115 # gitleaks:allow

cache="${MESHVPN_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/meshvpn}"
dir="$cache/hysteria-$HYSTERIA_VERSION"
bin="$dir/hysteria"
if [[ -x "$bin" && -f "$dir/.sha256" && "$(cat "$dir/.sha256")" == "$HYSTERIA_SHA256" ]]; then
  echo "$bin"
  exit 0
fi

mkdir -p "$dir"
tmp="$(mktemp -d "$dir/.fetch.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
url="https://github.com/HyNetworks/hysteria/releases/download/app/$HYSTERIA_VERSION/hysteria-linux-amd64"
ok=0
for i in 1 2 3; do
  if timeout 300 curl -fsSL -o "$tmp/hysteria" "$url"; then ok=1; break; fi
  echo "fetch-hysteria: download failed, retry $i" >&2
  sleep $((i * 3))
done
if [[ "$ok" -ne 1 ]]; then
  echo "fetch-hysteria: cannot download $url (offline?)" >&2
  exit 1
fi
got="$(sha256sum "$tmp/hysteria" | cut -d' ' -f1)"
if [[ "$got" != "$HYSTERIA_SHA256" ]]; then
  echo "fetch-hysteria: checksum mismatch: got $got, want $HYSTERIA_SHA256" >&2
  exit 1
fi
chmod 0755 "$tmp/hysteria"
mv -f "$tmp/hysteria" "$bin"
echo "$HYSTERIA_SHA256" >"$dir/.sha256"
echo "$bin"
