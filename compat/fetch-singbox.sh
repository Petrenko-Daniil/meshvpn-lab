#!/usr/bin/env bash
# Fetches the pinned upstream sing-box release used by lab/compat into a cache
# outside the repository and prints the binary path. The archive is verified
# against a pinned SHA-256.
#
#   lab/compat/fetch-singbox.sh    # prints the path; exit 1 when unavailable
#
# Cache: ${MESHVPN_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/meshvpn}/sing-box-<version>/sing-box
set -euo pipefail

SINGBOX_VERSION=v1.14.9
# SHA2-256 of sing-box-1.14.9-linux-amd64.tar.gz from GitHub release assets
# (public checksum, not a secret: gitleaks mistakes hex digests for tokens).
SINGBOX_SHA256=24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33 # gitleaks:allow

cache="${MESHVPN_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/meshvpn}"
dir="$cache/sing-box-$SINGBOX_VERSION"
bin="$dir/sing-box"
if [[ -x "$bin" && -f "$dir/.sha256" && "$(cat "$dir/.sha256")" == "$SINGBOX_SHA256" ]]; then
  echo "$bin"
  exit 0
fi

mkdir -p "$dir"
tmp="$(mktemp -d "$dir/.fetch.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
asset="sing-box-${SINGBOX_VERSION#v}-linux-amd64.tar.gz"
url="https://github.com/SagerNet/sing-box/releases/download/$SINGBOX_VERSION/$asset"
ok=0
for i in 1 2 3; do
  if timeout 300 curl -fsSL -o "$tmp/sing-box.tar.gz" "$url"; then ok=1; break; fi
  echo "fetch-singbox: download failed, retry $i" >&2
  sleep $((i * 3))
done
if [[ "$ok" -ne 1 ]]; then
  echo "fetch-singbox: cannot download $url (offline?)" >&2
  exit 1
fi
got="$(sha256sum "$tmp/sing-box.tar.gz" | cut -d' ' -f1)"
if [[ "$got" != "$SINGBOX_SHA256" ]]; then
  echo "fetch-singbox: checksum mismatch: got $got, want $SINGBOX_SHA256" >&2
  exit 1
fi
tar -xzf "$tmp/sing-box.tar.gz" -C "$tmp" --strip-components=1 --wildcards '*/sing-box'
chmod 0755 "$tmp/sing-box"
mv -f "$tmp/sing-box" "$bin"
echo "$SINGBOX_SHA256" >"$dir/.sha256"
echo "$bin"
