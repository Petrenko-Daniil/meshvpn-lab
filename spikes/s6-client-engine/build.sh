#!/usr/bin/env bash
# Builds the three candidate client engines from source at pinned tags.
#   build.sh [lx|ext|up ...]     (default: all)
# Sources and binaries live in $S6_CACHE (default: <repo>/.cache/s6, git-ignored).
# Network steps use timeouts and up to 3 retries.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
cache="${S6_CACHE:-$root/.cache/s6}"
mkdir -p "$cache/src" "$cache/bin"
# The repo go.work must not capture the cloned modules.
export GOWORK=off

# name | repo | tag | build tags
# Client-side tag sets: only what a headless client needs for this matrix
# (no TUN stack, no server-only features). lx gates XHTTP and AWG behind tags;
# extended builds XHTTP unconditionally; upstream has no XHTTP at all.
BASES=(
  "lx|https://github.com/Leadaxe/sing-box-lx|v1.14.9-lx.54|with_quic,with_utls,with_wireguard,with_awg,with_xhttp,with_clash_api,badlinkname,tfogo_checklinkname0"
  "ext|https://github.com/shtorm-7/sing-box-extended|v1.14.6-extended-2.7.4|with_quic,with_utls,with_wireguard,with_clash_api,badlinkname,tfogo_checklinkname0"
  "up|https://github.com/SagerNet/sing-box|v1.14.9|with_quic,with_utls,with_wireguard,with_clash_api,badlinkname,tfogo_checklinkname0"
)

retry() { local i; for i in 1 2 3; do "$@" && return 0; echo "retry $i: $*" >&2; sleep $((i * 15)); done; return 1; }

want=("$@"); [[ ${#want[@]} -gt 0 ]] || want=(lx ext up)
for entry in "${BASES[@]}"; do
  IFS='|' read -r name repo tag tags <<<"$entry"
  [[ " ${want[*]} " == *" $name "* ]] || continue
  src="$cache/src/$name"
  if [[ ! -d "$src/.git" ]]; then
    retry timeout 600 git clone -q --depth 1 --branch "$tag" "$repo" "$src"
  fi
  if [[ "$name" == lx ]]; then
    # lx replaces wireguard-go, sing-tun, gvisor and utls with local submodules.
    (cd "$src" && retry timeout 900 git submodule update --init --depth 1 \
      submodules/wireguard-go submodules/sing-tun submodules/gvisor submodules/utls)
  fi
  (cd "$src" && retry timeout 900 go mod download)
  out="$cache/bin/sb-$name"
  ver="${tag#v}"
  (cd "$src" && CGO_ENABLED=0 go build -trimpath -tags "$tags" \
    -ldflags "-X 'github.com/sagernet/sing-box/constant.Version=$ver' -checklinkname=0 -s -w -buildid=" \
    -o "$out" ./cmd/sing-box)
  printf '%s %s commit=%s size=%s tags=%s\n' "$name" "$tag" \
    "$(git -C "$src" rev-parse --short HEAD)" "$(stat -c %s "$out")" "$tags" | tee -a "$cache/bin/BUILDINFO"
done
