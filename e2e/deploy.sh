#!/usr/bin/env bash
# E2E fixture: pinned Xray (VLESS REALITY Vision, VLESS XHTTP) and sing-box
# (Hysteria2) on lab hosts, described declaratively in a servers.yaml.
#
#   deploy.sh up     [NAME...]   install or refresh (idempotent)
#   deploy.sh status [NAME...]
#   deploy.sh down   [NAME...]   remove everything the fixture created
#                                (alias: --uninstall), ufw rules included
#
# NAME defaults to every server in the file. Env:
#   E2E_FIXTURE     servers.yaml (default: <main checkout>/.private/e2e/servers.yaml)
#   MVL_SSH_CONFIG  ssh -F file (default: <main checkout>/.private/ssh_config)
#   E2E_CACHE       download cache (default: <repo>/.cache/e2e, git-ignored)
#   E2E_VERSIONS    versions file (default: fixture/versions.env, the pin)
# Client parameters (with secrets) are written to <main checkout>/.private/e2e/<name>/client.json.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
# In a linked worktree .private/ lives next to the main checkout.
main_root="$(cd "$(git -C "$root" rev-parse --path-format=absolute --git-common-dir)/.." && pwd)"
private="$main_root/.private"
fixture="${E2E_FIXTURE:-$private/e2e/servers.yaml}"
ssh_cfg="${MVL_SSH_CONFIG:-$private/ssh_config}"
cache="${E2E_CACHE:-$root/.cache/e2e}"
REMOTE_BASE=/opt/meshvpn-lab/e2e

die() { echo "deploy.sh: $*" >&2; exit 2; }
retry() { local i; for i in 1 2 3; do "$@" && return 0; echo "retry $i: $*" >&2; sleep $((i * 10)); done; return 1; }
[[ $# -ge 1 ]] || die "usage: deploy.sh up|down|status [NAME...]"
cmd="$1"; shift
[[ -f "$fixture" ]] || die "fixture file not found: $fixture (copy fixture/servers.example.yaml)"
fx() { python3 "$here/fixture/fixture.py" "$fixture" "$@"; }

names=("$@")
if [[ ${#names[@]} -eq 0 ]]; then mapfile -t names < <(fx list); fi

versions="${E2E_VERSIONS:-$here/fixture/versions.env}"
[[ -f "$versions" ]] || die "versions file not found: $versions"
# shellcheck source=fixture/versions.env
source "$versions"

fetch() { # url name (name = <engine>/<version>/<asset>, as in fixture/SHA256SUMS)
  local url="$1" out="$cache/$2" sum
  sum="$(awk -v f="$2" '$2 == f {print $1}' "$here/fixture/SHA256SUMS")"
  [[ -n "$sum" ]] || die "no checksum for $2 in fixture/SHA256SUMS"
  mkdir -p "$(dirname "$out")"
  if [[ -f "$out" ]] && echo "$sum  $out" | sha256sum -c --status; then return 0; fi
  retry timeout 600 curl -fsSL -C - -o "$out" "$url" || { rm -f "$out"; retry timeout 600 curl -fsSL -o "$out" "$url"; }
  echo "$sum  $out" | sha256sum -c --status || { rm -f "$out"; die "checksum mismatch for $2"; }
}

stage_binaries() {
  fetch "https://github.com/XTLS/Xray-core/releases/download/$XRAY_VERSION/$XRAY_ASSET" "xray/$XRAY_VERSION/$XRAY_ASSET"
  fetch "https://github.com/SagerNet/sing-box/releases/download/$SINGBOX_VERSION/$SINGBOX_ASSET" "sing-box/$SINGBOX_VERSION/$SINGBOX_ASSET"
  local st="$cache/stage-$XRAY_VERSION-$SINGBOX_VERSION"
  if [[ ! -x "$st/xray" || ! -x "$st/sing-box" ]]; then
    rm -rf "$st"; mkdir -p "$st"
    python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extract("xray", sys.argv[2])' "$cache/xray/$XRAY_VERSION/$XRAY_ASSET" "$st"
    tar -xzf "$cache/sing-box/$SINGBOX_VERSION/$SINGBOX_ASSET" -C "$st" --strip-components=1 --wildcards '*/sing-box'
    chmod 0755 "$st/xray" "$st/sing-box"
  fi
  STAGE="$st"
}

# rsh: one attempt (commands that read stdin or must not repeat);
# rshr: retried (idempotent commands without stdin).
rsh() { local host="$1"; shift; timeout 300 ssh -F "$ssh_cfg" "$host" "$@"; }
rshr() { local host="$1"; shift; retry timeout 300 ssh -F "$ssh_cfg" "$host" "$@" </dev/null; }

up_one() {
  local name="$1" env host
  env="$(fx env "$name")"
  host="$(sed -n "s/^SSH_HOST=//p" <<<"$env" | tr -d "'")"
  echo "== $name: up"
  rshr "$host" "install -d -m 0755 $REMOTE_BASE $REMOTE_BASE/incoming"
  # Upload binaries only when the remote copy differs.
  local f lsum rsum
  for f in xray sing-box; do
    lsum="$(sha256sum "$STAGE/$f" | cut -d' ' -f1)"
    rsum="$(rshr "$host" "sha256sum $REMOTE_BASE/bin/$f 2>/dev/null | cut -d' ' -f1" || true)"
    if [[ "$lsum" != "$rsum" ]]; then
      echo "uploading $f"
      retry timeout 600 scp -q -F "$ssh_cfg" "$STAGE/$f" "$host:$REMOTE_BASE/incoming/$f"
    fi
  done
  printf '%s\n' "$env" | rsh "$host" "umask 077; cat > $REMOTE_BASE/params.env"
  rsh "$host" "cat > $REMOTE_BASE/versions.env" <"$versions"
  rsh "$host" "cat > $REMOTE_BASE/sink.py.new" <"$here/fixture/sink.py"
  rsh "$host" "cat > $REMOTE_BASE/remote.sh && chmod 0700 $REMOTE_BASE/remote.sh" <"$here/fixture/remote.sh"
  rsh "$host" "$REMOTE_BASE/remote.sh up" </dev/null
  install -d -m 0700 "$private/e2e/$name"
  rshr "$host" "$REMOTE_BASE/remote.sh client-params" >"$private/e2e/$name/client.json.tmp"
  chmod 0600 "$private/e2e/$name/client.json.tmp"
  mv "$private/e2e/$name/client.json.tmp" "$private/e2e/$name/client.json"
  echo "client params: .private/e2e/$name/client.json"
}

down_one() {
  local name="$1" host
  host="$(fx env "$name" | sed -n "s/^SSH_HOST=//p" | tr -d "'")"
  echo "== $name: down"
  # Works even if remote.sh is gone: the removal is inlined.
  rshr "$host" "if [ -x $REMOTE_BASE/remote.sh ]; then $REMOTE_BASE/remote.sh down; else
    for u in meshvpn-lab-e2e-xray meshvpn-lab-e2e-hy2 meshvpn-lab-e2e-sink; do
      systemctl disable --now -q \$u 2>/dev/null || true; rm -f /etc/systemd/system/\$u.service; done
    systemctl daemon-reload; rm -rf $REMOTE_BASE; rmdir --ignore-fail-on-non-empty $(dirname $REMOTE_BASE) 2>/dev/null
    if command -v ufw >/dev/null; then
      while n=\$(ufw status numbered | sed -n 's/^\[ *\([0-9]*\)\].*# meshvpn-e2e *\$/\1/p' | sort -rn | head -1); [ -n \"\$n\" ]; do
        ufw --force delete \$n >/dev/null; echo \"removed ufw rule \$n\"; done
    fi
    echo 'down: nothing deployed (cleaned)'; fi"
  rm -f "$private/e2e/$name/client.json"
}

status_one() {
  local name="$1" host
  host="$(fx env "$name" | sed -n "s/^SSH_HOST=//p" | tr -d "'")"
  echo "== $name: status"
  rshr "$host" "if [ -x $REMOTE_BASE/remote.sh ]; then $REMOTE_BASE/remote.sh status; else
    echo 'not deployed'; systemctl list-units 'meshvpn-lab-e2e-*' --all --no-legend --no-pager; fi"
}

case "$cmd" in
  up) stage_binaries; for n in "${names[@]}"; do up_one "$n"; done ;;
  down|--uninstall) for n in "${names[@]}"; do down_one "$n"; done ;;
  status) for n in "${names[@]}"; do status_one "$n"; done ;;
  *) die "usage: deploy.sh up|down|status [NAME...]" ;;
esac
