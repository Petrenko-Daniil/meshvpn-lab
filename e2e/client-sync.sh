#!/usr/bin/env bash
# Installs a reproducible e2e test bench on a client host: the lab/
# tree of a commit, a meshvpn binary, the meter, the fixture client params,
# and a BUILD_INFO file that run-scenario.sh copies into every run's meta.json.
#
#   client-sync.sh HOST --bin FILE [--dir DIR] [--servers A,B] [--rev REV]
#
#   HOST       Host entry in the project ssh_config (e.g. client-host)
#   --bin      meshvpn binary to test (build it from a committed tree:
#              BUILD_INFO records its vcs.revision and vcs.modified)
#   --dir      remote working dir (default: meshvpn-e2e/bench, relative to $HOME)
#   --servers  fixture servers whose client params are copied (default server-a,server-b)
#   --rev      commit whose lab/ is installed (default HEAD); uncommitted lab/
#              changes are never installed
#
# On HOST: DIR/lab (git archive of REV), DIR/bin/{meshvpn,meter},
# DIR/.private/e2e/{servers.yaml,<name>/client.json} (0600, the scripts find
# .private through git, so DIR gets an empty `git init`), DIR/BUILD_INFO.
# pasta(1) must be in PATH on HOST. Env: E2E_FIXTURE, MVL_SSH_CONFIG as in deploy.sh.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
main_root="$(cd "$(git -C "$root" rev-parse --path-format=absolute --git-common-dir)/.." && pwd)"
private="$main_root/.private"
fixture="${E2E_FIXTURE:-$private/e2e/servers.yaml}"
ssh_cfg="${MVL_SSH_CONFIG:-$private/ssh_config}"
die() { echo "client-sync.sh: $*" >&2; exit 2; }

[[ $# -ge 1 && "$1" != -* ]] || die "usage: client-sync.sh HOST --bin FILE [--dir DIR] [--servers A,B] [--rev REV]"
host="$1"; shift
bin="" dir=meshvpn-e2e/bench servers=server-a,server-b rev=HEAD
while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin) bin="${2:?}"; shift 2 ;;
    --dir) dir="${2:?}"; shift 2 ;;
    --servers) servers="${2:?}"; shift 2 ;;
    --rev) rev="${2:?}"; shift 2 ;;
    *) die "unknown argument $1" ;;
  esac
done
[[ -f "$bin" ]] || die "--bin FILE is required"
[[ "$dir" =~ ^[A-Za-z0-9._/-]+$ && "$dir" != /* && "$dir" != *..* ]] || die "--dir must be a plain path under \$HOME"
[[ -f "$fixture" ]] || die "fixture file not found: $fixture"
commit="$(git -C "$root" rev-parse --verify "$rev^{commit}")"
for s in ${servers//,/ }; do
  [[ -f "$private/e2e/$s/client.json" ]] || die "no client params for $s (run deploy.sh up $s)"
done

work="$(mktemp -d "${TMPDIR:-/tmp}/meshvpn-sync.XXXXXX")"
trap 'rm -rf "$work"' EXIT
(cd "$root/lab" && CGO_ENABLED=0 timeout 300 go build -o "$work/meter" ./cmd/meter)
binfo="$(go version -m "$bin" 2>/dev/null || true)"
{
  echo "SCRIPTS_COMMIT=$commit"
  echo "BINARY_REVISION=$(awk '$2 ~ /^vcs.revision=/ {sub("vcs.revision=", "", $2); print $2}' <<<"$binfo")"
  echo "BINARY_MODIFIED=$(awk '$2 ~ /^vcs.modified=/ {sub("vcs.modified=", "", $2); print $2}' <<<"$binfo")"
  echo "BINARY_TAGS=$(awk '$2 ~ /^-tags=/ {sub("-tags=", "", $2); print $2}' <<<"$binfo")"
  echo "BINARY_SHA256=$(sha256sum "$bin" | cut -d' ' -f1)"
  echo "SYNCED=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} >"$work/BUILD_INFO"
mkdir -p "$work/private/e2e"
cp "$fixture" "$work/private/e2e/servers.yaml"
for s in ${servers//,/ }; do
  mkdir -p "$work/private/e2e/$s"; cp "$private/e2e/$s/client.json" "$work/private/e2e/$s/"
done
chmod -R go-rwx "$work/private"
git -C "$root" archive --format=tar "$commit" lab >"$work/lab.tar"
cp "$bin" "$work/meshvpn"; chmod 0755 "$work/meshvpn" "$work/meter"

tar -C "$work" -cf - lab.tar BUILD_INFO meshvpn meter private | timeout 600 ssh -F "$ssh_cfg" "$host" "
  set -e; mkdir -p ~/$dir; cd ~/$dir
  rm -rf .incoming; mkdir .incoming; tar -C .incoming -xf -
  rm -rf lab; tar -xf .incoming/lab.tar
  mkdir -p bin; mv .incoming/meshvpn .incoming/meter bin/
  umask 077; rm -rf .private; mv .incoming/private .private; chmod 700 .private
  mv .incoming/BUILD_INFO BUILD_INFO; rm -rf .incoming
  [ -d .git ] || git init -q
  printf '.private/\nout/\nbin/\n' > .gitignore
  echo synced: \$(pwd) lab@$commit"
