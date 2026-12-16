#!/usr/bin/env bash
# Build meshd/meshvpn from an umbrella checkout and roll them onto the field
# network: our existing meshd install on the server hosts and the client
# directory on the client host.
#
#   lab/field/deploy.sh [UMBRELLA_DIR] [--no-build]
#
# UMBRELLA_DIR defaults to the umbrella this lab/ belongs to. `make build`
# writes bin/linux-amd64/{meshd,meshvpn,meshctl} there.
#
# Servers (FIELD_SERVERS="host:unit[,unit] ..."): the new meshd replaces
# /usr/local/bin/meshd only when its sha256 differs, then exactly the listed
# units are restarted (our meshd units only; nothing else on the host is
# touched). Client (FIELD_CLIENT_HOST): meshvpn, meshctl, the meter and this
# lab tree go to ~/$FIELD_CLIENT_DIR.
# Output: one line per host. Exit 0 when every host is up on the new binary.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

umb="$field_main" build=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-build) build=0; shift ;;
    -*) die "unknown option $1" ;;
    *) umb="$(cd "$1" && pwd)"; shift ;;
  esac
done
bin="$umb/bin/linux-amd64"
mkdir -p "$FIELD_OUT"
if (( build )); then
  (cd "$umb" && make build >"$FIELD_OUT/.build.log" 2>&1) || die "make build failed, see $FIELD_OUT/.build.log"
fi
for b in meshd meshvpn meshctl; do [[ -x "$bin/$b" ]] || die "missing $bin/$b"; done
rev="$(git -C "$umb" rev-parse --short HEAD)$(git -C "$umb" diff --quiet --ignore-submodules=none HEAD 2>/dev/null || echo -dirty)"
sha="$(sha256sum "$bin/meshd" | cut -c1-12)"
echo "deploy: umbrella $rev meshd $sha"

rc=0
for spec in $FIELD_SERVERS; do
  host="${spec%%:*}" units="${spec#*:}"
  if ! fscp "$bin/meshd" "$host:/tmp/meshd.field.new"; then echo "$host: FAIL upload"; rc=1; continue; fi
  # shellcheck disable=SC2029
  line="$(fssh "$host" "set -e
    new=/tmp/meshd.field.new
    if [ \"\$(sha256sum <\$new)\" = \"\$(sha256sum </usr/local/bin/meshd)\" ]; then rm -f \$new; act=same
    else sudo install -m 0755 -o root -g root \$new /usr/local/bin/meshd.field && sudo mv -f /usr/local/bin/meshd.field /usr/local/bin/meshd && rm -f \$new; act=updated
      for u in ${units//,/ }; do sudo systemctl restart \"\$u\"; done
    fi
    sleep 3; st=''
    for u in ${units//,/ }; do st=\"\$st \$u=\$(systemctl is-active \"\$u\")\"; done
    echo \"\$act\$st\"" 2>&1 | tail -1)" || true
  [[ "$line" == *=active* && "$line" != *=failed* && "$line" != *=activating* && "$line" != *inactive* ]] || rc=1
  echo "$host: $line"
done

# Client host: binaries, meter, lab tree (HEAD of this lab checkout plus
# uncommitted changes, so harness fixes apply without a commit).
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
(cd "$field_lab" && CGO_ENABLED=0 go build -o "$work/meter" ./cmd/meter)
cp "$bin/meshvpn" "$bin/meshctl" "$work/"
tar -C "$field_lab" --exclude=.git -cf "$work/lab.tar" .
echo "UMBRELLA=$rev MESHD_SHA=$sha MESHVPN_SHA=$(sha256sum "$bin/meshvpn" | cut -c1-12) DEPLOYED=$(date -u +%FT%TZ)" >"$work/BUILD_INFO"
# shellcheck disable=SC2029
tar -C "$work" -cf - meshvpn meshctl meter lab.tar BUILD_INFO | fssh "$FIELD_CLIENT_HOST" "set -e
  mkdir -p ~/$FIELD_CLIENT_DIR/bin; cd ~/$FIELD_CLIENT_DIR
  rm -rf .in; mkdir .in; tar -C .in -xf -
  mv .in/meshvpn .in/meshctl .in/meter bin/; mv .in/BUILD_INFO .
  rm -rf lab; mkdir lab; tar -C lab -xf .in/lab.tar; rm -rf .in
  [ -d .git ] || git init -q; printf 'out/\nbin/\nwork/\n' >.gitignore
  echo client: ok \$(cat BUILD_INFO)" || rc=1
exit $rc
