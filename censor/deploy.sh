#!/usr/bin/env bash
# Copies the lab scripts to the lab host and optionally runs scenarios.
#   deploy.sh                 # copy only
#   deploy.sh baseline ip-block freeze-tcp   # copy, then run these
# Env: MVL_SSH_CONFIG (ssh -F file), MVL_HOST (host label), MVL_DIR.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cfg="${MVL_SSH_CONFIG:-$here/../../.private/ssh_config}"
host="${MVL_HOST:-server-a}"
dir="${MVL_DIR:-/opt/meshvpn-lab}"

ssh -F "$cfg" "$host" "mkdir -p '$dir/censor'"
tar -C "$here" --exclude='__pycache__' -czf - . |
  ssh -F "$cfg" "$host" "tar -C '$dir/censor' -xzf -"
echo "deployed to $host:$dir/censor"

rc=0
for s in "$@"; do
  ssh -F "$cfg" "$host" "'$dir/censor/run.sh' '$s'" || rc=1
done
exit $rc
