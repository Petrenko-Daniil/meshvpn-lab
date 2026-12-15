#!/usr/bin/env bash
# Full S11 cleanup: client on the client host, then units/netns/veth/files on the lab host.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
"$here/deploy.sh" client-down
"$here/deploy.sh" down
