#!/usr/bin/env bash
# Wrapper around the repository-wide tools/fetch-xray.sh so all client core
# fetchers for lab/compat live side-by-side.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$here/../../tools/fetch-xray.sh"
