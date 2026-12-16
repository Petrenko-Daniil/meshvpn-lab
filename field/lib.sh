# Shared helpers of the field harness (sourced, not executed).
#
# Config: FIELD_ENV (default <main checkout>/.private/field/field.env), a
# KEY=VALUE file described in field.env.example. Real hosts and addresses
# live only there; nothing private is written into this tree.
field_here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
field_lab="$(cd "$field_here/.." && pwd)"
# The umbrella checkout (lab/ is its submodule); private config lives there.
field_main="$(git -C "$field_here" rev-parse --show-superproject-working-tree 2>/dev/null || true)"
[[ -n "$field_main" ]] || field_main="$(cd "$field_lab/.." && pwd)"
FIELD_ENV="${FIELD_ENV:-$field_main/.private/field/field.env}"

die() { echo "${0##*/}: $*" >&2; exit 2; }

[[ -f "$FIELD_ENV" ]] || die "config $FIELD_ENV not found (copy lab/field/field.env.example)"
# shellcheck disable=SC1090
source "$FIELD_ENV"
: "${FIELD_SSH_CONFIG:?}" "${FIELD_CLIENT_HOST:?}" "${FIELD_SERVERS:?}" "${FIELD_ENTRIES:?}"
FIELD_CLIENT_DIR="${FIELD_CLIENT_DIR:-meshvpn-field}"
FIELD_OUT="${FIELD_OUT:-$field_main/.private/field/out}"

fssh() { ssh -F "$FIELD_SSH_CONFIG" -o ConnectTimeout=20 -o BatchMode=yes "$@"; }
fscp() { scp -q -F "$FIELD_SSH_CONFIG" -o ConnectTimeout=20 -o BatchMode=yes "$@"; }
