#!/usr/bin/env bash
set -Eeuo pipefail
script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ea-testlab.sh"
body="$(sed -n '/^define_network_and_pool()/,/^host_letter()/p' "$script")"
grep -Fq 'active[[:space:]]*:[[:space:]]*yes' <<<"$body" || { echo 'inactive pool reuse is not rejected' >&2; exit 1; }
grep -Fq 'pool-dumpxml' <<<"$body" || { echo 'pool target is not inspected' >&2; exit 1; }
grep -Fq 'realpath -e -- "$existing_pool_target"' <<<"$body" || { echo 'pool target is not canonicalized' >&2; exit 1; }
grep -Fq 'unexpected target' <<<"$body" || { echo 'wrong-target pool reuse is not rejected' >&2; exit 1; }
echo 'EA pool reuse contract: PASS'
