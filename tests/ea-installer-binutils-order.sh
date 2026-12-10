#!/usr/bin/env bash
set -Eeuo pipefail

# The verifier executes nm against authenticated release binaries.  This
# contract stays hermetic: it inspects the installer source and never invokes
# apt or mutates the host.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALLER="$ROOT/packaging/get-o3k.sh"

bash -n "$INSTALLER"

integrity_line="$(grep -nF 'verify-release-bundle.sh" "$BUNDLE_DIR" --integrity-only' "$INSTALLER" | head -n1 | cut -d: -f1)"
binutils_line="$(grep -nF 'APT_PACKAGES="ca-certificates curl openssl openssh-client binutils' "$INSTALLER" | head -n1 | cut -d: -f1)"
full_dep_line="$(grep -nF 'apt-get install -y $APT_PACKAGES' "$INSTALLER" | head -n1 | cut -d: -f1)"
verify_line="$(grep -nF 'release bundle executable verification failed' "$INSTALLER" | head -n1 | cut -d: -f1)"

[[ -n "$integrity_line" && -n "$binutils_line" && -n "$full_dep_line" && -n "$verify_line" ]]
(( integrity_line < binutils_line ))
(( binutils_line <= full_dep_line ))
(( full_dep_line < verify_line ))

echo 'EA installer binutils ordering contract: PASS'
