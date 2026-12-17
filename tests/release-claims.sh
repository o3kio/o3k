#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
validator="${repo_root}/scripts/validate-current-release-claims.py"

echo "Validating current release maturity claims in ARCHITECTURE.md..."
python3 "${validator}" --root "${repo_root}"

temp_dir="$(mktemp -d "${TMPDIR:-/tmp}/o3k-release-claims.XXXXXX")"
trap 'rm -rf "${temp_dir}"' EXIT

make_fixture() {
  local name="$1"
  local architecture="$2"
  local root="${temp_dir}/${name}"
  mkdir -p "${root}/docs"
  cat <<'EOF' > "${root}/Cargo.toml"
[workspace.package]
version = "0.4.1-rc.2"
EOF
  printf '%s\n' "${architecture}" > "${root}/docs/ARCHITECTURE.md"
  printf '%s' "${root}"
}

expect_rejected() {
  local name="$1"
  local architecture="$2"
  local message="$3"
  local fixture
  fixture="$(make_fixture "${name}" "${architecture}")"
  if python3 "${validator}" --root "${fixture}" >/dev/null 2>&1; then
    echo "ERROR: validator accepted ${message}" >&2
    exit 1
  fi
}

expect_accepted() {
  local name="$1"
  local architecture="$2"
  local fixture
  fixture="$(make_fixture "${name}" "${architecture}")"
  python3 "${validator}" --root "${fixture}" >/dev/null
}

expect_rejected stale-current-maturity '# Architecture

Current maturity is narrower:

> O3K v0.2.0-alpha.1 is a Rust-native OpenStack-compatible libvirt TestLab
> alpha.
' "stale current maturity claim"

expect_rejected stale-growth-path '# Architecture

## Growth path

1. complete and release `v0.2.0-alpha.1` libvirt TestLab;
' "stale growth-path release claim"

expect_rejected stable-version-sentence-period '# Architecture

Current maturity is v0.4.0.
' "stable release claim ending in sentence period"

expect_rejected release-stable-version-sentence-period '# Architecture

Current maturity is release v0.2.0.
' "release stable claim ending in sentence period"

expect_rejected bare-stable-version-sentence-period '# Architecture

Current maturity is 0.4.0.
' "bare stable claim ending in sentence period"

expect_rejected prior-sentence-period-then-current '# Architecture

The prior release was v0.4.0. Current maturity is v0.4.0.
' "historical sentence period followed by current stable claim"

expect_rejected mixed-historical-current-paragraph '# Architecture

The prior release was v0.4.0. Current maturity is v0.2.0-alpha.2.
' "mixed historical/current paragraph"

expect_rejected mixed-clause-current-claim '# Architecture

The historical v0.2.0-alpha.1 gate was superseded; current maturity is v0.2.0-alpha.2.
' "historical clause followed by current clause"

expect_rejected contrast-clause-current-claim '# Architecture

Although the v0.2.0-alpha.1 gate was historical, current maturity is v0.2.0-alpha.2.
' "historical contrast clause followed by current claim"

expect_rejected conjunction-current-claim '# Architecture

The prior release was v0.4.0 and v0.2.0-alpha.2 is current maturity.
' "historical conjunction mixed with current claim"

expect_rejected historical-token-with-current-claim '# Architecture

The historical v0.2.0-alpha.1 gate is current maturity.
' "historical qualifier on a current claim"

expect_rejected historical-marker-leak-across-conjunction '# Architecture

The prior release was v0.4.0 and v0.4.0 remains the supported release.
' "historical marker leaking across conjunction"

expect_rejected bare-current-version '# Architecture

Current maturity is O3K 0.2.0-alpha.1.
' "bare old version in current release context"

expect_accepted prior-release-historical '# Architecture

The prior release was v0.4.0.
'

expect_accepted historical-marked '# Architecture

The historical `v0.2.0-alpha.1` libvirt TestLab gate is superseded.
'

expect_accepted historical-and-current-version '# Architecture

The historical `v0.2.0-alpha.1` libvirt TestLab gate is superseded.

Current objective is O3K v0.4.1 Early Access.
'

expect_accepted fenced-historical-code '# Architecture

```
Current maturity is O3K v0.2.0-alpha.1.
```
'

echo "Current release claim regression checks passed"
