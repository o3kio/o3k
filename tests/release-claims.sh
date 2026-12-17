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

stale_current="$(make_fixture stale-current-maturity '# Architecture

Current maturity is narrower:

> O3K v0.2.0-alpha.1 is a Rust-native OpenStack-compatible libvirt TestLab
> alpha.
')"
if python3 "${validator}" --root "${stale_current}" >/dev/null 2>&1; then
  echo "ERROR: validator accepted stale current maturity claim" >&2
  exit 1
fi

stale_growth="$(make_fixture stale-growth-path '# Architecture

## Growth path

1. complete and release `v0.2.0-alpha.1` libvirt TestLab;
')"
if python3 "${validator}" --root "${stale_growth}" >/dev/null 2>&1; then
  echo "ERROR: validator accepted stale growth-path release claim" >&2
  exit 1
fi

historical="$(make_fixture historical-marked '# Architecture

The historical `v0.2.0-alpha.1` libvirt TestLab gate is superseded.
')"
python3 "${validator}" --root "${historical}" >/dev/null

echo "Current release claim regression checks passed"
