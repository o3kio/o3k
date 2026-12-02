#!/usr/bin/env bash
set -Eeuo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
script="$root/tests/ea-installer-interruption-prereq.sh"
installer="$root/packaging/install.sh"
grep -Fq 'verify-release-bundle.sh' "$script"
grep -Fq 'authorized_disposable=true' "$script"
grep -Fq 'canonical_device=' "$script"
grep -Fq 'stable_id=' "$script"
grep -Fq 'O3K_TEST_FIXTURE_READY' "$script"
grep -Fq 'existing_vg_uuid=' "$installer"
grep -Fq 'existing_pool_uuid=' "$installer"
grep -Fq 'refusing ambiguous resume' "$installer"
grep -Fq 'unbound storage state at disk-selected' "$installer"
grep -Fq 'unbound PV at disk-selected' "$installer"
echo 'EA installer interruption admission contract: PASS'
