#!/usr/bin/env bash
set -Eeuo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
bash -n "$here/ea-installer-clean-guest.sh"
grep -Fq 'O3K_INSTALLER_FAULT_BOUNDARY' "$here/ea-installer-clean-guest.sh"
grep -Fq 'O3K_EA_CLEAN_INSTALL' "$here/ea-installer-clean-guest.sh"
grep -Fq 'o3k_guest_assert_unique_paths' "$here/ea-installer-clean-guest.sh"
grep -Fq 'ea_guest_validate_candidate' "$here/ea-installer-clean-guest.sh"
grep -Fq 'evidence_root=' "$here/ea-installer-clean-guest.sh"
grep -Fq 'fixture_disk=' "$here/ea-installer-clean-guest.sh"
if grep -Fq 'EA_EXISTING=2' "$here/ea-installer-clean-guest.sh"; then exit 1; fi
echo 'EA clean guest runner contract: PASS'
