#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKFLOW="${ROOT_DIR}/.github/workflows/real-lvm-provider.yml"
PROFILE="${ROOT_DIR}/scripts/lvm-testlab-profile.sh"
HARNESS="${ROOT_DIR}/tests/lvm-foreign-falsification.sh"
GATE="${ROOT_DIR}/scripts/lvm-foreign-category-gate.sh"

test -f "${WORKFLOW}"
test -f "${PROFILE}"
test -f "${HARNESS}"
test -f "${GATE}"
bash -n "${PROFILE}"
bash -n "${HARNESS}"
bash -n "${GATE}"

python3 - "${WORKFLOW}" <<'PY'
import pathlib
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
required = (
    "workflow_dispatch:",
    "runs-on: [self-hosted, linux, x64, kvm, libvirt, o3k-testlab]",
    'test "${GITHUB_REPOSITORY}" = "o3kio/o3k"',
    'test "${GITHUB_REF}" = "refs/heads/main"',
    "sudo -n true",
    "run_slug=",
    "O3K_LVM_VG_NAME: o3k-lvm-${{ steps.runner.outputs.run_slug }}",
    "O3K_LVM_THIN_POOL: o3k-thin-${{ steps.runner.outputs.run_slug }}",
    "scripts/lvm-testlab-profile.sh provision",
    "cargo build -p o3k-storage --example lvm-provider-volume",
    "scripts/lvm-foreign-category-gate.sh",
    "Assert foreign-ownership rejection categories",
    'categories["wrong-installation"] == "foreign_resource"',
    'categories["wrong-device-path"] == "unavailable"',
    "scripts/lvm-testlab-profile.sh cleanup",
    "if: always()",
    "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02",
)
for needle in required:
    assert needle in text, needle
assert "rm -rf" not in text
assert "o3k-storage start" not in text
assert "O3K_LVM_THIN_POOL_NAME" not in text
PY

python3 - "${HARNESS}" <<'PY'
import pathlib
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
required = (
    "O3K_LVM_SITE_ID:?",
    "O3K_LVM_RELEASE_ARTIFACT_SHA256:?",
    "O3K_LVM_SCOPE_FILE:?",
    "O3K_LVM_FOREIGN_CANARY_FILE:?",
    "for action in inspect-foreign create delete",
    "pvs --readonly",
    "vgs --readonly",
    "lvs --readonly",
    "canary.before",
    "foreign_mutations",
    "wrong-installation",
    "wrong-site",
    "wrong-artifact",
    "wrong-namespace",
    "wrong-pv",
    "wrong-vg",
    "wrong-pool",
    "wrong-device-dev-t",
    "wrong-device-identity",
    "wrong-device-path",
    "wrong-marker",
    "conflicting",
    "O3K_LVM_EXPECTED_CATEGORY",
    "expected_category_for_case",
    "wrong-device-path) printf 'unavailable'",
    "conflicting) printf 'conflict'",
    "*) printf 'foreign_resource'",
    "category != expected",
    "allowed_categories",
    '"cases": cases',
)
for needle in required:
    assert needle in text, needle
for forbidden in ("pvcreate", "vgcreate", "lvcreate", "pvremove", "vgremove", "lvremove"):
    assert forbidden not in text, forbidden
PY

python3 - "${GATE}" <<'PY'
import pathlib
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
required = (
    "tests/lvm-foreign-falsification.sh",
    "wrong-installation",
    "wrong-device-path",
    "expected_category=unavailable",
    "expected_category=foreign_resource",
    "allowed_categories",
    "foreign_resource",
    "conflict",
    "unavailable",
    "O3K_LVM_FALSIFICATION_CASE",
    "case.get(\"category\") == expected",
)
for needle in required:
    assert needle in text, needle
for forbidden in ("pvcreate", "vgcreate", "lvcreate", "pvremove", "vgremove", "lvremove"):
    assert forbidden not in text, forbidden
PY

echo "LVM provider workflow guard tests passed"
