#!/usr/bin/env bash
set -Eeuo pipefail

# Fixture-free real-LVM foreign-ownership category gate. It drives the
# read-only falsification harness against the disposable profile and asserts
# the exact rejection categories exposed by the source-bound provider helper.
umask 022
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARTIFACT_DIR="${O3K_LVM_ARTIFACT_DIR:-${ROOT_DIR}/target/lvm-provider-artifacts}"
mkdir -p -- "${ARTIFACT_DIR}"
OUTPUT="${ARTIFACT_DIR}/lvm-foreign-categories.json"
: > "${OUTPUT}"

: "${O3K_LVM_RUN_ID:?O3K_LVM_RUN_ID is required}"
if [[ -z "${O3K_LVM_SCOPE_FILE:-}" ]]; then
    eval "$(bash "${ROOT_DIR}/scripts/lvm-testlab-profile.sh" env)"
fi
for required in O3K_LVM_VOLUME_GROUP O3K_LVM_THIN_POOL O3K_LVM_PROVIDER_NAMESPACE \
    O3K_LVM_OWNERSHIP_SECRET O3K_LVM_INSTALLATION_ID O3K_LVM_SITE_ID \
    O3K_LVM_RELEASE_ARTIFACT_SHA256 O3K_LVM_SCOPE_FILE; do
    [[ -n "${!required:-}" ]] || { echo "missing required LVM provider input: ${required}" >&2; exit 2; }
done
export O3K_LVM_VOLUME_GROUP O3K_LVM_THIN_POOL O3K_LVM_PROVIDER_NAMESPACE \
    O3K_LVM_OWNERSHIP_SECRET O3K_LVM_INSTALLATION_ID O3K_LVM_SITE_ID \
    O3K_LVM_RELEASE_ARTIFACT_SHA256 O3K_LVM_SCOPE_FILE

BINARY="${O3K_LVM_VOLUME_BINARY:-${ROOT_DIR}/target/debug/examples/lvm-provider-volume}"
[[ -f "${BINARY}" && -x "${BINARY}" ]] || {
    echo "O3K_LVM_VOLUME_BINARY must be an executable regular file" >&2
    exit 2
}

WORK="$(mktemp -d)"
trap 'rm -rf -- "${WORK}"' EXIT
CANARY="${WORK}/canary"
printf 'o3k-foreign-lvm-canary\n' > "${CANARY}"
chmod 0644 "${CANARY}"

WRONG_INSTALLATION_ID="$(python3 - "${O3K_LVM_INSTALLATION_ID}" <<'PY'
import re, sys

value = sys.argv[1]
if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", value):
    raise SystemExit("installation identity is not a canonical lowercase UUID")
print(("0" if value[0] != "0" else "1") + value[1:])
PY
)" || { echo "unable to derive alternate installation identity" >&2; exit 2; }

ALLOWED_CATEGORIES=("foreign_resource" "conflict" "unavailable")
CASES=(
    wrong-installation
    wrong-site
    wrong-artifact
    wrong-namespace
    unrelated-vg
    unrelated-thin-pool
    wrong-pv
    wrong-vg
    wrong-pool
    wrong-device-path
    wrong-device-dev-t
    wrong-device-identity
    wrong-marker
)
RESULTS="${WORK}/results.tsv"
: > "${RESULTS}"

for case_name in "${CASES[@]}"; do
    expected_category=foreign_resource
    if [[ "${case_name}" == wrong-device-path ]]; then
        expected_category=unavailable
    fi
    allowed=0
    for category in "${ALLOWED_CATEGORIES[@]}"; do
        [[ "${category}" == "${expected_category}" ]] && allowed=1
    done
    [[ "${allowed}" == 1 ]] || { echo "disallowed expected category for ${case_name}" >&2; exit 2; }
    output="${ARTIFACT_DIR}/lvm-foreign-${case_name}.json"
    O3K_LVM_FALSIFICATION_CASE="${case_name}" \
    O3K_LVM_BINARY="${BINARY}" \
    O3K_LVM_VOLUME_ID=11111111-1111-4111-8111-111111111111 \
    O3K_LVM_PROJECT_ID=33333333-3333-4333-8333-333333333333 \
    O3K_LVM_WRONG_INSTALLATION_ID="${WRONG_INSTALLATION_ID}" \
    O3K_LVM_WRONG_VOLUME_ID=22222222-2222-4222-8222-222222222222 \
    O3K_LVM_WRONG_PROJECT_ID=44444444-4444-4444-8444-444444444444 \
    O3K_LVM_FOREIGN_CANARY_FILE="${CANARY}" \
        bash "${ROOT_DIR}/tests/lvm-foreign-falsification.sh" > "${output}"
    python3 - "${output}" "${case_name}" "${expected_category}" <<'PY'
import json, sys

output, label, expected = sys.argv[1:4]
allowed = ["foreign_resource", "conflict", "unavailable"]
with open(output, encoding="utf-8") as stream:
    value = json.load(stream)
assert value.get("artifact_type") == "lvm-foreign-falsification", value
assert value.get("status") == "passed", value
assert value.get("foreign_mutations") == 0, value
assert value.get("allowed_categories") == allowed, value
assert value.get("cases_executed") == [label], value
cases = value.get("cases")
assert isinstance(cases, list) and len(cases) == 1, value
case = cases[0]
assert case.get("label") == label and case.get("category") == expected, value
assert case.get("category") in allowed, value
PY
    printf '%s\t%s\t%s\n' "${case_name}" "${expected_category}" "${output}" >> "${RESULTS}"
done

python3 - "${OUTPUT}" "${RESULTS}" <<'PY'
import json, pathlib, sys

output, results_path = sys.argv[1:3]
cases = []
for line in pathlib.Path(results_path).read_text(encoding="utf-8").splitlines():
    label, category, artifact = line.split("\t", 2)
    cases.append({"label": label, "category": category, "artifact": artifact})
assert cases, "no falsification cases ran"
with open(output, "w", encoding="utf-8") as stream:
    json.dump({
        "artifact_type": "lvm-foreign-categories",
        "schema_version": 1,
        "status": "passed",
        "foreign_mutations": 0,
        "allowed_categories": ["foreign_resource", "conflict", "unavailable"],
        "cases": cases,
    }, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
