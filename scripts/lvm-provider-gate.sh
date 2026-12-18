#!/usr/bin/env bash
set -Eeuo pipefail

# Component-level LVM provider gate. It proves the provider object lifecycle
# and cleanup only; it is not the P10 real-guest acceptance workflow.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARTIFACT_DIR="${O3K_LVM_ARTIFACT_DIR:-${ROOT_DIR}/target/lvm-provider-artifacts}"
mkdir -p -- "${ARTIFACT_DIR}"
OUTPUT="${ARTIFACT_DIR}/lvm-provider-smoke.json"
rm -f -- "${OUTPUT}"

: "${O3K_LVM_HOST_ID:?O3K_LVM_HOST_ID is required}"
: "${O3K_LVM_RUN_ID:?O3K_LVM_RUN_ID is required}"

if [[ -z "${O3K_LVM_SCOPE_FILE:-}" ]]; then
    # The profile owns the disposable installation identity, ownership key,
    # transaction record, and provider scope projection. Never synthesize a
    # second authority for the component gate.
    eval "$(bash "${ROOT_DIR}/scripts/lvm-testlab-profile.sh" env)"
fi
for required in O3K_LVM_VOLUME_GROUP O3K_LVM_THIN_POOL O3K_LVM_PROVIDER_NAMESPACE \
    O3K_LVM_OWNERSHIP_SECRET O3K_LVM_INSTALLATION_ID O3K_LVM_SITE_ID \
    O3K_LVM_RELEASE_ARTIFACT_SHA256 O3K_LVM_SCOPE_FILE; do
    [[ -n "${!required:-}" ]] || { echo "missing required LVM provider input: ${required}" >&2; exit 2; }
done
export O3K_LVM_VOLUME_GROUP O3K_LVM_THIN_POOL O3K_LVM_PROVIDER_NAMESPACE \
    O3K_LVM_OWNERSHIP_SECRET O3K_LVM_INSTALLATION_ID O3K_LVM_SITE_ID \
    O3K_LVM_RELEASE_ARTIFACT_SHA256 O3K_LVM_SCOPE_FILE O3K_LVM_HOST_ID

if [[ -n "${O3K_LVM_SMOKE_BINARY:-}" ]]; then
    "${O3K_LVM_SMOKE_BINARY}" >"${OUTPUT}"
else
    cargo run --quiet --manifest-path "${ROOT_DIR}/Cargo.toml" \
        -p o3k-storage --example lvm-provider-smoke >"${OUTPUT}"
fi

python3 - "${OUTPUT}" <<'PY'
import json, sys

value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["artifact_type"] == "lvm-provider-smoke", value
assert value["status"] == "passed", value
assert value["redacted"] is True, value
for key in ("owned_backend_leaks", "owned_attachment_leaks", "owned_inconsistencies", "foreign_mutations"):
    assert value[key] == 0, value
assert "/dev/" not in json.dumps(value), value
PY

echo "LVM provider component gate passed"
