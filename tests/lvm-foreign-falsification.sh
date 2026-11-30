#!/usr/bin/env bash
# Run the real LVM provider against a disposable foreign LV.  The caller must
# create the disposable VG/thin-pool/LV and apply any forged/conflicting tags;
# this script never creates or removes a PV, VG, pool, or LV.
set -euo pipefail

: "${O3K_LVM_BINARY:?path to source-bound lvm-provider-volume example}"
: "${O3K_LVM_VOLUME_GROUP:?disposable VG name}"
: "${O3K_LVM_THIN_POOL:?disposable thin-pool name}"
: "${O3K_LVM_PROVIDER_NAMESPACE:?provider namespace}"
: "${O3K_LVM_OWNERSHIP_SECRET:?installation ownership secret}"
: "${O3K_LVM_INSTALLATION_ID:?installation identity}"
: "${O3K_LVM_VOLUME_ID:?UUID to probe}"
: "${O3K_LVM_PROJECT_ID:?project identity to probe}"
: "${O3K_LVM_WRONG_INSTALLATION_ID:?different installation identity for the forged-tag case}"
: "${O3K_LVM_WRONG_VOLUME_ID:?UUID for a foreign LV carrying a forged marker}"
: "${O3K_LVM_WRONG_PROJECT_ID:?different project identity for the wrong-project case}"

snapshot() {
    lvs --reportformat json --units b --nosuffix \
        --options lv_name,vg_name,lv_size,lv_tags,lv_attr \
        --select "vg_name=${O3K_LVM_VOLUME_GROUP}" \
        | jq -S .
}

before=$(mktemp)
after=$(mktemp)
trap 'rm -f "$before" "$after"' EXIT

selected_case=${O3K_LVM_FALSIFICATION_CASE:-all}
case "$selected_case" in
    all|forged-tag|wrong-volume|wrong-project|conflicting) ;;
    *) echo "unsupported O3K_LVM_FALSIFICATION_CASE: $selected_case" >&2; exit 2 ;;
esac
case_count=0

run_case() {
    local label="$1"
    shift
    if [[ "$selected_case" != all && "$selected_case" != "$label" ]]; then
        return 0
    fi
    case_count=$((case_count + 1))
    snapshot >"$before"
    # Inspection is the nondestructive gate. Refuse to try delete if the
    # provider accepts the fixture as owned; this keeps a failed falsification
    # from removing the resource it is meant to protect.
    if ! env "$@" O3K_LVM_PROVIDER_ACTION=inspect-foreign "$O3K_LVM_BINARY" >/dev/null 2>&1; then
        echo "$label: provider accepted a foreign identity during inspection" >&2
        exit 1
    fi
    snapshot >"$after"
    if ! cmp -s "$before" "$after"; then
        echo "$label: foreign LVM state changed during rejected inspection" >&2
        diff -u "$before" "$after" >&2 || true
        exit 1
    fi
    # Rejection must happen before lvremove; a successful delete is a failure.
    if env "$@" O3K_LVM_PROVIDER_ACTION=delete "$O3K_LVM_BINARY" >/dev/null 2>&1; then
        echo "$label: foreign delete unexpectedly succeeded" >&2
        exit 1
    fi
    snapshot >"$after"
    if ! cmp -s "$before" "$after"; then
        echo "$label: foreign LVM state changed during rejected inspect/delete" >&2
        diff -u "$before" "$after" >&2 || true
        exit 1
    fi
}

# The operator pre-creates three disposable fixtures in this VG:
#
# * forged-tag: a foreign LV carrying a public/deterministic-looking marker;
#   this case is probed with a different installation identity.
# * wrong-volume: an LV whose marker belongs to the installation but whose LV
#   name/resource identity is different; probe with WRONG_VOLUME_ID.
# * wrong-project: an LV whose marker is bound to WRONG_PROJECT_ID; probe it
#   using the expected O3K_LVM_PROJECT_ID and require rejection.
# * conflicting: one LV carrying the expected ownership marker plus a second
#   o3k_owner_/o3k_volume_owner_ marker.  The provider must return Conflict.
#
# No fixture creation, tag mutation, or cleanup is performed here.
run_case forged-tag O3K_LVM_INSTALLATION_ID="$O3K_LVM_WRONG_INSTALLATION_ID" \
    O3K_LVM_VOLUME_ID="$O3K_LVM_VOLUME_ID"
run_case wrong-volume O3K_LVM_VOLUME_ID="$O3K_LVM_WRONG_VOLUME_ID"
run_case wrong-project
run_case conflicting O3K_LVM_VOLUME_ID="$O3K_LVM_VOLUME_ID"

if [[ "$case_count" -eq 0 ]]; then
    echo "no foreign-state cases ran" >&2
    exit 2
fi

printf '{"artifact_type":"lvm-foreign-falsification","schema_version":1,"status":"passed","foreign_mutations":0,"case_selection":"%s"}\n' "$selected_case"
