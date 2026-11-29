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

snapshot() {
    lvs --reportformat json --units b --nosuffix \
        --options lv_name,vg_name,lv_size,lv_tags,lv_attr \
        --select "vg_name=${O3K_LVM_VOLUME_GROUP}" \
        | jq -S .
}

before=$(mktemp)
after=$(mktemp)
trap 'rm -f "$before" "$after"' EXIT
snapshot >"$before"

O3K_LVM_PROVIDER_ACTION=inspect-foreign \
    "$O3K_LVM_BINARY" >/dev/null

# A forged/conflicting marker must not authorize destructive cleanup.  The
# delete action is expected to fail before lvremove; preserve its status and
# reject any successful delete explicitly.
if O3K_LVM_PROVIDER_ACTION=delete "$O3K_LVM_BINARY" >/dev/null 2>&1; then
    echo "foreign delete unexpectedly succeeded" >&2
    exit 1
fi

snapshot >"$after"
if ! cmp -s "$before" "$after"; then
    echo "foreign LVM state changed during rejected inspect/delete" >&2
    diff -u "$before" "$after" >&2 || true
    exit 1
fi

printf '%s\n' '{"artifact_type":"lvm-foreign-falsification","schema_version":1,"status":"passed","foreign_mutations":0}'
