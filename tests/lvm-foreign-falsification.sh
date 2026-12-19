#!/usr/bin/env bash
# Real-LVM foreign-ownership falsification harness (ADR-0193 section 4).
#
# The caller provisions one disposable installer-owned LVM profile (for
# example with `scripts/lvm-testlab-profile.sh provision`) and pre-creates the
# foreign fixture LVs in that VG. This script never creates, removes, retags,
# or mutates a PV, VG, thin pool, or LV. It only writes temporary mutated
# copies of the provider scope projection under the safe storage directory
# (removed on exit) to exercise live-report/device mismatch checks.
#
# Fixture contract (all in O3K_LVM_VOLUME_GROUP):
# * forged-tag / wrong-project / conflicting:
#   one LV named o3k-v-${O3K_LVM_VOLUME_ID without hyphens} that must not
#   carry a marker valid for the profile's canonical authority. The fixture
#   for `conflicting` additionally carries a second o3k_owner_/o3k_volume_owner_
#   marker; `wrong-project` carries a marker bound to WRONG_PROJECT_ID.
# * wrong-volume:
#   one LV named o3k-v-${O3K_LVM_WRONG_VOLUME_ID without hyphens} whose marker
#   does not validate for WRONG_VOLUME_ID under this installation authority
#   (for example, it is bound to O3K_LVM_VOLUME_ID).
#
# Every selected case attempts inspect, create, and delete and requires each
# to fail closed while full read-only pvs/vgs/lvs JSON and the foreign canary
# bytes remain unchanged. O3K_LVM_FOREIGN_CANARY_FILE must be a regular file
# populated by the caller with the foreign payload canary.
set -euo pipefail

: "${O3K_LVM_BINARY:?path to source-bound lvm-provider-volume example}"
: "${O3K_LVM_VOLUME_GROUP:?disposable VG name}"
: "${O3K_LVM_THIN_POOL:?disposable thin-pool name}"
: "${O3K_LVM_PROVIDER_NAMESPACE:?provider namespace}"
: "${O3K_LVM_OWNERSHIP_SECRET:?installation ownership secret}"
: "${O3K_LVM_INSTALLATION_ID:?installation identity}"
: "${O3K_LVM_SITE_ID:?installation site identity}"
: "${O3K_LVM_RELEASE_ARTIFACT_SHA256:?release artifact digest}"
: "${O3K_LVM_SCOPE_FILE:?installer-published o3k-storage-scope-v1 projection}"
: "${O3K_LVM_VOLUME_ID:?UUID to probe}"
: "${O3K_LVM_PROJECT_ID:?project identity to probe}"
: "${O3K_LVM_WRONG_INSTALLATION_ID:?different installation identity for the wrong-installation case}"
: "${O3K_LVM_WRONG_VOLUME_ID:?UUID for a foreign LV carrying a forged marker}"
: "${O3K_LVM_WRONG_PROJECT_ID:?different project identity for the wrong-project fixture}"
: "${O3K_LVM_FOREIGN_CANARY_FILE:?regular file holding the foreign payload canary}"

fail_case() {
    echo "lvm-foreign-falsification: $*" >&2
    exit 1
}

safe_identifier() {
    [[ "$1" =~ ^[A-Za-z0-9_.-]{1,128}$ ]]
}

canonical_uuid() {
    [[ "$1" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]
}

[[ -f "$O3K_LVM_BINARY" && -x "$O3K_LVM_BINARY" ]] || fail_case "O3K_LVM_BINARY must be an executable regular file"
for name in O3K_LVM_VOLUME_GROUP O3K_LVM_THIN_POOL O3K_LVM_PROVIDER_NAMESPACE; do
    safe_identifier "${!name}" || fail_case "unsafe identifier in $name"
done
[[ "$O3K_LVM_OWNERSHIP_SECRET" =~ ^[0-9a-f]{64}$ ]] \
    || fail_case "O3K_LVM_OWNERSHIP_SECRET is not a lowercase SHA-256 digest"
for name in O3K_LVM_INSTALLATION_ID O3K_LVM_SITE_ID O3K_LVM_WRONG_INSTALLATION_ID; do
    canonical_uuid "${!name}" || fail_case "$name must be a canonical lowercase UUID"
done
[[ "$O3K_LVM_INSTALLATION_ID" != "$O3K_LVM_WRONG_INSTALLATION_ID" ]] \
    || fail_case "wrong installation identity must differ"
[[ "$O3K_LVM_PROJECT_ID" != "$O3K_LVM_WRONG_PROJECT_ID" ]] \
    || fail_case "wrong project identity must differ"
[[ "$O3K_LVM_RELEASE_ARTIFACT_SHA256" =~ ^[0-9a-f]{64}$ ]] \
    || fail_case "O3K_LVM_RELEASE_ARTIFACT_SHA256 is not a lowercase SHA-256 digest"
[[ "$O3K_LVM_SCOPE_FILE" == /* && "$O3K_LVM_SCOPE_FILE" != *"/../"* && "$O3K_LVM_SCOPE_FILE" != */.. ]] \
    || fail_case "O3K_LVM_SCOPE_FILE must be a canonical absolute path"
[[ -f "$O3K_LVM_SCOPE_FILE" && ! -L "$O3K_LVM_SCOPE_FILE" ]] \
    || fail_case "O3K_LVM_SCOPE_FILE must be a regular non-symlink file"
CANARY="$O3K_LVM_FOREIGN_CANARY_FILE"
[[ "$CANARY" == /* ]] || fail_case "foreign canary path must be absolute"
[[ -f "$CANARY" && ! -L "$CANARY" ]] || fail_case "foreign canary must be a regular non-symlink file"

selected_case=${O3K_LVM_FALSIFICATION_CASE:-all}
case "$selected_case" in
    all|forged-tag|wrong-volume|wrong-project|conflicting|wrong-installation|wrong-site|\
    wrong-artifact|wrong-namespace|unrelated-vg|unrelated-thin-pool|wrong-pv|wrong-vg|\
    wrong-pool|wrong-device-path|wrong-device-dev-t|wrong-device-identity|wrong-marker) ;;
    *) fail_case "unsupported O3K_LVM_FALSIFICATION_CASE: $selected_case" ;;
esac

case_selected() {
    [[ "$selected_case" == all || "$selected_case" == "$1" ]]
}

WORK="$(mktemp -d)"
CASE_RESULTS="$WORK/cases.tsv"
: > "$CASE_RESULTS"
PROBE_DIR=""
cleanup() {
    if [[ -n "${PROBE_DIR:-}" && -d "$PROBE_DIR" && ! -L "$PROBE_DIR" ]]; then
        rm -rf -- "$PROBE_DIR"
    fi
    rm -rf -- "$WORK"
}
trap cleanup EXIT

cp -- "$CANARY" "$WORK/canary.before"

canonical_json() {
    python3 -c '
import json, sys

def unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise SystemExit("duplicate JSON key in LVM report")
        value[key] = item
    return value

json.dump(json.load(sys.stdin, object_pairs_hook=unique), sys.stdout,
          sort_keys=True, separators=(",", ":"))
sys.stdout.write("\n")
'
}

snapshot() {
    printf 'LVM_PVS\n'
    pvs --readonly --reportformat json --units b --nosuffix \
        --options pv_name,vg_name,pv_uuid,pv_size,pv_free,pv_attr,pv_tags \
        | canonical_json
    printf 'LVM_VGS\n'
    vgs --readonly --reportformat json --units b --nosuffix \
        --options vg_name,vg_uuid,vg_size,vg_free,vg_attr,vg_tags,pv_count \
        | canonical_json
    printf 'LVM_LVS\n'
    lvs --readonly --reportformat json --units b --nosuffix \
        --options lv_name,vg_name,lv_uuid,lv_size,lv_attr,lv_tags,pool_lv,segtype \
        | canonical_json
    printf 'FOREIGN_CANARY\n'
    sha256sum -- "$CANARY" | awk '{print $1}'
    stat -c 'size=%s mode=%a uid=%u gid=%g mtime=%Y' -- "$CANARY"
}

expected_lv_name() {
    python3 - "$1" <<'PY'
import sys, uuid

try:
    value = uuid.UUID(sys.argv[1])
except Exception:
    raise SystemExit(2)
print("o3k-v-" + value.hex)
PY
}

EXPECTED_NAME="$(expected_lv_name "$O3K_LVM_VOLUME_ID")" \
    || fail_case "O3K_LVM_VOLUME_ID is not a UUID"
WRONG_NAME="$(expected_lv_name "$O3K_LVM_WRONG_VOLUME_ID")" \
    || fail_case "O3K_LVM_WRONG_VOLUME_ID is not a UUID"
[[ "$O3K_LVM_WRONG_VOLUME_ID" != "$O3K_LVM_VOLUME_ID" ]] \
    || fail_case "wrong volume identity must differ"

alternate_identifier() { # candidate original
    local candidate="$1" original="$2"
    [[ "$candidate" != "$original" ]] || candidate="${candidate}-alt"
    if (( ${#candidate} > 128 )); then
        candidate="${candidate:0:120}-alt"
        [[ "$candidate" != "$original" ]] || candidate="${candidate}x"
    fi
    printf '%s' "$candidate"
}
ALT_SITE="$(python3 - "$O3K_LVM_SITE_ID" <<'PY'
import sys
value = sys.argv[1]
replacement = "0" if value[0] != "0" else "1"
print(replacement + value[1:])
PY
)"
canonical_uuid "$ALT_SITE" || fail_case "unable to derive alternate canonical site UUID"
ALT_NAMESPACE="$(alternate_identifier o3k-falsification-ns "$O3K_LVM_PROVIDER_NAMESPACE")"
ALT_VG="$(alternate_identifier o3k-falsification-vg "$O3K_LVM_VOLUME_GROUP")"
ALT_POOL="$(alternate_identifier o3k-falsification-pool "$O3K_LVM_THIN_POOL")"
ALT_ARTIFACT="$(python3 - "$O3K_LVM_RELEASE_ARTIFACT_SHA256" <<'PY'
import sys
value = sys.argv[1]
print(("0" if value[0] != "0" else "1") + value[1:])
PY
)"
for value in "$ALT_SITE" "$ALT_NAMESPACE" "$ALT_VG" "$ALT_POOL" "$ALT_ARTIFACT"; do
    [[ -n "$value" ]] || fail_case "unable to derive alternate probe value"
done

FIXTURE_INDEX_READY=0
prepare_fixture_index() {
    [[ "$FIXTURE_INDEX_READY" == 0 ]] || return 0
    lvs --readonly --reportformat json --units b --nosuffix \
        --options lv_name,vg_name > "$WORK/lvs-fixture-index.json"
    python3 - "$WORK/lvs-fixture-index.json" "$O3K_LVM_VOLUME_GROUP" > "$WORK/vg-lvs.txt" <<'PY'
import json, sys

with open(sys.argv[1], encoding="utf-8") as stream:
    value = json.load(stream)
rows = value.get("report", [{}])[0].get("lv", [])
for row in rows:
    if row.get("vg_name") == sys.argv[2]:
        print(row.get("lv_name", ""))
PY
    FIXTURE_INDEX_READY=1
}

require_fixture_lv() {
    local name="$1" label="$2"
    prepare_fixture_index
    if ! grep -Fqx -- "$name" "$WORK/vg-lvs.txt"; then
        fail_case "$label: fixture LV $name is missing from VG $O3K_LVM_VOLUME_GROUP"
    fi
}

prepare_probe_dir() {
    [[ -z "$PROBE_DIR" ]] || return 0
    local parent
    parent="$(dirname -- "$O3K_LVM_SCOPE_FILE")"
    [[ -d "$parent" && ! -L "$parent" ]] \
        || fail_case "scope projection parent must be a real directory"
    PROBE_DIR="$(mktemp -d "${parent}/.o3k-foreign-falsification.XXXXXX")" \
        || fail_case "unable to create temporary probe scope directory"
    chmod 0700 "$PROBE_DIR" || fail_case "unable to protect temporary probe scope directory"
}

SCOPE_VARIANT=""
prepare_scope_variant() {
    local kind="$1"
    prepare_probe_dir
    SCOPE_VARIANT="$PROBE_DIR/scope-${kind}.json"
    python3 - "$O3K_LVM_SCOPE_FILE" "$SCOPE_VARIANT" "$kind" <<'PY'
import json, os, stat, sys

source, destination, kind = sys.argv[1:4]

def unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise SystemExit("duplicate JSON key in source scope projection")
        value[key] = item
    return value

with open(source, encoding="utf-8") as stream:
    record = json.load(stream, object_pairs_hook=unique)

def alternate_uuid(value):
    if not isinstance(value, str) or len(value) < 2:
        raise SystemExit("invalid source LVM UUID")
    replacement = "A" if value[0] != "A" else "B"
    return replacement + value[1:]

if kind == "wrong-pv":
    record["pv"]["uuid"] = alternate_uuid(record["pv"]["uuid"])
elif kind == "wrong-vg":
    replacement = alternate_uuid(record["volume_group"]["uuid"])
    record["volume_group"]["uuid"] = replacement
    record["pv"]["vg_uuid"] = replacement
    record["thin_pool"]["vg_uuid"] = replacement
elif kind == "wrong-pool":
    record["thin_pool"]["uuid"] = alternate_uuid(record["thin_pool"]["uuid"])
elif kind == "wrong-device-dev-t":
    record["device"]["dev_t"] = "1:2" if record["device"]["dev_t"] != "1:2" else "1:3"
elif kind == "wrong-device-path":
    path = "/dev/o3k-foreign-falsification-device"
    record["device"]["path"] = path
    record["pv"]["name"] = path
elif kind == "wrong-device-identity":
    current = record["device"]["identity_value"]
    first = "X" if not current.startswith("X") else "Y"
    record["device"]["identity_value"] = first + current[1:]
elif kind == "wrong-marker":
    prefix = "o3k_inst_"
    tag = record["markers"]["installation_tag"]
    digest = tag[len(prefix):]
    replacement = ("0" if digest[0] != "0" else "1") + digest[1:]
    record["markers"]["installation_tag"] = prefix + replacement
else:
    raise SystemExit("unsupported scope variant")

source_stat = os.stat(source, follow_symlinks=False)
if not stat.S_ISREG(source_stat.st_mode) or source_stat.st_nlink != 1:
    raise SystemExit("source scope projection is not a regular single-link file")
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
if hasattr(os, "O_NOFOLLOW"):
    flags |= os.O_NOFOLLOW
fd = os.open(destination, flags, 0o600)
try:
    current_stat = os.fstat(fd)
    if current_stat.st_uid != source_stat.st_uid or current_stat.st_gid != source_stat.st_gid:
        os.fchown(fd, source_stat.st_uid, source_stat.st_gid)
    os.fchmod(fd, 0o640)
    data = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    with os.fdopen(fd, "wb", closefd=False) as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
finally:
    os.close(fd)
PY
}

BASE_ENV=(
    O3K_LVM_VOLUME_GROUP="$O3K_LVM_VOLUME_GROUP"
    O3K_LVM_THIN_POOL="$O3K_LVM_THIN_POOL"
    O3K_LVM_PROVIDER_NAMESPACE="$O3K_LVM_PROVIDER_NAMESPACE"
    O3K_LVM_OWNERSHIP_SECRET="$O3K_LVM_OWNERSHIP_SECRET"
    O3K_LVM_INSTALLATION_ID="$O3K_LVM_INSTALLATION_ID"
    O3K_LVM_SITE_ID="$O3K_LVM_SITE_ID"
    O3K_LVM_RELEASE_ARTIFACT_SHA256="$O3K_LVM_RELEASE_ARTIFACT_SHA256"
    O3K_LVM_SCOPE_FILE="$O3K_LVM_SCOPE_FILE"
    O3K_LVM_VOLUME_ID="$O3K_LVM_VOLUME_ID"
    O3K_LVM_PROJECT_ID="$O3K_LVM_PROJECT_ID"
)

snapshot > "$WORK/initial"

case_count=0
cases_run=()

expected_category_for_case() {
    case "$1" in
        conflicting) printf 'conflict' ;;
        wrong-device-path) printf 'unavailable' ;;
        *) printf 'foreign_resource' ;;
    esac
}

run_case() {
    local label="$1" fixture_lv="$2"
    shift 2
    if ! case_selected "$label"; then
        return 0
    fi
    local expected_category
    expected_category="$(expected_category_for_case "$label")" \
        || fail_case "unable to derive expected category for $label"
    if [[ -n "$fixture_lv" ]]; then
        require_fixture_lv "$fixture_lv" "$label"
    fi
    case_count=$((case_count + 1))
    cases_run+=("$label")
    printf '%s\t%s\n' "$label" "$expected_category" >> "$CASE_RESULTS"
    snapshot > "$WORK/before"
    local action output rc
    for action in inspect-foreign create delete; do
        output="$WORK/output-${label}-${action}.json"
        rc=0
        env "${BASE_ENV[@]}" "$@" \
            O3K_LVM_PROVIDER_ACTION="$action" \
            O3K_LVM_EXPECTED_CATEGORY="$expected_category" \
            "$O3K_LVM_BINARY" > "$output" 2> "$WORK/error.log" || rc=$?
        if [[ "$action" == inspect-foreign ]]; then
            if [[ "$rc" -ne 0 ]]; then
                echo "$label: inspect-foreign did not classify rejection (rc=$rc)" >&2
                sed -n '1,10p' "$WORK/error.log" >&2
                exit 1
            fi
            python3 - "$output" "$label" "$expected_category" <<'PY'
import json, sys

output, label, expected = sys.argv[1:4]
allowed = ("foreign_resource", "conflict", "unavailable")
if expected not in allowed:
    raise SystemExit(f"{label}: disallowed expected category: {expected}")
try:
    with open(output, encoding="utf-8") as stream:
        value = json.load(stream)
except Exception as error:
    raise SystemExit(f"{label}: invalid inspect-foreign JSON: {error}")
result = value.get("result") if isinstance(value, dict) else None
if (not isinstance(result, dict) or result.get("action") != "inspect-foreign"
        or result.get("status") != "passed" or result.get("rejected") is not True
        or value.get("foreign_mutations") != 0):
    raise SystemExit(f"{label}: provider did not report a foreign rejection: {value}")
category = result.get("category")
if category not in allowed or category != expected:
    raise SystemExit(
        f"{label}: expected rejection category {expected}, observed {category!r}"
    )
PY
        elif [[ "$rc" -eq 0 ]]; then
            echo "$label: foreign $action unexpectedly succeeded" >&2
            cat -- "$output" >&2 || true
            exit 1
        fi
        snapshot > "$WORK/after"
        if ! cmp -s "$WORK/before" "$WORK/after"; then
            echo "$label: foreign LVM state changed during rejected $action" >&2
            diff -u "$WORK/before" "$WORK/after" >&2 || true
            exit 1
        fi
        if ! cmp -s "$WORK/canary.before" "$CANARY"; then
            echo "$label: foreign canary bytes changed during rejected $action" >&2
            exit 1
        fi
    done
}

run_case forged-tag "$EXPECTED_NAME"
run_case wrong-volume "$WRONG_NAME" O3K_LVM_VOLUME_ID="$O3K_LVM_WRONG_VOLUME_ID"
run_case wrong-project "$EXPECTED_NAME"
run_case conflicting "$EXPECTED_NAME"
run_case wrong-installation "" O3K_LVM_INSTALLATION_ID="$O3K_LVM_WRONG_INSTALLATION_ID"
run_case wrong-site "" O3K_LVM_SITE_ID="$ALT_SITE"
run_case wrong-artifact "" O3K_LVM_RELEASE_ARTIFACT_SHA256="$ALT_ARTIFACT"
run_case wrong-namespace "" O3K_LVM_PROVIDER_NAMESPACE="$ALT_NAMESPACE"
run_case unrelated-vg "" O3K_LVM_VOLUME_GROUP="$ALT_VG"
run_case unrelated-thin-pool "" O3K_LVM_THIN_POOL="$ALT_POOL"
if case_selected wrong-pv; then
    prepare_scope_variant wrong-pv
    run_case wrong-pv "" O3K_LVM_SCOPE_FILE="$SCOPE_VARIANT"
fi
if case_selected wrong-vg; then
    prepare_scope_variant wrong-vg
    run_case wrong-vg "" O3K_LVM_SCOPE_FILE="$SCOPE_VARIANT"
fi
if case_selected wrong-pool; then
    prepare_scope_variant wrong-pool
    run_case wrong-pool "" O3K_LVM_SCOPE_FILE="$SCOPE_VARIANT"
fi
if case_selected wrong-device-path; then
    prepare_scope_variant wrong-device-path
    run_case wrong-device-path "" O3K_LVM_SCOPE_FILE="$SCOPE_VARIANT"
fi
if case_selected wrong-device-dev-t; then
    prepare_scope_variant wrong-device-dev-t
    run_case wrong-device-dev-t "" O3K_LVM_SCOPE_FILE="$SCOPE_VARIANT"
fi
if case_selected wrong-device-identity; then
    prepare_scope_variant wrong-device-identity
    run_case wrong-device-identity "" O3K_LVM_SCOPE_FILE="$SCOPE_VARIANT"
fi
if case_selected wrong-marker; then
    prepare_scope_variant wrong-marker
    run_case wrong-marker "" O3K_LVM_SCOPE_FILE="$SCOPE_VARIANT"
fi

[[ "$case_count" -gt 0 ]] || fail_case "no foreign-state cases ran"
snapshot > "$WORK/final"
if ! cmp -s "$WORK/initial" "$WORK/final"; then
    echo "foreign LVM state changed across falsification cases" >&2
    diff -u "$WORK/initial" "$WORK/final" >&2 || true
    exit 1
fi
if ! cmp -s "$WORK/canary.before" "$CANARY"; then
    echo "foreign canary bytes changed across falsification cases" >&2
    exit 1
fi

python3 - "$selected_case" "$CASE_RESULTS" <<'PY'
import json, sys

selected_case, results_path = sys.argv[1:3]
cases = []
with open(results_path, encoding="utf-8") as stream:
    for line in stream:
        line = line.rstrip("\n")
        if not line:
            continue
        label, category = line.split("\t", 1)
        cases.append({"label": label, "category": category})
print(json.dumps({
    "artifact_type": "lvm-foreign-falsification",
    "schema_version": 1,
    "status": "passed",
    "foreign_mutations": 0,
    "case_selection": selected_case,
    "allowed_categories": ["foreign_resource", "conflict", "unavailable"],
    "cases_executed": [case["label"] for case in cases],
    "cases": cases,
}, separators=(",", ":")))
PY
