#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/packaging/ea-storage-admission.sh"
export O3K_TRANSACTION_TESTING=1
grep -Fq 'o3k_check_raw_storage_device()' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'lsblk -nrpo TYPE' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'wipefs --no-act --noheadings --output TYPE' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'readlink -f' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'ID_SERIAL|ID_WWN' "$ROOT/packaging/ea-storage-admission.sh"
temporary="$(mktemp -d)"
trap 'rm -rf -- "$temporary"' EXIT
empty_probe() { return 0; }
signature_probe() { printf 'LVM2_member\n'; return 0; }
failed_probe() { return 7; }
o3k_storage_command_empty empty_probe
if o3k_storage_command_empty signature_probe; then
  echo 'signature-bearing disk inspection was accepted as empty' >&2
  exit 1
fi
if o3k_storage_command_empty failed_probe; then
  echo 'failed disk inspection was accepted as empty' >&2
  exit 1
fi
findmnt() { return 1; }
o3k_storage_findmnt_empty /dev/vdb
findmnt() { printf '/\n'; return 0; }
if o3k_storage_findmnt_empty /dev/vdb; then
  echo 'mounted disk inspection was accepted as empty' >&2
  exit 1
fi
findmnt() { return 7; }
if o3k_storage_findmnt_empty /dev/vdb; then
  echo 'failed mount inspection was accepted as empty' >&2
  exit 1
fi
blkid() { return 2; }
o3k_storage_blkid_empty /dev/vdb
blkid() { printf 'TYPE=ext4\n'; return 0; }
if o3k_storage_blkid_empty /dev/vdb; then
  echo 'signature-bearing blkid probe was accepted as empty' >&2
  exit 1
fi
blkid() { return 4; }
if o3k_storage_blkid_empty /dev/vdb; then
  echo 'failed blkid probe was accepted as empty' >&2
  exit 1
fi
unset -f findmnt blkid empty_probe signature_probe failed_probe
mkdir -p "$temporary/config/storage"
chown() { return 0; }
install() { command install "$@"; }
transaction="$temporary/config/storage/transaction"
mkdir -p "$temporary/config/storage/.transaction"
transaction="$temporary/config/storage/.transaction/o3k-storage-transaction"
o3k_write_storage_transaction "$transaction" "$(printf '%064d' 1)" install-1 "$(printf '%064d' 2)" /dev/vdb 'ID_SERIAL=test-disk' vg-test pool
grep -Fqx 'phase=disk-selected' "$transaction"
grep -Fqx "transaction_id=$(printf '%064d' 2)" "$transaction"
native_lvm_uuid='onFF2w-1fLC-ughJ-D9eB-M7iv-6XqA-dqGeXY'
[[ "$native_lvm_uuid" =~ ^[A-Za-z0-9!#]{6}(-[A-Za-z0-9!#]{4}){5}-[A-Za-z0-9!#]{6}$ ]]
o3k_valid_lvm_uuid "$native_lvm_uuid"
o3k_valid_lvm_uuid 'ABCDEF-1234-abcd-!#89-ZZzz-0a1B-XY#123' || {
  echo 'native LVM base-62 punctuation was rejected' >&2; exit 1;
}
for invalid_lvm_uuid in \
  11111111-1111-1111-1111-111111111111 \
  onFF2w-1fLC-ughJ-D9eB-M7iv-6XqA-dqGeXY-extra \
  onFF2w-1fLC-ughJ-D9eB-M7iv-6XqA-dqGe@Y \
  onFF2w1fLCughJD9eBM7iv6XqAdqGeXY \
  ''; do
  if o3k_valid_lvm_uuid "$invalid_lvm_uuid"; then
    echo "invalid native LVM UUID accepted: $invalid_lvm_uuid" >&2
    exit 1
  fi
done

# Native LVM reports may be empty only when a successful query proves the
# object is absent. Failed and multi-value reports remain unknown.
[[ "$(o3k_lvm_optional_value '')" == '' ]]
[[ "$(o3k_lvm_optional_value ' onFF2w-1fLC-ughJ-D9eB-M7iv-6XqA-dqGeXY ')" == "$native_lvm_uuid" ]]
if o3k_lvm_optional_value $'id-one\nid-two' >/dev/null 2>&1 \
  || o3k_lvm_optional_value 'two ids' >/dev/null 2>&1; then
  echo 'ambiguous LVM inspection output was accepted' >&2
  exit 1
fi
[[ "$(o3k_lvm_single_device_path '  /dev/vdb  ')" == /dev/vdb ]]
if o3k_lvm_single_device_path $'  /dev/vdb\n  /dev/vdc' >/dev/null 2>&1 \
  || o3k_lvm_single_device_path '  /dev/vdb extra' >/dev/null 2>&1; then
  echo 'ambiguous LVM PV membership output was accepted' >&2
  exit 1
fi
failing_lvm_report() { return 7; }
if lvm_output="$(o3k_lvm_report failing_lvm_report)"; then
  echo 'failed LVM inspection was treated as successful' >&2
  exit 1
fi

stat() { printf '0:600\n'; }
sed -i '/^device_identity=/d' "$transaction"
if o3k_validate_storage_transaction "$transaction" "$(printf '%064d' 1)" install-1 /dev/vdb vg-test pool; then
  echo 'transaction without stable device identity was accepted' >&2
  exit 1
fi
printf 'device_identity=ID_SERIAL=test-disk\n' >>"$transaction"
o3k_validate_storage_transaction "$transaction" "$(printf '%064d' 1)" install-1 /dev/vdb vg-test pool
attempt_id="$(o3k_storage_attempt_begin "$temporary/config/storage/.transaction" "$(printf '%064d' 2)" pvcreate /dev/vdb pv-created)"
[[ "$attempt_id" =~ ^[0-9a-f]{16}$ ]]
[[ -f "$temporary/config/storage/.transaction/attempt-$attempt_id.intent" ]]
o3k_update_storage_transaction "$transaction" pv-created "$attempt_id" pv_uuid "$native_lvm_uuid"
grep -Fqx 'phase=pv-created' "$transaction"
grep -Fqx "pv_uuid=$native_lvm_uuid" "$transaction"
[[ "$(grep -c '^phase=' "$transaction")" == 1 ]]
o3k_validate_storage_transaction "$transaction" "$(printf '%064d' 1)" install-1 /dev/vdb vg-test pool
sed -i 's/^pv_uuid=.*/pv_uuid=11111111-1111-1111-1111-111111111111/' "$transaction"
if o3k_validate_storage_transaction "$transaction" "$(printf '%064d' 1)" install-1 /dev/vdb vg-test pool; then
  echo 'RFC-4122 UUID accepted as an LVM identifier' >&2
  exit 1
fi
sed -i "s/^pv_uuid=.*/pv_uuid=$native_lvm_uuid/" "$transaction"
transaction_inconsistent="$temporary/config/storage/.transaction/inconsistent"
o3k_write_storage_transaction "$transaction_inconsistent" "$(printf '%064d' 1)" install-1 "$(printf '%064d' 2)" /dev/vdb 'ID_SERIAL=test-disk' vg-test pool
printf 'pool_uuid=%s\n' "$native_lvm_uuid" >>"$transaction_inconsistent"
if o3k_validate_storage_transaction "$transaction_inconsistent" "$(printf '%064d' 1)" install-1 /dev/vdb vg-test pool; then exit 1; fi
if o3k_validate_storage_transaction "$transaction" "$(printf '%064d' 2)" install-1 /dev/vdb vg-test pool; then exit 1; fi
sed -i 's/^phase=pv-created$/phase=bogus/' "$transaction"
if o3k_validate_storage_transaction "$transaction" "$(printf '%064d' 1)" install-1 /dev/vdb vg-test pool; then exit 1; fi
sed -i 's/^phase=bogus$/phase=pv-created\nphase=pv-created/' "$transaction"
if o3k_validate_storage_transaction "$transaction" "$(printf '%064d' 1)" install-1 /dev/vdb vg-test pool; then exit 1; fi
sed -i '/^phase=pv-created$/d' "$transaction"
printf 'unknown=value\n' >>"$transaction"
if o3k_validate_storage_transaction "$transaction" "$(printf '%064d' 1)" install-1 /dev/vdb vg-test pool; then exit 1; fi
unset -f stat
grep -Fqx 'artifact_sha256=0000000000000000000000000000000000000000000000000000000000000001' "$transaction"
cat >"$temporary/config/installation-identity.json" <<'JSON'
{"payload":{"installation_id":"install-test"}}
JSON
printf '%064d\n' 0 >"$temporary/config/storage/ownership.key"
chmod 0600 "$temporary/config/storage/ownership.key"
LVS_INVENTORY='pool:twi-a-tz--'
LVS_TAGS=''
VGS_TAGS=''
lvs() {
  case " $* " in
    *'lv_name,lv_attr'*) printf '%s\n' "$LVS_INVENTORY" ;;
    *'options tags'*) printf '%s\n' "$LVS_TAGS" ;;
    *) return 2 ;;
  esac
}
vgs() { printf '%s\n' "$VGS_TAGS"; }
command() { [[ "$1" == -v ]] || return 2; return 0; }
stat() { builtin command stat "$@"; }

if o3k_check_lvm_pre_admission fresh "$temporary/config" vg-test pool o3k 2>/dev/null; then
  echo 'fresh admission adopted a pre-created untagged thin pool' >&2
  exit 1
fi

rm -f "$temporary/config/installation-identity.json" "$temporary/config/storage/ownership.key"
if o3k_check_lvm_pre_admission interrupted "$temporary/config" vg-test pool o3k 2>/dev/null; then
  echo 'interrupted admission accepted without identity and ownership key' >&2
  exit 1
fi
cat >"$temporary/config/installation-identity.json" <<'JSON'
{"payload":{"installation_id":"install-test"}}
JSON
printf '%064d\n' 0 >"$temporary/config/storage/ownership.key"
chmod 0600 "$temporary/config/storage/ownership.key"

LVS_INVENTORY=$'pool:twi-a-tz--\nother:wi-a-----'
if o3k_check_lvm_pre_admission fresh "$temporary/config" vg-test pool o3k 2>/dev/null; then
  echo 'foreign logical volume was admitted' >&2
  exit 1
fi

LVS_INVENTORY='pool:twi-a-tz--'
VGS_TAGS='o3k_storage_forged'
if o3k_check_lvm_pre_admission fresh "$temporary/config" vg-test pool o3k 2>/dev/null; then
  echo 'forged deterministic ownership tag was admitted without authority' >&2
  exit 1
fi

expected_vg="o3k_storage_$(o3k_storage_scope_digest "$temporary/config/installation-identity.json" "$temporary/config/storage/ownership.key" o3k storage)"
expected_pool="o3k_pool_$(o3k_storage_scope_digest "$temporary/config/installation-identity.json" "$temporary/config/storage/ownership.key" o3k pool)"
VGS_TAGS=''
LVS_TAGS="$expected_pool"
o3k_check_lvm_pre_admission interrupted "$temporary/config" vg-test pool o3k
VGS_TAGS="$expected_vg"
LVS_TAGS=''
o3k_check_lvm_pre_admission interrupted "$temporary/config" vg-test pool o3k
VGS_TAGS="$expected_vg"
LVS_TAGS="$expected_pool"
o3k_check_lvm_pre_admission interrupted "$temporary/config" vg-test pool o3k
VGS_TAGS=''
LVS_TAGS=''
if o3k_check_lvm_pre_admission interrupted "$temporary/config" vg-test pool o3k 2>/dev/null; then
  echo 'interrupted admission accepted an unclaimed storage scope' >&2
  exit 1
fi
if o3k_check_lvm_pre_admission existing "$temporary/config" vg-test pool o3k 2>/dev/null; then
  echo 'completed admission repaired a partially published ownership scope' >&2
  exit 1
fi

VGS_TAGS="$expected_vg"
LVS_TAGS="$expected_pool"
if o3k_check_lvm_pre_admission interrupted "$temporary/config" vg-test pool other-project 2>/dev/null; then
  echo 'continuation admitted with a mismatched project/resource namespace' >&2
  exit 1
fi

cp "$temporary/config/installation-identity.json" "$temporary/identity.original"
sed 's/install-test/install-foreign/' "$temporary/identity.original" >"$temporary/config/installation-identity.json"
if o3k_check_lvm_pre_admission interrupted "$temporary/config" vg-test pool o3k 2>/dev/null; then
  echo 'continuation adopted ownership tags under a different installation identity' >&2
  exit 1
fi
cp "$temporary/identity.original" "$temporary/config/installation-identity.json"

cp "$temporary/config/storage/ownership.key" "$temporary/ownership-key.original"
printf '%064d\n' 1 >"$temporary/config/storage/ownership.key"
chmod 0600 "$temporary/config/storage/ownership.key"
if o3k_check_lvm_pre_admission interrupted "$temporary/config" vg-test pool o3k 2>/dev/null; then
  echo 'continuation adopted ownership tags under a different installation authority' >&2
  exit 1
fi
cp "$temporary/ownership-key.original" "$temporary/config/storage/ownership.key"
chmod 0600 "$temporary/config/storage/ownership.key"

LVS_TAGS='o3k_pool_wrong'
if o3k_check_lvm_pre_admission interrupted "$temporary/config" vg-test pool o3k 2>/dev/null; then
  echo 'conflicting ownership marker was admitted' >&2
  exit 1
fi
echo 'Read-only LVM pre-admission fixtures: PASS'
