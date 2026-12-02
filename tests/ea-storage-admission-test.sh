#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'o3k_check_raw_storage_device()' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'lsblk -nrpo TYPE' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'wipefs -n' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'readlink -f' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'ID_SERIAL|ID_WWN' "$ROOT/packaging/ea-storage-admission.sh"
temporary="$(mktemp -d)"
trap 'rm -rf -- "$temporary"' EXIT
mkdir -p "$temporary/config/storage"
chown() { return 0; }
install() { command install "$@"; }
transaction="$temporary/config/storage/transaction"
o3k_write_storage_transaction "$transaction" "$(printf '%064d' 1)" install-1 /dev/vdb vg-test pool
grep -Fqx 'phase=disk-selected' "$transaction"
stat() { printf '0:600\n'; }
if o3k_validate_storage_transaction "$transaction" "$(printf '%064d' 1)" install-1 /dev/vdb vg-test pool; then
  echo 'transaction without stable device identity was accepted' >&2
  exit 1
fi
printf 'device_identity=ID_SERIAL=test-disk\n' >>"$transaction"
o3k_validate_storage_transaction "$transaction" "$(printf '%064d' 1)" install-1 /dev/vdb vg-test pool
o3k_update_storage_transaction "$transaction" pv-created pv_uuid 11111111-1111-1111-1111-111111111111
grep -Fqx 'phase=pv-created' "$transaction"
grep -Fqx 'pv_uuid=11111111-1111-1111-1111-111111111111' "$transaction"
[[ "$(grep -c '^phase=' "$transaction")" == 1 ]]
transaction_inconsistent="$temporary/config/storage/inconsistent"
o3k_write_storage_transaction "$transaction_inconsistent" "$(printf '%064d' 1)" install-1 /dev/vdb vg-test pool
printf 'device_identity=ID_SERIAL=test-disk\npool_uuid=11111111-1111-1111-1111-111111111111\n' >>"$transaction_inconsistent"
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
printf 'o3k-storage-provisioning-v1\nvg=vg-test\npool=pool\n' >"$temporary/config/storage/provisioning-attestation"
chmod 0600 "$temporary/config/storage/provisioning-attestation"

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
stat() {
  if [[ "$*" == *provisioning-attestation* ]]; then
    printf '0:0:600\n'
  else
    builtin command stat "$@"
  fi
}

o3k_check_lvm_pre_admission fresh "$temporary/config" vg-test pool o3k
rm -f "$temporary/config/storage/provisioning-attestation"
if o3k_check_lvm_pre_admission fresh "$temporary/config" vg-test pool o3k 2>/dev/null; then
  echo 'fresh admission adopted an unproven untagged thin pool' >&2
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
