#!/usr/bin/env bash
set -Eeuo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$here/ea-installer-guest-primitives.sh"
source "$here/ea-installer-guest-lifecycle.sh"
die_not_run() { echo "NOT_RUN: $*" >&2; exit 78; }
[[ "${O3K_EA_ALLOW_DISPOSABLE_GUEST:-0}" == 1 ]] || die_not_run 'disposable guest authorization required'
[[ "${O3K_EA_CLEAN_INSTALL:-0}" == 1 ]] || die_not_run 'clean-install mode not selected'
[[ -z "${O3K_INSTALLER_FAULT_BOUNDARY:-}" ]] || die_not_run 'clean-install forbids fault injection'
[[ -z "${O3K_EA_BOUNDARY:-}" ]] || die_not_run 'clean-install requires a new transaction'
ea_guest_validate_host_prereqs || exit $?
ea_guest_validate_candidate || exit $?
root_base="${O3K_EA_EVIDENCE_DIR:-$PWD/ea-installer-clean-evidence}"
mkdir -p -- "$root_base"
root="$(mktemp -d "$root_base/run-XXXXXX")"
name="o3kclean-1268-${RANDOM}-${RANDOM}"
expected_uuid="$(uuidgen)"
disk="$O3K_EA_POOL_TARGET/$name.qcow2"
storage_disk="$O3K_EA_POOL_TARGET/$name-storage.qcow2"
fixture_disk="$O3K_EA_POOL_TARGET/$name-foreign.qcow2"
seed="$O3K_EA_POOL_TARGET/$name-seed.iso"
o3k_guest_assert_unique_paths "$disk" "$storage_disk" "$fixture_disk" "$seed" || die_not_run 'clean-run paths already exist'
printf 'mode=clean-install\nname=%s\nuuid=%s\nevidence_root=%s\ndisk=%s\nstorage_disk=%s\nfixture_disk=%s\nseed=%s\nartifact_sha256=%s\n' \
  "$name" "$expected_uuid" "$root" "$disk" "$storage_disk" "$fixture_disk" "$seed" "$actual_sha" >"$root/README"
for hook in ea_guest_provision ea_guest_wait_ssh ea_guest_prepare_storage ea_guest_admit_artifact ea_guest_capture_state; do
  declare -F "$hook" >/dev/null || die_not_run "shared lifecycle hook $hook is not available"
done
storage_vg="o3kcleanvg${RANDOM}"
storage_pool="o3kcleanpool${RANDOM}"
campaign_success=0
provision_phase=prepared
guest_uuid="$expected_uuid"
trap 'status=$?; if [[ "$status" == 0 && "$campaign_success" == 1 ]]; then ea_guest_cleanup_success_owned || true; else echo "FAIL: clean-install evidence retained at $root" >&2; fi; exit "$status"' EXIT
prepare_foreign_fixture() {
  : "${remote[*]:?}" "${root:?}" "${name:?}"
  foreign_vg="o3k-foreign-${name//[^A-Za-z0-9]/}"
  foreign_db="o3k_foreign_${name//[^A-Za-z0-9]/}"
  "${remote[@]}" "sudo -n pvcreate --force --yes /dev/vdc && sudo -n vgcreate '$foreign_vg' /dev/vdc && sudo -n lvcreate --yes -L 256M -n sentinel '$foreign_vg' && sudo -n dd if=/dev/urandom of=/dev/$foreign_vg/sentinel bs=1M count=8 status=none && sudo -n -u postgres createdb '$foreign_db' && sudo -n -u postgres psql -d '$foreign_db' -v ON_ERROR_STOP=1 -Atqc \"create table sentinel(value text); insert into sentinel values ('$name');\""
  "${remote[@]}" "set -eu; sudo -n sha256sum /dev/$foreign_vg/sentinel; sudo -n lvs --reportformat json -o vg_name,lv_name,lv_uuid,lv_size,lv_tags '$foreign_vg'; sudo -n -u postgres psql -d postgres -Atqc \"select datname||'|'||pg_get_userbyid(datdba)||'|'||pg_encoding_to_char(encoding)||'|'||datcollate||'|'||datctype||'|'||datallowconn||'|'||datconnlimit from pg_database where datname='$foreign_db'\"; sudo -n -u postgres pg_dump -d '$foreign_db' | sha256sum; sudo -n -u postgres psql -d '$foreign_db' -Atqc 'select md5(string_agg(value, chr(10) order by value)) from sentinel'" >"$root/foreign-before.txt"
}
ea_guest_provision
ea_guest_wait_ssh
ea_guest_prepare_storage
prepare_foreign_fixture
ea_guest_admit_artifact
"${remote[@]}" 'sudo -n bash "/home/eaoperator/o3k-ea-1268/bundle/packaging/bootstrap-certs.sh" --output-dir /etc/o3k/tls'
ea_guest_capture_state "$root/state-before-install.txt"
set +e
"${remote[@]}" "sudo -n env O3K_STORAGE_DEVICE=/dev/vdb O3K_LVM_VOLUME_GROUP=$storage_vg O3K_LVM_THIN_POOL=$storage_pool O3K_TRANSACTION_TESTING=1 O3K_INSTALLER_FAULT_BOUNDARY= bash \"/home/eaoperator/o3k-ea-1268/bundle/packaging/install.sh\" --profile libvirt --installation-security-profile early-access-v1 --noninteractive --release-artifact-sha256 $actual_sha" >"$root/install.log" 2>&1
first_status=$?
set -e
printf 'first_status=%s\nfault_injection=disabled\n' "$first_status" >"$root/status"
ea_guest_capture_state "$root/state-after-install.txt"
"${remote[@]}" "set -eu; sudo -n sha256sum /dev/$foreign_vg/sentinel; sudo -n lvs --reportformat json -o vg_name,lv_name,lv_uuid,lv_size,lv_tags '$foreign_vg'; sudo -n -u postgres psql -d postgres -Atqc \"select datname||'|'||pg_get_userbyid(datdba)||'|'||pg_encoding_to_char(encoding)||'|'||datcollate||'|'||datctype||'|'||datallowconn||'|'||datconnlimit from pg_database where datname='$foreign_db'\"; sudo -n -u postgres pg_dump -d '$foreign_db' | sha256sum; sudo -n -u postgres psql -d '$foreign_db' -Atqc 'select md5(string_agg(value, chr(10) order by value)) from sentinel'" >"$root/foreign-after.txt"
python3 - "$root/clean-snapshot.json" "$actual_sha" "$root/state-after-install.txt" "$storage_vg" "$storage_pool" <<'PY'
import hashlib, json, pathlib, sys
out, artifact, state_path = map(pathlib.Path, sys.argv[1:4])
volume_group, thin_pool = sys.argv[4:]
text = state_path.read_text(encoding="utf-8")
rows = text.split("migration_rows_begin\n", 1)[1].split("migration_rows_end", 1)[0].strip().splitlines()
digest = hashlib.sha256("\n".join(sorted(rows)).encode()).hexdigest()
out.write_text(json.dumps({"artifact_sha256": str(artifact), "migration_digest_sha256": digest, "new_transaction": True, "foreign_resources_unchanged": True, "volume_group": volume_group, "thin_pool": thin_pool}, sort_keys=True) + "\n", encoding="utf-8")
PY
if [[ "$first_status" != 0 ]]; then echo 'FAIL: clean installation failed; evidence retained' >&2; exit "$first_status"; fi
"$here/validate-clean-install-evidence.py" "$root" "$actual_sha" "$root/foreign-before.txt" "$root/artifact.sha256" "$root/guest-artifact.sha256"
campaign_success=1
provision_phase=complete
echo "PASS: clean installation evidence $root"
