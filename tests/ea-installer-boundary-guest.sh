#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$(realpath -e -- "$0")")/ea-installer-guest-primitives.sh"
source "$(dirname "$(realpath -e -- "$0")")/ea-installer-guest-lifecycle.sh"
source "$(dirname "$(realpath -e -- "$0")")/ea-installer-pool-target.sh"

# Real-host driver for #1268. It intentionally refuses to allocate a guest
# unless the operator explicitly authorizes disposable TestLab resources.
: "${O3K_EA_GUEST_IMAGE:?set O3K_EA_GUEST_IMAGE to an Ubuntu 24.04 image}"
: "${O3K_EA_GUEST_IMAGE_SHA256:?set the expected Ubuntu 24.04 image SHA-256}"
: "${O3K_EA_ARTIFACT:?set O3K_EA_ARTIFACT to the source-bound installer artifact}"
: "${O3K_EA_STATEMENT:?set O3K_EA_STATEMENT to the signed admission statement}"
: "${O3K_EA_SIGNATURE:?set O3K_EA_SIGNATURE to the admission signature}"
: "${O3K_EA_PUBLIC_KEY:?set O3K_EA_PUBLIC_KEY to the ephemeral admission public key}"
: "${O3K_EA_EXPECTED_SHA256:?set expected authenticated artifact digest}"
: "${O3K_EA_SOURCE_SHA:?set authenticated source revision}"
: "${O3K_EA_TREE_SHA:?set authenticated source tree}"
: "${O3K_EA_VERIFY_SCRIPT:?set executable that verifies the signed artifact statement}"
: "${O3K_EA_VALIDATE_SCRIPT:?set executable that validates readiness, ownership, and transaction identity}"
: "${O3K_EA_VERIFY_SCRIPT_SHA256:?set digest of the verifier executable}"
: "${O3K_EA_VALIDATE_SCRIPT_SHA256:?set digest of the validator executable}"
: "${O3K_EA_POOL_TARGET:?set authorized libvirt images pool target path}"
[[ "${O3K_EA_ALLOW_DISPOSABLE_GUEST:-0}" == 1 ]] || {
  echo 'NOT_RUN: set O3K_EA_ALLOW_DISPOSABLE_GUEST=1 to authorize a disposable guest' >&2
  exit 78
}
[[ "${O3K_EA_FRESH_GUEST_PER_BOUNDARY:-0}" == 1 ]] || {
  echo 'NOT_RUN: boundary campaign requires a fresh disposable guest per boundary' >&2
  exit 78
}
if [[ -z "${O3K_EA_BOUNDARY:-}" ]]; then
  campaign_failed=0
  for requested_boundary in payload identity ownership storage manifest activation completion; do
    O3K_EA_BOUNDARY="$requested_boundary" O3K_EA_FRESH_GUEST_PER_BOUNDARY=1 "$0" || campaign_failed=1
  done
  exit "$campaign_failed"
fi
ea_guest_validate_host_prereqs || exit $?
[[ -f "$O3K_EA_GUEST_IMAGE" && ! -L "$O3K_EA_GUEST_IMAGE" ]] || {
  echo 'NOT_RUN: guest image must be a regular non-symlink file' >&2; exit 78;
}
guest_image_realpath="$(realpath -e -- "$O3K_EA_GUEST_IMAGE")"
pool_target_realpath="$(realpath -e -- "$O3K_EA_POOL_TARGET")"
pool_root_realpath="$pool_target_realpath"
[[ "$guest_image_realpath" == "$pool_target_realpath"/* ]] || {
  echo 'NOT_RUN: guest image must be inside the authorized images pool' >&2; exit 78;
}
campaign_pool_target=''
campaign_pool_target_created=0
campaign_pool_group=kvm
allocate_campaign_pool_target "$pool_root_realpath" || { echo 'NOT_RUN: exhausted campaign child allocation attempts' >&2; exit 78; }
trap cleanup_campaign_pool_target EXIT
sudo -n chown "$(id -u):kvm" -- "$campaign_pool_target" || { echo 'NOT_RUN: cannot assign campaign child ownership' >&2; exit 78; }
sudo -n chmod 0750 -- "$campaign_pool_target" || { echo 'NOT_RUN: cannot assign campaign child mode' >&2; exit 78; }
[[ -d "$campaign_pool_target" && ! -L "$campaign_pool_target" && "$(realpath -e -- "$campaign_pool_target")" == "$pool_root_realpath"/* ]] || { echo 'NOT_RUN: unsafe campaign child' >&2; exit 78; }
[[ "$(stat -c '%u:%G:%a' "$campaign_pool_target")" == "$(id -u):kvm:750" ]] || { echo 'NOT_RUN: unsafe campaign child ownership' >&2; exit 78; }
[[ -z "$(find "$campaign_pool_target" -mindepth 1 -maxdepth 1 -print -quit)" ]] || { echo 'NOT_RUN: campaign child is not empty' >&2; exit 78; }
O3K_EA_POOL_TARGET="$campaign_pool_target"
validate_guest_image_in_pool "$O3K_EA_GUEST_IMAGE" "$pool_root_realpath" || {
  echo 'NOT_RUN: guest image must be a regular non-symlink file inside the authorized images pool' >&2; exit 78;
}
[[ -f "$O3K_EA_GUEST_IMAGE" && -f "$O3K_EA_ARTIFACT" && -f "$O3K_EA_STATEMENT" &&
  -f "$O3K_EA_SIGNATURE" && -f "$O3K_EA_PUBLIC_KEY" ]] || {
  echo 'NOT_RUN: guest image or authenticated artifact missing' >&2; exit 78;
}
[[ "$O3K_EA_GUEST_IMAGE_SHA256" =~ ^[0-9a-fA-F]{64}$ ]] || {
  echo 'NOT_RUN: expected guest image digest is malformed' >&2; exit 78;
}
guest_image_sha="$(sha256sum "$O3K_EA_GUEST_IMAGE" | awk '{print $1}')"
[[ "$guest_image_sha" == "${O3K_EA_GUEST_IMAGE_SHA256,,}" ]] || {
  echo 'NOT_RUN: guest image digest mismatch' >&2; exit 78;
}
[[ "$O3K_EA_EXPECTED_SHA256" =~ ^[0-9a-fA-F]{64}$ && "$O3K_EA_SOURCE_SHA" =~ ^[0-9a-fA-F]{40,64}$ && "$O3K_EA_TREE_SHA" =~ ^[0-9a-fA-F]{40,64}$ ]] || {
  echo 'NOT_RUN: source-bound digest/source/tree inputs are malformed' >&2; exit 78;
}
source_root="$(git -C "$(dirname "$(realpath -e -- "$0")")" rev-parse --show-toplevel 2>/dev/null)" || {
  echo 'NOT_RUN: source checkout is unavailable for candidate migration binding' >&2; exit 78;
}
checkout_sha="$(git -C "$source_root" rev-parse HEAD)"
checkout_tree="$(git -C "$source_root" rev-parse 'HEAD^{tree}')"
[[ "$checkout_sha" == "$O3K_EA_SOURCE_SHA" && "$checkout_tree" == "$O3K_EA_TREE_SHA" ]] || {
  echo 'NOT_RUN: source checkout does not match authenticated candidate' >&2; exit 78;
}
migration_digest_helper="$source_root/tests/derive-ea-migration-digest.py"
[[ -f "$migration_digest_helper" && ! -L "$migration_digest_helper" ]] || {
  echo 'NOT_RUN: candidate migration digest helper is missing or unsafe' >&2; exit 78;
}
O3K_EA_EXPECTED_MIGRATIONS_SHA256="$(python3 "$migration_digest_helper" "$source_root/crates/o3k-store/migrations_postgres")" || {
  echo 'NOT_RUN: candidate migration digest could not be derived' >&2; exit 78;
}
[[ "$O3K_EA_EXPECTED_MIGRATIONS_SHA256" =~ ^[0-9a-f]{64}$ ]] || {
  echo 'NOT_RUN: derived candidate migration digest is malformed' >&2; exit 78;
}
[[ "$O3K_EA_VERIFY_SCRIPT_SHA256" =~ ^[0-9a-fA-F]{64}$ && "$O3K_EA_VALIDATE_SCRIPT_SHA256" =~ ^[0-9a-fA-F]{64}$ ]] || {
  echo 'NOT_RUN: verifier/validator digests are malformed' >&2; exit 78;
}
[[ -f "$O3K_EA_VERIFY_SCRIPT" && ! -L "$O3K_EA_VERIFY_SCRIPT" && -x "$O3K_EA_VERIFY_SCRIPT" &&
  "$(stat -c '%u:%a' "$O3K_EA_VERIFY_SCRIPT")" == "$(id -u):700" ]] || {
  echo 'NOT_RUN: verifier is not a trusted executable file' >&2; exit 78;
}
[[ -f "$O3K_EA_VALIDATE_SCRIPT" && ! -L "$O3K_EA_VALIDATE_SCRIPT" && -x "$O3K_EA_VALIDATE_SCRIPT" &&
  "$(stat -c '%u:%a' "$O3K_EA_VALIDATE_SCRIPT")" == "$(id -u):700" ]] || {
  echo 'NOT_RUN: validator is not a trusted executable file' >&2; exit 78;
}
[[ "$(sha256sum "$O3K_EA_VERIFY_SCRIPT" | awk '{print $1}')" == "$O3K_EA_VERIFY_SCRIPT_SHA256" &&
  "$(sha256sum "$O3K_EA_VALIDATE_SCRIPT" | awk '{print $1}')" == "$O3K_EA_VALIDATE_SCRIPT_SHA256" ]] || {
  echo 'NOT_RUN: verifier/validator digest mismatch' >&2; exit 78;
}
actual_sha="$(sha256sum "$O3K_EA_ARTIFACT" | awk '{print $1}')"
[[ "$actual_sha" == "$O3K_EA_EXPECTED_SHA256" ]] || { echo 'NOT_RUN: local artifact digest mismatch' >&2; exit 78; }
openssl pkeyutl -verify -pubin -inkey "$O3K_EA_PUBLIC_KEY" -rawin \
  -in "$O3K_EA_STATEMENT" -sigfile "$O3K_EA_SIGNATURE" >/dev/null 2>&1 || {
  echo 'NOT_RUN: admission signature verification failed' >&2; exit 78;
}
python3 - "$O3K_EA_STATEMENT" "$actual_sha" "$O3K_EA_SOURCE_SHA" "$O3K_EA_TREE_SHA" <<'PY'
import json, re, sys
def unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise SystemExit("duplicate statement key")
        out[key] = value
    return out
with open(sys.argv[1], encoding="utf-8") as handle:
    statement = json.load(handle, object_pairs_hook=unique)
required = {"source_sha", "tree_id", "archive_sha256", "bundle_manifest_sha256", "installer_sha256", "release_acceptance"}
if set(statement) != required or statement["archive_sha256"] != sys.argv[2]:
    raise SystemExit("statement artifact binding mismatch")
if statement["source_sha"] != sys.argv[3] or statement["tree_id"] != sys.argv[4]:
    raise SystemExit("statement source binding mismatch")
if statement["release_acceptance"] is not False:
    raise SystemExit("development artifact must not assert release acceptance")
for key in ("source_sha", "tree_id"):
    if not isinstance(statement[key], str) or not re.fullmatch(r"[0-9a-f]{40}", statement[key]):
        raise SystemExit("invalid source identity")
for key in ("archive_sha256", "bundle_manifest_sha256", "installer_sha256"):
    if not isinstance(statement[key], str) or not re.fullmatch(r"[0-9a-f]{64}", statement[key]):
        raise SystemExit("invalid statement digest")
PY
"$O3K_EA_VERIFY_SCRIPT" "$O3K_EA_ARTIFACT" "$O3K_EA_SOURCE_SHA" "$O3K_EA_TREE_SHA" \
  "$O3K_EA_STATEMENT" "$O3K_EA_SIGNATURE" "$O3K_EA_PUBLIC_KEY" || {
  echo 'NOT_RUN: signed artifact statement verification failed' >&2; exit 78;
}
expected_bundle_manifest_sha256="$(python3 - "$O3K_EA_STATEMENT" <<'PY'
import json, sys
with open(sys.argv[1], encoding='utf-8') as stream:
    print(json.load(stream)['bundle_manifest_sha256'])
PY
)"

# Keep candidate admission available to clean-install runners as a shared,
# side-effect-free lifecycle phase. The legacy inline checks below remain
# until the provisioning/capture phases are extracted together.
ea_guest_validate_candidate || exit $?

root_base="${O3K_EA_EVIDENCE_DIR:-$PWD/ea-installer-boundary-evidence}"
mkdir -p -- "$root_base"
root="$(mktemp -d "$root_base/run-XXXXXX")" || { echo 'NOT_RUN: unable to allocate unique evidence directory' >&2; exit 78; }
failure_stage=guest-provisioning
trap 'status=$?; trap - ERR; command_name=${BASH_COMMAND%% *}; printf "failure_stage=%s\nfailure_command=%s\nfailure_line=%s\nexit_status=%s\n" "$failure_stage" "$command_name" "$LINENO" "$status" >"$root/host-failure.txt"; echo "boundary harness stopped at $failure_stage command=$command_name (status $status); evidence retained" >&2' ERR
printf 'image=%s\nimage_sha256=%s\n' "$O3K_EA_GUEST_IMAGE" "$guest_image_sha" >"$root/guest-image-binding"
name="o3kint-1268-${RANDOM}-${RANDOM}"
storage_vg="o3k${RANDOM}${RANDOM}"
storage_pool=o3kpool
expected_uuid="$(uuidgen)"
disk="$O3K_EA_POOL_TARGET/$name.qcow2"
storage_disk="$O3K_EA_POOL_TARGET/$name-storage.qcow2"
fixture_disk="$O3K_EA_POOL_TARGET/$name-foreign.qcow2"
# libvirt-qemu cannot traverse root-only evidence directories.  Keep the
# cloud-init seed in the already-authorized images pool, alongside the disks,
# while retaining logs and evidence under the operator-selected evidence root.
seed="$O3K_EA_POOL_TARGET/$name-seed.iso"
key="$root/$name-ed25519"
known_hosts="$root/$name-known-hosts"
o3k_guest_assert_unique_paths "$disk" "$storage_disk" "$fixture_disk" "$seed" "$key" || { echo 'refusing pre-existing campaign paths' >&2; exit 2; }
set -o noclobber
printf 'campaign=%s\nboundary=%s\npool_target=%s\nseed=%s\n' "$name" "$O3K_EA_BOUNDARY" "$O3K_EA_POOL_TARGET" "$seed" >"$root/ownership"
set +o noclobber
if virsh -c qemu:///system dominfo "$name" >/dev/null 2>&1; then
  echo 'NOT_RUN: generated domain name already exists' >&2
  exit 78
fi
provision_phase=prepared
partial_cleanup() {
  local status=$?
  ea_boundary_exit_cleanup "$status" ea_guest_cleanup_partial_owned
}
trap partial_cleanup EXIT
ssh-keygen -q -t ed25519 -N '' -C "$name" -f "$key"
ssh-keygen -q -t ed25519 -N '' -C "$name host" -f "$root/$name-hostkey"
printf 'ssh_deletekeys: false\n' >"$root/$name-cloud.cfg"
cat >"$root/$name-user-data" <<EOF
#cloud-config
hostname: $name
users:
  - name: eaoperator
    sudo: ALL=(ALL) NOPASSWD:ALL
    groups: [sudo]
    lock_passwd: true
    ssh_authorized_keys:
      - $(cat "$key.pub")
ssh_pwauth: false
package_update: true
packages:
  - qemu-system-x86
  - libvirt-daemon-system
  - libvirt-clients
  - qemu-utils
  - lvm2
  - postgresql-16
runcmd:
  - [systemctl, enable, --now, libvirtd]
  - [systemctl, enable, --now, postgresql]
EOF
printf 'instance-id: %s\nlocal-hostname: %s\n' "$name" "$name" >"$root/$name-meta-data"
genisoimage -quiet -output "$seed" -volid cidata -joliet -rock \
  -graft-points "user-data=$root/$name-user-data" "meta-data=$root/$name-meta-data"
# The base cloud image is 3.5 GiB.  Guest provisioning installs PostgreSQL 16,
# libvirt, QEMU, LVM, the O3K bundle, and test metadata; give the sparse overlay
# enough virtual root space for those packages and interrupted-install state.
qemu-img create -f qcow2 -F qcow2 -b "$O3K_EA_GUEST_IMAGE" "$disk" 32G >/dev/null
qemu-img create -f qcow2 "$storage_disk" 20G >/dev/null
qemu-img create -f qcow2 "$fixture_disk" 2G >/dev/null
sudo -n virt-customize -a "$disk" \
  --upload "$root/$name-hostkey:/etc/ssh/ssh_host_ed25519_key" \
  --upload "$root/$name-cloud.cfg:/etc/cloud/cloud.cfg.d/99-o3k-preserve-hostkey.cfg" \
  --run-command 'chown root:root /etc/ssh/ssh_host_ed25519_key && chmod 0600 /etc/ssh/ssh_host_ed25519_key' \
  >"$root/$name.customize.log" 2>&1 || { echo 'NOT_RUN: host-key injection failed; evidence retained' >&2; exit 78; }
ssh-keygen -y -f "$root/$name-hostkey" >"$root/$name-hostkey.pub"
virt-install --connect qemu:///system --name "$name" --uuid "$expected_uuid" --memory 4096 --vcpus 2 \
  --disk "path=$disk,format=qcow2,bus=virtio" --disk "path=$storage_disk,format=qcow2,bus=virtio" --disk "path=$fixture_disk,format=qcow2,bus=virtio" \
  --disk "path=$seed,device=cdrom" --cpu host-passthrough \
  --osinfo detect=on,require=off \
  --import --network network=default --noautoconsole --wait 0 \
  >"$root/$name.virt-install.log" 2>&1 || {
    echo 'NOT_RUN: guest provisioning failed; evidence retained' >&2; exit 78;
  }
[[ "$(virsh -c qemu:///system domuuid "$name" 2>/dev/null || true)" == "$expected_uuid" ]] || {
  echo 'NOT_RUN: provisioned domain UUID could not be verified; evidence retained' >&2
  exit 78
}
guest_uuid="$expected_uuid"
campaign_success=0
printf 'guest=%s\nuuid=%s\n' "$name" "$guest_uuid" >"$root/$name-ownership"
cleanup_guest() {
  local status=$?
  ea_boundary_exit_cleanup "$status" ea_guest_cleanup_success_owned
}
trap cleanup_guest EXIT
provision_phase=running
ip=''
for _ in $(seq 1 60); do
  ip="$(virsh -c qemu:///system domifaddr "$name" --source lease 2>/dev/null | awk '/ipv4/ {sub(/\/.*$/, "", $4); print $4; exit}')"
  [[ -n "$ip" ]] && break
  sleep 2
done
[[ -n "$ip" ]] || { echo 'NOT_RUN: guest address unavailable; evidence retained' >&2; exit 78; }
# ssh-keygen -y already emits the complete "type base64" public-key field;
# do not prepend a second key type or strict host-key verification will fail.
printf '%s %s\n' "$ip" "$(cat "$root/$name-hostkey.pub")" >"$known_hosts"
printf 'guest=%s\nip=%s\nartifact=%s\nstorage_vg=%s\nstorage_pool=%s\n' \
  "$name" "$ip" "$O3K_EA_ARTIFACT" "$storage_vg" "$storage_pool" >"$root/README"
for _ in $(seq 1 60); do
  if ssh -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known_hosts" -o ConnectTimeout=3 -i "$key" "eaoperator@$ip" true 2>/dev/null; then break; fi
  sleep 2
done
ssh -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known_hosts" -i "$key" "eaoperator@$ip" true || {
  echo 'NOT_RUN: SSH bootstrap failed; evidence retained' >&2; exit 78;
}
remote=(ssh -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known_hosts" -o BatchMode=yes -i "$key" "eaoperator@$ip")
scp_opts=(-o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known_hosts" -o BatchMode=yes -i "$key")
"${remote[@]}" 'sudo -n cloud-init status --wait && sudo -n test -e /dev/kvm && sudo -n virsh -c qemu:///system uri >/dev/null'
"${remote[@]}" 'umask 077; mkdir -p "/home/eaoperator/o3k-ea-1268"' || {
  echo 'NOT_RUN: guest artifact staging directory could not be created; evidence retained' >&2; exit 78;
}
# /dev/vdb is deliberately left blank: the installer owns PV/VG/thin-pool
# creation and records UUIDs transactionally for interruption recovery.
foreign_vg="o3k-foreign-${name//[^A-Za-z0-9]/}"
foreign_db="o3k_foreign_${name//[^A-Za-z0-9]/}"
failure_stage=foreign-fixture-setup
"${remote[@]}" "sudo -n pvcreate --force --yes /dev/vdc && sudo -n vgcreate '$foreign_vg' /dev/vdc && sudo -n lvcreate --yes -L 256M -n sentinel '$foreign_vg' && sudo -n dd if=/dev/urandom of=/dev/$foreign_vg/sentinel bs=1M count=8 status=none && sudo -n -u postgres createdb '$foreign_db' && sudo -n -u postgres psql -d '$foreign_db' -v ON_ERROR_STOP=1 -Atqc \"create table sentinel(value text); insert into sentinel values ('$name');\""
"${remote[@]}" "set -eu; sudo -n sha256sum /dev/$foreign_vg/sentinel; sudo -n lvs --reportformat json -o vg_name,lv_name,lv_uuid,lv_size,lv_tags '$foreign_vg'; sudo -n -u postgres psql -d postgres -Atqc \"select datname||'|'||pg_get_userbyid(datdba)||'|'||pg_encoding_to_char(encoding)||'|'||datcollate||'|'||datctype||'|'||datallowconn||'|'||datconnlimit from pg_database where datname='$foreign_db'\"; sudo -n -u postgres pg_dump -d '$foreign_db' | sha256sum; sudo -n -u postgres psql -d '$foreign_db' -Atqc 'select md5(string_agg(value, chr(10) order by value)) from sentinel'" >"$root/foreign-before.txt"
grep -Eq '^[0-9a-f]{64}  /dev/.*/sentinel$' "$root/foreign-before.txt"
grep -Fq "$foreign_vg" "$root/foreign-before.txt"
grep -Fq 'sentinel' "$root/foreign-before.txt"
grep -Fq "$foreign_db|postgres|" "$root/foreign-before.txt"
tail -n 1 "$root/foreign-before.txt" | grep -Eq '^[0-9a-f]{32}$'

capture_guest_state() {
  local destination="$1"
  "${remote[@]}" "sudo -n env HOME=/home/eaoperator O3K_OPERATOR_HOME=/home/eaoperator O3K_LVM_VOLUME_GROUP=$storage_vg O3K_LVM_THIN_POOL=$storage_pool bash -s" >"$destination" <<'REMOTE_STATE'
set -u
printf '%s\n' 'evidence-format=ea-installer-boundary-v2'
printf 'artifact_sha256='; sha256sum "/home/eaoperator/o3k-ea-1268/artifact" | awk '{print $1}'
printf 'manifest_sha256='; sha256sum "/home/eaoperator/o3k-ea-1268/bundle/manifest.json" 2>/dev/null | awk '{print $1}' || true
for path in /usr/local/share/o3k/.o3k-install-transaction /usr/local/share/o3k/.o3k-installed \
  /usr/local/share/o3k/release-manifest.json /etc/o3k/installation-identity.json \
  /etc/o3k/installation-local.key /etc/o3k/storage/ownership.key /etc/o3k/storage/o3k-storage.env \
  /etc/o3k/storage/o3k-storage-scope-v1.json /etc/o3k/.o3k-config-files \
  /etc/o3k/storage/.transaction/o3k-storage-transaction \
  /etc/o3k/storage/.transaction/o3k-storage-transaction.lock; do
  if test -f "$path" && ! test -L "$path"; then
    printf 'posture %s ' "$path"
    stat -c '%F %s %a %U:%G' "$path"
    sha256sum "$path"
  else
    printf 'absent %s\n' "$path"
  fi
done
if test -d /etc/o3k/storage/.transaction && ! test -L /etc/o3k/storage/.transaction; then
  printf 'posture_dir %s ' /etc/o3k/storage/.transaction
  stat -c '%F %s %a %U:%G' /etc/o3k/storage/.transaction
else
  printf 'posture_dir %s absent\n' /etc/o3k/storage/.transaction
fi
if test -f /etc/o3k/storage/o3k-storage-scope-v1.json && ! test -L /etc/o3k/storage/o3k-storage-scope-v1.json; then
  printf '%s\n' 'storage_scope_projection_begin'
  python3 - <<'PY'
import json
value = json.load(open('/etc/o3k/storage/o3k-storage-scope-v1.json', encoding='utf-8'))
print(json.dumps(value, sort_keys=True, separators=(',', ':')))
PY
  printf '%s\n' 'storage_scope_projection_end'
fi
if test -f /etc/o3k/storage/.transaction/o3k-storage-transaction && ! test -L /etc/o3k/storage/.transaction/o3k-storage-transaction; then
  printf '%s\n' 'storage_transaction_record_begin'
  sed -n '1,120p' /etc/o3k/storage/.transaction/o3k-storage-transaction
  printf '%s\n' 'storage_transaction_record_end'
fi
if test -f /etc/o3k/installation-identity.json && ! test -L /etc/o3k/installation-identity.json; then
  printf '%s\n' 'installation_identity_begin'
  python3 - <<'PY'
import json
value = json.load(open('/etc/o3k/installation-identity.json', encoding='utf-8'))
print(json.dumps(value, sort_keys=True, separators=(',', ':')))
PY
  printf '%s\n' 'installation_identity_end'
fi
if test -f /usr/local/share/o3k/.o3k-install-transaction; then
  printf '%s\n' 'transaction_contents_begin'
  sed -n '1,80p' /usr/local/share/o3k/.o3k-install-transaction
  printf '%s\n' 'transaction_contents_end'
fi
if test -f /usr/local/share/o3k/release-manifest.json; then
  printf '%s\n' 'release_manifest_begin'
  sed -n '1,8p' /usr/local/share/o3k/release-manifest.json
  printf '%s\n' 'release_manifest_end'
fi
if test -f "/home/eaoperator/o3k-ea-1268/statement"; then
  python3 - <<'PY'
import json
v=json.load(open('/home/eaoperator/o3k-ea-1268/statement', encoding='utf-8'))
print('observed_statement_tree_id=' + str(v.get('tree_id', '')))
PY
fi
if test -f /usr/local/share/o3k/release-manifest.json; then
  python3 - <<'PY'
import json
p='/usr/local/share/o3k/release-manifest.json'
v=json.load(open(p, encoding='utf-8'))
print('observed_manifest_source_commit=' + str(v.get('source_commit', '')))
PY
fi
if test -f /etc/o3k/installation-identity.json && ! test -L /etc/o3k/installation-identity.json; then
  python3 - <<'PY'
import json
v=json.load(open('/etc/o3k/installation-identity.json', encoding='utf-8'))
payload=v.get('payload', {})
print('observed_installation_id=' + str(payload.get('installation_id', '')))
print('observed_site_id=' + str(payload.get('site_id', '')))
print('observed_identity_artifact_sha256=' + str(payload.get('release_artifact_sha256', '')))
PY
fi
pvs --reportformat json -o pv_name,vg_name,pv_attr,pv_size,pv_free 2>&1 || true
vgs --reportformat json -o vg_name,pv_count,lv_count,vg_attr,vg_size,vg_free,vg_tags 2>&1 || true
lvs --reportformat json -o vg_name,lv_name,lv_attr,lv_size,lv_tags 2>&1 || true
for service in postgresql o3kd o3k-compute o3k-storage; do
  printf 'service=%s state=' "$service"
  systemctl is-active "$service" 2>/dev/null || printf 'inactive\n'
done
printf '%s\n' 'pg_isready_begin'; pg_isready 2>&1
if curl -fsS --max-time 5 http://127.0.0.1:18080/healthz >/dev/null 2>&1; then printf 'api_readiness_status=0\n'; else printf 'api_readiness_status=1\n'; fi
if db_exists=$(sudo -n -u postgres psql -d postgres -Atqc "select 1 from pg_database where datname='o3k'" 2>/dev/null) && [[ "$db_exists" == 1 ]]; then
  if count=$(sudo -n -u postgres psql -d o3k -Atqc 'select count(*) from _sqlx_migrations' 2>/dev/null) && [[ "$count" =~ ^[0-9]+$ ]]; then printf 'migration_status=0\nmigration_count=%s\n' "$count"; else printf 'migration_status=1\nmigration_count=unknown\n'; fi
  printf '%s\n' migration_rows_begin
  sudo -n -u postgres psql -d o3k -Atqc "select version,description,encode(checksum,'hex'),success from _sqlx_migrations order by version" || true
  printf '%s\n' migration_rows_end
else
  printf 'migration_status=1\nmigration_count=unknown\nmigration_rows_unavailable\n'
fi
if test -f /etc/o3k/storage/o3k-storage.env; then printf '%s\n' storage_scope_begin; grep -E '^O3K_STORAGE_(VOLUME_GROUP|THIN_POOL|NAMESPACE|INSTALLATION_ID_FILE)=' /etc/o3k/storage/o3k-storage.env || true; printf '%s\n' storage_scope_end; fi
if test -f /etc/o3k/installation-identity.json && test -f /etc/o3k/storage/ownership.key; then
  python3 - <<'PY'
import hashlib, hmac, json
v=json.load(open('/etc/o3k/installation-identity.json', encoding='utf-8'))
i=v.get('payload', {}).get('installation_id', '')
k=open('/etc/o3k/storage/ownership.key','rb').read().strip()
env=dict(line.rstrip('\n').split('=',1) for line in open('/etc/o3k/storage/o3k-storage.env', encoding='utf-8') if '=' in line)
n=env.get('O3K_STORAGE_NAMESPACE', '')
if len(k) != 64 or not i or not n: raise SystemExit(1)
for kind, prefix in [('storage','o3k_storage_'),('pool','o3k_pool_')]:
 print('expected_'+kind+'_tag='+prefix+hmac.new(k, (i+'\0'+n+'\0'+kind+'\0').encode(), hashlib.sha256).hexdigest())
PY
fi
printf 'observed_vg_tags='; vgs --noheadings --options tags --select "vg_name=${O3K_LVM_VOLUME_GROUP:-}" 2>/dev/null | tr -d '[:space:]' || true; printf '\n'
printf 'observed_pool_tags='; lvs --noheadings --options tags --select "vg_name=${O3K_LVM_VOLUME_GROUP:-} && lv_name=${O3K_LVM_THIN_POOL:-}" 2>/dev/null | tr -d '[:space:]' || true; printf '\n'
REMOTE_STATE
}

# Negative admission scenarios are separate from recovery evidence.
failure_stage=artifact-transfer
if [[ -n "${O3K_EA_SCENARIO:-}" ]]; then
  scenario_root="$root/scenario-${O3K_EA_SCENARIO}"; mkdir -p -- "$scenario_root"
  case "$O3K_EA_SCENARIO" in
    mismatched-artifact) scenario_args="--release-artifact-sha256 $(printf '0%.0s' {1..64})" ;;
    corrupt-transaction) "${remote[@]}" 'sudo -n mkdir -p /usr/local/share/o3k; printf corrupt >/tmp/o3k-t; sudo -n mv /tmp/o3k-t /usr/local/share/o3k/.o3k-install-transaction'; scenario_args="--release-artifact-sha256 $actual_sha" ;;
    ambiguous-state) "${remote[@]}" 'sudo -n mkdir -p /etc/o3k; printf "{}" >/tmp/o3k-t; sudo -n mv /tmp/o3k-t /etc/o3k/installation-identity.json'; scenario_args="--release-artifact-sha256 $actual_sha" ;;
    conflicting-identity) "${remote[@]}" 'sudo -n mkdir -p /etc/o3k; printf '\''{"payload":{"installation_id":"foreign-installation"}}'\'' >/tmp/o3k-t; sudo -n mv /tmp/o3k-t /etc/o3k/installation-identity.json'; scenario_args="--release-artifact-sha256 $actual_sha" ;;
    *) echo 'NOT_RUN: unknown negative scenario' >&2; exit 78 ;;
  esac
  if "${remote[@]}" "sudo -n env O3K_STORAGE_DEVICE=/dev/vdb O3K_LVM_VOLUME_GROUP=$storage_vg O3K_LVM_THIN_POOL=$storage_pool O3K_TRANSACTION_TESTING=1 bash \"/home/eaoperator/o3k-ea-1268/bundle/packaging/install.sh\" --profile libvirt --installation-security-profile early-access-v1 --noninteractive $scenario_args" >"$scenario_root/install.log" 2>&1; then scenario_status=0; else scenario_status=$?; fi
  capture_guest_state "$scenario_root/state.txt"
  "${remote[@]}" "set -eu; sudo -n sha256sum /dev/$foreign_vg/sentinel; sudo -n lvs --reportformat json -o vg_name,lv_name,lv_uuid,lv_size,lv_tags '$foreign_vg'; sudo -n -u postgres psql -d postgres -Atqc \"select datname||'|'||pg_get_userbyid(datdba)||'|'||pg_encoding_to_char(encoding)||'|'||datcollate||'|'||datctype||'|'||datallowconn||'|'||datconnlimit from pg_database where datname='$foreign_db'\"; sudo -n -u postgres pg_dump -d '$foreign_db' | sha256sum; sudo -n -u postgres psql -d '$foreign_db' -Atqc 'select md5(string_agg(value, chr(10) order by value)) from sentinel'" >"$scenario_root/foreign-after.txt"
  if [[ "$scenario_status" == 0 ]] || ! cmp -s "$root/foreign-before.txt" "$scenario_root/foreign-after.txt"; then printf 'scenario=%s\nstatus=FAIL\n' "$O3K_EA_SCENARIO" >"$scenario_root/status"; exit 1; fi
  printf 'scenario=%s\nstatus=PASS\nrecovery_support=NOT_RUN\n' "$O3K_EA_SCENARIO" >"$scenario_root/status"; exit 0
fi

require_boundary_evidence() {
  local evidence="$1"
  grep -Fqx 'evidence-format=ea-installer-boundary-v2' "$evidence" || return 1
  grep -Eq '^artifact_sha256=[0-9a-f]{64}$' "$evidence" || return 1
  grep -Eq '^manifest_sha256=[0-9a-f]{64}$' "$evidence" || return 1
  grep -Fq 'release_manifest_begin' "$evidence" || return 1
  grep -Fq 'service=postgresql state=' "$evidence" || return 1
  grep -Fq 'pg_isready' "$evidence" || return 1
  grep -Fq 'api_readiness_status=0' "$evidence" || return 1
  grep -Fq 'migration_status=0' "$evidence" || return 1
  grep -Eq '^migration_count=[1-9][0-9]*$' "$evidence" || return 1
  grep -Fq storage_scope_begin "$evidence" || return 1
  grep -Fq O3K_STORAGE_VOLUME_GROUP= "$evidence" || return 1
}
"${remote[@]}" 'mkdir -p "/home/eaoperator/o3k-ea-1268"'
scp "${scp_opts[@]}" "$O3K_EA_ARTIFACT" "eaoperator@$ip:/home/eaoperator/o3k-ea-1268/artifact"
scp "${scp_opts[@]}" "$O3K_EA_STATEMENT" "eaoperator@$ip:/home/eaoperator/o3k-ea-1268/statement"
scp "${scp_opts[@]}" "$O3K_EA_SIGNATURE" "eaoperator@$ip:/home/eaoperator/o3k-ea-1268/signature"
scp "${scp_opts[@]}" "$O3K_EA_PUBLIC_KEY" "eaoperator@$ip:/home/eaoperator/o3k-ea-1268/public-key"
failure_stage=artifact-digest
printf '%s\n' "$actual_sha" >"$root/artifact.sha256"
"${remote[@]}" 'sha256sum "/home/eaoperator/o3k-ea-1268/artifact" | awk "{print \$1}"' >"$root/guest-artifact.sha256"
diff -u "$root/artifact.sha256" "$root/guest-artifact.sha256"
failure_stage=artifact-signature
"${remote[@]}" 'openssl pkeyutl -verify -pubin -inkey "/home/eaoperator/o3k-ea-1268/public-key" -rawin -in "/home/eaoperator/o3k-ea-1268/statement" -sigfile "/home/eaoperator/o3k-ea-1268/signature" >/dev/null'
"${remote[@]}" 'test "$(sha256sum "/home/eaoperator/o3k-ea-1268/artifact" | awk "{print \$1}")" = "'"$actual_sha"'"'
failure_stage=bundle-extraction
"${remote[@]}" 'rm -rf "/home/eaoperator/o3k-ea-1268/bundle"; mkdir -p "/home/eaoperator/o3k-ea-1268/bundle"; tar -xzf "/home/eaoperator/o3k-ea-1268/artifact" --strip-components=2 -C "/home/eaoperator/o3k-ea-1268/bundle"; test -x "/home/eaoperator/o3k-ea-1268/bundle/packaging/install.sh"; test -f "/home/eaoperator/o3k-ea-1268/bundle/manifest.json"'
failure_stage=tls-bootstrap
"${remote[@]}" 'sudo -n bash "/home/eaoperator/o3k-ea-1268/bundle/packaging/bootstrap-certs.sh" --output-dir /etc/o3k/tls'

campaign_failed=0
failure_stage=boundary-installer
for boundary in "$O3K_EA_BOUNDARY"; do
  boundary_root="$root/$boundary"
  mkdir -p -- "$boundary_root"
  "${remote[@]}" "rm -rf \"/home/eaoperator/o3k-ea-1268/state\"; mkdir -p \"/home/eaoperator/o3k-ea-1268/state\""
  # Capture the guest before fault injection so a campaign proves its
  # starting state and can distinguish an unexpected pre-existing install
  # from a publication-boundary resume result.
  capture_guest_state "$boundary_root/state-before-first-run.txt"
  if "${remote[@]}" "sudo -n env O3K_STORAGE_DEVICE=/dev/vdb O3K_LVM_VOLUME_GROUP=$storage_vg O3K_LVM_THIN_POOL=$storage_pool O3K_INSTALLER_TEST_MODE=1 O3K_TRANSACTION_TESTING=1 O3K_INSTALLER_FAULT_BOUNDARY=$boundary O3K_INSTALLER_FAULT_EVIDENCE_DIR=\"/home/eaoperator/o3k-ea-1268/state\" bash \"/home/eaoperator/o3k-ea-1268/bundle/packaging/install.sh\" --profile libvirt --installation-security-profile early-access-v1 --noninteractive --release-artifact-sha256 $actual_sha" >"$boundary_root/first.log" 2>&1; then first_status=0; else first_status=$?; fi
  capture_guest_state "$boundary_root/state-after-interruption.txt"
  "${remote[@]}" "tar -C \"/home/eaoperator/o3k-ea-1268/state\" -czf - ." >"$boundary_root/state-before-retry.tgz" || true
  printf 'boundary=%s\nfirst_status=%s\n' "$boundary" "$first_status" >"$boundary_root/status"
  if [[ "$first_status" != 97 ]]; then
    printf 'result=FAIL\n' >>"$boundary_root/status"
    campaign_failed=1
    continue
  fi
  cp -- "$boundary_root/state-after-interruption.txt" "$boundary_root/state-before-retry.txt"
  expected_retry=0
  expected_disposition=resumable
  case "$boundary" in
    payload|identity)
      expected_retry=2
      expected_disposition=clean_rebuild_required
      ;;
  esac
  export O3K_EA_GUEST_IP="$ip" O3K_EA_SSH_KEY="$key" O3K_EA_KNOWN_HOSTS="$known_hosts"
  export O3K_EA_REMOTE_USER=eaoperator O3K_EA_STORAGE_VG="$storage_vg" O3K_EA_STORAGE_POOL="$storage_pool"
  if "${remote[@]}" "sudo -n env O3K_STORAGE_DEVICE=/dev/vdb O3K_LVM_VOLUME_GROUP=$storage_vg O3K_LVM_THIN_POOL=$storage_pool O3K_TRANSACTION_TESTING=1 bash \"/home/eaoperator/o3k-ea-1268/bundle/packaging/install.sh\" --profile libvirt --installation-security-profile early-access-v1 --noninteractive --release-artifact-sha256 $actual_sha" >"$boundary_root/retry.log" 2>&1; then retry_status=0; else retry_status=$?; fi
  printf 'retry_status=%s\n' "$retry_status" >>"$boundary_root/status"
  capture_guest_state "$boundary_root/state-after-retry.txt"
  "${remote[@]}" "set -eu; sudo -n sha256sum /dev/$foreign_vg/sentinel; sudo -n lvs --reportformat json -o vg_name,lv_name,lv_uuid,lv_size,lv_tags '$foreign_vg'; sudo -n -u postgres psql -d postgres -Atqc \"select datname||'|'||pg_get_userbyid(datdba)||'|'||pg_encoding_to_char(encoding)||'|'||datcollate||'|'||datctype||'|'||datallowconn||'|'||datconnlimit from pg_database where datname='$foreign_db'\"; sudo -n -u postgres pg_dump -d '$foreign_db' | sha256sum; sudo -n -u postgres psql -d '$foreign_db' -Atqc 'select md5(string_agg(value, chr(10) order by value)) from sentinel'" >"$boundary_root/foreign-after.txt" || retry_status=99
  "${remote[@]}" "tar -C \"/home/eaoperator/o3k-ea-1268/state\" -czf - ." >"$boundary_root/state-after-retry.tgz" || retry_status=99
  printf 'expected_retry=%s\nexpected_disposition=%s\n' "$expected_retry" "$expected_disposition" >>"$boundary_root/status"
  if [[ "$expected_disposition" == clean_rebuild_required ]]; then
    validation_status=99
    if [[ "$retry_status" == "$expected_retry" ]] && cmp -s "$boundary_root/state-before-retry.txt" "$boundary_root/state-after-retry.txt" && cmp -s "$root/foreign-before.txt" "$boundary_root/foreign-after.txt"; then
      printf 'result=PASS\n' >>"$boundary_root/status"
      if "$O3K_EA_VALIDATE_SCRIPT" "$boundary_root" "$actual_sha" "$root/foreign-before.txt" "$root/artifact.sha256" "$root/guest-artifact.sha256"; then
        validation_status=0
      fi
    else
      validation_status=99
    fi
    if [[ "$validation_status" == 0 ]]; then continue; fi
    sed -i '/^result=/d' "$boundary_root/status"
    printf 'result=FAIL\n' >>"$boundary_root/status"
    campaign_failed=1
    continue
  fi
  if [[ "$retry_status" == 0 ]]; then
    python3 - "$boundary_root/post-retry-snapshot.json" "$actual_sha" "$O3K_EA_SOURCE_SHA" "$O3K_EA_TREE_SHA" "$expected_bundle_manifest_sha256" "$O3K_EA_EXPECTED_MIGRATIONS_SHA256" "$boundary_root/state-before-retry.txt" "$boundary_root/state-after-retry.txt" "$root/foreign-before.txt" "$boundary_root/foreign-after.txt" "$storage_vg" "$storage_pool" <<'PY' || retry_status=99
import hashlib, json, pathlib, sys
out, artifact, source, tree, expected_manifest_digest, expected_migration_digest, interrupted_state, state, before, after, foreign_before, foreign_after, storage_vg, storage_pool = sys.argv[1:]
text = pathlib.Path(state).read_text(encoding="utf-8")
interrupted_text = pathlib.Path(interrupted_state).read_text(encoding="utf-8")
if "api_readiness_status=0" not in text or "migration_status=0" not in text or "migration_rows_begin" not in text or "migration_rows_end" not in text or "storage_scope_begin" not in text:
    raise SystemExit(1)
foreign_before_bytes = pathlib.Path(foreign_before).read_bytes()
foreign_after_bytes = pathlib.Path(foreign_after).read_bytes()
if not foreign_before_bytes or foreign_before_bytes != foreign_after_bytes:
    raise SystemExit("foreign LVM/database state changed or could not be collected")
rows = text.split("migration_rows_begin\n", 1)[1].split("migration_rows_end", 1)[0].strip().splitlines()
if not rows or any(len(row.split("|")) != 4 or row.split("|")[-1] != "t" for row in rows): raise SystemExit(1)
def parse_transaction(snapshot):
    if "transaction_contents_begin\n" not in snapshot: raise SystemExit(1)
    raw = snapshot.split("transaction_contents_begin\n", 1)[1].split("transaction_contents_end", 1)[0]
    fields = {}
    paths = []
    for line in raw.splitlines():
        if line.startswith("o3k-install-transaction-v1 prefix="):
            fields["prefix"] = line.split("=", 1)[1]
        elif line.startswith("path="):
            paths.append(line.removeprefix("path="))
        elif "=" in line:
            key, value = line.split("=", 1)
            if key in fields: raise SystemExit(1)
            fields[key] = value
    return fields, paths
transaction, transaction_paths = parse_transaction(interrupted_text)
if transaction != {
    "artifact_sha256": artifact,
    "prefix": "/usr/local",
    "profile": "o3k-early-access-v1 authority=installation-local",
    "storage_vg": storage_vg,
    "storage_thin_pool": storage_pool,
    "phase": "payload",
}:
    raise SystemExit(1)
if not any(line == "absent /usr/local/share/o3k/.o3k-install-transaction" for line in text.splitlines()): raise SystemExit(1)
if "absent /usr/local/share/o3k/.o3k-installed" in text: raise SystemExit(1)
if "absent /etc/o3k/installation-identity.json" in text: raise SystemExit(1)
if "absent /etc/o3k/storage/ownership.key" in text or "absent /etc/o3k/storage/o3k-storage.env" in text: raise SystemExit(1)
observed_source = next((line.split("=", 1)[1] for line in text.splitlines() if line.startswith("observed_manifest_source_commit=")), "")
if observed_source != source: raise SystemExit(1)
observed_manifest = next((line.split("=", 1)[1] for line in text.splitlines() if line.startswith("manifest_sha256=")), "")
if observed_manifest != expected_manifest_digest: raise SystemExit(1)
observed_tree = next((line.split("=", 1)[1] for line in text.splitlines() if line.startswith("observed_statement_tree_id=")), "")
if observed_tree != tree: raise SystemExit(1)
if not any(line.startswith("observed_installation_id=") and line.split("=", 1)[1] for line in text.splitlines()): raise SystemExit(1)
storage = {}
if "storage_scope_begin\n" in text:
    raw = text.split("storage_scope_begin\n", 1)[1].split("storage_scope_end", 1)[0]
    storage = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
if not storage.get("O3K_STORAGE_VOLUME_GROUP") or not storage.get("O3K_STORAGE_THIN_POOL") or not storage.get("O3K_STORAGE_INSTALLATION_ID_FILE"): raise SystemExit(1)
if storage["O3K_STORAGE_VOLUME_GROUP"] != storage_vg or storage["O3K_STORAGE_THIN_POOL"] != storage_pool: raise SystemExit(1)
observed_vg = next((line.split("=", 1)[1] for line in text.splitlines() if line.startswith("observed_vg_tags=")), "")
observed_pool = next((line.split("=", 1)[1] for line in text.splitlines() if line.startswith("observed_pool_tags=")), "")
expected_vg = next((line.split("=", 1)[1] for line in text.splitlines() if line.startswith("expected_storage_tag=")), "")
expected_pool = next((line.split("=", 1)[1] for line in text.splitlines() if line.startswith("expected_pool_tag=")), "")
if not expected_vg or not expected_pool or expected_vg not in observed_vg.split(",") or expected_pool not in observed_pool.split(","): raise SystemExit(1)
for path in ("/etc/o3k/installation-identity.json", "/etc/o3k/storage/ownership.key", "/etc/o3k/storage/o3k-storage.env"):
    prior = next((line.split()[0] for line in interrupted_text.splitlines() if line.endswith(" " + path) and len(line.split()) == 2), None)
    current = next((line.split()[0] for line in text.splitlines() if line.endswith(" " + path) and len(line.split()) == 2), None)
    # Payload interruption precedes identity and ownership publication. Exact
    # continuation is expected to create those files; only an already
    # published durable identity must remain byte-for-byte unchanged.
    if prior and prior != "absent" and prior != current: raise SystemExit(1)
migration_digest = hashlib.sha256("\n".join(sorted(rows)).encode()).hexdigest()
if migration_digest != expected_migration_digest: raise SystemExit(1)
services = dict(line[8:].split(" state=", 1) for line in text.splitlines() if line.startswith("service=") and " state=" in line)
if set(services) != {"postgresql", "o3kd", "o3k-compute", "o3k-storage"} or any(v != "active" for v in services.values()): raise SystemExit(1)
snapshot = {
    "artifact_sha256": artifact,
    "source_sha": source,
    "tree_id": tree,
    "bundle_manifest_sha256": expected_manifest_digest,
    "transaction": {"artifact_sha256": artifact, "profile": transaction["profile"], "prefix": "/usr/local", "storage_vg": storage_vg, "storage_thin_pool": storage_pool, "phase": transaction["phase"], "paths": transaction_paths},
    "migrations": {"status": "complete", "applied": rows, "digest_sha256": migration_digest},
    "services": {"status": "pass", "observed": services},
    "readiness": {"status": "pass", "api": "healthz", "api_status": 0},
    "storage_ownership": {"status": "pass", "foreign_resources_unchanged": True, "foreign_fixture_sha256": hashlib.sha256(foreign_before_bytes).hexdigest(), "volume_group": storage["O3K_STORAGE_VOLUME_GROUP"], "thin_pool": storage["O3K_STORAGE_THIN_POOL"], "vg_tags": observed_vg, "pool_tags": observed_pool},
}
pathlib.Path(out).write_text(json.dumps(snapshot, sort_keys=True) + "\n", encoding="utf-8")
PY
    chmod 0600 "$boundary_root/post-retry-snapshot.json"
  fi
  [[ -f "$boundary_root/post-retry-snapshot.json" && ! -L "$boundary_root/post-retry-snapshot.json" ]] || retry_status=99
  if [[ "$retry_status" == 0 ]]; then
    require_boundary_evidence "$boundary_root/state-after-retry.txt" || retry_status=99
  fi
  if [[ "$retry_status" == 0 ]]; then
    printf 'result=PASS\n' >>"$boundary_root/status"
    "$O3K_EA_VALIDATE_SCRIPT" "$boundary_root" "$actual_sha" "$root/foreign-before.txt" \
      "$root/artifact.sha256" "$root/guest-artifact.sha256" || retry_status=99
  fi
  if [[ "$retry_status" == 0 ]]; then
    :
  else
    sed -i '/^result=/d' "$boundary_root/status"
    printf 'result=FAIL\n' >>"$boundary_root/status"
    campaign_failed=1
  fi
done
if [[ "$campaign_failed" == 1 ]]; then
  echo 'FAIL: one or more publication boundaries failed; evidence retained' >&2
  exit 1
fi
echo 'PASS: all publication boundaries completed with validated retry; evidence retained.'
campaign_success=1
