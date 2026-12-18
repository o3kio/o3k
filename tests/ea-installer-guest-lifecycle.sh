#!/usr/bin/env bash
# Shared candidate and host admission checks for EA guest lifecycle runners.
# Functions intentionally use the caller's variables and set the documented
# outputs below; they do not allocate guests or mutate storage.

ea_guest_validate_host_prereqs() {
  local command_name
  for command_name in virt-install virsh qemu-img genisoimage ssh ssh-keygen virt-customize uuidgen; do
    command -v "$command_name" >/dev/null || { echo "NOT_RUN: $command_name unavailable" >&2; return 78; }
  done
  [[ "$O3K_EA_POOL_TARGET" == /* && "$O3K_EA_POOL_TARGET" != *..* ]] || { echo 'NOT_RUN: invalid pool target' >&2; return 78; }
  local pool_state pool_target_actual
  pool_state="$(virsh -c qemu:///system pool-info images 2>/dev/null | awk -F: '$1 ~ /^[[:space:]]*State[[:space:]]*$/ {gsub(/[[:space:]]/, "", $2); print tolower($2)}')"
  [[ "$pool_state" == running ]] || { echo 'NOT_RUN: images pool is not active' >&2; return 78; }
  pool_target_actual="$(virsh -c qemu:///system pool-dumpxml images | sed -n 's:.*<path>\(.*\)</path>.*:\1:p' | head -1)"
  [[ -n "$pool_target_actual" && "$pool_target_actual" == "$O3K_EA_POOL_TARGET" ]] || { echo 'NOT_RUN: images pool target mismatch' >&2; return 78; }
  [[ -d "$pool_target_actual" && ! -L "$pool_target_actual" ]] || { echo 'NOT_RUN: images pool target is not a real directory' >&2; return 78; }
  [[ "$(realpath -e -- "$pool_target_actual")" == "$(realpath -e -- "$O3K_EA_POOL_TARGET")" ]] || { echo 'NOT_RUN: images pool target canonical path mismatch' >&2; return 78; }
}

ea_guest_validate_candidate() {
  : "${O3K_EA_GUEST_IMAGE:?}" "${O3K_EA_ARTIFACT:?}" "${O3K_EA_STATEMENT:?}" "${O3K_EA_SIGNATURE:?}" "${O3K_EA_PUBLIC_KEY:?}"
  [[ -f "$O3K_EA_GUEST_IMAGE" && -f "$O3K_EA_ARTIFACT" && -f "$O3K_EA_STATEMENT" && -f "$O3K_EA_SIGNATURE" && -f "$O3K_EA_PUBLIC_KEY" ]] || { echo 'NOT_RUN: guest image or authenticated artifact missing' >&2; return 78; }
  [[ "$O3K_EA_GUEST_IMAGE_SHA256" =~ ^[0-9a-fA-F]{64}$ ]] || { echo 'NOT_RUN: expected guest image digest is malformed' >&2; return 78; }
  guest_image_sha="$(sha256sum "$O3K_EA_GUEST_IMAGE" | awk '{print $1}')"
  [[ "$guest_image_sha" == "${O3K_EA_GUEST_IMAGE_SHA256,,}" ]] || { echo 'NOT_RUN: guest image digest mismatch' >&2; return 78; }
  [[ "$O3K_EA_EXPECTED_SHA256" =~ ^[0-9a-fA-F]{64}$ && "$O3K_EA_SOURCE_SHA" =~ ^[0-9a-fA-F]{40,64}$ && "$O3K_EA_TREE_SHA" =~ ^[0-9a-fA-F]{40,64}$ ]] || { echo 'NOT_RUN: source-bound digest/source/tree inputs are malformed' >&2; return 78; }
  source_root="$(git -C "$(dirname "$(realpath -e -- "$0")")" rev-parse --show-toplevel 2>/dev/null)" || { echo 'NOT_RUN: source checkout unavailable' >&2; return 78; }
  [[ "$(git -C "$source_root" rev-parse HEAD)" == "$O3K_EA_SOURCE_SHA" && "$(git -C "$source_root" rev-parse 'HEAD^{tree}')" == "$O3K_EA_TREE_SHA" ]] || { echo 'NOT_RUN: source checkout does not match candidate' >&2; return 78; }
  local migration_digest_helper="$source_root/tests/derive-ea-migration-digest.py"
  [[ -f "$migration_digest_helper" && ! -L "$migration_digest_helper" ]] || { echo 'NOT_RUN: migration helper missing or unsafe' >&2; return 78; }
  O3K_EA_EXPECTED_MIGRATIONS_SHA256="$(python3 "$migration_digest_helper" "$source_root/crates/o3k-store/migrations_postgres")" || return 78
  [[ "$O3K_EA_EXPECTED_MIGRATIONS_SHA256" =~ ^[0-9a-f]{64}$ ]] || return 78
  [[ "$O3K_EA_VERIFY_SCRIPT_SHA256" =~ ^[0-9a-fA-F]{64}$ && "$O3K_EA_VALIDATE_SCRIPT_SHA256" =~ ^[0-9a-fA-F]{64}$ ]] || return 78
  [[ -f "$O3K_EA_VERIFY_SCRIPT" && ! -L "$O3K_EA_VERIFY_SCRIPT" && -x "$O3K_EA_VERIFY_SCRIPT" && "$(stat -c '%u:%a' "$O3K_EA_VERIFY_SCRIPT")" == "$(id -u):700" ]] || return 78
  [[ -f "$O3K_EA_VALIDATE_SCRIPT" && ! -L "$O3K_EA_VALIDATE_SCRIPT" && -x "$O3K_EA_VALIDATE_SCRIPT" && "$(stat -c '%u:%a' "$O3K_EA_VALIDATE_SCRIPT")" == "$(id -u):700" ]] || return 78
  [[ "$(sha256sum "$O3K_EA_VERIFY_SCRIPT" | awk '{print $1}')" == "$O3K_EA_VERIFY_SCRIPT_SHA256" && "$(sha256sum "$O3K_EA_VALIDATE_SCRIPT" | awk '{print $1}')" == "$O3K_EA_VALIDATE_SCRIPT_SHA256" ]] || return 78
  actual_sha="$(sha256sum "$O3K_EA_ARTIFACT" | awk '{print $1}')"
  [[ "$actual_sha" == "$O3K_EA_EXPECTED_SHA256" ]] || return 78
  openssl pkeyutl -verify -pubin -inkey "$O3K_EA_PUBLIC_KEY" -rawin -in "$O3K_EA_STATEMENT" -sigfile "$O3K_EA_SIGNATURE" >/dev/null 2>&1 || return 78
  "$O3K_EA_VERIFY_SCRIPT" "$O3K_EA_ARTIFACT" "$O3K_EA_SOURCE_SHA" "$O3K_EA_TREE_SHA" "$O3K_EA_STATEMENT" "$O3K_EA_SIGNATURE" "$O3K_EA_PUBLIC_KEY" || return 78
  expected_bundle_manifest_sha256="$(python3 - "$O3K_EA_STATEMENT" <<'PY'
import json,sys
print(json.load(open(sys.argv[1]))['bundle_manifest_sha256'])
PY
)"
}

# Cleanup is deliberately exact-identity scoped. Callers provide DOMAIN,
# EXPECTED_UUID, DISK, STORAGE_DISK, SEED and (for successful runs) FIXTURE_DISK
# as globals. Unknown or ambiguous domains are preserved.
ea_guest_preserve_exact() {
  [[ "${O3K_EA_PRESERVE_GUEST:-1}" == 1 ]] || return 1
  local observed_uuid state
  observed_uuid="$(virsh -c qemu:///system domuuid "$1" 2>/dev/null || true)"
  [[ -n "$observed_uuid" && "$observed_uuid" == "$2" ]] || return 1
  state="$(virsh -c qemu:///system domstate "$1" 2>/dev/null || true)"
  if [[ "$state" == running ]]; then
    virsh -c qemu:///system suspend "$1" >/dev/null 2>&1 \
      || echo "could not suspend retained evidence guest $1; leaving it running" >&2
  fi
  echo "retaining exact-identity evidence guest $1 ($observed_uuid)" >&2
  return 0
}

ea_guest_cleanup_partial_owned() {
  local status
  if [[ $# -gt 0 ]]; then status="$1"; else status=$?; fi
  if [[ "$status" != 0 ]] && ea_guest_preserve_exact "${name:-}" "${expected_uuid:-}"; then
    return "$status"
  fi
  if [[ "${provision_phase:-}" == prepared && "$status" != 0 ]]; then
    DOMAIN="${name:-}" EXPECTED_UUID="${expected_uuid:-}" DISK="${disk:-}" \
      STORAGE_DISK="${storage_disk:-}" FIXTURE_DISK="${fixture_disk:-}" SEED="${seed:-}" \
      o3k_guest_cleanup_partial
  fi
  return "$status"
}

ea_guest_cleanup_success_owned() {
  if [[ "${campaign_success:-0}" != 1 ]]; then
    # The driver installs this trap once the guest is running. Preserve a
    # failed campaign here too; it no longer has the earlier partial-setup
    # trap, and its durable failure state is evidence.
    ea_guest_preserve_exact "$name" "$guest_uuid" || true
    return 0
  fi
  ea_guest_preserve_exact "$name" "$guest_uuid" && return 0
  # Never fall back to destroy/undefine/removal: an unproven identity or a
  # refused preservation is retained for operator inspection instead of being
  # treated as disposable.
  echo "retaining guest $name: exact identity could not be re-proven" >&2
  return 0
}

# Host lifecycle hooks. These are intentionally parameterized through the
# caller's globals so boundary and clean runners cannot accidentally share a
# transaction or guest identity.
ea_guest_provision() {
  : "${root:?}" "${name:?}" "${disk:?}" "${storage_disk:?}" "${fixture_disk:?}" "${seed:?}" "${O3K_EA_GUEST_IMAGE:?}"
  key="$root/$name-ed25519"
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
EOF
  cat >>"$root/$name-user-data" <<'EOF'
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
  genisoimage -quiet -output "$seed" -volid cidata -joliet -rock -graft-points \
    "user-data=$root/$name-user-data" "meta-data=$root/$name-meta-data"
  # The base cloud image is 3.5 GiB; guest provisioning installs PostgreSQL 16,
  # libvirt, QEMU, LVM, and the O3K bundle before exercising the installer.
  qemu-img create -f qcow2 -F qcow2 -b "$O3K_EA_GUEST_IMAGE" "$disk" 32G >/dev/null
  qemu-img create -f qcow2 "$storage_disk" 20G >/dev/null
  qemu-img create -f qcow2 "$fixture_disk" 2G >/dev/null
  sudo -n virt-customize -a "$disk" \
    --upload "$root/$name-hostkey:/etc/ssh/ssh_host_ed25519_key" \
    --upload "$root/$name-cloud.cfg:/etc/cloud/cloud.cfg.d/99-o3k-preserve-hostkey.cfg" \
    --run-command 'chown root:root /etc/ssh/ssh_host_ed25519_key && chmod 0600 /etc/ssh/ssh_host_ed25519_key' \
    >"$root/$name.customize.log" 2>&1
  ssh-keygen -y -f "$root/$name-hostkey" >"$root/$name-hostkey.pub"
  virt-install --connect qemu:///system --name "$name" --uuid "$expected_uuid" --memory 4096 --vcpus 2 \
    --disk "path=$disk,format=qcow2,bus=virtio" --disk "path=$storage_disk,format=qcow2,bus=virtio" \
    --disk "path=$fixture_disk,format=qcow2,bus=virtio" --disk "path=$seed,device=cdrom" \
    --cpu host-passthrough --import --network network=default --noautoconsole --wait 0
  [[ "$(virsh -c qemu:///system domuuid "$name" 2>/dev/null || true)" == "$expected_uuid" ]]
}

ea_guest_wait_ssh() {
  : "${root:?}" "${name:?}" "${key:?}"
  ip=''
  for _ in $(seq 1 60); do
    ip="$(virsh -c qemu:///system domifaddr "$name" --source lease 2>/dev/null | awk '/ipv4/ {sub(/\/.*$/, "", $4); print $4; exit}')"
    [[ -n "$ip" ]] && break
    sleep 2
  done
  [[ -n "$ip" ]] || return 1
  ssh-keygen -y -f "$root/$name-hostkey" >"$root/$name-hostkey.pub" 2>/dev/null || return 1
  [[ -s "$root/$name-hostkey.pub" ]] || return 1
  # ssh-keygen -y emits the complete "type base64" field.  Never fall back
  # to the client authentication key or duplicate the key type.
  printf '%s %s\n' "$ip" "$(cat "$root/$name-hostkey.pub")" >"$known_hosts"
  remote=(ssh -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known_hosts" -o BatchMode=yes -i "$key" "eaoperator@$ip")
  for _ in $(seq 1 60); do "${remote[@]}" true 2>/dev/null && return 0; sleep 2; done
  return 1
}

ea_guest_prepare_storage() {
  : "${remote[*]:?}" "${storage_vg:?}" "${storage_pool:?}" "${root:?}"
  "${remote[@]}" 'sudo -n cloud-init status --wait && sudo -n test -e /dev/kvm'
  # /dev/vdb is the installer-selected dedicated blank whole disk.  Never
  # pre-create a PV/VG/thin pool here: the authenticated installer owns the
  # single LVM transaction and requires the selected disk to remain blank.
  local device=/dev/vdb
  "${remote[@]}" "sudo -n bash -s" <<'REMOTE_BLANK' || return 1
set -euo pipefail
test -b /dev/vdb
test "$(readlink -f -- /dev/vdb)" = /dev/vdb
test "$(lsblk -nrpo TYPE -- /dev/vdb)" = disk
test "$(lsblk -nrpo NAME -- /dev/vdb | wc -l)" -eq 1
set +e
output="$(blkid --probe --output export -- /dev/vdb 2>/dev/null)"
rc=$?
set -e
test "$rc" -eq 2
test -z "$output"
REMOTE_BLANK
}

ea_guest_admit_artifact() {
  : "${remote[*]:?}" "${O3K_EA_ARTIFACT:?}" "${root:?}" "${actual_sha:?}"
  "${remote[@]}" 'umask 077; mkdir -p "/home/eaoperator/o3k-ea-1268"'
  scp -q -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known_hosts" -o BatchMode=yes -i "$key" "$O3K_EA_ARTIFACT" "eaoperator@$ip:/home/eaoperator/o3k-ea-1268/artifact"
  scp -q -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known_hosts" -o BatchMode=yes -i "$key" "$O3K_EA_STATEMENT" "eaoperator@$ip:/home/eaoperator/o3k-ea-1268/statement"
  scp -q -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known_hosts" -o BatchMode=yes -i "$key" "$O3K_EA_SIGNATURE" "eaoperator@$ip:/home/eaoperator/o3k-ea-1268/signature"
  scp -q -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known_hosts" -o BatchMode=yes -i "$key" "$O3K_EA_PUBLIC_KEY" "eaoperator@$ip:/home/eaoperator/o3k-ea-1268/public-key"
  printf '%s\n' "$actual_sha" >"$root/artifact.sha256"
  "${remote[@]}" 'sha256sum "/home/eaoperator/o3k-ea-1268/artifact" | awk "{print \$1}"' >"$root/guest-artifact.sha256"
  diff -u "$root/artifact.sha256" "$root/guest-artifact.sha256"
  "${remote[@]}" 'openssl pkeyutl -verify -pubin -inkey "/home/eaoperator/o3k-ea-1268/public-key" -rawin -in "/home/eaoperator/o3k-ea-1268/statement" -sigfile "/home/eaoperator/o3k-ea-1268/signature" >/dev/null'
  "${remote[@]}" 'rm -rf "/home/eaoperator/o3k-ea-1268/bundle"; mkdir -p "/home/eaoperator/o3k-ea-1268/bundle"; tar -xzf "/home/eaoperator/o3k-ea-1268/artifact" --strip-components=2 -C "/home/eaoperator/o3k-ea-1268/bundle"'
}

ea_guest_capture_state() {
  local destination="$1"
  "${remote[@]}" "sudo -n env HOME=/home/eaoperator O3K_OPERATOR_HOME=/home/eaoperator O3K_LVM_VOLUME_GROUP=$storage_vg O3K_LVM_THIN_POOL=$storage_pool bash -s" >"$destination" <<'REMOTE_STATE'
set -u
printf '%s\n' 'evidence-format=ea-installer-boundary-v2'
printf 'artifact_sha256='; sha256sum "/home/eaoperator/o3k-ea-1268/artifact" | awk '{print $1}'
printf 'manifest_sha256='; sha256sum "/home/eaoperator/o3k-ea-1268/bundle/manifest.json" 2>/dev/null | awk '{print $1}' || true
for path in /usr/local/share/o3k/.o3k-install-transaction /usr/local/share/o3k/.o3k-installed /usr/local/share/o3k/release-manifest.json /etc/o3k/installation-identity.json /etc/o3k/installation-local.key /etc/o3k/storage/ownership.key /etc/o3k/storage/o3k-storage.env /etc/o3k/storage/o3k-storage-scope-v1.json /etc/o3k/.o3k-config-files /etc/o3k/storage/.transaction/o3k-storage-transaction /etc/o3k/storage/.transaction/o3k-storage-transaction.lock; do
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
if db_exists=$(sudo -n -u postgres psql -d postgres -Atqc "select 1 from pg_database where datname='o3k'" 2>/dev/null) && [[ "$db_exists" == 1 ]]; then
  if count=$(sudo -n -u postgres psql -d o3k -Atqc 'select count(*) from _sqlx_migrations' 2>/dev/null) && [[ "$count" =~ ^[0-9]+$ ]]; then printf 'migration_status=0\nmigration_count=%s\n' "$count"; else printf 'migration_status=1\nmigration_count=unknown\n'; fi
  printf '%s\n' migration_rows_begin
  sudo -n -u postgres psql -d o3k -Atqc "select version,description,encode(checksum,'hex'),success from _sqlx_migrations order by version" || true
  printf '%s\n' migration_rows_end
else
  printf 'migration_status=1\nmigration_count=unknown\nmigration_rows_unavailable\n'
fi
if curl -fsS --max-time 5 http://127.0.0.1:18080/healthz >/dev/null 2>&1; then echo api_readiness_status=0; else echo api_readiness_status=1; fi
printf '%s\n' storage_scope_begin
grep -E '^O3K_STORAGE_(VOLUME_GROUP|THIN_POOL|NAMESPACE|INSTALLATION_ID_FILE)=' /etc/o3k/storage/o3k-storage.env 2>/dev/null || true
printf '%s\n' storage_scope_end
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
