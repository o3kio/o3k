#!/usr/bin/env bash
set -Eeuo pipefail

# Real-host driver for #1268. It intentionally refuses to allocate a guest
# unless the operator explicitly authorizes disposable TestLab resources.
: "${O3K_EA_GUEST_IMAGE:?set O3K_EA_GUEST_IMAGE to an Ubuntu 24.04 image}"
: "${O3K_EA_ARTIFACT:?set O3K_EA_ARTIFACT to the source-bound installer artifact}"
[[ "${O3K_EA_ALLOW_DISPOSABLE_GUEST:-0}" == 1 ]] || {
  echo 'NOT_RUN: set O3K_EA_ALLOW_DISPOSABLE_GUEST=1 to authorize a disposable guest' >&2
  exit 78
}
command -v virt-install >/dev/null || { echo 'NOT_RUN: virt-install unavailable' >&2; exit 78; }
command -v virsh >/dev/null || { echo 'NOT_RUN: virsh unavailable' >&2; exit 78; }
command -v qemu-img >/dev/null || { echo 'NOT_RUN: qemu-img unavailable' >&2; exit 78; }
command -v genisoimage >/dev/null || { echo 'NOT_RUN: genisoimage unavailable' >&2; exit 78; }
command -v ssh >/dev/null || { echo 'NOT_RUN: ssh unavailable' >&2; exit 78; }
command -v ssh-keygen >/dev/null || { echo 'NOT_RUN: ssh-keygen unavailable' >&2; exit 78; }
command -v virt-customize >/dev/null || { echo 'NOT_RUN: virt-customize unavailable' >&2; exit 78; }
[[ -f "$O3K_EA_GUEST_IMAGE" && -f "$O3K_EA_ARTIFACT" ]] || {
  echo 'NOT_RUN: guest image or authenticated artifact missing' >&2; exit 78;
}

root="${O3K_EA_EVIDENCE_DIR:-$PWD/ea-installer-boundary-evidence}"
mkdir -p -- "$root"
name="o3kint-1268-${RANDOM}-${RANDOM}"
disk="$root/$name.qcow2"
seed="$root/$name-seed.iso"
key="$root/$name-ed25519"
known_hosts="$root/$name-known-hosts"
[[ ! -e "$disk" && ! -e "$seed" && ! -e "$key" ]] || { echo 'refusing pre-existing campaign paths' >&2; exit 2; }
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
printf 'instance-id: %s\nlocal-hostname: %s\n' "$name" "$name" >"$root/$name-meta-data"
genisoimage -quiet -output "$seed" -volid cidata -joliet -rock \
  -graft-points "user-data=$root/$name-user-data" "meta-data=$root/$name-meta-data"
qemu-img create -f qcow2 -F qcow2 -b "$O3K_EA_GUEST_IMAGE" "$disk" >/dev/null
virt-customize -a "$disk" \
  --upload "$root/$name-hostkey:/etc/ssh/ssh_host_ed25519_key" \
  --upload "$root/$name-cloud.cfg:/etc/cloud/cloud.cfg.d/99-o3k-preserve-hostkey.cfg" \
  --run-command 'chown root:root /etc/ssh/ssh_host_ed25519_key && chmod 0600 /etc/ssh/ssh_host_ed25519_key' \
  >"$root/$name.customize.log" 2>&1 || { echo 'NOT_RUN: host-key injection failed; evidence retained' >&2; exit 78; }
ssh-keygen -y -f "$root/$name-hostkey" >"$root/$name-hostkey.pub"
virt-install --connect qemu:///system --name "$name" --memory 4096 --vcpus 2 \
  --disk "path=$disk,format=qcow2,bus=virtio" --disk "path=$seed,device=cdrom" \
  --import --network network=default --noautoconsole --wait 0 \
  >"$root/$name.virt-install.log" 2>&1 || {
    echo 'NOT_RUN: guest provisioning failed; evidence retained' >&2; exit 78;
  }
ip=''
for _ in $(seq 1 60); do
  ip="$(virsh -c qemu:///system domifaddr "$name" --source lease 2>/dev/null | awk '/ipv4/ {sub(/\/.*$/, "", $4); print $4; exit}')"
  [[ -n "$ip" ]] && break
  sleep 2
done
[[ -n "$ip" ]] || { echo 'NOT_RUN: guest address unavailable; evidence retained' >&2; exit 78; }
printf '%s ssh-ed25519 %s\n' "$ip" "$(cat "$root/$name-hostkey.pub")" >"$known_hosts"
printf 'guest=%s\nip=%s\nartifact=%s\n' "$name" "$ip" "$O3K_EA_ARTIFACT" >"$root/README"
for _ in $(seq 1 60); do
  if ssh -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known_hosts" -o ConnectTimeout=3 -i "$key" "eaoperator@$ip" true 2>/dev/null; then break; fi
  sleep 2
done
ssh -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known_hosts" -i "$key" "eaoperator@$ip" true || {
  echo 'NOT_RUN: SSH bootstrap failed; evidence retained' >&2; exit 78;
}
echo 'NOT_RUN: guest access established; installer artifact transfer/remote execution requires a signed EA bundle and root bootstrap contract' >&2
exit 78
