#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
lab_script="$ROOT_DIR/tests/ea-qualification/ea-testlab.sh"
bash "$ROOT_DIR/tests/ea-qualification/test-data-disk-serial.sh"
bash "$ROOT_DIR/tests/ea-qualification/test-domain-uuid-plan.sh"
bash "$ROOT_DIR/tests/ea-qualification/test-capacity-admission.sh"
grep -Fq 'HostKeyAlias="$domain"' "$lab_script"
# The EA installer binds its storage transaction to the device identity, so
# the campaign data disk must carry a stable per-host serial.
grep -Fq 'data_serial="$(o3k_ea_data_disk_serial "$EA_RUN_ID" "$letter")"' "$lab_script"
grep -Fq 'serial=$data_serial' "$lab_script"
grep -Fq 'printf '\''%s,%s %s\n'\'' "$domain" "$ip" "$pinned"' "$lab_script"
# The SPEC-0052 topology is one controller plus three computes. Keep the
# four-domain path covered without provisioning guests in this contract test.
grep -Fq 'requested_hosts" == 4' "$lab_script"
grep -Fq 'hosts=(a b c d)' "$lab_script"
grep -Fq '4) hosts=(a b c d)' "$lab_script"
config="$(mktemp)"
root="$(mktemp -d)"
trap 'rm -f -- "$config" "${root}.link"; rm -rf -- "$root" "${root}.real"' EXIT
mkdir -p "$root/campaign"
: >"$root/noble.img"
cat >"$config" <<EOF
EA_RUN_ID=test-campaign
EA_NETWORK='bad" network'
EA_NETWORK_UUID=00000000-0000-4000-8000-000000000001
EA_NETWORK_BRIDGE=o3kea-test
EA_NETWORK_CIDR=10.253.240.0/24
EA_NETWORK_GATEWAY=10.253.240.1
EA_DHCP_START=10.253.240.100
EA_DHCP_END=10.253.240.199
EA_POOL=o3k-ea-test-pool
EA_POOL_UUID=00000000-0000-4000-8000-000000000002
EA_IMAGE_ROOT=$root
EA_POOL_ROOT=$root/campaign
EA_BASE_IMAGE=$root/noble.img
EA_BASE_SHA256=0000000000000000000000000000000000000000000000000000000000000000
EA_DOMAIN_PREFIX=o3k-ea-test-
EA_HOSTS=4
EA_LVM_DISK_GIB=20
EOF

if output="$(EA_CONFIG_FILE="$config" "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh" inventory 2>&1)"; then
  echo "unsafe campaign network name was accepted" >&2
  exit 1
fi
grep -Fq 'invalid qualification config value: EA_NETWORK' <<<"$output"

sed -i 's/bad" network/o3k-ea-test-net/' "$config"
sed -i 's/00000000-0000-4000-8000-000000000001/0000000A-0000-4000-8000-000000000001/' "$config"
if output="$(EA_CONFIG_FILE="$config" "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh" inventory 2>&1)"; then
  echo "uppercase campaign UUID was accepted" >&2
  exit 1
fi
grep -Fq 'invalid qualification config value: EA_NETWORK_UUID' <<<"$output"

sed -i 's/0000000A-0000-4000-8000-000000000001/00000000-0000-4000-8000-000000000001/' "$config"
sed -i 's#10.253.240.0/24#fd00::/64#; s/10.253.240.1/fd00::1/; s/10.253.240.100/fd00::100/; s/10.253.240.199/fd00::199/' "$config"
if output="$(EA_CONFIG_FILE="$config" "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh" inventory 2>&1)"; then
  echo "IPv6 campaign network was accepted" >&2
  exit 1
fi
grep -Fq 'qualification network and addresses must use IPv4' <<<"$output"

sed -i 's#fd00::/64#10.253.0.0/16#; s/fd00::1/10.253.240.1/; s/fd00::100/10.253.240.100/; s/fd00::199/10.253.240.199/' "$config"
if output="$(EA_CONFIG_FILE="$config" "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh" inventory 2>&1)"; then
  echo "unsupported campaign subnet prefix was accepted" >&2
  exit 1
fi
grep -Fq 'qualification network must use the supported /24 prefix' <<<"$output"

sed -i 's#^EA_NETWORK_CIDR=.*#EA_NETWORK_CIDR=10.253.240.0/24#; s#^EA_NETWORK_GATEWAY=.*#EA_NETWORK_GATEWAY=10.253.240.0#' "$config"
if output="$(EA_CONFIG_FILE="$config" "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh" inventory 2>&1)"; then
  echo "network address was accepted as the campaign gateway" >&2
  exit 1
fi
grep -Fq 'gateway and DHCP range must use assignable host addresses' <<<"$output"

sed -i 's#^EA_NETWORK_GATEWAY=.*#EA_NETWORK_GATEWAY=10.253.240.1#; s#^EA_DHCP_END=.*#EA_DHCP_END=10.253.240.255#' "$config"
if output="$(EA_CONFIG_FILE="$config" "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh" inventory 2>&1)"; then
  echo "broadcast address was accepted as a DHCP endpoint" >&2
  exit 1
fi
grep -Fq 'gateway and DHCP range must use assignable host addresses' <<<"$output"

image_root_real="${root}.real"
image_root_link="${root}.link"
mkdir -p "$image_root_real"
ln -s "$image_root_real" "$image_root_link"
sed -i "s#^EA_IMAGE_ROOT=.*#EA_IMAGE_ROOT=$image_root_link#; s#^EA_POOL_ROOT=.*#EA_POOL_ROOT=$image_root_link/campaign#; s#^EA_DHCP_END=.*#EA_DHCP_END=10.253.240.199#" "$config"
if output="$(EA_CONFIG_FILE="$config" "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh" provision 1 2>&1)"; then
  echo "provision accepted a symlinked campaign image root" >&2
  exit 1
fi
grep -Fq 'refusing provision: configured campaign paths contain symlinked components' <<<"$output"
[[ ! -e "$image_root_real/campaign" ]] || {
  echo "provision created a campaign directory through a symlink" >&2
  exit 1
}

sed -i 's#10.253.0.0/16#10.253.240.0/24#' "$config"
for bad_gib in 0 -5 20G abc; do
  sed -i "s/^EA_LVM_DISK_GIB=.*/EA_LVM_DISK_GIB=$bad_gib/" "$config"
  if output="$(EA_CONFIG_FILE="$config" "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh" inventory 2>&1)"; then
    echo "invalid EA_LVM_DISK_GIB value was accepted: $bad_gib" >&2
    exit 1
  fi
  grep -Fq 'EA_LVM_DISK_GIB must be a positive integer' <<<"$output"
done

sed -i '/^EA_LVM_DISK_GIB=/d' "$config"
if output="$(EA_CONFIG_FILE="$config" "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh" inventory 2>&1)"; then
  echo "config without EA_LVM_DISK_GIB was accepted" >&2
  exit 1
fi
grep -Fq 'EA_LVM_DISK_GIB must be a positive integer' <<<"$output"

printf 'EA_LVM_DISK_GIB=25\n' >>"$config"
if ! EA_CONFIG_FILE="$config" "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh" inventory >/dev/null 2>&1; then
  echo "valid config with EA_LVM_DISK_GIB was rejected" >&2
  exit 1
fi
sed -i 's/^EA_HOSTS=.*/EA_HOSTS=4/' "$config"
if ! EA_CONFIG_FILE="$config" "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh" inventory >/dev/null 2>&1; then
  echo "supported controller-plus-three-compute topology was rejected" >&2
  exit 1
fi
grep -Fq 'host_${letter}=${domain}|$(role_for_letter "$letter")' "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh"
if grep -Fq 'hosts=(a b c d e)' "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh"; then
  echo "five-guest topology is unexpectedly supported" >&2
  exit 1
fi
# A fresh campaign is allowed to create its own network; the preflight must not
# require the network to exist before define_network_and_pool runs.
if grep -Fq 'campaign network is unavailable before provisioning' "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh"; then
  echo "provision still requires a pre-existing campaign network" >&2
  exit 1
fi
grep -Fq 'o3k-ea-qualification-owned-v2' "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh"
for prerequisite in libvirt-daemon-system libvirt-clients qemu-system-x86 qemu-utils; do
  grep -Fq "  - $prerequisite" "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh" || {
    echo "guest cloud-init is missing prerequisite package: $prerequisite" >&2
    exit 1
  }
done
grep -Fq '[systemctl, enable, --now, libvirtd]' "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh"
grep -Fq 'systemctl is-active --quiet libvirtd.socket' "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh"
grep -Fq 'systemctl is-active --quiet libvirtd-ro.socket' "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh"
grep -Fq 'virsh -c qemu:///system list --all --name' "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh"
echo "EA qualification config validation: PASS"
