#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/images/test-campaign"
cat >"$tmp/bin/virsh" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ "$1" == "-c" && "$2" == "qemu:///system" ]] || {
  echo "virsh did not use the system connection: $*" >&2
  exit 2
}
shift 2
case "$1" in
  net-list) printf 'o3k-ea-test-net\n' ;;
  pool-list) : ;;
  net-uuid) printf '%s\n' "${FAKE_NETWORK_UUID:-00000000-0000-4000-8000-000000000001}" ;;
  dominfo) exit 1 ;;
  *) echo "unexpected virsh command: $*" >&2; exit 2 ;;
esac
EOF
chmod +x "$tmp/bin/virsh"
cat >"$tmp/config" <<EOF
EA_RUN_ID=test-campaign
EA_NETWORK=o3k-ea-test-net
EA_NETWORK_UUID=00000000-0000-4000-8000-000000000001
EA_NETWORK_BRIDGE=o3kea-test
EA_NETWORK_CIDR=10.253.240.0/24
EA_NETWORK_GATEWAY=10.253.240.1
EA_DHCP_START=10.253.240.100
EA_DHCP_END=10.253.240.199
EA_POOL=o3k-ea-test-pool
EA_POOL_UUID=00000000-0000-4000-8000-000000000002
EA_IMAGE_ROOT=$tmp/images
EA_POOL_ROOT=$tmp/images/test-campaign
EA_BASE_IMAGE=$tmp/noble.img
EA_BASE_SHA256=$(printf '0%.0s' {1..64})
EA_DOMAIN_PREFIX=o3k-ea-test-
EA_HOSTS=3
EA_LVM_DISK_GIB=20
EOF
state="$tmp/images/test-campaign/.ea-owned"
for suffix in a.qcow2 a-seed.iso a-lvm.qcow2 b.qcow2 b-seed.iso b-lvm.qcow2 c.qcow2 c-seed.iso c-lvm.qcow2; do
  : >"$tmp/images/test-campaign/o3k-ea-test-$suffix"
done
cat >"$state" <<EOF
o3k-ea-qualification-owned-v2
run=test-campaign
network=o3k-ea-test-net
network_uuid=00000000-0000-4000-8000-000000000001
pool=o3k-ea-test-pool
pool_uuid=00000000-0000-4000-8000-000000000002
host_count=3
host_a=o3k-ea-test-a|controller|11111111-1111-4111-8111-111111111111|$tmp/images/test-campaign/o3k-ea-test-a.qcow2|$tmp/images/test-campaign/o3k-ea-test-a-seed.iso|$tmp/images/test-campaign/o3k-ea-test-a-lvm.qcow2
host_b=o3k-ea-test-b|compute|22222222-2222-4222-8222-222222222222|$tmp/images/test-campaign/o3k-ea-test-b.qcow2|$tmp/images/test-campaign/o3k-ea-test-b-seed.iso|$tmp/images/test-campaign/o3k-ea-test-b-lvm.qcow2
host_c=o3k-ea-test-c|compute|33333333-3333-4333-8333-333333333333|$tmp/images/test-campaign/o3k-ea-test-c.qcow2|$tmp/images/test-campaign/o3k-ea-test-c-seed.iso|$tmp/images/test-campaign/o3k-ea-test-c-lvm.qcow2
EOF
for letter in a b c; do
  printf 'host_%s_files=%s|%s|%s\n' "$letter" \
    "$(stat -c '%d:%i' "$tmp/images/test-campaign/o3k-ea-test-$letter.qcow2")" \
    "$(stat -c '%d:%i' "$tmp/images/test-campaign/o3k-ea-test-$letter-lvm.qcow2")" \
    "$(stat -c '%d:%i' "$tmp/images/test-campaign/o3k-ea-test-$letter-seed.iso")" >>"$state"
done
chmod 0600 "$state"
good_a="$(sed -n 's/^host_a=//p' "$state")"

# A stale ownership record field count must be rejected before any deletion.
sed -i "s#^host_a=.*#host_a=${good_a%|*}#" "$state"
if output="$(PATH="$tmp/bin:$PATH" EA_CONFIG_FILE="$tmp/config" "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh" cleanup 2>&1)"; then
  echo "cleanup accepted a stale ownership record field count" >&2
  exit 1
fi
grep -Fq 'unexpected ownership record field count for host a' <<<"$output"
[[ -f "$state" ]] || { echo "rejected cleanup removed the ownership marker" >&2; exit 1; }
sed -i "s#^host_a=.*#host_a=$good_a#" "$state"

if output="$(PATH="$tmp/bin:$PATH" FAKE_NETWORK_UUID=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa \
  EA_CONFIG_FILE="$tmp/config" "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh" cleanup 2>&1)"; then
  echo "cleanup accepted a campaign network name with a foreign UUID" >&2
  exit 1
fi
grep -Fq 'campaign network name has a different UUID' <<<"$output"
[[ -f "$state" ]] || { echo "rejected cleanup removed the ownership marker" >&2; exit 1; }

rm -f -- "$tmp/images/test-campaign/o3k-ea-test-b.qcow2"
ln -s /etc/passwd "$tmp/images/test-campaign/o3k-ea-test-b.qcow2"
if output="$(PATH="$tmp/bin:$PATH" EA_CONFIG_FILE="$tmp/config" "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh" cleanup 2>&1)"; then
  echo "cleanup accepted a replaced campaign file" >&2
  exit 1
fi
grep -Fq 'campaign file is missing or symlinked' <<<"$output"
rm -f -- "$tmp/images/test-campaign/o3k-ea-test-b.qcow2"
: >"$tmp/images/test-campaign/o3k-ea-test-b.qcow2"
printf -v b_id '%s' "$(stat -c '%d:%i' "$tmp/images/test-campaign/o3k-ea-test-b.qcow2")"
sed -i "s/^host_b_files=.*/host_b_files=$b_id|$(sed -n 's/^host_b_files=//p' "$state" | cut -d'|' -f2-)/" "$state"

mv "$tmp/images/test-campaign" "$tmp/campaign-owned"
mkdir "$tmp/foreign"
cp "$tmp/campaign-owned/.ea-owned" "$tmp/foreign/.ea-owned"
ln -s "$tmp/foreign" "$tmp/images/test-campaign"
if output="$(PATH="$tmp/bin:$PATH" EA_CONFIG_FILE="$tmp/config" \
  "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh" cleanup 2>&1)"; then
  echo "cleanup accepted a campaign path replaced by a symlink" >&2
  exit 1
fi
grep -Fq 'campaign image or pool path is missing or a symlink' <<<"$output"
[[ -f "$tmp/foreign/.ea-owned" ]] || { echo "symlink-path cleanup touched foreign marker" >&2; exit 1; }
rm "$tmp/images/test-campaign"
mv "$tmp/campaign-owned" "$tmp/images/test-campaign"
state="$tmp/images/test-campaign/.ea-owned"

PATH="$tmp/bin:$PATH" EA_CONFIG_FILE="$tmp/config" "$ROOT_DIR/tests/ea-qualification/ea-testlab.sh" cleanup
[[ ! -e "$state" ]] || { echo "cleanup retained a valid partial campaign marker" >&2; exit 1; }

echo "EA partial provisioning cleanup: PASS"
