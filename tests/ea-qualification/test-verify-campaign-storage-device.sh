#!/usr/bin/env bash
set -Eeuo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
temporary="$(mktemp -d)"
trap 'rm -rf -- "$temporary"' EXIT
mkdir -p "$temporary/pool" "$temporary/bin"
touch "$temporary/pool/ea-test-a-lvm.qcow2"
cat >"$temporary/config" <<EOF
EA_RUN_ID=run-test
EA_NETWORK=net-test
EA_NETWORK_UUID=11111111-1111-4111-8111-111111111111
EA_POOL=pool-test
EA_POOL_UUID=22222222-2222-4222-8222-222222222222
EA_POOL_ROOT=$temporary/pool
EOF
cat >"$temporary/pool/.ea-owned" <<EOF
o3k-ea-qualification-owned-v2
run=run-test
network=net-test
network_uuid=11111111-1111-4111-8111-111111111111
pool=pool-test
pool_uuid=22222222-2222-4222-8222-222222222222
host_a=ea-test-a|controller|33333333-3333-4333-8333-333333333333|$temporary/pool/ea-test-a.qcow2|$temporary/pool/ea-test-a-seed.iso|$temporary/pool/ea-test-a-lvm.qcow2
host_a_files=1:1|1:2|1:3
EOF
cat >"$temporary/domain.xml" <<EOF
<domain><devices>
  <disk type="file" device="disk"><driver type="qcow2"/><source file="$temporary/pool/ea-test-a.qcow2"/><target dev="vda" bus="virtio"/></disk>
  <disk type="file" device="disk"><driver type="qcow2"/><source file="$temporary/pool/ea-test-a-lvm.qcow2"/><target dev="vdb" bus="virtio"/></disk>
</devices></domain>
EOF
cat >"$temporary/bin/virsh" <<'SH'
#!/usr/bin/env bash
case "$1" in
  domuuid) printf '%s\n' 33333333-3333-4333-8333-333333333333 ;;
  dumpxml) cat "$EA_TEST_DOMAIN_XML" ;;
  domstate) printf 'running\n' ;;
  *) exit 2 ;;
esac
SH
cat >"$temporary/bin/qemu-img" <<'SH'
#!/usr/bin/env bash
case " $* " in
  *" --force-share "*) ;;
  *) echo 'campaign data disk inspection must share the lock held by the running domain' >&2; exit 2 ;;
esac
printf '{"format":"qcow2","virtual-size":21474836480}\n'
SH
chmod +x "$temporary/bin/virsh" "$temporary/bin/qemu-img"
if EA_CONFIG_FILE="$temporary/config" EA_TEST_DOMAIN_XML="$temporary/domain.xml" PATH="$temporary/bin:$PATH" \
  bash "$here/verify-campaign-storage-device.sh" ea-test-a /dev/vdb; then
  :
else
  echo 'exact campaign-owned data disk mapping was rejected' >&2
  exit 1
fi
if EA_CONFIG_FILE="$temporary/config" EA_TEST_DOMAIN_XML="$temporary/domain.xml" PATH="$temporary/bin:$PATH" \
  bash "$here/verify-campaign-storage-device.sh" ea-test-a /dev/vdc >/dev/null 2>&1; then
  echo 'unsupported guest device mapping was accepted' >&2
  exit 1
fi
sed -i "s#ea-test-a-lvm.qcow2#foreign-lvm.qcow2#" "$temporary/domain.xml"
if EA_CONFIG_FILE="$temporary/config" EA_TEST_DOMAIN_XML="$temporary/domain.xml" PATH="$temporary/bin:$PATH" \
  bash "$here/verify-campaign-storage-device.sh" ea-test-a /dev/vdb >/dev/null 2>&1; then
  echo 'foreign host disk backing was accepted' >&2
  exit 1
fi
echo 'verify-campaign-storage-device: PASS (ownership, mapping, and rejection fixtures)'
