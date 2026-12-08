#!/usr/bin/env bash
# Verify the guest data disk is the exact standalone disk owned by this
# campaign before a guest installer can initialize it.
set -Eeuo pipefail

die() { echo "verify-campaign-storage-device: $*" >&2; exit 1; }
[[ $# == 2 ]] || die 'usage: verify-campaign-storage-device.sh DOMAIN GUEST_DEVICE'
domain=$1
guest_device=$2
[[ "$domain" =~ ^[A-Za-z0-9_.-]+$ && "$domain" != *..* ]] || die 'invalid domain name'
[[ "$guest_device" == /dev/vdb ]] || die 'campaign installer storage selector must be /dev/vdb'

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
config="${EA_CONFIG_FILE:-$root/tests/ea-qualification/ea-config.env}"
[[ -f "$config" && ! -L "$config" ]] || die 'qualification configuration is missing or unsafe'
# shellcheck source=tests/ea-qualification/ea-config.env
source "$config"
state="$EA_POOL_ROOT/.ea-owned"
[[ -f "$state" && ! -L "$state" ]] || die 'campaign ownership record is missing or unsafe'
[[ "$(head -n 1 "$state")" == o3k-ea-qualification-owned-v2 ]] || die 'campaign ownership record version mismatch'
grep -Fxq "run=$EA_RUN_ID" "$state" || die 'campaign run identity mismatch'
grep -Fxq "network=$EA_NETWORK" "$state" || die 'campaign network identity mismatch'
grep -Fxq "network_uuid=$EA_NETWORK_UUID" "$state" || die 'campaign network UUID mismatch'
grep -Fxq "pool=$EA_POOL" "$state" || die 'campaign pool identity mismatch'
grep -Fxq "pool_uuid=$EA_POOL_UUID" "$state" || die 'campaign pool UUID mismatch'

domain_uuid="$(virsh domuuid "$domain" 2>/dev/null)" || die 'cannot inspect libvirt domain UUID'
[[ "$domain_uuid" =~ ^[0-9a-fA-F-]{36}$ ]] || die 'libvirt returned an invalid domain UUID'
domain_xml="$(virsh dumpxml --inactive "$domain" 2>/dev/null)" || die 'cannot inspect inactive domain definition'
owner_record="$(python3 - "$state" "$domain" "$domain_uuid" "$EA_POOL_ROOT" "$domain_xml" <<'PY'
import pathlib, re, sys, xml.etree.ElementTree as ET
state, domain, domain_uuid, pool_root, xml = sys.argv[1:]
values = {}
for line in pathlib.Path(state).read_text().splitlines()[1:]:
    if not line:
        continue
    key, sep, value = line.partition('=')
    if not sep or key in values:
        raise SystemExit('malformed or duplicate campaign ownership field')
    values[key] = value
matches = []
for key, value in values.items():
    # STATE v2 also persists host_<l>_files=<3 inode attestations>; only
    # host_<letter> keys encode the six-field host ownership record.
    if not re.fullmatch(r'host_[abcd]', key):
        continue
    fields = value.split('|')
    if len(fields) != 6:
        raise SystemExit('malformed host ownership record')
    if fields[0] == domain:
        matches.append(fields)
if len(matches) != 1:
    raise SystemExit('domain is not uniquely owned by the campaign')
name, role, uuid, os_disk, seed, data_disk = matches[0]
if uuid.lower() != domain_uuid.lower():
    raise SystemExit('domain UUID does not match campaign ownership record')
pool = pathlib.Path(pool_root).resolve(strict=True)
disk = pathlib.Path(data_disk)
if disk.parent.resolve(strict=True) != pool or disk.name != f'{domain}-lvm.qcow2':
    raise SystemExit('data disk path is outside the campaign-owned pool')
root = ET.fromstring(xml)
matched = []
for item in root.findall('./devices/disk'):
    target = item.find('target')
    source = item.find('source')
    if item.get('device') == 'disk' and target is not None and target.get('dev') == 'vdb':
        matched.append((item, source))
if len(matched) != 1:
    raise SystemExit('domain does not have exactly one vdb disk')
item, source = matched[0]
driver = item.find('driver')
if item.get('type') != 'file' or driver is None or driver.get('type') != 'qcow2':
    raise SystemExit('vdb is not the expected file-backed qcow2 disk')
if item.find('target').get('bus') != 'virtio' or source is None or source.get('file') is None:
    raise SystemExit('vdb device mapping is incomplete or unsupported')
if pathlib.Path(source.get('file')).resolve(strict=True) != disk.resolve(strict=True):
    raise SystemExit('vdb source does not match the campaign-owned data disk')
print(data_disk)
PY
)" || die 'campaign disk/domain ownership verification failed'
[[ -n "$owner_record" ]] || die 'campaign data disk identity is empty'
[[ "$(virsh domstate "$domain" 2>/dev/null)" == running ]] || die 'campaign guest must be running for the installer handoff'
# --force-share: inspect read-only without taking the write lock the running
# campaign domain legitimately holds; format/backing/virtual-size are static
# for this standalone data disk.
disk_info="$(qemu-img info --output=json --force-share "$owner_record" 2>/dev/null)" || die 'cannot inspect campaign data disk image'
python3 - "$disk_info" <<'PY'
import json, sys
try:
    info = json.loads(sys.argv[1])
except ValueError:
    raise SystemExit('invalid campaign data disk image report')
if info.get('format') != 'qcow2' or info.get('backing-filename'):
    raise SystemExit('campaign data disk must be standalone qcow2 with no backing chain')
if not isinstance(info.get('virtual-size'), int) or info['virtual-size'] <= 0:
    raise SystemExit('campaign data disk has invalid virtual size')
PY

echo 'verify-campaign-storage-device: PASS (exact campaign-owned standalone vdb mapping)'
