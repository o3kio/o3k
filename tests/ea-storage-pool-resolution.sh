#!/usr/bin/env bash
# Executable contract for the installer's thin-pool dm resolution.
#
# packaging/install.sh must resolve the pool's dm device path through LVM
# itself (lvs -o lv_dm_path) and hand THAT device node to dmsetup. Stock
# Ubuntu 24.04 / Debian 12 dmsetup rejects the VG/LV syntax
# ("Device o3kvg/o3kthin not found"), which aborted real EA installs before
# the scope tags and units were applied (evidence:
# /home/ubuntu/ea-evidence/ea241127c-dev1/10-install/09-root-cause-dmsetup.txt).
#
# This test extracts the exact resolution block from the installer and
# executes it against stub lvs/dmsetup binaries that record their arguments
# and emulate the stock dmsetup refusal, proving:
#   1. lvs is queried with lv_dm_path for the configured VG and pool;
#   2. dmsetup receives the lvs-derived device path, never the VG/LV syntax;
#   3. an unresolvable/inactive pool fails closed with the operator message.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALLER="$ROOT/packaging/install.sh"

WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT

# Extract the exact resolution block from the installer (anchored on the
# lvs assignment through the final storage_pool_mapper guard) so this test
# pins the shipped logic, not a copy.
resolution_block="$(awk '
  /storage_pool_rows="\$\(o3k_lvm_json_rows lv lv_dm_path/ { inblock=1 }
  inblock { print }
  inblock && /\[\[ -n "\$storage_pool_mapper" \]\] [|][|] \{/ { seen=1 }
  inblock && seen && /^    \}$/ { exit }
' "$INSTALLER")"
[[ -n "$resolution_block" ]]
grep -Fq 'lv_dm_path' <<<"$resolution_block"
grep -Fq 'dmsetup info --noheadings --columns --options name "$storage_pool_path"' <<<"$resolution_block"
! grep -Fq '/dev/mapper' <<<"$resolution_block"

# A block device the -b validation will accept, via a symlink shaped like an
# LVM dm path (never hand-constructed by the installer under test).
pool_dev="$WORK/dev/o3kvg-o3kthin"
mkdir -p "$WORK/dev"
block_source=""
for candidate in /sys/class/block/*; do
  node="/dev/$(basename "$candidate")"
  if [[ -b "$node" ]]; then
    block_source="$node"
    break
  fi
done
[[ -n "$block_source" ]] || { echo "no block device available for the resolution stub" >&2; exit 1; }
ln -s "$block_source" "$pool_dev"

STUBS="$WORK/stubs"
mkdir -p "$STUBS"
cat >"$STUBS/lvs" <<'EOF'
#!/usr/bin/env bash
printf 'lvs %s\n' "$*" >>"$LVS_ARGS_FILE"
value="$(cat "$LVS_OUTPUT_FILE")"
python3 - "$value" <<'PY'
import json, sys
value = sys.argv[1]
rows = [] if not value else [{"lv_dm_path": value}]
print(json.dumps({"report": [{"lv": rows}]}, separators=(",", ":")))
PY
EOF
# Emulates stock dmsetup: a relative VG/LV argument is rejected exactly like
# Ubuntu 24.04's 2:1.02.185 ("Device o3kvg/o3kthin not found"); an absolute
# device node path resolves.
cat >"$STUBS/dmsetup" <<'EOF'
#!/usr/bin/env bash
printf 'dmsetup %s\n' "$*" >>"$DMSETUP_ARGS_FILE"
for arg in "$@"; do
  if [[ "$arg" == */* && "$arg" != /* ]]; then
    echo "Device $arg not found" >&2
    exit 1
  fi
done
echo "o3kvg-o3kthin"
EOF
chmod +x "$STUBS/lvs" "$STUBS/dmsetup"

run_resolution() {
  env -i \
    PATH="$STUBS:/usr/bin:/bin" \
    O3K_LVM_VOLUME_GROUP="o3kvg" \
    O3K_LVM_THIN_POOL="o3kthin" \
    LVS_ARGS_FILE="$WORK/lvs.args" \
    DMSETUP_ARGS_FILE="$WORK/dmsetup.args" \
    LVS_OUTPUT_FILE="$WORK/lvs.output" \
    HELPER="$ROOT/packaging/ea-storage-admission.sh" \
    bash -c 'source "$HELPER"; eval "$1"' _ "$resolution_block"
}

# Case 1: healthy pool — resolution succeeds and dmsetup gets the device path.
printf '%s\n' "$pool_dev" >"$WORK/lvs.output"
: >"$WORK/lvs.args"
: >"$WORK/dmsetup.args"
run_resolution
grep -Fq -- '--options lv_dm_path' "$WORK/lvs.args"
grep -Fq 'vg_name=o3kvg && lv_name=o3kthin' "$WORK/lvs.args"
[[ "$(grep -Fc 'dmsetup info' "$WORK/dmsetup.args" || true)" -eq 1 ]]
grep -Fq "$pool_dev" "$WORK/dmsetup.args"
if grep -Fq 'o3kvg/o3kthin' "$WORK/dmsetup.args"; then
  echo 'dmsetup received the VG/LV syntax stock dmsetup rejects' >&2
  exit 1
fi

# Case 2: lvs resolves nothing (pool inactive/absent) — fail closed with the
# operator-facing message and no dmsetup call at all.
: >"$WORK/lvs.output"
: >"$WORK/lvs.args"
: >"$WORK/dmsetup.args"
if resolution_stderr="$(run_resolution 2>&1)"; then
  echo 'resolution of an inactive pool must fail closed' >&2
  exit 1
fi
grep -Fq 'storage installer: configured thin pool is not active' <<<"$resolution_stderr"
[[ ! -s "$WORK/dmsetup.args" ]]

echo 'storage thin-pool resolution contract: PASS'
