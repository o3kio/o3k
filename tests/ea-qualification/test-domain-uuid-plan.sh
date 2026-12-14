#!/usr/bin/env bash
set -Eeuo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
lab_script="$root/tests/ea-qualification/ea-testlab.sh"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

functions="$(sed -n '/^validate_config()/,/^virsh_system()/p' "$lab_script" | sed '$d' | sed '/^validate_config$/d')"
[[ -n "$functions" ]] || { echo 'could not extract domain UUID admission functions' >&2; exit 1; }
grep -Fq 'uuid="$(domain_uuid_for "$letter")"' "$lab_script"
grep -Fq -- '--uuid "$uuid"' "$lab_script"
grep -Fq 'host_${letter}=${domain}|$(role_for_letter "$letter")|${uuid}|${disk}|${seed}|${lvmdisk}' "$lab_script"
cat >"$tmp/run.sh" <<EOF
set -Eeuo pipefail
$functions
validate_config
validate_domain_uuid_plan "\${EA_REQUESTED_HOSTS:-\$EA_HOSTS}"
for letter in a b c; do domain_uuid_for "\$letter"; done
verify_domain_uuids_unclaimed '' \
  11111111-1111-4111-8111-111111111111 \
  22222222-2222-4222-8222-222222222222 \
  33333333-3333-4333-8333-333333333333
echo 'unclaimed'
if verify_domain_uuids_unclaimed '22222222-2222-4222-8222-222222222222' \
  11111111-1111-4111-8111-111111111111 \
  22222222-2222-4222-8222-222222222222 \
  33333333-3333-4333-8333-333333333333; then
  exit 51
fi
echo 'collision-rejected'
EOF

base_env=(
  EA_RUN_ID=domain-uuid-test EA_NETWORK=uuid-test-net
  EA_NETWORK_UUID=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa
  EA_NETWORK_BRIDGE=uuidtest0 EA_NETWORK_CIDR=10.253.240.0/24
  EA_NETWORK_GATEWAY=10.253.240.1 EA_DHCP_START=10.253.240.100
  EA_DHCP_END=10.253.240.199 EA_POOL=uuid-test-pool
  EA_POOL_UUID=bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb
  EA_IMAGE_ROOT=/tmp/uuid-test EA_POOL_ROOT=/tmp/uuid-test/run
  EA_BASE_IMAGE=/tmp/ubuntu.img
  EA_BASE_SHA256=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
  EA_DOMAIN_PREFIX=uuid-test-host- EA_HOSTS=3 EA_LVM_DISK_GIB=24
)
expected=(
  EA_DOMAIN_UUID_A=11111111-1111-4111-8111-111111111111
  EA_DOMAIN_UUID_B=22222222-2222-4222-8222-222222222222
  EA_DOMAIN_UUID_C=33333333-3333-4333-8333-333333333333
)

run_case() {
  local name="$1" want="$2" rc=0 output
  shift 2
  output="$(env -i PATH="$PATH" "${base_env[@]}" "$@" bash "$tmp/run.sh" 2>&1)" || rc=$?
  if [[ "$want" == pass && "$rc" -ne 0 ]]; then
    printf '%s\n' "$output" >&2
    echo "domain UUID plan case $name unexpectedly failed (rc=$rc)" >&2
    return 1
  fi
  if [[ "$want" == refuse && "$rc" -eq 0 ]]; then
    echo "domain UUID plan case $name unexpectedly passed" >&2
    return 1
  fi
  if [[ "$want" == refuse ]] && ! grep -Eiq 'domain UUID|UUID.*(required|distinct|invalid)' <<<"$output"; then
    printf '%s\n' "$output" >&2
    echo "domain UUID plan case $name failed without an admission diagnostic" >&2
    return 1
  fi
  if [[ "$name" == 'exact three-host binding' ]]; then
    local expected_output
    expected_output=$'11111111-1111-4111-8111-111111111111\n22222222-2222-4222-8222-222222222222\n33333333-3333-4333-8333-333333333333\nunclaimed\nrefusing domain UUID already owned by a defined libvirt domain: 22222222-2222-4222-8222-222222222222\ncollision-rejected'
    [[ "$output" == "$expected_output" ]] || {
      printf 'unexpected bound UUID output:\n%s\n' "$output" >&2
      return 1
    }
  fi
  printf 'domain UUID plan %s: %s\n' "$name" "$want"
}

run_case 'exact three-host binding' pass "${expected[@]}"
run_case 'partial binding' refuse "${expected[0]}" "${expected[2]}"
run_case 'malformed binding' refuse "${expected[0]}" EA_DOMAIN_UUID_B=not-a-uuid "${expected[2]}"
run_case 'duplicate binding' refuse "${expected[0]}" EA_DOMAIN_UUID_B="${expected[0]}" "${expected[2]}"
run_case 'requested four hosts without D' refuse "${expected[@]}" EA_REQUESTED_HOSTS=4

echo 'EA domain UUID plan behavior: PASS'
