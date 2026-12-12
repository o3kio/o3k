#!/usr/bin/env bash
set -Eeuo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
lab_script="$root/tests/ea-qualification/ea-testlab.sh"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/image-root/run" "$tmp/other-target"

# Exercise the production function body with a deterministic virsh boundary.
# No libvirt resources are created or mutated by this test.
function_source="$(sed -n '/^define_network_and_pool()/,/^host_letter()/p' "$lab_script" | sed '$d')"
[[ -n "$function_source" ]] || { echo 'could not extract pool admission function' >&2; exit 1; }
system_function_source="$(sed -n '/^virsh_system()/,/^usage()/p' "$lab_script" | sed '$d')"
[[ -n "$system_function_source" ]] || { echo 'could not extract system-libvirt selector' >&2; exit 1; }
cat >"$tmp/bin/virsh" <<'MOCK_VIRSH'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ "$1" == "-c" && "$2" == "qemu:///system" ]] || {
  echo "virsh did not use the system connection: $*" >&2
  exit 2
}
shift 2
case "$1" in
  net-define|net-start|net-autostart)
    echo "$1" >>"$TMPDIR/mutations"
    exit 93
    ;;
  net-info) [[ "$2" == "$EA_NETWORK" && "$MOCK_CASE" != overlapping-network ]] ;;
  net-uuid) [[ "$2" == "$EA_NETWORK" ]] && printf '%s\n' "$EA_NETWORK_UUID" ;;
  pool-info) [[ "$2" == "$EA_POOL" ]] ;;
  pool-uuid) [[ "$2" == "$EA_POOL" ]] && printf '%s\n' "${MOCK_POOL_UUID:-$EA_POOL_UUID}" ;;
  pool-list)
    [[ "${2:-}" == --name && $# -eq 2 ]] || { echo "unsupported pool-list options" >&2; exit 90; }
    [[ "${MOCK_POOL_ACTIVE:-yes}" == yes ]] && printf '%s\n' "$EA_POOL"
    ;;
  pool-dumpxml)
    [[ "$2" == "$EA_POOL" ]] || exit 91
    [[ "${MOCK_POOL_XML_FAILURE:-0}" == 0 ]] || exit 92
    cat "$MOCK_POOL_XML"
    ;;
  net-list)
    [[ "${2:-}" == --all && "${3:-}" == --name && $# -eq 3 ]] || exit 90
    printf '%s\n' mock-existing-network
    ;;
  net-dumpxml)
    [[ "$2" == mock-existing-network ]] || exit 91
    printf '%s\n' "<network><name>mock-existing-network</name><ip address='192.0.2.1' netmask='255.255.255.0'/></network>"
    ;;
  *) echo "unexpected virsh invocation: $*" >&2; exit 93 ;;
esac
MOCK_VIRSH
chmod 0755 "$tmp/bin/virsh"
cat >"$tmp/bin/ip" <<'MOCK_IP'
#!/usr/bin/env bash
set -Eeuo pipefail
case "$*" in
  *'route show table all'*) printf '%s\n' 'default via 192.0.2.1 dev test0' ;;
  *'-4 addr show'*) printf '%s\n' '1: test0    inet 192.0.2.2/24 scope global test0' ;;
  *) echo "unexpected ip invocation: $*" >&2; exit 94 ;;
esac
MOCK_IP
chmod 0755 "$tmp/bin/ip"

valid_xml="$tmp/valid.xml"
cat >"$valid_xml" <<XML
<pool type='dir'>
  <name>ea-test-pool</name>
  <uuid>11111111-2222-4333-8444-555555555555</uuid>
  <target>
    <path>$tmp/image-root/run</path>
  </target>
</pool>
XML

run_case() {
  local name="$1" expected="$2" active="$3" uuid="$4" xml="$5" xml_failure="${6:-0}"
  local runner="$tmp/run-case.sh" rc=0
  {
    printf '%s\n' 'set -Eeuo pipefail'
    printf '%s\n' "$system_function_source"
    printf '%s\n' "$function_source"
    printf '%s\n' 'verify_ids() { return 0; }' 'campaign_setup() { define_network_and_pool; }' 'campaign_setup'
  } >"$runner"
  env \
    PATH="$tmp/bin:$PATH" \
    TMPDIR="$tmp" \
    EA_IMAGE_ROOT="$tmp/image-root" \
    EA_RUN_ID=run \
    EA_POOL_ROOT="$tmp/image-root/run" \
    EA_NETWORK=ea-test-network \
    EA_NETWORK_UUID=aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee \
    EA_POOL=ea-test-pool \
    EA_POOL_UUID=11111111-2222-4333-8444-555555555555 \
    MOCK_CASE="$name" \
    EA_NETWORK_BRIDGE=ea-test \
    EA_NETWORK_GATEWAY=192.0.2.1 \
    EA_DHCP_START=192.0.2.100 \
    EA_DHCP_END=192.0.2.199 \
    MOCK_POOL_ACTIVE="$active" \
    MOCK_POOL_UUID="$uuid" \
    MOCK_POOL_XML="$xml" \
    MOCK_POOL_XML_FAILURE="$xml_failure" \
    EA_NETWORK_CIDR="${7:-10.253.240.0/24}" \
    EA_NETWORK_CIDR_CHECKER="$root/tests/ea-qualification/check-network-cidr.py" \
    bash "$runner" >"$tmp/$name.out" 2>&1 || rc=$?
  if [[ "$name" == overlapping-network ]]; then
    if [[ -s "$tmp/mutations" ]] || ! grep -Fq 'campaign CIDR overlaps defined libvirt network' "$tmp/$name.out"; then
      echo 'expected CIDR refusal before any network mutation' >&2
      return 1
    fi
  elif [[ "$expected" == pass && "$rc" -ne 0 ]]; then
    cat "$tmp/$name.out" >&2
    echo "pool reuse case $name unexpectedly failed (rc=$rc)" >&2
    return 1
  fi
  if [[ "$name" == multiline-valid ]] && compgen -G "$tmp/tmp.*" >/dev/null; then
    echo 'pool reuse success left the network probe temporary directory behind' >&2
    return 1
  fi
  if [[ "$expected" == refuse && "$rc" -eq 0 ]]; then
    echo "pool reuse case $name unexpectedly passed" >&2
    return 1
  fi
  if [[ "$expected" == refuse && "$name" != overlapping-network ]] && ! grep -Eiq 'refusing|malformed|unexpected target' "$tmp/$name.out"; then
    cat "$tmp/$name.out" >&2
    echo "pool reuse case $name failed without a fail-closed diagnostic" >&2
    return 1
  fi
  printf 'pool reuse %s: %s\n' "$name" "$expected"
}

run_case multiline-valid pass yes 11111111-2222-4333-8444-555555555555 "$valid_xml"
run_case overlapping-network refuse yes 11111111-2222-4333-8444-555555555555 "$valid_xml" 0 192.0.2.0/24
run_case inactive refuse no 11111111-2222-4333-8444-555555555555 "$valid_xml"
run_case uuid-mismatch refuse yes 99999999-2222-4333-8444-555555555555 "$valid_xml"

wrong_target="$tmp/wrong-target.xml"
sed "s|$tmp/image-root/run|$tmp/other-target|" "$valid_xml" >"$wrong_target"
run_case wrong-target refuse yes 11111111-2222-4333-8444-555555555555 "$wrong_target"

ln -s "$tmp/image-root/run" "$tmp/target-link"
symlink_target="$tmp/symlink-target.xml"
sed "s|$tmp/image-root/run|$tmp/target-link|" "$valid_xml" >"$symlink_target"
run_case symlink-target refuse yes 11111111-2222-4333-8444-555555555555 "$symlink_target"

malformed="$tmp/malformed.xml"
printf '<pool><name>ea-test-pool</pool>\n' >"$malformed"
run_case malformed-xml refuse yes 11111111-2222-4333-8444-555555555555 "$malformed"
run_case xml-command-failure refuse yes 11111111-2222-4333-8444-555555555555 "$valid_xml" 1

echo 'EA pool reuse behavior: PASS'
