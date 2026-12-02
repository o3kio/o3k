#!/usr/bin/env bash
set -Eeuo pipefail
root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
helper="$root_dir/tests/ea-qualification/check-network-cidr.py"
probe_line="$(grep -n 'check-network-cidr.py' "$root_dir/tests/ea-qualification/ea-testlab.sh" | head -1 | cut -d: -f1)"
define_line="$(grep -n 'virsh net-define' "$root_dir/tests/ea-qualification/ea-testlab.sh" | head -1 | cut -d: -f1)"
start_line="$(grep -n 'virsh net-start' "$root_dir/tests/ea-qualification/ea-testlab.sh" | head -1 | cut -d: -f1)"
(( probe_line < define_line && probe_line < start_line )) || {
  echo 'CIDR probe is not before libvirt network mutation' >&2
  exit 1
}
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
printf '%s\n' "<network><ip address='10.253.244.1' netmask='255.255.255.0'/></network>" >"$work/active.xml"
printf '%s\n' "<network><ip address='10.253.245.1' prefix='24'/></network>" >"$work/inactive.xml"
printf '%s\n' '10.253.246.0/24 dev test0' >"$work/routes"
printf '%s\n' '10.253.248.5/24 dev test1' >"$work/addresses"
for candidate in 10.253.244.0/24 10.253.245.0/24 10.253.246.0/24 10.253.248.0/24; do
  if python3 "$helper" "$candidate" "$work/active.xml" "$work/inactive.xml" "$work/routes" "$work/addresses"; then
    echo "collision accepted: $candidate" >&2
    exit 1
  fi
done
python3 "$helper" 10.253.247.0/24 "$work/active.xml" "$work/inactive.xml" "$work/routes" "$work/addresses"
empty="$(mktemp -d)"
: >"$empty/routes"; : >"$empty/addresses"
python3 "$helper" 10.253.249.0/24 "$empty/routes" "$empty/addresses"
rm -rf -- "$empty"
printf '%s\n' "<network><ip address='10.253.250.1'/></network>" >"$work/malformed.xml"
if python3 "$helper" 10.253.250.0/24 "$work/malformed.xml" "$work/routes" "$work/addresses"; then
  echo 'malformed network address was accepted' >&2; exit 1
fi
echo 'EA CIDR allocator regression: PASS'
