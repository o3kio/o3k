#!/usr/bin/env bash
set -Eeuo pipefail
root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
helper="$root_dir/tests/ea-qualification/check-network-cidr.py"
# Check the invocation, not the earlier default path assignment.
awk '
  /^[[:space:]]*python3 "\$cidr_checker" "\$EA_NETWORK_CIDR"/ { probe = NR }
  /^[[:space:]]*virsh_system net-define / { define = NR; if (!probe) bad = 1 }
  /^[[:space:]]*virsh_system net-start / { start = NR; if (!probe) bad = 1 }
  END { if (!probe || !define || !start || bad) exit 1 }
' "$root_dir/tests/ea-qualification/ea-testlab.sh" || {
  echo 'Missing CIDR probe or network commands, or mutation precedes probe' >&2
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
