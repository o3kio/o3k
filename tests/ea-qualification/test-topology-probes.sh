#!/usr/bin/env bash
set -Eeuo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
mkdir "$tmp/campaign" "$tmp/foreign"
ln -s "$tmp/foreign" "$tmp/alias"
cat >"$tmp/bin/virsh" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
case "$1 $2" in
  'net-uuid campaign-net') echo "${FAKE_NET_UUID:-11111111-1111-1111-1111-111111111111}" ;;
  'net-info campaign-net') exit 0 ;;
  'net-list --active') echo campaign-net ;;
  'pool-uuid campaign-pool') echo "${FAKE_POOL_UUID:-22222222-2222-2222-2222-222222222222}" ;;
  'pool-info campaign-pool') exit 0 ;;
  'pool-list --name') echo campaign-pool ;;
  'pool-dumpxml campaign-pool') printf '<pool><target><path>%s</path></target></pool>\n' "${FAKE_POOL_ROOT:-$tmp/campaign}" ;;
  *) exit 1 ;;
esac
EOF
chmod 700 "$tmp/bin/virsh"
export PATH="$tmp/bin:$PATH"
export FAKE_POOL_ROOT="$tmp/campaign"
network="$root/tests/ea-qualification/probes/guest-network.sh"
storage="$root/tests/ea-qualification/probes/storage-locality.sh"
"$network" campaign-net 11111111-1111-1111-1111-111111111111 >/dev/null
if FAKE_NET_UUID=33333333-3333-3333-3333-333333333333 "$network" campaign-net 11111111-1111-1111-1111-111111111111; then exit 1; fi
"$storage" campaign-pool 22222222-2222-2222-2222-222222222222 "$tmp/campaign" >/dev/null
if FAKE_POOL_UUID=44444444-4444-4444-4444-444444444444 "$storage" campaign-pool 22222222-2222-2222-2222-222222222222 "$tmp/campaign"; then exit 1; fi
if FAKE_POOL_ROOT="$tmp/foreign" "$storage" campaign-pool 22222222-2222-2222-2222-222222222222 "$tmp/campaign"; then exit 1; fi
if FAKE_POOL_ROOT="$tmp/alias" "$storage" campaign-pool 22222222-2222-2222-2222-222222222222 "$tmp/campaign"; then exit 1; fi
echo 'topology probe contract tests: PASS'
