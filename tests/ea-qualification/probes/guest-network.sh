#!/usr/bin/env bash
set -Eeuo pipefail
[[ $# -eq 2 ]] || { echo 'usage: guest-network.sh NETWORK NETWORK_UUID' >&2; exit 2; }
network=$1; expected_uuid=$2
[[ $network =~ ^[A-Za-z0-9_.-]+$ && $expected_uuid =~ ^[0-9a-fA-F-]{36}$ ]] || exit 2
command -v virsh >/dev/null
actual_uuid=$(virsh net-uuid "$network")
[[ $actual_uuid == "$expected_uuid" ]] || { echo 'network UUID mismatch' >&2; exit 1; }
virsh net-info "$network" >/dev/null
virsh net-list --active --name | awk -v wanted="$network" '$0 == wanted { found=1 } END { exit !found }'
printf '%s\n' "{\"status\":\"verified\",\"network\":\"$network\",\"network_uuid\":\"$actual_uuid\",\"active\":true}"
