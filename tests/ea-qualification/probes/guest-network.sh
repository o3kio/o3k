#!/usr/bin/env bash
set -Eeuo pipefail
command -v virsh >/dev/null
virsh net-list --active --name | grep -Eq '^o3k'
printf '%s\n' '{"status":"verified"}'
