#!/usr/bin/env bash
set -Eeuo pipefail
command -v virsh >/dev/null
virsh pool-list --all --name | grep -Eq '^o3k' 
printf '%s\n' '{"status":"verified"}'
