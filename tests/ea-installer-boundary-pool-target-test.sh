#!/usr/bin/env bash
set -Eeuo pipefail
script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ea-installer-boundary-guest.sh"
grep -Fq 'sudo -n install -d -o "$(id -u)" -g kvm -m 0750' "$script"
grep -Fq '&& ! -e "$campaign_pool_target" && ! -L "$campaign_pool_target"' "$script"
grep -Fq 'realpath -e -- "$campaign_pool_target"' "$script"
grep -Fq "stat -c '%u:%G:%a'" "$script"
echo 'EA boundary owned-child contract: PASS'
