#!/usr/bin/env bash
set -Eeuo pipefail
script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ea-installer-boundary-guest.sh"
helper="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ea-installer-pool-target.sh"
root="$(mktemp -d)"; outside="$(mktemp -d)"; trap 'rm -rf "$root" "$outside"' EXIT
source "$helper"
pool_root_realpath="$(realpath -e "$root")"
mkdir "$root/existing"
if mkdir -- "$root/existing" 2>/dev/null; then echo 'existing path was accepted' >&2; exit 1; fi
ln -s "$outside" "$root/link"
if [[ "$(realpath -e "$root/link")" == "$(realpath -e "$root")"/* ]]; then echo 'symlink escaped containment' >&2; exit 1; fi
if [[ "$(realpath -e "$outside")" == "$(realpath -e "$root")"/* ]]; then echo 'outside-root fixture invalid' >&2; exit 1; fi
empty="$root/empty"; mkdir "$empty"; chmod 750 "$empty"; chgrp kvm "$empty"; campaign_pool_target="$empty"; campaign_pool_target_created=1; cleanup_campaign_pool_target; [[ ! -e "$empty" ]]
owned_fail="$root/owned-fail"; mkdir "$owned_fail"; campaign_pool_target="$owned_fail"; campaign_pool_target_created=1; cleanup_campaign_pool_target; [[ ! -e "$owned_fail" ]]
nonempty="$root/nonempty"; mkdir "$nonempty"; chmod 750 "$nonempty"; chgrp kvm "$nonempty"; : >"$nonempty/sentinel"; campaign_pool_target="$nonempty"; cleanup_campaign_pool_target
[[ -f "$nonempty/sentinel" ]]
campaign_pool_target="$root/link"; cleanup_campaign_pool_target; [[ -L "$campaign_pool_target" ]]
grep -Fq 'sudo -n mkdir -- "$campaign_pool_target"' "$script"
grep -Fq "exhausted campaign child allocation attempts" "$script"
grep -Fq 'sudo -n chown "$(id -u):kvm"' "$script"
grep -Fq '&& ! -e "$campaign_pool_target" && ! -L "$campaign_pool_target"' "$script"
grep -Fq 'realpath -e -- "$campaign_pool_target"' "$script"
grep -Fq "stat -c '%u:%G:%a'" "$script"
grep -Fq 'sudo -n rmdir -- "$campaign_pool_target"' "$helper"
grep -Fq 'cleanup_campaign_pool_target' "$script"
grep -Fq 'source "$(dirname "$(realpath -e -- "$0")")/ea-installer-pool-target.sh"' "$script"
grep -Fq 'ea_boundary_exit_cleanup "$status" ea_guest_cleanup_partial_owned' "$script"
grep -Fq 'ea_boundary_exit_cleanup "$status" ea_guest_cleanup_success_owned' "$script"
failure_status=''
if bash -c "set -Eeuo pipefail; source \"\$1\"; pool_root_realpath=\"\$2\"; campaign_pool_target=\"\$2/owned\"; mkdir \"\$campaign_pool_target\"; campaign_pool_target_created=1; fake_cleanup() { return 42; }; trap 'ea_boundary_exit_cleanup \"\$?\" fake_cleanup' EXIT; false" _ "$helper" "$root"; then
  echo 'failure status was masked by cleanup' >&2; exit 1
else
  failure_status=$?
fi
[[ "$failure_status" == 1 ]]
echo 'EA boundary owned-child contract: PASS'
