#!/usr/bin/env bash
set -Eeuo pipefail
script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ea-installer-boundary-guest.sh"
root="$(mktemp -d)"; outside="$(mktemp -d)"; trap 'rm -rf "$root" "$outside"' EXIT
mkdir "$root/existing"
if mkdir -- "$root/existing" 2>/dev/null; then echo 'existing path was accepted' >&2; exit 1; fi
ln -s "$outside" "$root/link"
if [[ "$(realpath -e "$root/link")" == "$(realpath -e "$root")"/* ]]; then echo 'symlink escaped containment' >&2; exit 1; fi
if [[ "$(realpath -e "$outside")" == "$(realpath -e "$root")"/* ]]; then echo 'outside-root fixture invalid' >&2; exit 1; fi
empty="$root/empty"; mkdir "$empty"; rmdir "$empty"; [[ ! -e "$empty" ]]
nonempty="$root/nonempty"; mkdir "$nonempty"; : >"$nonempty/sentinel"
if rmdir "$nonempty" 2>/dev/null; then echo 'non-empty child was removed' >&2; exit 1; fi
[[ -f "$nonempty/sentinel" ]]
grep -Fq 'sudo -n mkdir -- "$campaign_pool_target"' "$script"
grep -Fq "exhausted campaign child allocation attempts" "$script"
grep -Fq 'sudo -n chown "$(id -u):kvm"' "$script"
grep -Fq '&& ! -e "$campaign_pool_target" && ! -L "$campaign_pool_target"' "$script"
grep -Fq 'realpath -e -- "$campaign_pool_target"' "$script"
grep -Fq "stat -c '%u:%G:%a'" "$script"
grep -Fq 'sudo -n rmdir -- "$campaign_pool_target"' "$script"
grep -Fq 'cleanup_campaign_pool_target' "$script"
echo 'EA boundary owned-child contract: PASS'
