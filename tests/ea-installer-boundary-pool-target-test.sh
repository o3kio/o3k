#!/usr/bin/env bash
set -Eeuo pipefail
script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ea-installer-boundary-guest.sh"
helper="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ea-installer-pool-target.sh"
lifecycle="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ea-installer-guest-lifecycle.sh"
root="$(mktemp -d)"; outside="$(mktemp -d)"; trap 'rm -rf "$root" "$outside"' EXIT
source "$helper"
sudo() { [[ "$1" == -n ]] || return 2; shift; command "$@"; }
pool_root_realpath="$(realpath -e "$root")"
campaign_pool_group="$(id -gn)"
image="$root/ubuntu.img"; : >"$image"; child="$root/child"; mkdir "$child"
validate_guest_image_in_pool "$image" "$pool_root_realpath"
if validate_guest_image_in_pool "$image" "$(realpath -e "$child")"; then echo 'child incorrectly accepted as pool root' >&2; exit 1; fi
outside_image="$outside/ubuntu.img"; : >"$outside_image"
if validate_guest_image_in_pool "$outside_image" "$pool_root_realpath"; then echo 'outside image accepted' >&2; exit 1; fi
ln -s "$image" "$root/image-link"
if validate_guest_image_in_pool "$root/image-link" "$pool_root_realpath"; then echo 'image symlink accepted' >&2; exit 1; fi
mkdir "$root/existing"
candidate_index=0
campaign_candidate_path() { candidate_index=$((candidate_index + 1)); campaign_candidate_path_result="$pool_root_realpath/candidate-$candidate_index"; }
if ! allocate_campaign_pool_target "$pool_root_realpath"; then echo 'allocator rejected a fresh candidate' >&2; exit 1; fi
[[ "$campaign_pool_target" == "$root/candidate-1" && -d "$campaign_pool_target" ]]
cleanup_campaign_pool_target
mkdir "$root/candidate-1"
candidate_index=0
if ! allocate_campaign_pool_target "$pool_root_realpath"; then echo 'allocator did not recover from collision' >&2; exit 1; fi
[[ "$campaign_pool_target" == "$root/candidate-2" && -d "$root/candidate-1" ]]
cleanup_campaign_pool_target
for candidate_index in $(seq 1 16); do [[ -e "$root/candidate-$candidate_index" ]] || mkdir "$root/candidate-$candidate_index"; done
candidate_index=0
if allocate_campaign_pool_target "$pool_root_realpath"; then echo 'allocator adopted an existing candidate' >&2; exit 1; fi
[[ -z "$campaign_pool_target" && -d "$root/candidate-16" ]]
ln -s "$outside" "$root/link"
if [[ "$(realpath -e "$root/link")" == "$(realpath -e "$root")"/* ]]; then echo 'symlink escaped containment' >&2; exit 1; fi
if [[ "$(realpath -e "$outside")" == "$(realpath -e "$root")"/* ]]; then echo 'outside-root fixture invalid' >&2; exit 1; fi
empty="$root/empty"; mkdir "$empty"; chmod 750 "$empty"; chgrp "$campaign_pool_group" "$empty"; campaign_pool_target="$empty"; campaign_pool_target_created=1; cleanup_campaign_pool_target; [[ ! -e "$empty" ]]
owned_fail="$root/owned-fail"; mkdir "$owned_fail"; campaign_pool_target="$owned_fail"; campaign_pool_target_created=1; cleanup_campaign_pool_target; [[ ! -e "$owned_fail" ]]
nonempty="$root/nonempty"; mkdir "$nonempty"; chmod 750 "$nonempty"; chgrp "$campaign_pool_group" "$nonempty"; : >"$nonempty/sentinel"; campaign_pool_target="$nonempty"; cleanup_campaign_pool_target || true
[[ -f "$nonempty/sentinel" ]]
campaign_pool_target="$root/link"; cleanup_campaign_pool_target || true; [[ -L "$campaign_pool_target" ]]
grep -Fq 'allocate_campaign_pool_target "$pool_root_realpath"' "$script"
grep -Fq "exhausted campaign child allocation attempts" "$script"
grep -Fq 'sudo -n chown "$(id -u):kvm"' "$script"
grep -Fq '&& ! -e "$candidate" && ! -L "$candidate"' "$helper"
grep -Fq 'realpath -e -- "$campaign_pool_target"' "$helper"
grep -Fq "stat -c '%u:%G:%a'" "$helper"
grep -Fq 'sudo -n rmdir -- "$campaign_pool_target"' "$helper"
grep -Fq 'cleanup_campaign_pool_target' "$script"
grep -Fq 'source "$(dirname "$(realpath -e -- "$0")")/ea-installer-pool-target.sh"' "$script"
grep -Fq 'ea_boundary_exit_cleanup "$status" ea_guest_cleanup_partial_owned' "$script"
grep -Fq 'ea_boundary_exit_cleanup "$status" ea_guest_cleanup_success_owned' "$script"
grep -Fq 'validate_guest_image_in_pool "$O3K_EA_GUEST_IMAGE" "$pool_root_realpath"' "$script"
grep -Fq 'sudo -n virt-customize -a "$disk"' "$script"
grep -Fq 'O3K_EA_POOL_TARGET="$campaign_pool_target"' "$script"
failure_status=''
if bash -c "set -Eeuo pipefail; source \"\$1\"; sudo() { [[ \"\$1\" == -n ]] || return 2; shift; command \"\$@\"; }; pool_root_realpath=\"\$2\"; campaign_pool_target=\"\$2/owned\"; mkdir \"\$campaign_pool_target\"; campaign_pool_target_created=1; fake_cleanup() { return 42; }; trap 'ea_boundary_exit_cleanup \"\$?\" fake_cleanup' EXIT; false" _ "$helper" "$root"; then
  echo 'failure status was masked by cleanup' >&2; exit 1
else
  failure_status=$?
fi
[[ "$failure_status" == 1 ]]
success_cleanup_failure=''
if bash -c "set -Eeuo pipefail; source \"\$1\"; sudo() { return 1; }; pool_root_realpath=\"\$2\"; campaign_pool_target=\"\$2/will-fail\"; mkdir \"\$campaign_pool_target\"; campaign_pool_target_created=1; fake_cleanup() { return 0; }; trap 'ea_boundary_exit_cleanup \"\$?\" fake_cleanup' EXIT; true" _ "$helper" "$root"; then
  echo 'successful cleanup failure was masked' >&2; exit 1
else
  success_cleanup_failure=$?
fi
[[ "$success_cleanup_failure" != 0 ]]
partial_cleanup_status=''
if bash -c 'set -Eeuo pipefail; source "$1"; source "$2"; sudo() { [[ "$1" == -n ]] || return 2; shift; command "$@"; }; pool_root_realpath="$3"; campaign_pool_target="$3/partial-child"; mkdir "$campaign_pool_target"; campaign_pool_target_created=1; provision_phase=prepared; name=n; expected_uuid=u; disk=d; storage_disk=s; fixture_disk=f; seed=e; export TEST_ROOT="$3"; o3k_guest_cleanup_partial() { touch "$TEST_ROOT/partial-ran"; }; set +e; false; failure=$?; set -e; ea_boundary_exit_cleanup "$failure" ea_guest_cleanup_partial_owned' _ "$helper" "$lifecycle" "$root"; then
  echo 'partial cleanup status was masked' >&2; exit 1
else
  partial_cleanup_status=$?
fi
[[ "$partial_cleanup_status" == 1 && -f "$root/partial-ran" ]]
echo 'EA boundary owned-child contract: PASS'
