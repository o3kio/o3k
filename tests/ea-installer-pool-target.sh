#!/usr/bin/env bash

campaign_candidate_path() {
  campaign_candidate_path_result="$1/o3k-ea-boundary-${RANDOM}-${RANDOM}"
}

validate_guest_image_in_pool() {
  local image="$1" pool_root="$2" image_realpath
  [[ -f "$image" && ! -L "$image" ]] || return 78
  image_realpath="$(realpath -e -- "$image")"
  [[ "$image_realpath" == "$pool_root"/* ]]
}

allocate_campaign_pool_target() {
  local pool_root_realpath="$1" candidate attempt
  campaign_pool_target=''
  campaign_pool_target_created=0
  for attempt in $(seq 1 16); do
    campaign_candidate_path "$pool_root_realpath" "$attempt"
    candidate="$campaign_candidate_path_result"
    [[ "$candidate" == "$pool_root_realpath"/* && ! -e "$candidate" && ! -L "$candidate" ]] || continue
    if sudo -n mkdir -- "$candidate"; then
      campaign_pool_target="$candidate"
      campaign_pool_target_created=1
      return 0
    fi
  done
  return 78
}

cleanup_campaign_pool_target() {
  [[ -n "${campaign_pool_target:-}" ]] || return 0
  local target_realpath target_parent expected_group="${campaign_pool_group:-kvm}"
  target_realpath="$(realpath -e -- "$campaign_pool_target" 2>/dev/null || true)"
  target_parent="$(realpath -e -- "$(dirname -- "$campaign_pool_target")" 2>/dev/null || true)"
  if [[ -z "$target_realpath" || -z "$target_parent" ||
    "$target_realpath" != "$pool_root_realpath"/* ||
    "$target_parent" != "$pool_root_realpath" || -L "$campaign_pool_target" ||
    ! -d "$campaign_pool_target" ]]; then
    echo "retaining unsafe campaign child: $campaign_pool_target" >&2
    return 1
  fi
  if [[ "$(stat -c '%u:%G:%a' "$campaign_pool_target" 2>/dev/null || true)" != "$(id -u):$expected_group:750" ]]; then
    if [[ "${campaign_pool_target_created:-0}" == 1 && -z "$(find "$campaign_pool_target" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
      if sudo -n rmdir -- "$campaign_pool_target"; then
        return 0
      fi
      echo "retaining campaign child after rmdir failure: $campaign_pool_target" >&2
      return 1
    fi
    echo "retaining campaign child with unexpected ownership: $campaign_pool_target" >&2
    return 1
  fi
  if [[ -n "$(find "$campaign_pool_target" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
    echo "retaining non-empty campaign child for evidence: $campaign_pool_target" >&2
    # Non-empty is expected when a campaign deliberately preserves its guest
    # and raw evidence. Retention is successful cleanup policy.
    return 0
  fi
  if ! sudo -n rmdir -- "$campaign_pool_target"; then
    echo "retaining campaign child after rmdir failure: $campaign_pool_target" >&2
    return 1
  fi
}

ea_boundary_exit_cleanup() {
  local status="$1" cleanup="$2" cleanup_status=0 pool_status=0
  "$cleanup" "$status" || cleanup_status=$?
  cleanup_campaign_pool_target || pool_status=$?
  if [[ "$status" -ne 0 ]]; then
    exit "$status"
  fi
  (( cleanup_status != 0 )) && exit "$cleanup_status"
  (( pool_status != 0 )) && exit "$pool_status"
  exit 0
}
