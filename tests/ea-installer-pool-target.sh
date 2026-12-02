#!/usr/bin/env bash

cleanup_campaign_pool_target() {
  [[ -n "${campaign_pool_target:-}" ]] || return 0
  local target_realpath target_parent
  target_realpath="$(realpath -e -- "$campaign_pool_target" 2>/dev/null || true)"
  target_parent="$(realpath -e -- "$(dirname -- "$campaign_pool_target")" 2>/dev/null || true)"
  if [[ -z "$target_realpath" || -z "$target_parent" ||
    "$target_realpath" != "$pool_root_realpath"/* ||
    "$target_parent" != "$pool_root_realpath" || -L "$campaign_pool_target" ||
    ! -d "$campaign_pool_target" ]]; then
    echo "retaining unsafe campaign child: $campaign_pool_target" >&2
    return 0
  fi
  if [[ "$(stat -c '%u:%G:%a' "$campaign_pool_target" 2>/dev/null || true)" != "$(id -u):kvm:750" ]]; then
    echo "retaining campaign child with unexpected ownership: $campaign_pool_target" >&2
    return 0
  fi
  if [[ -n "$(find "$campaign_pool_target" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
    echo "retaining non-empty campaign child for evidence: $campaign_pool_target" >&2
    return 0
  fi
  sudo -n rmdir -- "$campaign_pool_target" ||
    echo "retaining campaign child after rmdir failure: $campaign_pool_target" >&2
}
