#!/usr/bin/env bash

# Remove a disposable build root only after every mount beneath it is gone.
# mountinfo_path is an optional test seam; production callers use the current
# process mount table.
o3k_cleanup_build_rootfs() {
  local root=${1:?rootfs path is required}
  local mountinfo_path=${2:-/proc/self/mountinfo}
  local expected_parent=${3:?expected temporary parent is required}
  local root_parent=${root%/*}
  local root_name=${root##*/}
  local target

  if [[ "$root" != /* || "$root" == / || "$root_parent" != "$expected_parent" \
    || "$root_name" != o3k-debian12-rootfs.* || ! -d "$root" || -L "$root" \
    || ! -f "$root/.o3k-debian12-build-root" || -L "$root/.o3k-debian12-build-root" ]]; then
    echo "refusing unsafe build root path: $root" >&2
    return 1
  fi
  if [[ ! -r "$mountinfo_path" ]]; then
    echo "cannot inspect mount table $mountinfo_path; preserving $root" >&2
    return 1
  fi

  for target in "$root/dev" "$root/sys" "$root/proc"; do
    if awk -v target="$target" '$5 == target { found = 1 } END { exit !found }' \
      "$mountinfo_path"; then
      if ! umount -- "$target"; then
        echo "cannot unmount $target; preserving $root" >&2
        return 1
      fi
    fi
  done

  if awk -v root="$root" \
    '$5 == root || index($5, root "/") == 1 { found = 1 } END { exit !found }' \
    "$mountinfo_path"; then
    echo "mount remains beneath build root; preserving $root" >&2
    return 1
  fi

  rm -rf --one-file-system -- "$root"
}
