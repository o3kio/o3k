#!/usr/bin/env bash

# Generate a stable per-run, per-host virtio serial. Virtio block serials are
# limited to 20 bytes; a truncated serial can collide across campaign guests.
o3k_ea_data_disk_serial() {
  local run_id="${1:-}" host_letter="${2:-}" run_digest serial
  [[ "$run_id" =~ ^[A-Za-z0-9_.-]{1,64}$ && "$run_id" != *..* ]] || {
    echo "invalid qualification run ID for data-disk serial" >&2
    return 2
  }
  [[ "$host_letter" =~ ^[abcd]$ ]] || {
    echo "invalid qualification host letter for data-disk serial" >&2
    return 2
  }
  run_digest="$(printf '%s' "$run_id" | sha256sum | cut -c1-19)"
  # Reserve one byte for the host letter, which guarantees distinct serials
  # among the up-to-four campaign guests even if their digests were to match.
  serial="${host_letter}${run_digest}"
  [[ "$serial" =~ ^[a-d][0-9a-f]{19}$ ]] || {
    echo "could not generate qualification data-disk serial" >&2
    return 1
  }
  printf '%s' "$serial"
}
