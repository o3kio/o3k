#!/usr/bin/env bash
set -Eeuo pipefail

binary="${1:?usage: check-fault-injection-disabled.sh RELEASE_EXECUTABLE [OTHER_EXECUTABLE_ARTIFACT ...]}"
shift
artifacts=("$binary" "$@")

command -v strings >/dev/null 2>&1 || {
  echo "strings (binutils) is required to inspect release executables" >&2
  exit 2
}

inspection_dir="$(mktemp -d)"
trap 'rm -rf -- "$inspection_dir"' EXIT
output="$inspection_dir/strings"

reject_if_present() {
  local artifact="$1" status=0
  grep -Fq -- 'O3K_TEST_' "$output" || status=$?
  case "$status" in
    0)
      echo "release executable contains fault-injection marker O3K_TEST_: $artifact" >&2
      exit 1
      ;;
    1) ;;
    *)
      echo "could not search inspected release executable output: $artifact" >&2
      exit 2
      ;;
  esac
}

for artifact in "${artifacts[@]}"; do
  [[ -f "$artifact" && -x "$artifact" ]] || {
    echo "release executable artifact is missing or not executable: $artifact" >&2
    exit 2
  }
  if ! strings "$artifact" >"$output"; then
    echo "could not inspect release executable strings: $artifact" >&2
    exit 2
  fi
  reject_if_present "$artifact"
done

echo "fault-injection hooks are absent from release binary: $binary"
