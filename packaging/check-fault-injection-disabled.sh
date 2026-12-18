#!/usr/bin/env bash
set -Eeuo pipefail

binary="${1:?usage: check-fault-injection-disabled.sh RELEASE_EXECUTABLE [OTHER_EXECUTABLE_ARTIFACT ...]}"
shift
artifacts=("$binary" "$@")

command -v grep >/dev/null 2>&1 || {
  echo "grep is required to inspect release executables" >&2
  exit 2
}

command -v strings >/dev/null 2>&1 || {
  echo "strings (binutils) is required to inspect release executables" >&2
  exit 2
}

inspection_dir="$(mktemp -d)"
trap 'rm -rf -- "$inspection_dir"' EXIT
output="$inspection_dir/strings"

# Known test-only fault/hook environment prefixes. `O3K_TESTLAB_*` is an
# intentional TestLab provisioning namespace and is not matched by `O3K_TEST_`.
markers=(
  O3K_TEST_
  O3K_BACKUP_TEST_
  O3K_HANDOFF_TEST_
  O3K_D10_TEST_
)
elf_magic=$'\x7fELF'

require_elf() {
  local artifact="$1" magic=""
  IFS= read -r -n 4 magic <"$artifact" || true
  if [[ "$magic" != "$elf_magic" ]]; then
    echo "release executable artifact is not an ELF binary: $artifact" >&2
    exit 2
  fi
}

reject_if_present() {
  local marker="$1" artifact="$2" status=0
  grep -Fq -- "$marker" "$output" || status=$?
  case "$status" in
    0)
      echo "release executable contains test-only fault-injection marker $marker: $artifact" >&2
      exit 1
      ;;
    1) ;;
    *)
      echo "could not search inspected release executable output: $artifact" >&2
      exit 2
      ;;
  esac
}

reject_if_present_raw() {
  local marker="$1" artifact="$2" status=0
  LC_ALL=C grep -aFq -- "$marker" "$artifact" || status=$?
  case "$status" in
    0)
      echo "release executable contains test-only fault-injection marker $marker: $artifact" >&2
      exit 1
      ;;
    1) ;;
    *)
      echo "could not search release executable binary: $artifact" >&2
      exit 2
      ;;
  esac
}

for artifact in "${artifacts[@]}"; do
  [[ -f "$artifact" && -x "$artifact" ]] || {
    echo "release executable artifact is missing or not executable: $artifact" >&2
    exit 2
  }
  require_elf "$artifact"
  if ! strings "$artifact" >"$output"; then
    echo "could not inspect release executable strings: $artifact" >&2
    exit 2
  fi
  [[ -s "$output" ]] || {
    echo "could not inspect release executable strings: empty scan output for $artifact" >&2
    exit 2
  }
  for marker in "${markers[@]}"; do
    reject_if_present "$marker" "$artifact"
    # Inspect the ELF bytes directly as well so a missing or PATH-spoofed
    # strings(1) cannot hide a marker that it fails to emit.
    reject_if_present_raw "$marker" "$artifact"
  done
done

printf 'fault-injection hooks are absent from %d release executable(s):\n' "${#artifacts[@]}"
for artifact in "${artifacts[@]}"; do
  printf '  %s\n' "$artifact"
done
