#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/o3k-fault-injection-release-guard.XXXXXX")"
DEFAULT_COMPUTE="$WORK_DIR/o3k-compute-bin.default"
RESTORE_COMPUTE=0
cleanup() {
  if [[ "$RESTORE_COMPUTE" == "1" && -f "$DEFAULT_COMPUTE" ]]; then
    cp "$DEFAULT_COMPUTE" "$ROOT_DIR/target/release/o3k-compute-bin"
  fi
  rm -rf -- "$WORK_DIR"
}
trap cleanup EXIT
CHECKER="$ROOT_DIR/packaging/check-fault-injection-disabled.sh"

cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --release --locked -p o3k --bin o3k
cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --release --locked -p o3kd --bin o3kd
cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --release --locked \
  -p o3k-compute-bin --bin o3k-compute-bin
RELEASE_BINS=(
  "$ROOT_DIR/target/release/o3k"
  "$ROOT_DIR/target/release/o3kd"
  "$ROOT_DIR/target/release/o3k-compute-bin"
)
bash "$CHECKER" "${RELEASE_BINS[@]}"

for binary in "${RELEASE_BINS[@]}"; do
  stripped="$WORK_DIR/$(basename "$binary")-stripped"
  cp "$binary" "$stripped"
  strip --strip-unneeded "$stripped"
  bash "$CHECKER" "$stripped"
done

# The string scan must fail closed when a marker is present, including in a
# stripped release executable.
MARKED="$WORK_DIR/o3k-marked"
cp "${RELEASE_BINS[0]}" "$MARKED"
strip --strip-unneeded "$MARKED"
printf '\nO3K_TEST_FAULT_PAUSE_BEFORE_DISPATCH_MS\n' >>"$MARKED"
if bash "$CHECKER" "$MARKED" >"$WORK_DIR/marked.log" 2>&1; then
  echo "release fault-hook guard accepted an executable containing O3K_TEST_" >&2
  exit 1
fi
grep -Fq 'O3K_TEST_' "$WORK_DIR/marked.log"

NO_STRINGS_PATH="$WORK_DIR/path-without-strings"
mkdir -p "$NO_STRINGS_PATH"
for tool in bash grep mktemp rm dirname; do
  ln -s "$(command -v "$tool")" "$NO_STRINGS_PATH/$tool"
done
if PATH="$NO_STRINGS_PATH" bash "$CHECKER" "${RELEASE_BINS[0]}" \
    >"$WORK_DIR/no-strings.log" 2>&1; then
  echo "release fault-hook guard passed without strings(1)" >&2
  exit 1
fi
grep -Fq 'strings (binutils) is required' "$WORK_DIR/no-strings.log"

BAD_STRINGS_PATH="$WORK_DIR/path-with-bad-strings"
mkdir -p "$BAD_STRINGS_PATH"
cat >"$BAD_STRINGS_PATH/strings" <<'EOF'
#!/usr/bin/env bash
exit 43
EOF
chmod 0755 "$BAD_STRINGS_PATH/strings"
if PATH="$BAD_STRINGS_PATH:$PATH" bash "$CHECKER" "${RELEASE_BINS[0]}" \
    >"$WORK_DIR/bad-strings.log" 2>&1; then
  echo "release fault-hook guard ignored a failing strings(1)" >&2
  exit 1
fi
grep -Fq 'could not inspect release executable strings' "$WORK_DIR/bad-strings.log"

# verify-release-bundle.sh must enforce the scan for every executable artifact
# in bin/, not only the primary o3k path.
PACKAGE="$WORK_DIR/package"
mkdir -p "$PACKAGE/bin"
cat >"$WORK_DIR/dispatch-fixture.c" <<'EOF'
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
  if (argc > 1 && strcmp(argv[1], "recovery-migrate-v2") == 0) {
    fputs("error: unrecognized subcommand 'recovery-migrate-v2'\n", stderr);
    return 2;
  }
  return 0;
}
EOF
cc -O2 -o "$PACKAGE/bin/o3k" "$WORK_DIR/dispatch-fixture.c"
cp "$PACKAGE/bin/o3k" "$PACKAGE/bin/o3kd"
rehash_bundle() {
  local bundle="$1"
  (cd "$bundle" && find . -type f ! -name SHA256SUMS -print0 | sort -z \
    | xargs -0 sha256sum >"$WORK_DIR/SHA256SUMS.generated")
  mv "$WORK_DIR/SHA256SUMS.generated" "$bundle/SHA256SUMS"
}
rehash_bundle "$PACKAGE"
bash "$ROOT_DIR/packaging/verify-release-bundle.sh" "$PACKAGE"

printf '\nO3K_TEST_DATABASE_PURPOSE\n' >>"$PACKAGE/bin/o3kd"
rehash_bundle "$PACKAGE"
if bash "$ROOT_DIR/packaging/verify-release-bundle.sh" "$PACKAGE" \
    >"$WORK_DIR/bundle-marker.log" 2>&1; then
  echo "release bundle verifier accepted an executable containing O3K_TEST_" >&2
  exit 1
fi
grep -Fq 'O3K_TEST_' "$WORK_DIR/bundle-marker.log"

# Evidence builds may explicitly enable the feature, but that artifact must be
# rejected by the release guard. Save the default artifact so the shared target
# directory is left with the feature-free production binary afterward.
cp "$ROOT_DIR/target/release/o3k-compute-bin" "$DEFAULT_COMPUTE"
RESTORE_COMPUTE=1
cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --release --locked \
  -p o3k-compute-bin --bin o3k-compute-bin --features fault-injection
if bash "$CHECKER" "$ROOT_DIR/target/release/o3k-compute-bin" \
    >"$WORK_DIR/feature-release.log" 2>&1; then
  echo "release fault-hook guard accepted a fault-injection release build" >&2
  exit 1
fi
grep -Fq 'O3K_TEST_' "$WORK_DIR/feature-release.log"
cp "$DEFAULT_COMPUTE" "$ROOT_DIR/target/release/o3k-compute-bin"
RESTORE_COMPUTE=0

echo "release O3K_TEST_ fault-hook guards passed"
