#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
for tool in cargo strip cc strings; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "missing required tool '$tool' for release fault-injection guard tests; install binutils and a C compiler (for example build-essential)" >&2
    exit 2
  }
done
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
bash "$CHECKER" "${RELEASE_BINS[@]}" >"$WORK_DIR/default-scan.log"
grep -Fq 'fault-injection hooks are absent from 3 release executable(s)' \
  "$WORK_DIR/default-scan.log"
for binary in "${RELEASE_BINS[@]}"; do
  grep -Fq "  $binary" "$WORK_DIR/default-scan.log"
done

for binary in "${RELEASE_BINS[@]}"; do
  stripped="$WORK_DIR/$(basename "$binary")-stripped"
  cp "$binary" "$stripped"
  strip --strip-unneeded "$stripped"
  bash "$CHECKER" "$stripped"
done

# The string scan must fail closed when any known test-only hook marker is
# present, including in a stripped release executable.
for marker in \
  O3K_TEST_FAULT_PAUSE_BEFORE_DISPATCH_MS \
  O3K_BACKUP_TEST_STOP_AFTER_STAGING \
  O3K_HANDOFF_TEST_EXIT_BEFORE_ACK \
  O3K_D10_TEST_EXPORT_DIR; do
  marked="$WORK_DIR/o3k-marked-$marker"
  cp "${RELEASE_BINS[0]}" "$marked"
  strip --strip-unneeded "$marked"
  printf '\n%s\n' "$marker" >>"$marked"
  if bash "$CHECKER" "$marked" >"$WORK_DIR/marked-$marker.log" 2>&1; then
    echo "release fault-hook guard accepted an executable containing $marker" >&2
    exit 1
  fi
  grep -Fq "$marker" "$WORK_DIR/marked-$marker.log"
done

# Intentional TestLab provisioning variables must not trip the test-hook scan.
TESTLAB_COPY="$WORK_DIR/o3k-testlab-namespace"
cp "${RELEASE_BINS[0]}" "$TESTLAB_COPY"
strip --strip-unneeded "$TESTLAB_COPY"
printf '\nO3K_TESTLAB_PROFILE\nO3K_TESTLAB_STATE_ROOT\n' >>"$TESTLAB_COPY"
bash "$CHECKER" "$TESTLAB_COPY"

# Non-ELF and zero-byte executables cannot be scanned and must be rejected.
ZERO_BYTE="$WORK_DIR/zero-byte-executable"
: >"$ZERO_BYTE"
chmod 0755 "$ZERO_BYTE"
if bash "$CHECKER" "$ZERO_BYTE" >"$WORK_DIR/zero-byte.log" 2>&1; then
  echo "release fault-hook guard accepted a zero-byte executable" >&2
  exit 1
fi
grep -Fq 'not an ELF binary' "$WORK_DIR/zero-byte.log"

SCRIPT_FIXTURE="$WORK_DIR/script-executable"
printf '#!/usr/bin/env bash\nexit 0\n' >"$SCRIPT_FIXTURE"
chmod 0755 "$SCRIPT_FIXTURE"
if bash "$CHECKER" "$SCRIPT_FIXTURE" >"$WORK_DIR/script.log" 2>&1; then
  echo "release fault-hook guard accepted a non-ELF script" >&2
  exit 1
fi
grep -Fq 'not an ELF binary' "$WORK_DIR/script.log"

# An ELF whose strings scan produces no output must also fail closed.
EMPTY_STRINGS_PATH="$WORK_DIR/path-with-empty-strings"
mkdir -p "$EMPTY_STRINGS_PATH"
cat >"$EMPTY_STRINGS_PATH/strings" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod 0755 "$EMPTY_STRINGS_PATH/strings"
if PATH="$EMPTY_STRINGS_PATH:$PATH" bash "$CHECKER" "${RELEASE_BINS[0]}" \
    >"$WORK_DIR/empty-strings.log" 2>&1; then
  echo "release fault-hook guard accepted an empty strings scan" >&2
  exit 1
fi
grep -Fq 'empty scan output' "$WORK_DIR/empty-strings.log"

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

# Full verification fails closed when required release executables are absent
# or not executable; integrity-only remains available for partial bundles.
PARTIAL="$WORK_DIR/partial-bundle"
mkdir -p "$PARTIAL/docs"
printf 'documentation\n' >"$PARTIAL/docs/README"
rehash_bundle "$PARTIAL"
bash "$ROOT_DIR/packaging/verify-release-bundle.sh" "$PARTIAL" --integrity-only
if bash "$ROOT_DIR/packaging/verify-release-bundle.sh" "$PARTIAL" \
    >"$WORK_DIR/partial-full.log" 2>&1; then
  echo "full bundle verifier accepted a bundle without bin/" >&2
  exit 1
fi
grep -Fq 'missing required executable bin/o3k' "$WORK_DIR/partial-full.log"

MISSING_O3KD="$WORK_DIR/missing-o3kd"
mkdir -p "$MISSING_O3KD/bin"
cp "$PACKAGE/bin/o3k" "$MISSING_O3KD/bin/o3k"
rehash_bundle "$MISSING_O3KD"
if bash "$ROOT_DIR/packaging/verify-release-bundle.sh" "$MISSING_O3KD" \
    >"$WORK_DIR/missing-o3kd.log" 2>&1; then
  echo "full bundle verifier accepted a bundle without bin/o3kd" >&2
  exit 1
fi
grep -Fq 'missing required executable bin/o3kd' "$WORK_DIR/missing-o3kd.log"

NONEXEC_O3KD="$WORK_DIR/nonexec-o3kd"
mkdir -p "$NONEXEC_O3KD/bin"
cp "$PACKAGE/bin/o3k" "$NONEXEC_O3KD/bin/o3k"
printf '#!/usr/bin/env bash\nexit 0\n' >"$NONEXEC_O3KD/bin/o3kd"
chmod 0644 "$NONEXEC_O3KD/bin/o3kd"
rehash_bundle "$NONEXEC_O3KD"
if bash "$ROOT_DIR/packaging/verify-release-bundle.sh" "$NONEXEC_O3KD" \
    >"$WORK_DIR/nonexec-o3kd.log" 2>&1; then
  echo "full bundle verifier accepted a non-executable bin/o3kd" >&2
  exit 1
fi
grep -Fq 'missing required executable bin/o3kd' "$WORK_DIR/nonexec-o3kd.log"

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

echo "release fault-hook guards passed"
