#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# The DAC identity checks below execute as the packaged service accounts.  A
# root-owned 0750 /tmp (common on hardened hosts) would make those checks fail
# before the fixture's ownership policy is exercised.  Root can therefore use
# the world-traversable /var/tmp default, while an unprivileged CI runner must
# use /tmp: the installer deliberately rejects every /var/* data path for a
# non-root caller.  O3K_PACKAGING_TEST_ROOT remains an explicit override for
# hardened runners and local sandboxes.
if [[ -n "${O3K_PACKAGING_TEST_ROOT:-}" ]]; then
  PACKAGING_TEST_ROOT="$O3K_PACKAGING_TEST_ROOT"
elif [[ "$EUID" -eq 0 ]]; then
  PACKAGING_TEST_ROOT=/var/tmp
else
  PACKAGING_TEST_ROOT=/tmp
fi
WORK_DIR="$(mktemp -d "${PACKAGING_TEST_ROOT%/}/o3k-packaging.XXXXXX")"
trap 'rm -rf -- "${WORK_DIR}"' EXIT

# Topology admission is explicit and must fail before any target mutation.
for invalid_args in \
  "--role unknown" \
  "--role compute --profile fake" \
  "--role compute --profile libvirt" \
  "--controller-endpoint http://controller.example:50051" \
  "--controller-endpoint https://:50051" \
  "--authorized-agent block-a=not-a-fingerprint"; do
  if bash "$ROOT_DIR/packaging/install.sh" $invalid_args --noninteractive; then
    echo "installer accepted invalid topology admission: $invalid_args" >&2
    exit 1
  fi
done
if bash "$ROOT_DIR/packaging/install.sh" --role compute --profile libvirt \
  --agent-id compute-a --controller-ca "$WORK_DIR/missing-ca.pem" \
  --prefix "$WORK_DIR/compute-prefix" --data-dir "$WORK_DIR/compute-data" \
  --config-dir "$WORK_DIR/compute-config" --log-dir "$WORK_DIR/compute-log"; then
  echo "installer accepted compute role without a controller CA and enrollment token file" >&2
  exit 1
fi
[[ ! -e "$WORK_DIR/compute-prefix" && ! -e "$WORK_DIR/compute-data" && ! -e "$WORK_DIR/compute-config" ]]

# EA candidate P13.7 IaC witness wrapper/validator mock contract (issue #1437).
# Pure bash/python with mock bundle and harness; runs before cargo builds.
bash "$ROOT_DIR/tests/ea-qualification/test-candidate-iac-witness.sh"

# Remote compute enrollment admission, secret hygiene, and idempotent retry
# orchestration (issue #1425 / ADR-0194). Runs before cargo binary builds.
bash "$ROOT_DIR/tests/remote-compute-installer.sh"

# ADR-0194 campaign orchestrator preflight, token-stream hygiene, and failure
# evidence contracts with mocked transport (issue #1432). Runs before cargo.
bash "$ROOT_DIR/tests/ea-qualification/test-remote-campaign-install.sh"

# Candidate acceptance matrix generator/verifier invariants (issue #1433).
# Pure Python/bash; runs before any cargo binary builds.
bash "$ROOT_DIR/tests/ea-qualification/test-candidate-acceptance-matrix.sh"

# LVM interruption guest runner mock campaign and evidence validator self-tests
# (issue #1436). Unprivileged pure bash/python; runs before cargo builds.
bash "$ROOT_DIR/tests/ea-installer-lvm-interruption-guest-test.sh"

# Reviewed remote-enrollment wiring is explicit and opt-in. Keep the guard
# anchored to the production TLS/config entry points and all three canonical
# authorities so an unintended listener cannot pass through a stale negative
# grep, while the accepted composition wiring remains valid.
#
# Current transport contract (ADR-0194): the installer may configure the
# loopback local-enrollment listener, while the remote management listener is
# written only by the explicit O3K_EA_REMOTE_ENROLLMENT opt-in branch below.
# The privileged API TLS listener is not installer-managed exposure, so any
# reintroduction is rejected instead of matching one stale address literal.
if grep -Fq 'O3K_API_TLS_LISTEN_ADDR' "$ROOT_DIR/packaging/install.sh"; then
  echo "install.sh exposes the privileged API TLS listener; remote enrollment must use the explicitly gated transport" >&2
  exit 1
fi
if ! grep -Fq 'O3K_ENROLLMENT_LISTEN_ADDR=127.0.0.1:19443' "$ROOT_DIR/packaging/install.sh"; then
  echo "install.sh does not keep the local enrollment listener on loopback" >&2
  exit 1
fi
grep -Fq 'remote authenticated listener remains disabled' "$ROOT_DIR/packaging/install.sh"
# Default-off/explicit-opt-in wiring: anchor the complete guard line, require
# the only opt-in assignment (value 1, quoted or not) inside that branch, and
# reject any assignment/default of the variable outside it.
if ! python3 - "$ROOT_DIR/packaging/install.sh" <<'PY'
from pathlib import Path
import re
import sys

local_guard = '  if [[ "$EA_INSTALL" == 1 ]]; then'
local_comment = (
    '  # Only authenticated EA installs have the root-owned issuer socket. C1\n'
    '  # must never inherit these listener settings from a shared environment.\n'
)
local_signer = (
    '    O3K_ENROLLMENT_SIGNER='
    '"${O3K_ENROLLMENT_SIGNER:-/run/o3k/enrollment-issuer.sock}"'
)
local_listener = 'O3K_ENROLLMENT_LISTEN_ADDR=127.0.0.1:19443'
local_block_error = (
    "local enrollment listener is not inside the uniquely identified "
    "local-enrollment block"
)


def validate(installer):
    lines = installer.splitlines()

    guard_line = '  if [[ "$EA_INSTALL" == 1 && "${O3K_EA_REMOTE_ENROLLMENT:-0}" == 1 ]]; then'
    assert lines.count(guard_line) == 1, \
        "explicit EA remote-enrollment guard is missing or ambiguous"
    remote_branch = installer.index(guard_line + '\n')
    branch_end = installer.index('\n  fi\n', remote_branch)
    branch_body = installer[remote_branch:branch_end]
    outside_branch = installer[:remote_branch] + installer[branch_end:]

    assignments = list(re.finditer(
        r'O3K_EA_REMOTE_ENROLLMENT\s*=\s*([^\s"\\]+)', installer))
    assert len(assignments) == 1, \
        "unexpected O3K_EA_REMOTE_ENROLLMENT assignment(s)"
    assert assignments[0].group(1) == '1', \
        "opt-in assignment does not enable remote enrollment"
    assert remote_branch < assignments[0].start() < branch_end, \
        "remote-enrollment opt-in assignment escaped the explicit opt-in branch"
    assert not re.search(r'O3K_EA_REMOTE_ENROLLMENT\s*=', outside_branch), \
        "O3K_EA_REMOTE_ENROLLMENT is assigned outside the explicit opt-in branch"
    assert not re.search(r'\$\{O3K_EA_REMOTE_ENROLLMENT:[-+?=]', outside_branch), \
        "O3K_EA_REMOTE_ENROLLMENT has a default outside the explicit opt-in branch"

    assert installer.count('O3K_ENROLLMENT_LISTEN_ADDR') == 1, \
        "local enrollment listener setting is missing or ambiguous"
    assert installer.count(local_listener) == 1, \
        "local enrollment listener is not the loopback transport"
    listener_pos = installer.index(local_listener)
    assert listener_pos < remote_branch, \
        "local enrollment listener escaped its local-enrollment block"

    # Identify the local-enrollment block by its unique authenticated-issuer
    # comment and signer default, not by whichever generic EA_INSTALL guard
    # happens to be nearest to the listener.
    assert installer.count(local_comment) == 1, \
        "unique local-enrollment comment is missing or ambiguous"
    assert installer.count(local_signer) == 1, \
        "unique local-enrollment signer default is missing or ambiguous"
    signer_pos = installer.index(local_signer)
    local_guards = [m.start() for m in re.finditer(
        r'^' + re.escape(local_guard) + r'$', installer, re.M)]
    assert local_guards, "local EA enrollment block guard is missing"
    local_start = max(p for p in local_guards if p < signer_pos)
    local_end = installer.index('\n  fi\n', local_start)
    assert local_start < signer_pos < local_end, \
        "local-enrollment signer is not inside its EA local-enrollment block"
    assert installer[:local_start].endswith(local_comment), \
        "local-enrollment signer block is not anchored to the unique local comment"
    local_block = installer[local_start:local_end]
    assert local_signer in local_block, \
        "local-enrollment signer is not in the uniquely identified block"
    assert local_start < listener_pos < local_end, local_block_error
    assert local_listener in local_block, local_block_error
    outside_local_block = installer[:local_start] + installer[local_end:]
    assert 'O3K_ENROLLMENT_LISTEN_ADDR' not in outside_local_block, \
        "O3K_ENROLLMENT_LISTEN_ADDR is configured outside the EA local-enrollment block"
    assert 'O3K_ENROLLMENT_LISTEN_ADDR' not in branch_body, \
        "remote opt-in branch unexpectedly reconfigures the local enrollment listener"

    assert 'O3K_REMOTE_ENROLLMENT_LISTEN_ADDR' in branch_body, \
        "remote-enrollment listener is not wired by the explicit opt-in branch"
    for setting in ('O3K_REMOTE_ENROLLMENT_LISTEN_ADDR', 'O3K_API_TLS_LISTEN_ADDR'):
        assert setting not in outside_branch, \
            f"{setting} is configured outside the explicit remote-enrollment branch"


validate(Path(sys.argv[1]).read_text())

# Mutation check: relocating only the loopback listener into an earlier generic
# EA_INSTALL block (the release-provenance block) must fail the unique-block
# anchor above rather than passing against the nearest generic guard.
mutated_lines = Path(sys.argv[1]).read_text().splitlines(keepends=True)
signer_index = next(
    index for index, line in enumerate(mutated_lines)
    if local_signer in line
)
guard_indexes = [
    index for index, line in enumerate(mutated_lines)
    if line.rstrip('\n') == local_guard
]
local_guard_index = max(index for index in guard_indexes if index < signer_index)
earlier_guards = [index for index in guard_indexes if index < local_guard_index]
assert earlier_guards, "mutation fixture has no earlier generic EA_INSTALL block"
listener_index = next(
    index for index, line in enumerate(mutated_lines)
    if local_listener in line
)
listener_line = mutated_lines.pop(listener_index)
mutated_lines.insert(earlier_guards[-1] + 1, listener_line)
try:
    validate(''.join(mutated_lines))
except AssertionError as error:
    assert str(error) == local_block_error, (
        f"relocated listener failed for the wrong reason: {error}"
    )
else:
    raise AssertionError(
        "relocating the local listener to an earlier EA_INSTALL block was not rejected"
    )
PY
then
  echo "install.sh does not keep EA remote enrollment default-off/explicit-opt-in" >&2
  exit 1
fi
grep -Fq 'tls_configurations_from_environment' "$ROOT_DIR/bins/o3kd/src/main.rs"
grep -Fq 'remote_listener::serve' "$ROOT_DIR/bins/o3kd/src/main.rs"
grep -Fq 'remote_enrollment_opted_in' "$ROOT_DIR/bins/o3kd/src/remote_listener.rs"
grep -Fq '.with_remote_enrollment_workflow(' "$ROOT_DIR/bins/o3kd/src/composition/mod.rs"
grep -Fq '.with_remote_credential_authority(' "$ROOT_DIR/bins/o3kd/src/composition/mod.rs"
grep -Fq '.with_host_replacement_workflow(' "$ROOT_DIR/bins/o3kd/src/composition/mod.rs"

BINARY="${O3K_PACKAGING_BINARY:-${ROOT_DIR}/target/debug/o3kd}"
if [[ ! -x "$BINARY" ]]; then
  cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --bin o3kd >/dev/null
fi
[[ -x "$BINARY" ]] || { echo "packaging test binary is missing: $BINARY" >&2; exit 2; }
# The installer's repo-tree fallback would build o3k in release mode inside
# every install run; prebuild once and pass --o3k-binary so this test stays
# deterministic and fast (the fallback itself remains the dev-install path).
O3K_BINARY="${O3K_PACKAGING_O3K_BINARY:-${ROOT_DIR}/target/release/o3k}"
if [[ ! -x "$O3K_BINARY" ]]; then
  cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" --bin o3k >/dev/null
fi
[[ -x "$O3K_BINARY" ]] || { echo "packaging o3k test binary is missing: $O3K_BINARY" >&2; exit 2; }

# Disk-space evidence is a safety precondition, not an optional diagnostic.
# A command that exits successfully without producing a parseable df row must
# fail closed instead of allowing installation to continue.
mkdir -p "$WORK_DIR/fake-preflight-bin"
cat >"$WORK_DIR/fake-preflight-bin/df" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$WORK_DIR/fake-preflight-bin/df"
if PATH="$WORK_DIR/fake-preflight-bin:/usr/bin:/bin" \
  bash "$ROOT_DIR/packaging/preflight.sh" --profile fake; then
  echo "preflight accepted missing disk-space evidence" >&2
  exit 1
fi
mkdir -p "$WORK_DIR/custom-data" "$WORK_DIR/path-preflight-bin"
cat >"$WORK_DIR/path-preflight-bin/df" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"${DF_PATH_LOG:?}"
printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\n'
printf '/dev/test 1000000 0 100000 1%% /custom\n'
EOF
chmod +x "$WORK_DIR/path-preflight-bin/df"
if PATH="$WORK_DIR/path-preflight-bin:/usr/bin:/bin" DF_PATH_LOG="$WORK_DIR/df-path.log" \
  bash "$ROOT_DIR/packaging/preflight.sh" --profile fake --data-dir "$WORK_DIR/custom-data/nested"; then
  echo "preflight accepted low space on the configured data filesystem" >&2
  exit 1
fi
grep -Fq -- "$WORK_DIR/custom-data" "$WORK_DIR/df-path.log"

# Invalid installation paths must be rejected before the installer creates a
# partial prefix or state directory.
(cd "$WORK_DIR" && if bash "$ROOT_DIR/packaging/install.sh" \
    --profile fake --noninteractive --binary "$BINARY" \
    --prefix relative-prefix --data-dir "$WORK_DIR/data" \
    --config-dir "$WORK_DIR/config" --log-dir "$WORK_DIR/log"; then
  echo "installer accepted a relative prefix" >&2
  exit 1
fi)
[[ ! -e "$WORK_DIR/relative-prefix" ]]
for dot_path in "$WORK_DIR/./dot-prefix" "$WORK_DIR/../dot-prefix"; do
  if bash "$ROOT_DIR/packaging/install.sh" \
      --profile fake --noninteractive --binary "$BINARY" \
      --prefix "$dot_path" --data-dir "$WORK_DIR/dot-data" \
      --config-dir "$WORK_DIR/dot-config" --log-dir "$WORK_DIR/dot-log"; then
    echo "installer accepted a lexical dot component: $dot_path" >&2
    exit 1
  fi
done
[[ ! -e "$WORK_DIR/dot-prefix" && ! -e "$WORK_DIR/dot-data" && ! -e "$WORK_DIR/dot-config" ]]
mkdir -p "$WORK_DIR/symlink-target"
ln -s "$WORK_DIR/symlink-target" "$WORK_DIR/symlink-data"
if bash "$ROOT_DIR/packaging/install.sh" \
    --profile fake --noninteractive --binary "$BINARY" \
    --prefix "$WORK_DIR/symlink-prefix" --data-dir "$WORK_DIR/symlink-data" \
    --config-dir "$WORK_DIR/symlink-config" --log-dir "$WORK_DIR/symlink-log"; then
  echo "installer accepted a symlink data directory" >&2
  exit 1
fi
[[ ! -e "$WORK_DIR/symlink-prefix" && ! -e "$WORK_DIR/symlink-config" ]]

mkdir -p "$WORK_DIR/symlink-parent-target"
ln -s "$WORK_DIR/symlink-parent-target" "$WORK_DIR/symlink-parent"
if bash "$ROOT_DIR/packaging/install.sh" \
    --profile fake --noninteractive --binary "$BINARY" \
    --prefix "$WORK_DIR/symlink-parent/prefix" --data-dir "$WORK_DIR/symlink-parent/data" \
    --config-dir "$WORK_DIR/symlink-parent/config" --log-dir "$WORK_DIR/symlink-parent/log"; then
  echo "installer accepted a symlink installation path component" >&2
  exit 1
fi
[[ ! -e "$WORK_DIR/symlink-parent-target/prefix" && ! -e "$WORK_DIR/symlink-parent-target/data" ]]

mkdir -p "$WORK_DIR/preexisting"
printf 'keep me\n' >"$WORK_DIR/preexisting/user-data"
if bash "$ROOT_DIR/packaging/install.sh" \
    --profile fake --noninteractive --binary "$BINARY" \
    --prefix "$WORK_DIR/prefix" --data-dir "$WORK_DIR/preexisting" \
    --config-dir "$WORK_DIR/config" --log-dir "$WORK_DIR/log"; then
  echo "installer claimed a populated unowned directory" >&2
  exit 1
fi
[[ -f "$WORK_DIR/preexisting/user-data" ]]

mkdir -p "$WORK_DIR/symlink-bin-target" "$WORK_DIR/symlink-bin-prefix"
ln -s "$WORK_DIR/symlink-bin-target" "$WORK_DIR/symlink-bin-prefix/bin"
if bash "$ROOT_DIR/packaging/install.sh" \
    --profile fake --noninteractive --binary "$BINARY" \
    --prefix "$WORK_DIR/symlink-bin-prefix" --data-dir "$WORK_DIR/symlink-bin-data" \
    --config-dir "$WORK_DIR/symlink-bin-config" --log-dir "$WORK_DIR/symlink-bin-log"; then
  echo "installer accepted a symlinked prefix/bin directory" >&2
  exit 1
fi
[[ -z "$(find "$WORK_DIR/symlink-bin-target" -mindepth 1 -print -quit)" ]]

mkdir -p "$WORK_DIR/foreign-prefix/bin" "$WORK_DIR/foreign-prefix/share/o3k"
printf 'foreign binary\n' >"$WORK_DIR/foreign-prefix/bin/o3kd"
printf 'foreign helper\n' >"$WORK_DIR/foreign-prefix/share/o3k/reset.sh"
if bash "$ROOT_DIR/packaging/install.sh" \
    --profile fake --noninteractive --binary "$BINARY" \
    --prefix "$WORK_DIR/foreign-prefix" --data-dir "$WORK_DIR/foreign-data" \
    --config-dir "$WORK_DIR/foreign-config" --log-dir "$WORK_DIR/foreign-log"; then
  echo "installer overwrote foreign O3K-named files" >&2
  exit 1
fi
grep -Fqx 'foreign binary' "$WORK_DIR/foreign-prefix/bin/o3kd"
grep -Fqx 'foreign helper' "$WORK_DIR/foreign-prefix/share/o3k/reset.sh"

mkdir -p "$WORK_DIR/foreign-uninstall-prefix/bin" "$WORK_DIR/foreign-uninstall-prefix/share/o3k"
printf 'foreign binary\n' >"$WORK_DIR/foreign-uninstall-prefix/bin/o3kd"
if bash "$ROOT_DIR/packaging/uninstall.sh" \
    --prefix "$WORK_DIR/foreign-uninstall-prefix" --data-dir "$WORK_DIR/foreign-uninstall-data" \
    --config-dir "$WORK_DIR/foreign-uninstall-config" --log-dir "$WORK_DIR/foreign-uninstall-log"; then
  echo "uninstall removed files without an ownership manifest" >&2
  exit 1
fi
grep -Fqx 'foreign binary' "$WORK_DIR/foreign-uninstall-prefix/bin/o3kd"

bash "$ROOT_DIR/packaging/install.sh" \
  --profile fake --noninteractive --binary "$BINARY" --o3k-binary "$O3K_BINARY" \
  --prefix "$WORK_DIR/prefix" --data-dir "$WORK_DIR/data" \
  --config-dir "$WORK_DIR/config" --log-dir "$WORK_DIR/log"
grep -Fqx "o3k-installed-v1 prefix=$WORK_DIR/prefix" "$WORK_DIR/prefix/share/o3k/.o3k-installed"
grep -Fqx 'bin/o3kd' "$WORK_DIR/prefix/share/o3k/.o3k-installed"
grep -Fqx 'bin/o3k' "$WORK_DIR/prefix/share/o3k/.o3k-installed"
if grep -Fqx 'bin/o3k-enrollment-issuer' "$WORK_DIR/prefix/share/o3k/.o3k-installed"; then
  echo "non-EA install unexpectedly records the EA enrollment issuer in its ownership manifest" >&2
  exit 1
fi
[[ -x "$WORK_DIR/prefix/bin/o3k" ]]
# Repo-tree installs have no release bundle: the bundle-root provenance files
# (manifest.json, SHA256SUMS) are bundle-only and must not be invented here.
# They must be absent from both the ownership manifest and the installed tree:
# a ledger entry would let a later operator file at the same path be treated as
# installer-owned.
if grep -Fqx 'share/o3k/release-manifest.json' "$WORK_DIR/prefix/share/o3k/.o3k-installed"; then
  echo "repo-tree ownership manifest claims bundle provenance file: share/o3k/release-manifest.json" >&2
  exit 1
fi
if grep -Fqx 'share/o3k/SHA256SUMS' "$WORK_DIR/prefix/share/o3k/.o3k-installed"; then
  echo "repo-tree ownership manifest claims bundle provenance file: share/o3k/SHA256SUMS" >&2
  exit 1
fi
[[ ! -e "$WORK_DIR/prefix/share/o3k/release-manifest.json" && ! -e "$WORK_DIR/prefix/share/o3k/SHA256SUMS" ]]
# The fake profile keeps the configuration default: the generated daemon env
# must not override O3K_PROVIDER (config default `fake`,
# crates/o3k-config/src/lib.rs).
if grep -q '^O3K_PROVIDER=' "$WORK_DIR/config/o3kd.env"; then
  echo "fake-profile env unexpectedly overrides O3K_PROVIDER" >&2
  exit 1
fi

# EA enrollment artifacts are valid ownership entries and uninstall removes
# only the files named by the bounded ownership manifest.
EA_LEDGER_PREFIX="$WORK_DIR/ea-ledger-prefix"
mkdir -p "$EA_LEDGER_PREFIX/bin" "$EA_LEDGER_PREFIX/share/o3k"
printf 'issuer binary\n' >"$EA_LEDGER_PREFIX/bin/o3k-enrollment-issuer"
printf 'issuer service\n' >"$EA_LEDGER_PREFIX/share/o3k/o3k-enrollment-issuer@.service"
printf 'issuer socket\n' >"$EA_LEDGER_PREFIX/share/o3k/o3k-enrollment-issuer.socket"
cat >"$EA_LEDGER_PREFIX/share/o3k/.o3k-installed" <<EOF
o3k-installed-v1 prefix=$EA_LEDGER_PREFIX
bin/o3k-enrollment-issuer
share/o3k/o3k-enrollment-issuer@.service
share/o3k/o3k-enrollment-issuer.socket
EOF
bash "$ROOT_DIR/packaging/uninstall.sh" \
  --prefix "$EA_LEDGER_PREFIX" --data-dir "$WORK_DIR/ea-ledger-data" \
  --config-dir "$WORK_DIR/ea-ledger-config" --log-dir "$WORK_DIR/ea-ledger-log"
[[ ! -e "$EA_LEDGER_PREFIX/bin/o3k-enrollment-issuer" ]]
[[ ! -e "$EA_LEDGER_PREFIX/share/o3k/o3k-enrollment-issuer@.service" ]]
[[ ! -e "$EA_LEDGER_PREFIX/share/o3k/o3k-enrollment-issuer.socket" ]]

# An operator-provided backup trust document is validated fail-closed before
# any installation state is created. The installer never writes the document.
prepare_trust_config() { # prepare_trust_config <dir> <dir-mode> <file-mode>
  local dir="$1" dir_mode="$2" file_mode="$3"
  mkdir -p "$dir"
  printf 'o3k-owned-v1 path=%s\n' "$dir" >"$dir/.o3k-owned"
  cp "$ROOT_DIR/packaging/backup-trust.example.json" "$dir/backup-trust.json"
  chmod "$file_mode" "$dir/backup-trust.json"
  chmod "$dir_mode" "$dir"
}

TRUST_CONFIG_DIR="$WORK_DIR/trust-config"
prepare_trust_config "$TRUST_CONFIG_DIR" 0755 0600
bash "$ROOT_DIR/packaging/install.sh" \
  --profile fake --noninteractive --binary "$BINARY" --o3k-binary "$O3K_BINARY" \
  --prefix "$WORK_DIR/trust-prefix" --data-dir "$WORK_DIR/trust-data" \
  --config-dir "$TRUST_CONFIG_DIR" --log-dir "$WORK_DIR/trust-log"
[[ -f "$TRUST_CONFIG_DIR/backup-trust.json" ]]

for invalid_mode in 0644 0660; do
  BAD_TRUST_DIR="$WORK_DIR/trust-bad-mode-$invalid_mode"
  prepare_trust_config "$BAD_TRUST_DIR" 0755 "$invalid_mode"
  if bash "$ROOT_DIR/packaging/install.sh" \
      --profile fake --noninteractive --binary "$BINARY" --o3k-binary "$O3K_BINARY" \
      --prefix "$WORK_DIR/trust-bad-prefix-$invalid_mode" \
      --data-dir "$WORK_DIR/trust-bad-data-$invalid_mode" \
      --config-dir "$BAD_TRUST_DIR" --log-dir "$WORK_DIR/trust-bad-log-$invalid_mode"; then
    echo "installer accepted a backup trust document with mode $invalid_mode" >&2
    exit 1
  fi
  [[ ! -e "$WORK_DIR/trust-bad-prefix-$invalid_mode" ]]
done

SYMLINK_TRUST_DIR="$WORK_DIR/trust-symlink"
prepare_trust_config "$SYMLINK_TRUST_DIR" 0755 0600
rm -f "$SYMLINK_TRUST_DIR/backup-trust.json"
ln -s "$ROOT_DIR/packaging/backup-trust.example.json" "$SYMLINK_TRUST_DIR/backup-trust.json"
if bash "$ROOT_DIR/packaging/install.sh" \
    --profile fake --noninteractive --binary "$BINARY" --o3k-binary "$O3K_BINARY" \
    --prefix "$WORK_DIR/trust-symlink-prefix" --data-dir "$WORK_DIR/trust-symlink-data" \
    --config-dir "$SYMLINK_TRUST_DIR" --log-dir "$WORK_DIR/trust-symlink-log"; then
  echo "installer accepted a symlinked backup trust document" >&2
  exit 1
fi
[[ ! -e "$WORK_DIR/trust-symlink-prefix" ]]

if [[ "$EUID" -eq 0 ]]; then
  FOREIGN_TRUST_DIR="$WORK_DIR/trust-foreign"
  prepare_trust_config "$FOREIGN_TRUST_DIR" 0755 0600
  chown 65534:65534 "$FOREIGN_TRUST_DIR/backup-trust.json"
  if bash "$ROOT_DIR/packaging/install.sh" \
      --profile fake --noninteractive --binary "$BINARY" --o3k-binary "$O3K_BINARY" \
      --prefix "$WORK_DIR/trust-foreign-prefix" --data-dir "$WORK_DIR/trust-foreign-data" \
      --config-dir "$FOREIGN_TRUST_DIR" --log-dir "$WORK_DIR/trust-foreign-log"; then
    echo "installer accepted a foreign-owned backup trust document" >&2
    exit 1
  fi
  [[ ! -e "$WORK_DIR/trust-foreign-prefix" ]]
fi

WRITABLE_CONFIG_DIR="$WORK_DIR/trust-writable-config"
prepare_trust_config "$WRITABLE_CONFIG_DIR" 0770 0600
if bash "$ROOT_DIR/packaging/install.sh" \
    --profile fake --noninteractive --binary "$BINARY" --o3k-binary "$O3K_BINARY" \
    --prefix "$WORK_DIR/trust-writable-prefix" --data-dir "$WORK_DIR/trust-writable-data" \
    --config-dir "$WRITABLE_CONFIG_DIR" --log-dir "$WORK_DIR/trust-writable-log"; then
  echo "installer accepted a group-writable configuration directory" >&2
  exit 1
fi
[[ ! -e "$WORK_DIR/trust-writable-prefix" ]]

# Uninstall must apply the same path boundary as install. A dot component
# resolving to the installed prefix must be rejected before any helper or
# binary is removed.
if bash "$ROOT_DIR/packaging/uninstall.sh" \
    --prefix "$WORK_DIR/./prefix" --data-dir "$WORK_DIR/data" \
    --config-dir "$WORK_DIR/config" --log-dir "$WORK_DIR/log"; then
  echo "uninstall accepted a lexical dot component in its prefix" >&2
  exit 1
fi
[[ -x "$WORK_DIR/prefix/bin/o3kd" && -x "$WORK_DIR/prefix/bin/o3k" \
  && -f "$WORK_DIR/prefix/share/o3k/uninstall.sh" ]]

# Purge targets must reject the same lexical path tricks as install targets;
# otherwise ownership checks could be applied to a resolved directory outside
# the requested path.
mkdir -p "$WORK_DIR/purge-target"
ln -s "$WORK_DIR/purge-target" "$WORK_DIR/purge-link"
for unsafe_path in "$WORK_DIR/./purge-target" "$WORK_DIR/purge-link/state"; do
  if bash "$ROOT_DIR/packaging/uninstall.sh" --purge --yes \
      --prefix "$WORK_DIR/prefix" --data-dir "$unsafe_path" \
      --config-dir "$WORK_DIR/purge-config" --log-dir "$WORK_DIR/purge-log"; then
    echo "uninstall accepted an unsafe purge target: $unsafe_path" >&2
    exit 1
  fi
done
[[ -d "$WORK_DIR/purge-target" ]]

mkdir -p "$WORK_DIR/fake-bin"
cat >"$WORK_DIR/fake-bin/systemctl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$SYSTEMCTL_LOG"
EOF
chmod +x "$WORK_DIR/fake-bin/systemctl"
PATH="$WORK_DIR/fake-bin:$PATH" SYSTEMCTL_LOG="$WORK_DIR/systemctl.log" \
  bash "$ROOT_DIR/packaging/reset.sh" --yes --data-dir "$WORK_DIR/./data" --log-dir "$WORK_DIR/log" && {
    echo "reset accepted a lexical dot component" >&2
    exit 1
  }
[[ ! -e "$WORK_DIR/systemctl.log" ]]
mkdir -p "$WORK_DIR/reset-parent-target" "$WORK_DIR/reset-final-target"
ln -s "$WORK_DIR/reset-parent-target" "$WORK_DIR/reset-parent"
ln -s "$WORK_DIR/reset-final-target" "$WORK_DIR/reset-final"
for unsafe_reset_path in "$WORK_DIR/reset-parent/data" "$WORK_DIR/reset-final"; do
  if PATH="$WORK_DIR/fake-bin:$PATH" SYSTEMCTL_LOG="$WORK_DIR/systemctl.log" \
      bash "$ROOT_DIR/packaging/reset.sh" --yes --data-dir "$unsafe_reset_path" --log-dir "$WORK_DIR/log"; then
    echo "reset accepted an unsafe path: $unsafe_reset_path" >&2
    exit 1
  fi
  [[ ! -e "$WORK_DIR/systemctl.log" ]]
done
PATH="$WORK_DIR/fake-bin:$PATH" SYSTEMCTL_LOG="$WORK_DIR/systemctl.log" \
  bash "$ROOT_DIR/packaging/reset.sh" --yes --data-dir "$WORK_DIR/data" --log-dir "$WORK_DIR/log"
printf 'foreign reset state\n' >"$WORK_DIR/data/foreign-canary"
if PATH="$WORK_DIR/fake-bin:$PATH" SYSTEMCTL_LOG="$WORK_DIR/systemctl.log" \
    bash "$ROOT_DIR/packaging/reset.sh" --yes --data-dir "$WORK_DIR/data" --log-dir "$WORK_DIR/log"; then
  echo "reset accepted unclassified foreign state" >&2
  exit 1
fi
[[ -f "$WORK_DIR/data/foreign-canary" ]]
rm -f -- "$WORK_DIR/data/foreign-canary"
grep -Fqx 'stop o3k-compute.service' "$WORK_DIR/systemctl.log"
grep -Fqx 'stop o3kd.service' "$WORK_DIR/systemctl.log"
[[ -f "$WORK_DIR/data/.o3k-owned" && -f "$WORK_DIR/log/.o3k-owned" ]]

# A custom-prefix/release-bundle uninstall must not operate on the host's
# systemd units. The rm sentinel fails if either unrelated unit is targeted;
# this keeps the assertion deterministic without creating files under /etc.
cat >"$WORK_DIR/fake-bin/rm" <<'EOF'
#!/usr/bin/env bash
for arg in "$@"; do
  case "$arg" in
    /etc/systemd/system/o3kd.service|/etc/systemd/system/o3k-compute.service)
      echo "unrelated system unit targeted: $arg" >&2
      exit 97
      ;;
  esac
done
exec /bin/rm "$@"
EOF
chmod +x "$WORK_DIR/fake-bin/rm"
: >"$WORK_DIR/systemctl.log"

printf '%s\n' 'foreign helper' >"$WORK_DIR/prefix/share/o3k/foreign-helper.sh"
PATH="$WORK_DIR/fake-bin:$PATH" SYSTEMCTL_LOG="$WORK_DIR/systemctl.log" \
  bash "$WORK_DIR/prefix/share/o3k/uninstall.sh" \
  --prefix "$WORK_DIR/prefix" --data-dir "$WORK_DIR/data" \
  --config-dir "$WORK_DIR/config" --log-dir "$WORK_DIR/log"
for file in o3kd.service o3k-compute.service reset.sh uninstall.sh diagnose.sh preflight.sh bootstrap-certs.sh; do
  [[ ! -e "$WORK_DIR/prefix/share/o3k/$file" ]] || { echo "uninstall left helper file: $file" >&2; exit 1; }
done
[[ ! -e "$WORK_DIR/prefix/bin/o3kd" && ! -e "$WORK_DIR/prefix/bin/o3k" \
  && ! -e "$WORK_DIR/prefix/bin/o3k-compute" ]]
[[ -f "$WORK_DIR/prefix/share/o3k/foreign-helper.sh" ]]
[[ -f "$WORK_DIR/data/.o3k-owned" && -f "$WORK_DIR/config/o3kd.env" && -f "$WORK_DIR/log/.o3k-owned" ]]
[[ ! -s "$WORK_DIR/systemctl.log" ]]

# Keep the destructive precondition ahead of any default-layout service
# mutation. This source-order assertion is portable and does not require
# creating foreign directories under /var/lib or /etc on the test host.
ownership_line="$(grep -n 'refusing purge of unowned path' "$ROOT_DIR/packaging/uninstall.sh" | head -n1 | cut -d: -f1)"
systemd_line="$(grep -n 'systemctl disable --now o3kd.service' "$ROOT_DIR/packaging/uninstall.sh" | head -n1 | cut -d: -f1)"
[[ -n "$ownership_line" && -n "$systemd_line" && "$ownership_line" -lt "$systemd_line" ]]

bash "$ROOT_DIR/packaging/install.sh" \
  --profile fake --noninteractive --binary "$BINARY" --o3k-binary "$O3K_BINARY" \
  --prefix "$WORK_DIR/purge-prefix" --data-dir "$WORK_DIR/purge-data" \
  --config-dir "$WORK_DIR/purge-config" --log-dir "$WORK_DIR/purge-log"
printf 'foreign state\n' >"$WORK_DIR/purge-data/foreign-canary"
if bash "$ROOT_DIR/packaging/uninstall.sh" --purge --yes \
  --prefix "$WORK_DIR/purge-prefix" --data-dir "$WORK_DIR/purge-data" \
  --config-dir "$WORK_DIR/purge-config" --log-dir "$WORK_DIR/purge-log"; then
  echo "purge removed or accepted unclassified foreign state" >&2
  exit 1
fi
[[ -f "$WORK_DIR/purge-data/foreign-canary" ]]
rm -f -- "$WORK_DIR/purge-data/foreign-canary"
# A same-path replacement of generated configuration is foreign state. Purge
# must preserve it even though the surrounding config directory is O3K-owned.
printf 'foreign configuration replacement\n' >"$WORK_DIR/purge-config/o3kd.env"
if bash "$ROOT_DIR/packaging/uninstall.sh" --purge --yes \
  --prefix "$WORK_DIR/purge-prefix" --data-dir "$WORK_DIR/purge-data" \
  --config-dir "$WORK_DIR/purge-config" --log-dir "$WORK_DIR/purge-log"; then
  echo "purge removed or accepted a replaced foreign config file" >&2
  exit 1
fi
[[ -f "$WORK_DIR/purge-config/o3kd.env" ]]
rm -f -- "$WORK_DIR/purge-config/o3kd.env"
bash "$ROOT_DIR/packaging/uninstall.sh" --purge --yes \
  --prefix "$WORK_DIR/purge-prefix" --data-dir "$WORK_DIR/purge-data" \
  --config-dir "$WORK_DIR/purge-config" --log-dir "$WORK_DIR/purge-log"
[[ ! -e "$WORK_DIR/purge-data" && ! -e "$WORK_DIR/purge-config" && ! -e "$WORK_DIR/purge-log" ]]

mkdir -p "$WORK_DIR/foreign-cert-target"
ln -s "$WORK_DIR/foreign-cert-target" "$WORK_DIR/foreign-cert-link"
if bash "$ROOT_DIR/packaging/bootstrap-certs.sh" --output-dir "$WORK_DIR/foreign-cert-link/tls" \
    --server-name o3k-control-plane --agent-id compute-agent; then
  echo "certificate bootstrap followed a symlinked output path" >&2
  exit 1
fi
[[ -z "$(find "$WORK_DIR/foreign-cert-target" -mindepth 1 -print -quit)" ]]

TLS_DIR="$WORK_DIR/certs-root/tls"
bash "$ROOT_DIR/packaging/bootstrap-certs.sh" \
  --output-dir "$TLS_DIR" --server-name o3k-control-plane --agent-id compute-agent
for file in ca.pem server.pem server-key.pem agent.pem agent-key.pem agent-id agent-fingerprint; do
  [[ -s "$TLS_DIR/$file" ]] || { echo "missing generated TLS file: $file" >&2; exit 1; }
done
openssl x509 -in "$TLS_DIR/server.pem" -noout -checkend 0
openssl x509 -in "$TLS_DIR/agent.pem" -noout -checkend 0
grep -q 'DNS:o3k-control-plane' <(openssl x509 -in "$TLS_DIR/server.pem" -noout -text)
grep -q 'URI:urn:o3k:compute:agent:compute-agent' <(openssl x509 -in "$TLS_DIR/agent.pem" -noout -text)
[[ "$(wc -c <"$TLS_DIR/agent-fingerprint")" -ge 64 ]]

EXTRA_TLS_DIR="$WORK_DIR/certs-extra/tls"
printf 'block-a\nblock-b\n' >"$WORK_DIR/extra-agent-ids"
bash "$ROOT_DIR/packaging/bootstrap-certs.sh" \
  --output-dir "$EXTRA_TLS_DIR" --server-name o3k-control-plane --agent-id compute-agent \
  --extra-agent-ids-file "$WORK_DIR/extra-agent-ids"
for extra_id in block-a block-b; do
  for file in agent.pem agent-key.pem agent-id agent-fingerprint; do
    [[ -s "$EXTRA_TLS_DIR/agents/$extra_id/$file" ]] \
      || { echo "missing generated extra TLS file: $extra_id/$file" >&2; exit 1; }
  done
  grep -q "URI:urn:o3k:compute:agent:$extra_id" \
    <(openssl x509 -in "$EXTRA_TLS_DIR/agents/$extra_id/agent.pem" -noout -text)
done
echo block-a >"$WORK_DIR/duplicate-extra-agent-ids"
echo block-a >>"$WORK_DIR/duplicate-extra-agent-ids"
if bash "$ROOT_DIR/packaging/bootstrap-certs.sh" \
    --output-dir "$WORK_DIR/certs-duplicate/tls" --server-name o3k-control-plane --agent-id compute-agent \
    --extra-agent-ids-file "$WORK_DIR/duplicate-extra-agent-ids"; then
  echo "certificate bootstrap accepted duplicate extra agent ids" >&2
  exit 1
fi

# The packaged real-libvirt profile runs the local agent provider
# (O3K_PROVIDER=agent, driven by o3k-compute.service): ADR-0086
# (docs/adr/ADR-0086-libvirt-profile-fail-closed.md) blocks the direct libvirt
# provider at daemon startup (ConfigError::DirectLibvirtProviderUnavailable),
# so install.sh must select the agent provider and never write
# O3K_PROVIDER=libvirt into the daemon env.
if ! grep -Fq '"O3K_PROVIDER=agent"' "$ROOT_DIR/packaging/install.sh"; then
  echo "install.sh libvirt profile does not select the agent provider" >&2
  exit 1
fi
if grep -Fq '"O3K_PROVIDER=libvirt"' "$ROOT_DIR/packaging/install.sh"; then
  echo "install.sh still writes the startup-blocked direct-libvirt provider" >&2
  exit 1
fi
# The daemon unit must not hardcode --listen-addr: it would override
# O3K_LISTEN_ADDR from /etc/o3k/o3kd.env and can conflict with other local
# services (the packaged libvirt profile sets 127.0.0.1:18080 in the env).
if grep -Fq -- '--listen-addr' "$ROOT_DIR/packaging/o3kd.service"; then
  echo "o3kd.service hardcodes --listen-addr" >&2
  exit 1
fi
if ! grep -Fq $'User=o3k-compute' "$ROOT_DIR/packaging/o3k-compute.service" || ! grep -Fq '/var/lib/o3k/compute' "$ROOT_DIR/packaging/o3k-compute.service"; then
  echo "compute service does not use a separate identity and state root" >&2
  exit 1
fi
if [[ "$(grep -Fc 'SupplementaryGroups=' "$ROOT_DIR/packaging/o3k-compute.service")" -ne 1 ]] || ! grep -Fq 'SupplementaryGroups=libvirt kvm' "$ROOT_DIR/packaging/o3k-compute.service"; then
  echo "compute service has an ambiguous or incomplete supplementary group boundary" >&2
  exit 1
fi
if ! grep -Fq 'refusing to reuse o3k account with host-execution groups' "$ROOT_DIR/packaging/install.sh"; then
  echo "installer does not reject unsafe reuse of a privileged control account" >&2
  exit 1
fi
if ! grep -Fq 'refusing to reuse o3k-compute account with unexpected group' "$ROOT_DIR/packaging/install.sh"; then
  echo "installer does not reject unexpected compute-account groups" >&2
  exit 1
fi
# The control-plane o3k account and separate o3k-compute account read the TLS
# material at runtime; install.sh makes the non-secret directory traversal
# explicit while keeping env files root-owned 0600. Private keys must be
# separately scoped to their service identities.
if ! grep -Fq 'chgrp root "$CONFIG_DIR"' "$ROOT_DIR/packaging/install.sh"; then
  echo "install.sh does not establish root ownership for config traversal" >&2
  exit 1
fi
if ! grep -Fq 'chmod 0755 "$CONFIG_DIR"' "$ROOT_DIR/packaging/install.sh" \
  || ! grep -Fq 'chgrp o3k-compute "$TLS_DIR/$file"' "$ROOT_DIR/packaging/install.sh" \
  || ! grep -Fq 'chgrp o3k "$TLS_DIR/$file"' "$ROOT_DIR/packaging/install.sh"; then
  echo "install.sh does not enforce split TLS private-key ownership" >&2
  exit 1
fi
# The installed backup trust document posture must stay fail-closed: regular
# file, root:o3k (installed layout), 0640/0600, and a non-writable config dir.
if ! grep -Fq 'validate_backup_trust_posture' "$ROOT_DIR/packaging/install.sh" \
  || ! grep -Fq 'refusing backup trust document ownership' "$ROOT_DIR/packaging/install.sh" \
  || ! grep -Fq 'refusing backup trust document mode' "$ROOT_DIR/packaging/install.sh" \
  || ! grep -Fq 'validate_config_directory_posture' "$ROOT_DIR/packaging/install.sh"; then
  echo "install.sh does not enforce the backup trust document posture" >&2
  exit 1
fi
# ADR-0146 (docs/adr/ADR-0146-agent-inventory-publication.md): the compute
# agent publishes Placement DISK_GB capacity from the operator's
# O3K_COMPUTE_MAX_DISK_GB declaration and defaults to 0 (the provider is
# Unavailable, every create 409s) when unset; the packaged libvirt install
# must declare the capacity so a clean install can schedule the E2E flavor
# (--disk 10), and must preserve an operator-pre-set value.
if ! grep -Fq 'O3K_COMPUTE_MAX_DISK_GB=30' "$ROOT_DIR/packaging/install.sh"; then
  echo "install.sh does not declare compute-agent disk capacity" >&2
  exit 1
fi
if ! grep -Fq '^O3K_COMPUTE_MAX_DISK_GB=' "$ROOT_DIR/packaging/install.sh"; then
  echo "install.sh does not preserve an operator-pre-set capacity value" >&2
  exit 1
fi
# Defect 6 (issue #90, clean Debian 12): libvirtd defaults to
# auth_unix_rw = "polkit" and org.libvirt.unix.manage requires
# auth_admin_keep, which the session-less o3k service account cannot satisfy
# (no polkit agent available) — the agent publishes zeroed capabilities and
# every create 409s. The packaged install must apply the policykit-1 rule
# granting ONLY user o3k the manage action (inert on hosts with an active
# auth_unix_rw = "none", e.g. Ubuntu 24.04).
if ! grep -Fq 'install_owned_system_file "$ROOT_DIR/packaging/50-o3k-libvirt.rules"' "$ROOT_DIR/packaging/install.sh" \
  || ! grep -Fq '/etc/polkit-1/rules.d/50-o3k-libvirt.rules 0644' "$ROOT_DIR/packaging/install.sh"; then
  echo "install.sh does not apply the libvirt polkit rule" >&2
  exit 1
fi
if ! grep -Fq 'org.libvirt.unix.manage" && subject.user === "o3k-compute"' "$ROOT_DIR/packaging/50-o3k-libvirt.rules"; then
  echo "packaged polkit rule does not grant org.libvirt.unix.manage to o3k-compute" >&2
  exit 1
fi
if grep -Fq 'rm -f -- /etc/systemd/system/o3kd.service' "$ROOT_DIR/packaging/uninstall.sh" \
  || grep -Fq 'rm -f -- /etc/polkit-1/rules.d/50-o3k-libvirt.rules' "$ROOT_DIR/packaging/uninstall.sh" \
  || ! grep -Fq 'remove_owned_system_file' "$ROOT_DIR/packaging/uninstall.sh"; then
  echo "uninstall does not content-fence fixed system files" >&2
  exit 1
fi
purge_inspection_line="$(grep -n 'assert_no_owned_host_state || exit 2' "$ROOT_DIR/packaging/uninstall.sh" | head -n1 | cut -d: -f1)"
purge_systemd_line="$(grep -n 'systemctl disable --now o3kd.service' "$ROOT_DIR/packaging/uninstall.sh" | head -n1 | cut -d: -f1)"
[[ -n "$purge_inspection_line" && -n "$purge_systemd_line" && "$purge_inspection_line" -lt "$purge_systemd_line" ]] \
  || { echo "purge does not inspect host state before service mutation" >&2; exit 1; }
for required_guard in 'refusing purge while O3K-owned libvirt domain exists' \
  'refusing purge while O3K-owned network link exists' \
  'refusing purge while O3K DHCP process exists'; do
  grep -Fq "$required_guard" "$ROOT_DIR/packaging/uninstall.sh" \
    || { echo "purge host-state guard is missing: $required_guard" >&2; exit 1; }
done

# The libvirt profile must not share private keys between the control-plane
# and host-execution identities. This is an executable DAC regression rather
# than a source-shape assertion: the compute account must be denied the
# server key, and o3kd must be denied the agent key.
if [[ "$EUID" -eq 0 ]] && id o3k >/dev/null 2>&1 && id o3k-compute >/dev/null 2>&1 \
  && command -v setpriv >/dev/null 2>&1; then
  chgrp o3k "$WORK_DIR"
  chmod 0755 "$WORK_DIR"
  tls_boundary="$WORK_DIR/tls-boundary"
  install -d -o root -g root -m 0755 "$tls_boundary"
  printf 'server-private-sentinel\n' >"$tls_boundary/server-key.pem"
  printf 'agent-private-sentinel\n' >"$tls_boundary/agent-key.pem"
  chown root:o3k "$tls_boundary/server-key.pem"
  chmod 0640 "$tls_boundary/server-key.pem"
  chown root:o3k-compute "$tls_boundary/agent-key.pem"
  chmod 0640 "$tls_boundary/agent-key.pem"
  if setpriv --reuid="$(id -u o3k-compute)" --regid="$(id -g o3k-compute)" \
      --clear-groups -- cat "$tls_boundary/server-key.pem" >/dev/null 2>&1; then
    echo "compute identity can read the control-plane private key" >&2
    exit 1
  fi
  if setpriv --reuid="$(id -u o3k)" --regid="$(id -g o3k)" \
      --clear-groups -- cat "$tls_boundary/agent-key.pem" >/dev/null 2>&1; then
    echo "control-plane identity can read the compute private key" >&2
    exit 1
  fi
  setpriv --reuid="$(id -u o3k)" --regid="$(id -g o3k)" \
    --clear-groups -- cat "$tls_boundary/server-key.pem" >/dev/null 2>&1 \
    || { echo "control-plane identity cannot read its server private key" >&2; exit 1; }
  setpriv --reuid="$(id -u o3k-compute)" --regid="$(id -g o3k-compute)" \
    --clear-groups -- cat "$tls_boundary/agent-key.pem" >/dev/null 2>&1 \
    || { echo "compute identity cannot read its agent private key" >&2; exit 1; }
fi
bash "$ROOT_DIR/tests/rootfs-cleanup.sh"
echo "packaging safety tests passed"
