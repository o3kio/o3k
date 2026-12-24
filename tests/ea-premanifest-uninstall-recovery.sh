#!/usr/bin/env bash
# Pre-manifest abort-state uninstall recovery for the bounded EA installer.
#
# The fixture creates only isolated prefix/config/data/log trees. A fake PATH
# guards against accidental host system-path deletion or systemctl mutation.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UNINSTALL="$ROOT/packaging/uninstall.sh"
TRANSACTION_HELPER="$ROOT/packaging/installer-transaction.sh"
if [[ "$EUID" -ne 0 ]]; then
  echo "EA pre-manifest uninstall recovery tests require root for the marker owner check" >&2
  exit 2
fi
WORK="$(mktemp -d "${TMPDIR:-/tmp}/o3k-premanifest-uninstall.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT
ARTIFACT_SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa

# The marker validation under test reuses the real installer helper; source it
# only to derive and serialize fixtures with the exact production allow-list.
source "$TRANSACTION_HELPER"
EA_INSTALL=1
PROFILE=libvirt
RELEASE_BUNDLE=1

mkdir -p "$WORK/fake-bin"
cat >"$WORK/fake-bin/rm" <<'EOF'
#!/usr/bin/env bash
for arg in "$@"; do
  case "$arg" in
    /etc/systemd/system/*|/etc/polkit-1/rules.d/*|/etc/sudoers.d/*|/usr/local/libexec/*)
      echo "pre-manifest test refused host system path deletion: $arg" >&2
      exit 97
      ;;
  esac
done
exec /bin/rm "$@"
EOF
cat >"$WORK/fake-bin/systemctl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"${SYSTEMCTL_LOG:?}"
exit 0
EOF
cat >"$WORK/fake-bin/virsh" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  *" uri") exit 0 ;;
  *"list --all --name"*) exit 0 ;;
  *) echo "unexpected virsh invocation: $*" >&2; exit 97 ;;
esac
EOF
chmod +x "$WORK/fake-bin/rm" "$WORK/fake-bin/systemctl" "$WORK/fake-bin/virsh"
export PATH="$WORK/fake-bin:$PATH"
export SYSTEMCTL_LOG="$WORK/systemctl.log"
: >"$SYSTEMCTL_LOG"

fail() {
  echo "EA pre-manifest uninstall recovery: $*" >&2
  exit 1
}

snapshot_tree() {
  local directory="$1"
  (
    cd -- "$directory"
    find . -mindepth 1 -printf '%p|%y|%m|%u:%g|%l\n' | LC_ALL=C sort
    find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum
  )
}

marker_path() {
  printf '%s/prefix/share/o3k/.o3k-install-transaction' "$1"
}

setup_fixture() { # base storage_enabled with_config_file
  local base="$1" storage_enabled="${2:-0}" with_config_file="${3:-0}"
  mkdir -p "$base/prefix/bin" "$base/prefix/share/o3k" \
    "$base/config" "$base/data" "$base/log"
  local directory
  for directory in "$base/config" "$base/data" "$base/log"; do
    printf 'o3k-owned-v1 path=%s\n' "$directory" >"$directory/.o3k-owned"
  done
  local relative directory_path
  # Every relative installer-owned path in the derived allow-list exists so a
  # positive recovery must remove the complete recorded path set, not just a
  # convenient subset.
  for relative in bin/o3kd bin/o3k \
    share/o3k/o3kd.service share/o3k/reset.sh share/o3k/uninstall.sh \
    share/o3k/diagnose.sh share/o3k/preflight.sh share/o3k/bootstrap-certs.sh \
    share/o3k/bootstrap-testlab.sh share/o3k/generate-passwords.sh \
    share/o3k/release-manifest.json share/o3k/SHA256SUMS \
    share/o3k/backup-trust.example.json \
    bin/o3k-enrollment-issuer share/o3k/o3k-enrollment-issuer@.service \
    share/o3k/o3k-enrollment-issuer.socket \
    bin/o3k-compute share/o3k/o3k-compute.service \
    share/o3k/50-o3k-libvirt.rules \
    bin/o3k-network share/o3k/o3k-network.service; do
    directory_path="$base/prefix/$(dirname "$relative")"
    mkdir -p "$directory_path"
    printf 'payload %s\n' "$relative" >"$base/prefix/$relative"
  done
  if [[ "$storage_enabled" == 1 ]]; then
    printf 'payload storage\n' >"$base/prefix/bin/o3k-storage-bin"
    printf 'payload storage unit\n' >"$base/prefix/share/o3k/o3k-storage.service"
    mkdir -p "$base/config/storage"
    printf 'storage-ownership-key\n' >"$base/config/storage/ownership.key"
  fi
  printf 'foreign bin\n' >"$base/prefix/bin/foreign-unlisted"
  printf 'foreign helper\n' >"$base/prefix/share/o3k/foreign-unlisted"
  mkdir -p "$base/prefix/share/o3k/araf-demo"
  printf 'operator demo material\n' >"$base/prefix/share/o3k/araf-demo/README.md"
  if [[ "$with_config_file" == 1 ]]; then
    printf 'generated env\n' >"$base/config/o3kd.env"
  fi
}

write_marker() { # base storage_enabled
  local base="$1" storage_enabled="${2:-0}"
  PREFIX="$base/prefix"
  CONFIG_DIR="$base/config"
  DATA_DIR="$base/data"
  LOG_DIR="$base/log"
  EA_INSTALL=1
  PROFILE=libvirt
  RELEASE_BUNDLE=1
  STORAGE_ENABLED="$storage_enabled"
  RELEASE_ARTIFACT_SHA256="$ARTIFACT_SHA256"
  if [[ "$storage_enabled" == 1 ]]; then
    O3K_LVM_VOLUME_GROUP=vg-test
    O3K_LVM_THIN_POOL=pool-test
  else
    unset O3K_LVM_VOLUME_GROUP O3K_LVM_THIN_POOL || true
  fi
  o3k_install_derive_file_sets
  local marker="$base/prefix/share/o3k/.o3k-install-transaction"
  mkdir -p "$(dirname "$marker")"
  {
    printf 'o3k-install-transaction-v1 prefix=%s\n' "$PREFIX"
    printf 'artifact_sha256=%s\n' "$RELEASE_ARTIFACT_SHA256"
    printf 'profile=o3k-early-access-v1 authority=installation-local\n'
    printf 'storage_vg=%s\n' "${O3K_LVM_VOLUME_GROUP:-}"
    printf 'storage_thin_pool=%s\n' "${O3K_LVM_THIN_POOL:-}"
    printf 'phase=payload\n'
    local path
    for path in "${O3K_TRANSACTION_ALLOWED_PATHS[@]}"; do
      printf 'path=%s\n' "$path"
    done
  } >"$marker"
  chmod 0600 "$marker"
  chown 0:0 "$marker"
}

mutate_marker() { # base variant
  local base="$1" variant="$2" marker
  marker="$(marker_path "$base")"
  python3 - "$marker" "$variant" "$base" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
variant = sys.argv[2]
base = Path(sys.argv[3])
lines = path.read_text(encoding="utf-8").splitlines()
if variant == "metadata-only":
    lines = lines[:6]
elif variant == "partial":
    lines = lines[:-1]
elif variant == "malformed":
    lines[5] = "phase=not-payload"
elif variant == "duplicate":
    lines[-2] = lines[-3]
elif variant == "reordered":
    lines[-1], lines[-2] = lines[-2], lines[-1]
elif variant == "foreign":
    lines[-1] = "path=" + str(base / "prefix/bin/foreign-unlisted")
elif variant == "bad-artifact":
    lines[1] = "artifact_sha256=not-a-digest"
elif variant == "bad-profile":
    lines[2] = "profile=o3k-demo-v1 authority=installation-local"
elif variant == "bad-storage":
    lines[3] = "storage_vg=vg-test"
    lines[4] = "storage_thin_pool="
elif variant == "wrong-prefix":
    lines[0] = "o3k-install-transaction-v1 prefix=/wrong/prefix"
elif variant == "crlf":
    lines = [line + "\r" for line in lines]
elif variant == "trailing-blank":
    lines.append("")
elif variant == "extra-path":
    lines.append("path=" + str(base / "prefix/bin/foreign-unlisted"))
else:
    raise SystemExit(f"unknown marker variant: {variant}")
path.write_text("\n".join(lines) + "\n", encoding="utf-8")
PY
  chmod 0600 "$marker"
  chown 0:0 "$marker"
}

run_uninstall() {
  local base="$1"
  shift
  bash "$UNINSTALL" --prefix "$base/prefix" --data-dir "$base/data" \
    --config-dir "$base/config" --log-dir "$base/log" "$@"
}

assert_rejected_untouched() { # label base [extra uninstall args...]
  local label="$1" base="$2"
  shift 2
  local before after output status=0
  before="$(snapshot_tree "$base")"
  if output="$(run_uninstall "$base" "$@" 2>&1)"; then
    status=0
  else
    status=$?
  fi
  if [[ "$status" == 0 ]]; then
    cat <<<"$output" >&2
    fail "$label was accepted unexpectedly"
  fi
  after="$(snapshot_tree "$base")"
  if [[ "$before" != "$after" ]]; then
    diff -u <(printf '%s\n' "$before") <(printf '%s\n' "$after") >&2 || true
    fail "$label mutated state before rejecting"
  fi
}

assert_positive_payload_removed() { # base
  local base="$1" relative
  for relative in bin/o3kd bin/o3k \
    share/o3k/o3kd.service share/o3k/reset.sh share/o3k/uninstall.sh \
    share/o3k/diagnose.sh share/o3k/preflight.sh share/o3k/bootstrap-certs.sh \
    share/o3k/bootstrap-testlab.sh share/o3k/generate-passwords.sh \
    share/o3k/release-manifest.json share/o3k/SHA256SUMS \
    share/o3k/backup-trust.example.json \
    bin/o3k-enrollment-issuer share/o3k/o3k-enrollment-issuer@.service \
    share/o3k/o3k-enrollment-issuer.socket \
    bin/o3k-compute share/o3k/o3k-compute.service \
    share/o3k/50-o3k-libvirt.rules \
    bin/o3k-network share/o3k/o3k-network.service; do
    [[ ! -e "$base/prefix/$relative" ]] || fail "recorded payload was preserved: $relative"
  done
  [[ -f "$base/prefix/bin/foreign-unlisted" ]] || fail "unlisted prefix file was removed"
  [[ -f "$base/prefix/share/o3k/foreign-unlisted" ]] || fail "unlisted share file was removed"
  [[ -f "$base/prefix/share/o3k/araf-demo/README.md" ]] \
    || fail "pre-manifest recovery removed demo material outside marker path authority"
  [[ ! -e "$(marker_path "$base")" ]] || fail "transaction marker was not removed"
}

# Positive: plain pre-manifest recovery removes the recorded installer payload
# and marker, leaves unlisted files, and preserves config/data/log by default.
base="$WORK/positive-plain"
setup_fixture "$base" 0 1
write_marker "$base" 0
: >"$SYSTEMCTL_LOG"
run_uninstall "$base" >/dev/null
assert_positive_payload_removed "$base"
[[ -f "$base/config/o3kd.env" ]] || fail "plain recovery removed config state"
[[ -f "$base/config/.o3k-owned" && -f "$base/data/.o3k-owned" && -f "$base/log/.o3k-owned" ]] \
  || fail "plain recovery removed state ownership markers"
[[ ! -s "$SYSTEMCTL_LOG" ]] || fail "custom-prefix recovery invoked systemctl"

# Positive storage marker: the marker records storage payload and system paths,
# but a custom-prefix run must not touch host system paths or bypass unverified
# storage configuration ownership.
base="$WORK/positive-storage"
setup_fixture "$base" 1 0
write_marker "$base" 1
: >"$SYSTEMCTL_LOG"
run_uninstall "$base" >/dev/null
assert_positive_payload_removed "$base"
[[ ! -e "$base/prefix/bin/o3k-storage-bin" ]] || fail "storage binary was not removed"
[[ ! -e "$base/prefix/share/o3k/o3k-storage.service" ]] || fail "storage unit was not removed"
[[ -f "$base/config/storage/ownership.key" ]] || fail "plain recovery removed storage config state"
[[ ! -s "$SYSTEMCTL_LOG" ]] || fail "custom-prefix storage recovery invoked systemctl"

# Manifest mode behavior is unchanged and still works with the standalone
# installed uninstall script (no transaction helper required), even if a
# transaction marker is also present.
for with_transaction in 0 1; do
  base="$WORK/manifest-mode-$with_transaction"
  mkdir -p "$base/prefix/bin" "$base/prefix/share/o3k" "$base/config" "$base/data" "$base/log"
  printf 'manifest payload\n' >"$base/prefix/bin/o3kd"
  printf 'unlisted\n' >"$base/prefix/bin/keep"
  cat >"$base/prefix/share/o3k/.o3k-installed" <<MANIFEST
o3k-installed-v1 prefix=$base/prefix
bin/o3kd
MANIFEST
  if [[ "$with_transaction" == 1 ]]; then
    printf 'corrupt transaction ignored while manifest exists\n' \
      >"$base/prefix/share/o3k/.o3k-install-transaction"
  fi
  cp "$UNINSTALL" "$base/standalone-uninstall.sh"
  bash "$base/standalone-uninstall.sh" --prefix "$base/prefix" \
    --data-dir "$base/data" --config-dir "$base/config" --log-dir "$base/log" >/dev/null
  [[ ! -e "$base/prefix/bin/o3kd" ]] || fail "manifest-mode uninstall did not remove listed file"
  [[ ! -e "$base/prefix/share/o3k/.o3k-installed" ]] || fail "manifest-mode uninstall kept manifest"
  [[ -f "$base/prefix/bin/keep" ]] || fail "manifest-mode uninstall removed unlisted file"
  if [[ "$with_transaction" == 1 ]]; then
    [[ -f "$base/prefix/share/o3k/.o3k-install-transaction" ]] \
      || fail "manifest-mode uninstall unexpectedly consumed transaction marker"
  fi
done

# No manifest and no transaction marker keeps the original refusal.
base="$WORK/no-manifest-no-transaction"
mkdir -p "$base/prefix/bin" "$base/prefix/share/o3k" "$base/config" "$base/data" "$base/log"
printf 'foreign\n' >"$base/prefix/bin/o3kd"
assert_rejected_untouched "no-manifest/no-transaction refusal" "$base"

# Metadata-only, partial, malformed, duplicate, reordered, foreign, wrong
# digest/profile/storage/prefix, CRLF, trailing-blank, extra-path, wrong-owner,
# wrong-group, and non-0600 mode markers must fail closed with no deletion.
for variant in metadata-only partial malformed duplicate reordered foreign \
  bad-artifact bad-profile bad-storage wrong-prefix crlf trailing-blank extra-path; do
  base="$WORK/marker-$variant"
  setup_fixture "$base" 0 1
  write_marker "$base" 0
  mutate_marker "$base" "$variant"
  assert_rejected_untouched "marker variant $variant" "$base"
done

# These mode cases run as root, so 0000 is still readable; they are rejected
# by the strict 0:0:600 marker posture check rather than access denial.
for mode in wrong-owner wrong-group wrong-mode-0644 wrong-mode-0000; do
  base="$WORK/marker-$mode"
  setup_fixture "$base" 0 1
  write_marker "$base" 0
  marker="$(marker_path "$base")"
  case "$mode" in
    wrong-owner) chown 65534:65534 "$marker" ;;
    wrong-group) chown 0:65534 "$marker" ;;
    wrong-mode-0644) chmod 0644 "$marker" ;;
    wrong-mode-0000) chmod 0000 "$marker" ;;
  esac
  assert_rejected_untouched "marker $mode" "$base"
done

# The transaction helper's test seam may relax owner checking for installer
# fault injection, but pre-manifest uninstall must still enforce 0:0:600.
base="$WORK/marker-wrong-owner-testing-seam"
setup_fixture "$base" 0 1
write_marker "$base" 0
chown 65534:65534 "$(marker_path "$base")"
before="$(snapshot_tree "$base")"
if O3K_TRANSACTION_TESTING=1 bash "$UNINSTALL" --prefix "$base/prefix"     --data-dir "$base/data" --config-dir "$base/config" --log-dir "$base/log"     >/dev/null 2>&1; then
  fail "pre-manifest uninstall accepted a wrong-owner marker under O3K_TRANSACTION_TESTING"
fi
after="$(snapshot_tree "$base")"
[[ "$before" == "$after" ]] || fail "testing-seam wrong-owner refusal mutated state"

base="$WORK/marker-symlink"
setup_fixture "$base" 0 1
write_marker "$base" 0
marker="$(marker_path "$base")"
mv "$marker" "$base/marker-target"
chmod 0600 "$base/marker-target"
chown 0:0 "$base/marker-target"
ln -s "$base/marker-target" "$marker"
assert_rejected_untouched "symlink marker" "$base"

for marker_kind in directory fifo; do
  base="$WORK/marker-$marker_kind"
  setup_fixture "$base" 0 1
  write_marker "$base" 0
  marker="$(marker_path "$base")"
  rm -f "$marker"
  if [[ "$marker_kind" == directory ]]; then
    mkdir "$marker"
  else
    mkfifo "$marker"
  fi
  assert_rejected_untouched "non-regular $marker_kind marker" "$base"
done

# Host system cleanup must stay inside the existing root/system-install,
# marker-path authority, ordering, and content-comparison fences for the
# pre-manifest branch; custom-prefix runs never invoke those paths (proven at
# runtime by the fake rm/systemctl guards above).
for required_fence in \
  'if [[ $PREMANIFEST_RECOVERY -eq 1 && $SYSTEM_INSTALL -ne 1 ]]; then' \
  'elif ! premanifest_allows_path share/o3k/50-o3k-libvirt.rules; then' \
  'if premanifest_allows_path /usr/local/libexec/o3k-sync-storage-epoch' \
  'if premanifest_allows_path /etc/sudoers.d/o3k-sync-storage-epoch' \
  'if premanifest_allows_path /etc/systemd/system/o3k-storage.service.d/lvm-devices.conf; then' \
  'if [[ $PREMANIFEST_RECOVERY -eq 0 ]] || [[ ! -L /etc/systemd/system/o3k-storage.service.d/lvm-devices.conf ]]; then'; do
  grep -Fq -- "$required_fence" "$UNINSTALL" \
    || fail "missing pre-manifest system-cleanup fence: $required_fence"
done
python3 - "$UNINSTALL" <<'PY'
from pathlib import Path
import re
import sys

text = Path(sys.argv[1]).read_text(encoding="utf-8")

def index_of(snippet):
    index = text.find(snippet)
    assert index >= 0, f"missing uninstall guard: {snippet!r}"
    return index

marker_validation = index_of('validate_premanifest_marker "$INSTALL_TRANSACTION" || {')
marker_mode = index_of("PREMANIFEST_RECOVERY=1")
target_validation = index_of("validate_premanifest_targets || exit 2")
purge_host_state = index_of("assert_no_owned_host_state || exit 2")
config_ledger = index_of('CONFIG_FILE_LEDGER="$CONFIG_DIR/.o3k-config-files"')
config_unverified = index_of('echo "refusing purge while unverified configuration remains" >&2')
payload_removal = index_of('for relative in "${MANIFEST_FILES[@]}"; do')
marker_removal = index_of('rm -f -- "$INSTALL_TRANSACTION"')
assert marker_validation < marker_mode < target_validation < purge_host_state
assert target_validation < config_ledger
assert config_unverified < payload_removal < marker_removal

# System cleanup must run before configuration verification (so a refused
# pre-manifest purge may already have stopped services/removed marker-allowed
# storage helper/sudoers state), and each action must stay inside its
# marker-path guard and system-install block.
system_block = index_of("if [[ $SYSTEM_INSTALL -eq 1 ]]; then")
assert system_block < config_ledger
for service in ("o3kd", "o3k-compute", "o3k-storage"):
    guarded = re.search(
        rf"if premanifest_allows_path share/o3k/{service}\.service; then\n"
        rf"\s+command -v systemctl .*systemctl disable --now {service}\.service[^\n]*\n"
        rf"\s+fi",
        text,
    )
    assert guarded, f"unguarded pre-manifest systemctl cleanup for {service}"
for unit in ("o3kd", "o3k-compute", "o3k-network", "o3k-storage"):
    guarded = re.search(
        rf"if premanifest_allows_path share/o3k/{unit}\.service; then\n"
        rf'\s+remove_owned_system_file "\$PREFIX/share/o3k/{unit}\.service" '
        rf"/etc/systemd/system/{unit}\.service\n"
        rf"\s+fi",
        text,
    )
    assert guarded, f"unguarded pre-manifest unit removal for {unit}"
for asset, fence in (
    ("/usr/local/libexec/o3k-sync-storage-epoch", '== "0:755"'),
    ("/etc/sudoers.d/o3k-sync-storage-epoch", '== "0:440"'),
):
    start = index_of(f"if premanifest_allows_path {asset}")
    end = text.index("fi", start)
    block = text[start:end]
    assert fence in block and "rm -f" in block, f"missing fence for {asset}"
    assert start < config_ledger
PY

# Unsafe target paths are refused and left untouched before any other
# recorded path is deleted.
base="$WORK/target-symlink"
setup_fixture "$base" 0 1
write_marker "$base" 0
rm -f "$base/prefix/bin/o3kd"
printf 'outside\n' >"$base/outside-target"
ln -s "$base/outside-target" "$base/prefix/bin/o3kd"
assert_rejected_untouched "symlink target" "$base"

base="$WORK/target-directory"
setup_fixture "$base" 0 1
write_marker "$base" 0
rm -f "$base/prefix/bin/o3kd"
mkdir "$base/prefix/bin/o3kd"
assert_rejected_untouched "non-regular target" "$base"

base="$WORK/target-fifo"
setup_fixture "$base" 0 1
write_marker "$base" 0
rm -f "$base/prefix/bin/o3kd"
mkfifo "$base/prefix/bin/o3kd"
assert_rejected_untouched "FIFO target" "$base"

base="$WORK/target-parent-symlink-payload"
setup_fixture "$base" 0 1
write_marker "$base" 0
mkdir -p "$base/outside-bin"
mv "$base/prefix/bin/o3kd" "$base/outside-bin/o3kd"
rm -rf "$base/prefix/bin"
ln -s "$base/outside-bin" "$base/prefix/bin"
assert_rejected_untouched "symlinked payload parent" "$base"

base="$WORK/target-parent-nondir"
setup_fixture "$base" 1 0
write_marker "$base" 1
rm -rf "$base/config/storage"
printf 'not a directory\n' >"$base/config/storage"
assert_rejected_untouched "non-directory config parent" "$base"

base="$WORK/target-parent-symlink"
setup_fixture "$base" 0 1
write_marker "$base" 0
mkdir -p "$base/config/ea-target"
printf 'ca\n' >"$base/config/ea-target/compute-client-ca.pem"
ln -s "$base/config/ea-target" "$base/config/ea"
assert_rejected_untouched "unsafe parent chain" "$base"

# An installed pre-manifest copy without the exact transaction helper or its
# adjacent configuration helper refuses closed instead of falling back to an
# unverified marker parser.
for helper_case in missing-helper missing-config-env; do
  base="$WORK/$helper_case"
  setup_fixture "$base" 0 1
  write_marker "$base" 0
  mkdir -p "$base/harness"
  cp "$UNINSTALL" "$base/harness/uninstall.sh"
  if [[ "$helper_case" == missing-config-env ]]; then
    cp "$TRANSACTION_HELPER" "$base/harness/installer-transaction.sh"
  fi
  before="$(snapshot_tree "$base")"
  helper_output="$WORK/$helper_case.out"
  if bash "$base/harness/uninstall.sh" --prefix "$base/prefix" \
      --data-dir "$base/data" --config-dir "$base/config" --log-dir "$base/log" \
      >"$helper_output" 2>&1; then
    fail "pre-manifest recovery accepted a $helper_case condition"
  fi
  case "$helper_case" in
    missing-helper)
      grep -Fq 'installer transaction helper is unavailable' "$helper_output" \
        || { cat "$helper_output" >&2; fail "missing-helper failed for the wrong reason"; }
      ;;
    missing-config-env)
      grep -Fq 'installer configuration helper is unavailable' "$helper_output" \
        || { cat "$helper_output" >&2; fail "missing-config-env failed for the wrong reason"; }
      ;;
  esac
  after="$(snapshot_tree "$base")"
  [[ "$before" == "$after" ]] || fail "$helper_case refusal mutated state"
done

# The marker authorizes paths, not content digests: a same-path regular-file
# replacement at a recorded installer path is removed as path-owned state.
# This is an explicit limitation of pre-manifest recovery, not digest proof.
base="$WORK/target-path-authority"
setup_fixture "$base" 0 1
write_marker "$base" 0
printf 'operator replacement bytes\n' >"$base/prefix/bin/o3kd"
run_uninstall "$base" >/dev/null
assert_positive_payload_removed "$base"

# Purge with clean owned state roots removes the marker-recorded payload and
# the empty owned roots through the existing purge rules.
base="$WORK/purge-clean"
setup_fixture "$base" 0 0
write_marker "$base" 0
: >"$SYSTEMCTL_LOG"
run_uninstall "$base" --purge --yes >/dev/null
assert_positive_payload_removed "$base"
[[ ! -e "$base/config" && ! -e "$base/data" && ! -e "$base/log" ]] \
  || fail "clean pre-manifest purge left owned state roots"
[[ ! -s "$SYSTEMCTL_LOG" ]] || fail "custom-prefix purge invoked systemctl"

# Purge still refuses unverified config state; the marker path does not grant
# digest-verification authority over a recorded but unlodgered config file.
# Existing purge ordering fails during config cleanup, before payload/marker
# removal, so the unverified config, recorded payload, and transaction marker
# remain preserved for explicit follow-up cleanup. This custom-prefix fixture
# never touches host system paths; the static guard assertions above prove
# that default-system-layout system cleanup precedes this config check.
base="$WORK/purge-unverified"
setup_fixture "$base" 1 0
write_marker "$base" 1
purge_output="$WORK/purge-unverified.out"
if run_uninstall "$base" --purge --yes >"$purge_output" 2>&1; then
  fail "pre-manifest purge accepted unverified storage configuration"
fi
grep -Fq 'refusing purge while unverified configuration remains' "$purge_output" \
  || { cat "$purge_output" >&2; fail "unverified-config purge failed for the wrong reason"; }
[[ -f "$base/prefix/bin/o3kd" ]] || fail "unverified-config purge removed recorded payload"
[[ -f "$base/prefix/bin/o3k-storage-bin" && -f "$base/prefix/share/o3k/o3k-storage.service" ]] \
  || fail "unverified-config purge removed recorded storage payload"
[[ -f "$base/config/storage/ownership.key" ]] || fail "unverified storage config was removed"
[[ -f "$base/config/.o3k-owned" ]] || fail "unverified config ownership marker was removed"
[[ -f "$(marker_path "$base")" ]] || fail "failed purge removed transaction marker"

# Purge still consumes the existing digest-verified configuration ledger when
# it does cover the marker-recorded config file.
base="$WORK/purge-ledger"
setup_fixture "$base" 0 1
write_marker "$base" 0
digest="$(sha256sum "$base/config/o3kd.env" | awk '{print $1}')"
printf 'o3k-config-file-v1\to3kd.env\t%s\n' "$digest" >"$base/config/.o3k-config-files"
: >"$SYSTEMCTL_LOG"
run_uninstall "$base" --purge --yes >/dev/null
assert_positive_payload_removed "$base"
[[ ! -e "$base/config" && ! -e "$base/data" && ! -e "$base/log" ]] \
  || fail "ledger-verified pre-manifest purge left owned state roots"
[[ ! -s "$SYSTEMCTL_LOG" ]] || fail "custom-prefix ledger purge invoked systemctl"

echo 'EA pre-manifest uninstall recovery: PASS'
