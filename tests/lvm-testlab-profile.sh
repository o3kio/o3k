#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/lvm-testlab-profile.sh"
ADMISSION="${ROOT_DIR}/packaging/ea-storage-admission.sh"

bash -n "${SCRIPT}"
bash -n "${ADMISSION}"
python3 - "${SCRIPT}" "${ADMISSION}" <<'PY'
from pathlib import Path
import sys

text = Path(sys.argv[1]).read_text(encoding="utf-8")
admission = Path(sys.argv[2]).read_text(encoding="utf-8")
for needle in (
    "refusing to adopt pre-existing VG",
    "refusing to remove an unmarked or foreign VG",
    "o3k_storage_",
    "o3k_pool_",
    "rm -rf -- \"${STATE_ROOT}\"",
    "losetup --find --show",
    "provider_namespace",
    "trap cleanup_provision EXIT",
    "trap - EXIT ERR INT TERM HUP",
    "o3k_storage_transaction_release",
    'rm -f -- "${PROVISION_UDEV_RULE}"',
    'losetup -d "${PROVISION_LOOP_DEVICE}"',
    "trap - EXIT",
    "trap cleanup_lock EXIT",
    "cleanup_provision_lvm()",
    "o3k_storage_transaction_teardown_partial",
    "o3k_storage_transaction_teardown_owned",
    "o3k_verify_storage_device_binding",
    "o3k_storage_scope_projection_validate",
    "o3k_storage_transaction_verify",
    "o3k_storage_transaction_own",
    "o3k_storage_scope_projection_publish",
    "validate_state_bindings",
    "vgcreate --yes",
    'trust-anchor-publish "${ANCHOR_FILE}" 0644',
):
    assert needle in text, needle
assert 'file-publish "${ANCHOR_FILE}"' not in text
assert "def cmd_trust_anchor_publish(args):" in admission
# Cleanup and partial rollback delegate every LVM removal to the durable
# transaction/attempt authority; this helper has no unjournaled destructive
# LVM command of its own.
for forbidden in ("vgchange --yes", "vgremove --yes", "pvremove --yes", "lvremove"):
    assert forbidden not in text, forbidden
assert "o3k_storage_transaction_teardown_owned" in admission
assert "o3k_storage_transaction_teardown_partial" in admission
for command in ("vgchange --yes -an", 'vgremove --yes "$vg"', 'pvremove --yes "$device"'):
    assert command in admission, command

provision = text.index("\nprovision() {") + 1
verify = text.index("verify() {", provision)
provision_body = text[provision:verify]
lock = provision_body.index('o3k_storage_transaction_lock_acquire "${LOCK_FILE}" fresh')
tx_write = provision_body.index("o3k_write_storage_transaction")
publish = provision_body.index('publish_state "${loop_device}"')
exit_lock = provision_body.index("trap cleanup_lock EXIT", publish)
assert lock < tx_write < publish < exit_lock
assert "o3k_storage_transaction_release" not in provision_body[lock:publish]
assert "trap cleanup_lock EXIT" in provision_body

cleanup = text.index("\ncleanup() {") + 1
cleanup_body = text[cleanup:]
lock = cleanup_body.index('o3k_storage_transaction_lock_acquire "${LOCK_FILE}" existing')
teardown = cleanup_body.index("o3k_storage_transaction_teardown_owned")
detach_tx = cleanup_body.index('mv -- "${TX_DIR}"')
remove_lock = cleanup_body.index('"${removed_tx_dir}/o3k-storage-transaction.lock"')
remove_tx = cleanup_body.index('rmdir -- "${removed_tx_dir}"')
remove_root = cleanup_body.index('rmdir -- "${STATE_ROOT}"')
release = cleanup_body.index("o3k_storage_transaction_release")
assert lock < teardown < detach_tx < remove_lock < remove_tx < remove_root < release
assert 'rm -f -- "${TX_FILE}" "${LOCK_FILE}"' not in cleanup_body
# The lock path must never be unlinked in place while the lock is held: the
# transaction directory is detached first so a replacement inode cannot be
# created at the same path during cleanup.
assert 'mv -- "${TX_DIR}" "${removed_tx_dir}"' in cleanup_body
assert 'cleanup_transaction_entries "${TX_DIR}"' in cleanup_body
assert cleanup_body.index('cleanup_transaction_entries "${TX_DIR}"') < cleanup_body.index(
    'mv -- "${TX_DIR}"'
)
assert 'cleanup_transaction_entries() {' in text
for needle in (
    '"${tx_dir}"/attempt-*.intent',
    '"${tx_dir}"/attempt-*.record',
    '"${tx_dir}"/rebuild-audit-*.json',
    '"${tx_dir}"/.o3k-rebuild-audit-tmp-*',
    r'^attempt-[0-9a-f]{16}\.(intent|record)$',
    r'^rebuild-audit-[0-9a-f]{64}-[0-9]+-[0-9]+-[0-9]+\.json$',
    r'^\.o3k-rebuild-audit-tmp-[0-9a-f]{24}$',
):
    assert needle in text, needle

cleanup_provision = provision_body.index("cleanup_provision() {")
provision_cleanup = provision_body[cleanup_provision:]
assert provision_cleanup.index("cleanup_provision_lvm") < provision_cleanup.index(
    'rm -rf -- "${STATE_ROOT}"'
) < provision_cleanup.index("o3k_storage_transaction_release")
assert "trap cleanup_provision EXIT" in provision_body
PY

# Exercise the shipped transaction-entry cleanup helper verbatim against exact
# records and fail-closed malformed or unexpected names.
CLEANUP_ENTRIES_FN="$(sed -n '/^cleanup_transaction_entries() {/,/^}/p' "${SCRIPT}")"
[[ -n "${CLEANUP_ENTRIES_FN}" ]] || { echo 'unable to extract cleanup_transaction_entries' >&2; exit 1; }
WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT
die() { exit 1; }
eval "${CLEANUP_ENTRIES_FN}"

exact_tx="$WORK/exact"
mkdir -p "$exact_tx"
: >"$exact_tx/attempt-0123456789abcdef.intent"
: >"$exact_tx/attempt-0123456789abcdef.record"
: >"$exact_tx/rebuild-audit-$(printf '%064d' 7)-1-2-3.json"
: >"$exact_tx/.o3k-rebuild-audit-tmp-0123456789abcdef01234567"
: >"$exact_tx/foreign-entry"
cleanup_transaction_entries "$exact_tx"
[[ -z "$(find "$exact_tx" -mindepth 1 -maxdepth 1 ! -name foreign-entry -print -quit)" ]] \
  || { echo 'exact transaction entries were not cleaned' >&2; exit 1; }
[[ -f "$exact_tx/foreign-entry" ]] \
  || { echo 'cleanup removed an unknown transaction entry' >&2; exit 1; }

for bad_entry in \
  .o3k-rebuild-audit-tmp-0123456789abcdef0123456 \
  .o3k-rebuild-audit-tmp-0123456789ABCDEF01234567 \
  .o3k-rebuild-audit-tmp-nothex \
  rebuild-audit-bad.json \
  attempt-xyz.intent; do
  bad_tx="$WORK/bad-$RANDOM"
  mkdir -p "$bad_tx"
  : >"$bad_tx/$bad_entry"
  if ( cleanup_transaction_entries "$bad_tx" ); then
    echo "cleanup accepted malformed transaction entry: $bad_entry" >&2
    exit 1
  fi
  [[ -f "$bad_tx/$bad_entry" ]] \
    || { echo "cleanup removed malformed transaction entry: $bad_entry" >&2; exit 1; }
done

symlink_tx="$WORK/symlink"
mkdir -p "$symlink_tx"
printf 'keep\n' >"$WORK/symlink-target"
ln -s "$WORK/symlink-target" "$symlink_tx/.o3k-rebuild-audit-tmp-0123456789abcdef01234567"
if ( cleanup_transaction_entries "$symlink_tx" ); then
  echo 'cleanup accepted a symlinked transaction entry' >&2
  exit 1
fi
[[ -L "$symlink_tx/.o3k-rebuild-audit-tmp-0123456789abcdef01234567" ]]
grep -Fqx keep "$WORK/symlink-target"

echo "LVM TestLab profile guard checks passed"
