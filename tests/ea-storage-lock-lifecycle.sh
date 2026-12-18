#!/usr/bin/env bash
# Focused lock-release contract for installer/profile trap and signal paths.
# Uses the isolated unprivileged testing seam; no host LVM state is touched.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/packaging/ea-storage-admission.sh"
export O3K_TRANSACTION_TESTING=1
WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT
STORAGE="$WORK/config/storage"
mkdir -p "$STORAGE"
chmod 0755 "$WORK" "$WORK/config" "$STORAGE"
LOCK="$STORAGE/.transaction/o3k-storage-transaction.lock"

# Extract the shipped installer EXIT cleanup function verbatim so the test
# exercises the same release-before-exit ordering as packaging/install.sh.
INSTALL_CLEANUP="$(sed -n '/^cleanup_install_state() {/,/^}/p' "$ROOT/packaging/install.sh")"
[[ -n "$INSTALL_CLEANUP" ]] || { echo 'unable to extract cleanup_install_state' >&2; exit 1; }
export INSTALL_CLEANUP

o3k_storage_transaction_dir_prepare "$STORAGE" 1
make_child() { # path mode final_action
  cat >"$1" <<CHILD
#!/usr/bin/env bash
set -Eeuo pipefail
source "\$ROOT_PATH/packaging/ea-storage-admission.sh"
export O3K_TRANSACTION_TESTING=1
AUGMENTED_MANIFEST=
cleanup_augmented_manifest() { [[ -z "\${AUGMENTED_MANIFEST:-}" ]] || rm -f -- "\$AUGMENTED_MANIFEST"; }
eval "\$INSTALL_CLEANUP"
trap cleanup_install_state EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
o3k_storage_transaction_lock_acquire "\$LOCK_PATH" "\$LOCK_MODE"
: >"\$READY_PATH"
$3
CHILD
  chmod 0700 "$1"
}
CHILD="$WORK/trap-child.sh"
make_child "$CHILD" existing 'sleep 30 & wait $!'

# Error exit path: the shipped installer cleanup releases the lock without
# masking the original failure status.
ERROR_CHILD="$WORK/error-child.sh"
make_child "$ERROR_CHILD" fresh 'exit 42'
rc=0
ROOT_PATH="$ROOT" LOCK_PATH="$LOCK" LOCK_MODE=fresh READY_PATH="$WORK/ready" \
  INSTALL_CLEANUP="$INSTALL_CLEANUP" bash "$ERROR_CHILD" || rc=$?
[[ "$rc" == 42 ]] || { echo "installer cleanup masked exit status: rc=$rc" >&2; exit 1; }
( o3k_storage_transaction_lock_acquire "$LOCK" existing && o3k_storage_transaction_release ) \
  || { echo 'lock remained held after error-path cleanup' >&2; exit 1; }

# Signal paths: TERM/INT/HUP trap exits with the canonical status, release the
# lock, and a concurrent holder observes busy=3 while the child is alive.
python3 - "$CHILD" "$ROOT" "$LOCK" "$WORK" <<'PY'
import os, signal, subprocess, sys, time

child, root, lock, work = sys.argv[1:5]
env = os.environ.copy()
env.update({
    "ROOT_PATH": root,
    "LOCK_PATH": lock,
    "LOCK_MODE": "existing",
    "INSTALL_CLEANUP": os.environ["INSTALL_CLEANUP"],
})
for sig, expected, name in (
    (signal.SIGINT, 130, "INT"),
    (signal.SIGTERM, 143, "TERM"),
    (signal.SIGHUP, 129, "HUP"),
):
    ready = os.path.join(work, f"ready-{name}")
    if os.path.exists(ready):
        os.unlink(ready)
    env["READY_PATH"] = ready
    proc = subprocess.Popen(["bash", child], env=env)
    for _ in range(200):
        if os.path.exists(ready):
            break
        if proc.poll() is not None:
            raise SystemExit(f"{name}: child exited before acquiring lock")
        time.sleep(0.05)
    if not os.path.exists(ready):
        proc.kill()
        raise SystemExit(f"{name}: child did not acquire lock")
    busy = subprocess.run(
        ["bash", "-c",
         'source "$1"; export O3K_TRANSACTION_TESTING=1; o3k_storage_transaction_lock_acquire "$2" existing',
         "_", os.path.join(root, "packaging/ea-storage-admission.sh"), lock],
        env={**os.environ, "O3K_TRANSACTION_TESTING": "1"},
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    if busy.returncode != 3:
        proc.kill()
        raise SystemExit(f"{name}: concurrent lock acquisition rc={busy.returncode}, want 3")
    proc.send_signal(sig)
    try:
        rc = proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise SystemExit(f"{name}: trapped exit timed out")
    if rc != expected:
        raise SystemExit(f"{name}: trapped exit rc={rc}, want {expected}")
    released = subprocess.run(
        ["bash", "-c",
         'source "$1"; export O3K_TRANSACTION_TESTING=1; o3k_storage_transaction_lock_acquire "$2" existing && o3k_storage_transaction_release',
         "_", os.path.join(root, "packaging/ea-storage-admission.sh"), lock],
        env={**os.environ, "O3K_TRANSACTION_TESTING": "1"},
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    if released.returncode != 0:
        raise SystemExit(f"{name}: lock remained held after trapped exit")
print("signal lock release: PASS")
PY

# Static contract for the shipped trap/signal structure in both scripts.
python3 - "$ROOT/packaging/install.sh" "$ROOT/scripts/lvm-testlab-profile.sh" <<'PY'
from pathlib import Path
import sys

installer = Path(sys.argv[1]).read_text(encoding="utf-8")
profile = Path(sys.argv[2]).read_text(encoding="utf-8")
assert "cleanup_install_state() {" in installer
cleanup = installer.index("cleanup_install_state() {")
release = installer.index("o3k_storage_transaction_release", cleanup)
status_exit = installer.index('exit "$status"', cleanup)
assert cleanup < release < status_exit
assert "trap cleanup_install_state EXIT" in installer
for signal_name, code in (("INT", "130"), ("TERM", "143"), ("HUP", "129")):
    assert f"trap 'exit {code}' {signal_name}" in installer
assert "cleanup_provision() {" in profile
provision = profile.index("cleanup_provision() {")
p_lvm = profile.index("cleanup_provision_lvm", provision)
p_root = profile.index('rm -rf -- "${STATE_ROOT}"', provision)
p_release = profile.index("o3k_storage_transaction_release", provision)
p_return = profile.index('return "${status}"', provision)
assert provision < p_lvm < p_root < p_release < p_return
assert "trap cleanup_provision EXIT" in profile
assert "trap - EXIT" in profile
assert "trap cleanup_lock EXIT" in profile
# Successful provision keeps the transaction lock held through publish_state
# and releases only from the EXIT cleanup trap.
provision_fn = profile.index("\nprovision() {") + 1
verify_fn = profile.index("verify() {", provision_fn)
body = profile[provision_fn:verify_fn]
lock = body.index("o3k_storage_transaction_lock_acquire")
publish = body.index("publish_state")
assert lock < publish
assert "o3k_storage_transaction_release" not in body[lock:publish]
# Full cleanup holds the same lock through durable teardown, transaction/lock
# removal, state-root removal, and only then releases the coprocess lock.
cleanup_fn = profile.index("\ncleanup() {") + 1
cleanup_body = profile[cleanup_fn:]
c_lock = cleanup_body.index("o3k_storage_transaction_lock_acquire")
c_teardown = cleanup_body.index("o3k_storage_transaction_teardown_owned")
c_detach = cleanup_body.index('mv -- "${TX_DIR}"')
c_lock_remove = cleanup_body.index('"${removed_tx_dir}/o3k-storage-transaction.lock"')
c_remove = cleanup_body.index('rmdir -- "${removed_tx_dir}"')
c_root = cleanup_body.index('rmdir -- "${STATE_ROOT}"')
c_release = cleanup_body.index("o3k_storage_transaction_release")
assert c_lock < c_teardown < c_detach < c_lock_remove < c_remove < c_root < c_release
assert 'rm -f -- "${TX_FILE}" "${LOCK_FILE}"' not in cleanup_body
for signal_name, code in (("INT", "130"), ("TERM", "143"), ("HUP", "129")):
    assert f"trap 'exit {code}' {signal_name}" in profile
PY
echo 'EA storage lock lifecycle: PASS'
