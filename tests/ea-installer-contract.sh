#!/usr/bin/env bash
# Static installer contract for the bounded v0.4.1 Early Access path.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WRAPPER="$ROOT/packaging/get-o3k.sh"
INSTALLER="$ROOT/packaging/install.sh"
PREFLIGHT="$ROOT/packaging/ea-preflight.sh"
RELEASE="$ROOT/packaging/make-release.sh"
WORKFLOW="$ROOT/.github/workflows/release.yml"
PROMOTE_WORKFLOW="$ROOT/.github/workflows/promote-ea-release.yml"
PROMOTE_SCRIPT="$ROOT/packaging/promote-ea-release.sh"

bash -n "$WRAPPER" "$INSTALLER" "$PREFLIGHT" "$RELEASE"
bash -n "$ROOT/packaging/ea-storage-admission.sh"
bash -n "$ROOT/packaging/config-env.sh" "$ROOT/tests/config-env.sh"
bash "$ROOT/tests/config-env.sh"
bash "$ROOT/tests/ea-installer-publication-behavior.sh"
grep -Fq 'postgresql-16' "$WRAPPER"
grep -Fq 'installation-security-profile early-access-v1' "$WRAPPER"
grep -Fq 'installation-local-provision --data-root' "$INSTALLER"
grep -Fq '"$CONFIG_DIR/storage/ownership.key"' "$INSTALLER"
grep -Fq 'CREATE ROLE o3k LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION' "$INSTALLER"
grep -Fq 'CREATE DATABASE o3k OWNER o3k' "$INSTALLER"
grep -Fq 'pg_isready' "$INSTALLER"
grep -Fq 'installation-local-verify' "$INSTALLER"
grep -Fq 'existing O3K configuration or TLS state blocks a fresh install' "$PREFLIGHT"
grep -Fq 'existing O3K release files block a fresh install' "$PREFLIGHT"
grep -Fq 'for identity in o3k o3k-compute o3k-network' "$PREFLIGHT"
grep -Fq 'o3k-compute.service' "$PREFLIGHT" "$INSTALLER"
grep -Fq 'o3k-network.service' "$PREFLIGHT" "$INSTALLER"
grep -Fq 'release_artifact_sha256' "$PREFLIGHT" "$WRAPPER"
grep -Fq 'installation_security_profile":"early-access-v1' "$RELEASE"
grep -Fq 'O3K_INSTALLATION_SECURITY_PROFILE=early-access-v1' "$RELEASE"
grep -Fq '0\.4\.1-rc\.' "$RELEASE"
grep -Fq 'EA_INSTALL" = 1' "$WRAPPER"
grep -Fq 'EA_INSTALL" = 0' "$WRAPPER"
grep -Fq 'installation_authority":"installation-local' "$RELEASE"
grep -Fq 'early-access-v1' "$WORKFLOW"
grep -Fq "'0' || '1'" "$WORKFLOW"
python3 - "$WRAPPER" <<'PY'
from pathlib import Path
import sys

wrapper = Path(sys.argv[1]).read_text()
integrity = wrapper.index('verify-release-bundle.sh" "$BUNDLE_DIR" --integrity-only')
ea_preflight = wrapper.index('ea-preflight.sh')
install_tools = wrapper.index('apt-get install -y $APT_PACKAGES')
executable_check = wrapper.index('release bundle executable verification failed')
service_start = wrapper.index('systemctl enable --now libvirtd')
assert integrity < ea_preflight < install_tools < executable_check < service_start
PY
grep -Fq 'qualification candidate' "$ROOT/docs/releases/v0.4.1-rc.2.md"
grep -Fq -- '--prerelease --title "O3K $tag' "$WORKFLOW"
grep -Fq 'Release-gate scope boundary' "$ROOT/docs/RELEASE.md"
grep -Fq 'libvirt-alpha candidate evidence and approval gate' "$ROOT/docs/RELEASE.md"
grep -Fq 'not the Early Access qualification or promotion gate' "$ROOT/docs/RELEASE.md"
python3 - "$WORKFLOW" <<'PYCHECK'
from pathlib import Path
import re
import sys

invocation = re.compile(
    r"release-gate\.sh\b|\bpackaging/release-gate\b|\brelease_gate\b"
)
offenders = []
for number, line in enumerate(
    Path(sys.argv[1]).read_text(encoding="utf-8").splitlines(), 1
):
    code = line.split("#", 1)[0]
    if invocation.search(code):
        offenders.append(f"{number}: {line.strip()}")
if offenders:
    raise SystemExit(
        "release workflow must not invoke the historical libvirt-alpha "
        "release gate prepublication:\n" + "\n".join(offenders)
    )
PYCHECK
grep -Fq -- '--draft --title "O3K v0.4.1' "$WORKFLOW"
grep -Fq 'workflow_dispatch:' "$PROMOTE_WORKFLOW"
grep -Fq 'packaging/promote-ea-release.sh "$TAG"' "$PROMOTE_WORKFLOW"
grep -Fq 'gh release download "$TAG" --dir "$DIST_DIR"' "$PROMOTE_SCRIPT"
grep -Fq 'verify-release-sigstore.sh' "$PROMOTE_SCRIPT"
grep -Fq 'sha256:$digest' "$PROMOTE_SCRIPT"
grep -Fq 'asset_snapshot' "$PROMOTE_SCRIPT"
grep -Fq 'PATCH "repos/o3kio/o3k/releases/$release_id"' "$PROMOTE_SCRIPT"
if grep -Eq 'make-release\.sh|make-release-archive\.sh|cargo build' "$PROMOTE_SCRIPT" "$PROMOTE_WORKFLOW"; then
  echo 'EA promotion must not rebuild qualified artifacts' >&2
  exit 1
fi

python3 - "$ROOT" <<'PY'
from pathlib import Path
import re
import sys

root = Path(sys.argv[1])
version = re.search(r'^version = "([^"]+)"$', (root / "Cargo.toml").read_text(), re.M).group(1)
pin = re.search(r'^O3K_INSTALLER_VERSION="v([^"]+)"$', (root / "packaging/get-o3k.sh").read_text(), re.M).group(1)
chart = (root / "deployments/helm/o3k/Chart.yaml").read_text()
app_version = re.search(r'^appVersion: "([^"]+)"$', chart, re.M).group(1)
chart_version = re.search(r'^version: ([^\n]+)$', chart, re.M).group(1)
docker = (root / "deployments/docker/Dockerfile.o3kd").read_text()
docker_version = re.search(r'^ARG VERSION="([^"]+)"$', docker, re.M).group(1)
docker_local = (root / "deployments/docker/Dockerfile.o3kd-local").read_text()
docker_local_version = re.search(r'^ARG VERSION="([^"]+)"$', docker_local, re.M).group(1)
wrapper = (root / "packaging/get-o3k.sh").read_text()
assert version == "0.4.1-rc.2", version
assert pin == version, pin
assert app_version == version, app_version
assert chart_version == version, chart_version
assert docker_version == version, docker_version
assert docker_local_version == version, docker_local_version
integrity = wrapper.index('verify-release-bundle.sh" "$BUNDLE_DIR" --integrity-only')
ea_preflight = wrapper.index('ea-preflight.sh')
install_tools = wrapper.index('apt-get install -y $APT_PACKAGES')
executable_check = wrapper.index('release bundle executable verification failed')
service_start = wrapper.index('systemctl enable --now libvirtd')
assert integrity < ea_preflight < install_tools < executable_check < service_start
assert 'openssh-client binutils coreutils libvirt-daemon-system' in wrapper
release_builder = (root / "packaging/make-release.sh").read_text()
binary_builder = (root / "scripts/build-release-binaries-debian12.sh").read_text()
assert 'baseline binary is missing: $BINARIES_DIR/o3k-enrollment-issuer' in release_builder
assert 'install -m 0755 "$BINARIES_DIR/o3k-enrollment-issuer" "$OUT_DIR/bin/o3k-enrollment-issuer"' in release_builder
assert 'cargo build --release --locked --bin o3k-enrollment-issuer' in binary_builder
assert 'o3k-enrollment-issuer o3k-storage > SHA256SUMS' in binary_builder
qualification = (root / "tests/ea-qualification/ea-testlab.sh").read_text()
assert '"eaoperator@$ip" "$@"' in qualification
assert '- name: eaoperator' in qualification
assert '- name: o3k\n' not in qualification
PY
bash "$ROOT/packaging/get-o3k-worker/sync.sh" --check

grep -Fq 'O3K_ENROLLMENT_LISTEN_ADDR=127.0.0.1:19443' "$ROOT/packaging/install.sh"
grep -Fq 'O3K_ENROLLMENT_SIGNER' "$ROOT/packaging/install.sh"
grep -Fq 'O3K_STORAGE_CONTROLLER_IDENTITY=' "$ROOT/packaging/install.sh"
grep -Fq 'controller-client-key.pem' "$ROOT/packaging/install.sh"
grep -Fq 'o3k-sync-storage-epoch' "$ROOT/packaging/install.sh" "$ROOT/bins/o3k/src/native_cli.rs"
grep -Fq 'install -d -o root -g root -m 0755 /usr/local/libexec' "$ROOT/packaging/install.sh"
grep -Fq 'install -o o3k -g o3k -m 0640' "$ROOT/packaging/install.sh"
! grep -Fq 'O3K_STORAGE_TLS_KEY=$TLS_DIR/agent-key.pem' "$ROOT/packaging/install.sh"
grep -Fq 'o3k-storage.service' "$ROOT/packaging/install.sh" "$ROOT/packaging/uninstall.sh" "$ROOT/packaging/make-release.sh"
grep -Fq '"$STORAGE_BINARY" "$PREFIX/bin/o3k-storage-bin" bin/o3k-storage-bin' "$ROOT/packaging/install.sh"
grep -Fq 'profile_files+=(bin/o3k-storage-bin share/o3k/o3k-storage.service)' "$ROOT/packaging/installer-transaction.sh"
! grep -Fq 'bin/o3k-storage|' "$ROOT/packaging/uninstall.sh"
grep -Fq 'check-glibc-baseline.sh" "$ROOT_DIR/target/release/o3k-storage-bin' "$ROOT/packaging/make-release.sh"
grep -Fq 'DevicePolicy=closed' "$ROOT/packaging/o3k-storage.service"
grep -Fq 'DeviceAllow=/dev/mapper/control rw' "$ROOT/packaging/o3k-storage.service"
grep -Fq 'o3k_lvm_json_rows pv pv_name --select "vg_name=${O3K_LVM_VOLUME_GROUP}"' "$ROOT/packaging/install.sh"
grep -Fq 'DeviceAllow=%s rw' "$ROOT/packaging/install.sh"
grep -Fq 'DeviceAllow=block-device-mapper rw' "$ROOT/packaging/install.sh"
# Thin-pool dm resolution must go through lvs (lv_dm_path): stock dmsetup
# rejects the VG/LV syntax (ea241127c-dev1/10-install root cause).
grep -Fq 'o3k_lvm_json_rows lv lv_dm_path --select "vg_name=${O3K_LVM_VOLUME_GROUP} && lv_name=${O3K_LVM_THIN_POOL}"' "$ROOT/packaging/install.sh"
grep -Fq 'dmsetup info --noheadings --columns --options name "$storage_pool_path"' "$ROOT/packaging/install.sh"
! grep -Fq 'dmsetup info --noheadings --columns --options name "$O3K_LVM_VOLUME_GROUP"' "$ROOT/packaging/install.sh"
bash "$ROOT/tests/ea-storage-pool-resolution.sh"
grep -Fq 'storage_pool_mapper}_tmeta' "$ROOT/packaging/install.sh"
! grep -Fq 'storage_pool_mapper}-tpool' "$ROOT/packaging/install.sh"
# The installer claims the operator-selected VG/thin pool for O3K with the
# installation-bound HMAC scope tags (scope_marker: key + installation ID).
grep -Fq 'storage_namespace="o3k"' "$ROOT/packaging/install.sh"
grep -Fq "hmac.new(secret, installation_id.encode() + b'\\0' + namespace" "$ROOT/packaging/ea-storage-admission.sh"
! grep -Fq 'vgchange --addtag' "$ROOT/packaging/install.sh"
! grep -Fq 'lvchange --addtag' "$ROOT/packaging/install.sh"
grep -Fq 'vgchange --addtag "$storage_scope_tag"' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'lvchange --addtag "$pool_scope_tag"' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'o3k_storage_transaction_apply_scope_tags "$CONFIG_DIR" "$storage_namespace"' "$ROOT/packaging/install.sh"
grep -Fq 'if [[ -e "$storage_identity_path" || -L "$storage_identity_path" ]]; then' "$ROOT/packaging/installer-transaction.sh"
grep -Fq 'source "$(dirname "$0")/ea-storage-admission.sh"' "$ROOT/packaging/install.sh"
# The tags must be applied before the executor service starts: verify_scope
# rejects an untagged VG/pool as ForeignResource.
python3 - "$ROOT/packaging/install.sh" "$ROOT/packaging/installer-transaction.sh" <<'PY'
from pathlib import Path
import sys

installer = Path(sys.argv[1]).read_text()
helper = Path(sys.argv[2]).read_text()
assert 'o3k_transaction_reject_installer_publication_temps' in helper
assert 'pre-existing Early Access storage identity transaction blocks fresh admission' in helper
assert 'o3k_ea_install_admission_state' in installer
assert 'bundle_missing_binary()' in installer
assert 'storage_agent_id="$(cat "$TLS_DIR/agent-id")"' in installer
assert 'O3K_STORAGE_AGENT_ID=$storage_agent_id' in installer
dropin = installer.index('install -d -o root -g root -m 0755 /etc/systemd/system/o3k-storage.service.d')
dropin_write = installer.index('/etc/systemd/system/o3k-storage.service.d/lvm-devices.conf 0644 replace')
foreign_fence = installer.index('configured VG contains foreign or non-thin-pool logical volume')
assert foreign_fence < dropin < dropin_write
PY
# Publication helpers stage same-directory temporaries named <final>.tmp-*.
grep -Fq 'temporary = name + ".tmp-" + os.urandom(12).hex()' "$ROOT/packaging/ea-storage-admission.sh"
[[ "$(grep -Fc 'temporary = name + ".tmp-" + os.urandom(12).hex()' "$ROOT/packaging/ea-storage-admission.sh")" == 3 ]]
grep -Fq 'prefix=f"{path.name}.tmp-"' "$ROOT/packaging/config-env.sh"
grep -Fq 'tmp="$(mktemp "$OUTPUT_FILE.tmp-XXXXXX")"' "$ROOT/scripts/generate-passwords.sh"
! grep -Fq 'tmp="${OUTPUT_FILE}.tmp-$$"' "$ROOT/scripts/generate-passwords.sh"
grep -Fq 'mktemp "$storage.tmp-XXXXXX"' "$ROOT/packaging/o3k-sync-storage-epoch"
grep -Fq 'mktemp "$daemon.tmp-XXXXXX"' "$ROOT/packaging/o3k-sync-storage-epoch"
grep -Fq 'mktemp "$compute.tmp-XXXXXX"' "$ROOT/packaging/o3k-sync-storage-epoch"
grep -Fq 'mktemp "$CONFIG_DIR/ea/compute-client-ca.pem.tmp-XXXXXX"' "$INSTALLER"
grep -Fq 'mktemp "$CONFIG_DIR/doctor-profile.json.tmp-XXXXXX"' "$INSTALLER"
grep -Fq 'mktemp "$PREFIX/share/o3k/release-manifest.json.tmp-XXXXXX"' "$INSTALLER"
grep -Fq 'format!("{name}.tmp-{}", uuid::Uuid::new_v4())' "$ROOT/bins/o3k/src/ea_installation.rs"
# scope_marker() digest for the default executor namespace "o3k".
[[ "$(printf %s o3k | sha256sum | awk '{print $1}')" == "57998bfb2d2157322c5cc8d1025fe01edf9f08baa6524dacc97923b371915951" ]]
grep -Fq 'coreutils' "$WRAPPER"
grep -Fq 'ReadWritePaths=/var/lib/o3k/storage /etc/lvm/archive /etc/lvm/backup /run/lock/lvm /run/lvm' "$ROOT/packaging/o3k-storage.service"
grep -Fq 'update_storage_epoch "$AGENT_EPOCH"' "$WRAPPER"
python3 - "$WRAPPER" <<'PY'
from pathlib import Path
import sys

wrapper = Path(sys.argv[1]).read_text()
join = wrapper.index("if [ \"$join_ok\" -ne 1 ]; then")
epoch = wrapper.index('update_storage_epoch "$AGENT_EPOCH"', join)
compute = wrapper.index('systemctl start o3k-compute.service')
assert join < epoch < compute
assert 'O3K_STORAGE_AGENT_EPOCH=$epoch' in wrapper
assert '/usr/local/libexec/o3k-sync-storage-epoch "$epoch"' in wrapper
PY
grep -Fq 'o3k-enrollment-issuer" --export-ca' "$ROOT/packaging/install.sh"
grep -Fq 'O3K_COMPUTE_CLIENT_CA=$COMPUTE_CLIENT_CA' "$ROOT/packaging/install.sh"
grep -Fq 'O3K_COMPUTE_CONTROL_ENDPOINT=$CONTROLLER_ENDPOINT' "$ROOT/packaging/install.sh"
grep -Fq 'compute-client-ca.pem' "$ROOT/packaging/install.sh"
grep -Fq 'install -d -m 0750 -o root -g o3k "$CONFIG_DIR/ea"' "$ROOT/packaging/install.sh"
grep -Fq 'if operation == "--export-ca" {' "$ROOT/bins/o3k-enrollment-issuer/src/main.rs"
grep -Fq 'vec!["--export-ca".to_owned()]' "$ROOT/bins/o3k-enrollment-issuer/src/main.rs"
grep -Fq 'o3k_upsert_env_setting' "$ROOT/packaging/install.sh"
grep -Fq '"O3K_EA_REMOTE_ENROLLMENT=1"' "$ROOT/packaging/install.sh"
python3 - "$ROOT/packaging/install.sh" <<'PY'
from pathlib import Path
import sys
installer = Path(sys.argv[1]).read_text()
opt_in = installer.index('"O3K_EA_REMOTE_ENROLLMENT=1"')
remote_branch = installer.index('if [[ "$EA_INSTALL" == 1 && "${O3K_EA_REMOTE_ENROLLMENT:-0}" == 1 ]]')
assert remote_branch < opt_in
assert 'O3K_EA_REMOTE_ENROLLMENT=1' in installer[remote_branch:]
PY
grep -Fq '"$ROOT_DIR/packaging/config-env.sh"' "$ROOT/packaging/make-release.sh"
python3 - "$ROOT/packaging/install.sh" <<'PY'
from pathlib import Path
import sys
installer = Path(sys.argv[1]).read_text()
assert installer.index('o3k_verify_config_ledger "$CONFIG_DIR"') < installer.index('bash "$ROOT_DIR/scripts/generate-passwords.sh"')
PY
grep -Fq 'share/o3k/o3k-enrollment-issuer@.service' "$ROOT/packaging/install.sh" "$ROOT/packaging/uninstall.sh"
grep -Fq '"$ROOT_DIR/packaging/o3k-enrollment-issuer@.service"' "$ROOT/packaging/make-release.sh"
grep -Fq '"$ROOT_DIR/packaging/o3k-enrollment-issuer.socket"' "$ROOT/packaging/make-release.sh"
grep -Fq 'systemctl disable --now o3k-enrollment-issuer.socket' "$ROOT/packaging/uninstall.sh"
grep -Fq 'DirectoryMode=0711' "$ROOT/packaging/o3k-enrollment-issuer.socket"
grep -Fq 'SocketUser=o3k' "$ROOT/packaging/o3k-enrollment-issuer.socket"
grep -Fq 'SocketMode=0600' "$ROOT/packaging/o3k-enrollment-issuer.socket"
grep -Fq 'O3K_STORAGE_JOURNAL=/var/lib/o3k/storage/journal.json' "$ROOT/packaging/install.sh"
grep -Fq 'install -d -o root -g o3k -m 0750 "$CONFIG_DIR/storage"' "$ROOT/packaging/install.sh"
python3 - "$ROOT/packaging/install.sh" "$ROOT/packaging/installer-transaction.sh" <<'PY'
from pathlib import Path
import sys
installer = Path(sys.argv[1]).read_text()
helper = Path(sys.argv[2]).read_text()
recursive_chown = installer.index('chown -R o3k:o3k-compute "$DATA_DIR"')
storage_restore = installer.index('chown -R root:root "$DATA_DIR/storage"')
assert recursive_chown < storage_restore
assert 'chmod 0700 "$DATA_DIR/storage"' in installer[storage_restore:storage_restore + 160]
assert 'EA_EXISTING' not in installer
assert 'EA_INSTALL_STATE=fresh' in helper
assert 'EA_INSTALL_STATE=completed' in helper
assert 'EA_INSTALL_STATE=interrupted' in helper
PY
python3 - "$ROOT/packaging/install.sh" "$ROOT/packaging/installer-transaction.sh" <<'PY'
from pathlib import Path
import sys
installer = Path(sys.argv[1]).read_text()
helper = Path(sys.argv[2]).read_text()
inventory = installer.index('storage_lv_inventory=')
apply_tags = installer.index('o3k_storage_transaction_apply_scope_tags "$CONFIG_DIR"')
assert inventory < apply_tags
assert 'configured VG contains foreign or non-thin-pool logical volume' in installer[inventory:apply_tags]
assert 'storage_lv_attr" == t*' in installer[inventory:apply_tags]
config_admission = installer.index('# Publish installation-local storage configuration')
config_publication = installer.index('file-publish "$CONFIG_DIR/storage/o3k-storage.env" 0600', config_admission)
ownership_fence = installer.index('existing_pool_tags=', inventory)
assert inventory < ownership_fence < apply_tags < config_admission < config_publication
assert installer.index('o3k_storage_transaction_own "$storage_tx_dir"') > config_publication
assert installer.index('o3k_storage_scope_projection_publish "$CONFIG_DIR"') > config_publication
early_fence = installer.index('o3k_check_lvm_pre_admission "$storage_admission_mode"')
first_payload = installer.index('install_owned_file "$BINARY" "$PREFIX/bin/o3kd"')
first_account_mutation = installer.index('groupadd --system o3k')
admission_call = installer.index('  o3k_ea_install_admission_state\n')
assert admission_call < early_fence < first_account_mutation < first_payload
missing_verifier = helper.index('interrupted Early Access transaction lacks installed verifier')
assert 'clean rebuild is required' in helper[missing_verifier:missing_verifier + 180]
admission_start = helper.index('o3k_ea_install_admission_state() {')
admission_end = helper.index('\n}\n', admission_start)
assert 'installation-local-provision --data-root "$DATA_DIR"' not in helper[admission_start:admission_end]
assert 'installation-local-verify --data-root "$DATA_DIR"' in helper[admission_start:admission_end]
PY
grep -Fq 'file-publish "$CONFIG_DIR/storage/o3k-storage.env" 0600' "$ROOT/packaging/install.sh"
python3 - "$ROOT/packaging/ea-storage-admission.sh" <<'PY'
from pathlib import Path
import sys
helper = Path(sys.argv[1]).read_text()
fence = helper[helper.index('o3k_check_lvm_pre_admission()'):]
assert 'o3k_lvm_json_rows lv lv_name,lv_attr --select' in fence
assert 'configured storage VG contains foreign or non-thin-pool logical volume' in fence
assert 'conflicting or unverifiable O3K ownership marker' in fence
assert 'o3k_storage_scope_digest' in fence
PY
# ADR-0193 §3/§3.2 normative mechanics: dedicated .transaction directory,
# bounded exclusive lock, durable intents with attempt IDs, monotonic recovery
# grammar, and creation-time transaction tags.
grep -Fq '"$config_dir/storage/.transaction"' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq '"$tx_dir/o3k-storage-transaction"' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'o3k-storage-transaction.lock' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'stat.S_IMODE(st.st_mode) != 0o700' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'before.st_nlink != 1' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'o3k_storage_attempt_begin' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'o3k_storage_attempts_validate' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'o3k-storage-intent-v1' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'vgcreate --addtag "$storage_tx_tag" --addtag "$storage_inst_tag"' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'lvcreate --addtag "$storage_tx_tag" --addtag "$storage_inst_tag"' "$ROOT/packaging/ea-storage-admission.sh"
grep -Fq 'o3k_storage_transaction_execute "$CONFIG_DIR" "$O3K_STORAGE_DEVICE"' "$ROOT/packaging/install.sh"
grep -Fq 'o3k_storage_transaction_own "$storage_tx_dir"' "$ROOT/packaging/install.sh"
grep -Fq 'o3k_storage_transaction_release' "$ROOT/packaging/install.sh"
grep -Fq 'storage transaction is busy with another Early Access installer' "$ROOT/packaging/install.sh"
grep -Fq 'storage/o3k-storage-transaction' "$ROOT/packaging/install.sh" && { echo 'storage transaction must live under .transaction' >&2; exit 1; } || true
python3 - "$ROOT/packaging/install.sh" <<'PY'
from pathlib import Path
import sys
installer = Path(sys.argv[1]).read_text()
execute = installer.index('o3k_storage_transaction_execute "$CONFIG_DIR"')
busy = installer.index('storage transaction is busy with another Early Access installer')
own = installer.index('o3k_storage_transaction_own "$storage_tx_dir"')
release_cleanup = installer.index('o3k_storage_transaction_release >/dev/null 2>&1 || true')
assert release_cleanup < execute < busy < own
assert 'cleanup_install_state()' in installer[:release_cleanup]
assert "trap cleanup_install_state EXIT" in installer
# The ownership-tag fence admits the corroborating transaction tags.
fence = installer.index('existing_vg_tags=')
assert 'storage_tx_tag' in installer[fence:fence + 700]
PY
bash "$ROOT/tests/test-ea-identity-envelope.sh"
bash "$ROOT/tests/ea-storage-lock-lifecycle.sh"
bash "$ROOT/tests/ea-storage-admission-test.sh"
bash "$ROOT/tests/ea-storage-purge.sh"
# ADR-0193 §4 executable negative matrix: stateful fake at the command
# boundary (partial effects, termination, unknown outcomes, races).
bash "$ROOT/tests/ea-storage-transaction-negative.sh"
bash "$ROOT/tests/ea-qualification/test-verify-campaign-storage-device.sh"
grep -Fq 'unwrap_or_else(|_| "/var/lib/o3k/storage/journal.json".into())' "$ROOT/bins/o3k-storage/src/main.rs"
grep -Fq 'if [[ "$EA_INSTALL" == 1 ]]; then' "$ROOT/packaging/install.sh"
! grep -Fq 'O3K_ENROLLMENT_SIGNER=/run/o3k/enrollment-issuer.sock' "$ROOT/packaging/install.sh"
grep -Fq '/run/o3k/enrollment-issuer.sock' "$ROOT/packaging/install.sh"
grep -Fq 'EA_INSTALL' "$ROOT/packaging/install.sh"
if grep -Fq 'O3K_ENROLLMENT_SIGNER=' "$ROOT/packaging/install.sh" && \
  ! grep -Fq 'if [[ "$EA_INSTALL" == 1' "$ROOT/packaging/install.sh"; then
  echo "EA enrollment settings are not gated by the authenticated EA installer" >&2
  exit 1
fi

bash "$ROOT/tests/ea-installer-binutils-order.sh"

echo 'Early Access installer contract: PASS'
