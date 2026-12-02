#!/usr/bin/env bash
set -Eeuo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
driver="$root/tests/ea-installer-boundary-guest.sh"
pool_helper="$root/tests/ea-installer-pool-target.sh"
grep -Fq 'O3K_EA_BOUNDARY="$requested_boundary"' "$driver"
grep -Fq 'for boundary in "$O3K_EA_BOUNDARY"' "$driver"
for scenario in mismatched-artifact corrupt-transaction ambiguous-state conflicting-identity; do
  grep -Fq "$scenario" "$driver" || { echo "missing negative scenario: $scenario" >&2; exit 1; }
done
grep -Fq 'virt-install --connect qemu:///system' "$driver"
grep -Fq 'postgresql-16' "$driver"
grep -Fq 'cloud-init status --wait' "$driver"
grep -Fq 'mkdir -p "/home/eaoperator/o3k-ea-1268"' "$driver"
grep -Fq 'host-failure.txt' "$driver"
grep -Fq 'failure_stage=artifact-transfer' "$driver"
grep -Fq 'failure_command=%s' "$driver"
! grep -Fq '$HOME/o3k-ea-1268' "$driver"
grep -Fq '"eaoperator@$ip:/home/eaoperator/o3k-ea-1268/artifact"' "$driver"
! grep -Fq '"eaoperator@$ip:$HOME/o3k-ea-1268/' "$driver"
! grep -Fq '"set -euo pipefail;' "$driver" || {
  echo 'SSH remote commands must not require bash-only pipefail' >&2
  exit 1
}
grep -Fq '"set -eu; sudo -n sha256sum /dev/$foreign_vg/sentinel;' "$driver"
grep -Fq 'qemu-img create -f qcow2 "$storage_disk" 20G' "$driver"
grep -Fq 'qemu-img create -f qcow2 -F qcow2 -b "$O3K_EA_GUEST_IMAGE" "$disk" 32G' "$driver"
grep -Fq 'lvcreate --yes --type thin-pool -L 14G' "$driver"
grep -Fq 'O3K_LVM_VOLUME_GROUP=$storage_vg O3K_LVM_THIN_POOL=$storage_pool' "$driver"
grep -Fq 'state-after-interruption.txt' "$driver"
grep -Fq 'state-before-retry.txt' "$driver"
grep -Fq 'state-after-retry.txt' "$driver"
grep -Fq 'state-before-retry.tgz' "$driver"
grep -Fq 'state-after-retry.tgz' "$driver"
grep -Fq 'evidence-format=ea-installer-boundary-v2' "$driver"
grep -Fq 'require_boundary_evidence' "$driver"
grep -Fq 'artifact_sha256=' "$driver"
grep -Fq 'manifest_sha256=' "$driver"
capture_line="$(grep -n 'capture_guest_state \"\$boundary_root/state-after-retry.txt\"' "$driver" | tail -1 | cut -d: -f1)"
require_line="$(grep -n 'require_boundary_evidence \"\$boundary_root/state-after-retry.txt\"' "$driver" | tail -1 | cut -d: -f1)"
[[ -n "$capture_line" && -n "$require_line" && "$capture_line" -lt "$require_line" ]] || {
  echo 'retry evidence must be captured before validation' >&2
  exit 1
}
archive_line="$(grep -n 'state-after-retry.tgz' "$driver" | tail -1 | cut -d: -f1)"
validate_line="$(grep -n 'O3K_EA_VALIDATE_SCRIPT' "$driver" | tail -1 | cut -d: -f1)"
[[ -n "$archive_line" && -n "$validate_line" && "$archive_line" -lt "$validate_line" ]] || { echo 'archive must precede validation' >&2; exit 1; }
grep -Fq 'http://127.0.0.1:18080/healthz' "$driver"
grep -Fq 'migration_count=' "$driver"
grep -Fq 'storage_scope_begin' "$driver"
grep -Fq 'source checkout does not match authenticated candidate' "$driver"
grep -Fq 'derive-ea-migration-digest.py' "$driver"
grep -Fq 'migration_digest' "$driver"
grep -Fq 'failure_stage=tls-bootstrap' "$driver"
grep -Fq 'bundle/packaging/bootstrap-certs.sh' "$driver"
grep -Fq "select 1 from pg_database where datname='o3k'" "$driver"
grep -Fq -- '--release-artifact-sha256 $actual_sha' "$driver"
! grep -Fq -- '--release-artifact-sha256=$actual_sha' "$driver"
grep -Fq 'tar -xzf "/home/eaoperator/o3k-ea-1268/artifact" --strip-components=2' "$driver"
python3 "$root/tests/derive-ea-migration-digest-test.py"
python3 - "$driver" <<'PY'
import pathlib, py_compile, subprocess, sys, tempfile
s=pathlib.Path(sys.argv[1]).read_text()
body=s.split("<<'PY'", 1)[1].split("\nPY", 1)[0].lstrip("\n")
with tempfile.NamedTemporaryFile('w', suffix='.py') as f:
    f.write(body); f.flush(); py_compile.compile(f.name, doraise=True)
remote=s.split("<<'REMOTE_STATE'", 1)[1].split("\nREMOTE_STATE", 1)[0].lstrip("\n")
with tempfile.NamedTemporaryFile('w', suffix='.sh') as f:
    f.write(remote); f.flush()
    subprocess.run(['bash', '-n', f.name], check=True)
PY
grep -Fq 'O3K_EA_POOL_TARGET' "$driver"
grep -Fq 'pool_root_realpath="$(realpath -e -- "$O3K_EA_POOL_TARGET")"' "$driver"
grep -Fq '[[ -f "$image" && ! -L "$image" ]]' "$pool_helper"
grep -Fq 'validate_guest_image_in_pool "$O3K_EA_GUEST_IMAGE" "$pool_root_realpath"' "$driver"
grep -Fq 'disk="$O3K_EA_POOL_TARGET/' "$driver"
grep -Fq 'fixture_disk=' "$driver"
grep -Fq 'vgcreate.*foreign_vg' "$driver" || grep -Fq 'vgcreate' "$driver"
grep -Fq 'createdb' "$driver"
grep -Fq 'foreign-before.txt' "$driver"
grep -Fq 'foreign-after.txt' "$driver"
! grep -Fq 'pathlib.Path(before).read_text() != pathlib.Path(after).read_text()' "$driver"
grep -Fq 'foreign_before_bytes != foreign_after_bytes' "$driver"
grep -Fq 'information_schema.columns' "$driver"
! grep -Fq 'payload|identity)' "$driver"
grep -Fq 'datcollate' "$driver"
grep -Fq "grep -Eq '^[0-9a-f]{64}  /dev/.*/sentinel$' \"\$root/foreign-before.txt\"" "$driver"
grep -Fq "tail -n 1 \"\$root/foreign-before.txt\" | grep -Eq '^[0-9a-f]{32}$'" "$driver"
grep -Fq 'realpath -e' "$driver"
grep -Fq 'post-retry-snapshot.json' "$driver"
grep -Fq 'state-before-first-run.txt' "$driver"
python3 - "$root/packaging/install.sh" <<'PY'
import pathlib, sys
installer = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
start = installer.index('o3k_test_fault_boundary payload')
identity_fault = installer.index('o3k_test_fault_boundary identity', start)
storage_fault = installer.index('o3k_test_fault_boundary storage', start)
provision = installer.index('installation-local-provision --data-root "$DATA_DIR"', start)
if not (provision < identity_fault < storage_fault):
    raise SystemExit("identity fault seam must follow identity publication and precede storage publication")
if installer.count('identity_published=1', start, identity_fault) != 2:
    raise SystemExit("fresh and interrupted identity publication must both activate the identity fault seam")
if installer.count('o3k_test_fault_boundary identity') != 1:
    raise SystemExit("identity fault seam must have one reachable publication boundary")
PY
grep -Fq 'out, artifact, source, tree, expected_manifest_digest, expected_migration_digest, interrupted_state, state, foreign_before, foreign_after, storage_vg, storage_pool = sys.argv[1:]' "$driver"
grep -Fq 'prior and prior != "absent" and prior != current' "$driver"
grep -Fq 'prior and prior != "absent" and prior != current' "$root/tests/validate-boundary-evidence.py"
grep -Fq 'return path in absolute_owned_paths' "$root/tests/validate-boundary-evidence.py"
grep -Fq '(path.startswith("bin/") or path.startswith("share/o3k/"))' "$root/tests/validate-boundary-evidence.py"
grep -Fq 'capture_guest_state' "$driver"
grep -Fq 'json.dumps(snapshot' "$driver"
grep -Fq 'O3K_EA_SOURCE_SHA' "$driver"
grep -Fq 'provision_phase=running' "$driver"
grep -Fq 'expected_uuid=' "$driver"
grep -Fq 'O3K_EA_GUEST_IMAGE_SHA256' "$driver"
grep -Fq 'guest_image_sha="$(sha256sum "$O3K_EA_GUEST_IMAGE"' "$driver"
grep -Fq 'image_realpath="$(realpath -e -- "$image")"' "$pool_helper"
grep -Fq '[[ "$image_realpath" == "$pool_root"/* ]]' "$pool_helper"
grep -Fq 'seed="$O3K_EA_POOL_TARGET/$name-seed.iso"' "$driver"
grep -Fq 'printf '\''%s %s\n'\'' "$ip" "$(cat "$root/$name-hostkey.pub")"' "$driver"
! grep -Fq 'printf '\''%s ssh-ed25519 %s\n'\'' "$ip"' "$driver"
grep -Fq 'O3K_EA_STATEMENT' "$driver"
grep -Fq 'O3K_EA_SIGNATURE' "$driver"
grep -Fq 'O3K_EA_PUBLIC_KEY' "$driver"
grep -Fq 'openssl pkeyutl -verify' "$driver"
grep -Fq 'release_acceptance' "$driver"
grep -Fq 'virt-install --connect qemu:///system --name "$name" --uuid "$expected_uuid"' "$driver"
grep -Fq -- '--osinfo detect=on,require=off' "$driver"
echo 'EA installer boundary driver contract: PASS'
