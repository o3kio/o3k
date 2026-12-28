# Issues #1267 and #1268 — qualification-host guest runbook

Status: **PLANNED — NOT_RUN on this runbook; this document is an execution
procedure, not test evidence.** It changes no acceptance result and does not
close #1267 or #1268. Historical guest evidence for `64a99576` is not
current-candidate evidence.

Scope: disposable Ubuntu 24.04 guest / protected real-LVM evidence still
required for #1267 (installation-authority LVM ownership binding) and #1268
(interrupted resume and deterministic clean rebuild) under ADR-0193, SPEC-0052,
ADR-0191, and ADR-0196. Local mocked/sandboxed suites on a 7 GB non-KVM worker
do not satisfy this runbook.

## 1. What each script actually is (checked against source)

| Path | Interface | Role |
| --- | --- | --- |
| `tests/ea-installer-clean-guest.sh` | No positional arguments. Environment-controlled. Requires `O3K_EA_ALLOW_DISPOSABLE_GUEST=1` and `O3K_EA_CLEAN_INSTALL=1`, and empty `O3K_INSTALLER_FAULT_BOUNDARY` and `O3K_EA_BOUNDARY` (otherwise exits 78 `NOT_RUN`). | Provisions one fresh guest (`--memory 4096 --vcpus 2`), blank `/dev/vdb` for installer-owned LVM, and foreign fixture LVM/PG canaries on `/dev/vdc`. Runs `install.sh` without fault injection and executes `tests/validate-clean-install-evidence.py` internally (exit 0 required for PASS). |
| `tests/ea-installer-guest-lifecycle.sh` | Sourced bash library, **not a standalone runner**; running it directly executes no test. | Supplies `ea_guest_validate_host_prereqs`, `ea_guest_validate_candidate`, `ea_guest_provision`, `ea_guest_wait_ssh`, `ea_guest_prepare_storage`, `ea_guest_admit_artifact`, and `ea_guest_capture_state`. |
| `tests/ea-installer-boundary-guest.sh` | No positional arguments. Environment-controlled. Requires `O3K_EA_ALLOW_DISPOSABLE_GUEST=1` and `O3K_EA_FRESH_GUEST_PER_BOUNDARY=1` (else exit 78). | Runs fault boundaries (`payload identity ownership storage manifest activation completion`) with fresh guests, requires first-run exit 97 and validated retry, or runs one negative `O3K_EA_SCENARIO`. |
| `tests/lvm-foreign-falsification.sh` | No positional arguments. All inputs are required `O3K_LVM_*` environment variables (each declared with `:?`). Optional selector `O3K_LVM_FALSIFICATION_CASE` (default `all`). | Exercises a source-bound provider binary (`O3K_LVM_BINARY`) against a live disposable LVM profile and fixture LVs. Never runs `pvcreate`/`vgcreate`/`lvcreate`/`pvremove`/`vgremove`/`lvremove` itself; writes only temporary scope JSON variants beside `O3K_LVM_SCOPE_FILE` and deletes them on exit. |
| `scripts/lvm-testlab-profile.sh` | Positional subcommand: `provision`, `verify`, `env`, or `cleanup`. | Provisions a dedicated loop-backed 2 GiB image and disposable LVM profile plus installation authority and scope projection. Never reuses an arbitrary existing VG. |
| `scripts/lvm-foreign-category-gate.sh` | No positional arguments; environment `O3K_LVM_RUN_ID`, profile env (or `eval "$(bash scripts/lvm-testlab-profile.sh env)"`), `O3K_LVM_VOLUME_BINARY`. | Runs the 13 fixture-free falsification cases individually and verifies exact rejection categories and JSON schema. |
| `packaging/o3k-storage-disposable-rebuild.sh` | Root-only: `--payload FILE` (the only accepted option; `--force`/`--yes`/`-f` and extra args fail with exit 2). Reads confirmation line from **stdin**. | Separate destructive operator action `o3k-disposable-rebuild-v1`. Never called by the installer or retry path. |

`tests/ea-installer-interruption-prereq.sh` is **prerequisite-only** and always
ends with exit 77 `NOT_RUN` (`this script is prerequisite-only; no guest runner
is implemented`). Never count its output as a guest PASS.

## 2. Qualification host and safety gates

Required host conditions (verify before any run):

- Dedicated disposable campaign host running Ubuntu 24.04 with KVM enabled:
  `test -c /dev/kvm`, `virsh -c qemu:///system list --all` works, `sudo -n true`
  succeeds, and `virsh -c qemu:///system pool-info images` reports `running`.
- `O3K_EA_POOL_TARGET` is an absolute, canonical, non-symlink directory that
  exactly matches `<path>` in `virsh -c qemu:///system pool-dumpxml images`
  (`ea_guest_validate_host_prereqs` enforces this). Free disk on that filesystem
  must satisfy the reserve checks below.
- Host tools present: `virt-install virsh qemu-img genisoimage ssh ssh-keygen
  virt-customize uuidgen openssl python3 tar sha256sum curl readlink realpath`.
- Exclusive host window: no other libvirt VM campaigns, loop-LVM profiles, or
  concurrent installers running. Do not run these tests on a host carrying
  production or non-disposable LVM/PostgreSQL state.
- Clean git checkout of the exact candidate commit on the campaign host:
  - `git status --porcelain` is empty;
  - `O3K_EA_SOURCE_SHA="$(git rev-parse HEAD)"` (40 lowercase hex characters —
    `tests/verify-ea-admission.py` enforces `{40}`);
  - `O3K_EA_TREE_SHA="$(git rev-parse 'HEAD^{tree}')"` (40 lowercase hex);
  - `tests/ea-installer-guest-lifecycle.sh` checks out `HEAD` and `HEAD^{tree}`
    from the directory containing the invoked runner, so invoke the runner
    from the checkout named by `O3K_EA_SOURCE_SHA` without copying the script
    elsewhere.
- For `tests/ea-installer-boundary-guest.sh` only: `O3K_EA_GUEST_IMAGE` must be
  a regular non-symlink qcow2 file **inside** `O3K_EA_POOL_TARGET`
  (`boundary-guest.sh` rejects images outside the pool realpath).
  `tests/ea-installer-clean-guest.sh` creates its disks directly inside
  `O3K_EA_POOL_TARGET` and does not allocate a campaign child subdirectory, so
  clean-guest and boundary-guest runs should use separate pool allocations or
  run sequentially with verified cleanup of non-retained files. Retained guests
  (`O3K_EA_PRESERVE_GUEST=1` by default) hold 4 GiB RAM and disk images: account
  for retained guests in capacity checks or suspend them after evidence capture.

### Dual 35 GiB reserve checks (RAM and disk, twice per run)

Per `tests/ea-qualification/README.md` ("35 GiB RAM and disk reserves") and
ADR-0195 ("both 35 GiB reserves immediately before installation"), protect both
the **35 GiB RAM reserve** and the **35 GiB disk reserve**, and check them at two
times: (1) immediately before VM allocation, and (2) after guest boot and
immediately before the installer or rebuild command executes.

Save this helper as `check-reserves.sh` (mode `0700`) and run it before
allocation and again from a second host shell immediately before installation
(boundary runners execute SSH and install internally, so run it concurrently
right after guest SSH readiness is observed and verify the recorded post-check
log timestamp precedes the install timestamp; or run it immediately before
each single-boundary invocation and record both outputs in the evidence dir):

```bash
#!/usr/bin/env bash
set -Eeuo pipefail
pool_path="${O3K_EA_POOL_TARGET:?absolute images pool target path}"
guest_mem_mib="${GUEST_MEM_MIB:-4096}"
read -r avail_kib commit_limit_kib committed_kib < <(
  awk '/^MemAvailable:/ {a=$2} /^CommitLimit:/ {l=$2} /^Committed_AS:/ {c=$2}
       END {print a, l, c}' /proc/meminfo
)
reserve_kib=$((35 * 1024 * 1024))            # 35 GiB = 36,700,160 KiB
required_pre_kib=$(( (guest_mem_mib + 35 * 1024) * 1024 ))
commit_headroom_kib=$(( commit_limit_kib - committed_kib ))
disk_avail_kib="$(df -Pk -- "$pool_path" | awk 'NR==2 {print $4}')"
[[ "$avail_kib" =~ ^[0-9]+$ && "$disk_avail_kib" =~ ^[0-9]+$ ]] || exit 2
# Post-boot / standing reserve: at least 35 GiB MemAvailable remains above
# the running guest(s). Pre-allocation: guest RAM plus 35 GiB reserve.
if [[ "${RESERVE_PHASE:-pre-alloc}" == pre-alloc ]]; then
  (( avail_kib >= required_pre_kib )) || { echo "RAM reserve FAIL: avail KiB=$avail_kib need KiB=$required_pre_kib"; exit 1; }
else
  (( avail_kib >= reserve_kib )) || { echo "RAM post-boot reserve FAIL: avail KiB=$avail_kib"; exit 1; }
fi
# Commit headroom must cover guest memory plus a 1 GiB cushion.
(( commit_headroom_kib >= (guest_mem_mib + 1024) * 1024 )) || { echo "commit headroom FAIL"; exit 1; }
# Disk reserve: >= 35 GiB free above a 10 GiB qcow2 growth allowance per VM.
(( disk_avail_kib >= reserve_kib + 10 * 1024 * 1024 )) || { echo "disk reserve FAIL: free KiB=$disk_avail_kib"; exit 1; }
printf 'reserve_check=%s avail_kib=%s disk_avail_kib=%s commit_headroom_kib=%s timestamp_utc=%s\n' \
  "${RESERVE_PHASE:-pre-alloc}" "$avail_kib" "$disk_avail_kib" "$commit_headroom_kib" \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
```

## 3. Candidate artifact, signed statement, and verifier staging

All runs in one campaign record must bind the same 40-character source commit,
tree ID, archive SHA-256, `manifest.json` SHA-256, and `packaging/install.sh`
SHA-256. Build from the exact candidate checkout with a clean worktree (the
build host may differ from the KVM campaign host; copy the resulting bundle
directory intact):

```bash
O3K_INSTALLATION_SECURITY_PROFILE=early-access-v1 \
O3K_PRODUCT_PROFILE_ID=o3k-early-access-v1 \
  packaging/make-release.sh 0.4.1-rc.2 libvirt
```

`packaging/make-release.sh` writes `dist/o3k-<version>/manifest.json` with
`source_commit` and `source_tree` equal to the checkout's commit and tree, plus
`dist/o3k-<version>/packaging/install.sh`. Stage and sign the archive on a
trusted operator machine (or in a private `0700` directory on the campaign
host). The verifier (`tests/verify-ea-admission.py`) requires every archive
member name to start with `./`, have one top-level root directory, contain no
symlinks/hardlinks/`..`, and contain `<root>/manifest.json` and
`<root>/packaging/install.sh`. With GNU tar, extracting that layout with
`--strip-components=2` (used inside both guest runners) lands `manifest.json`
and `packaging/install.sh` directly in `bundle/` — verified locally.

```bash
set -Eeuo pipefail
umask 077
export SOURCE_SHA="$(git rev-parse HEAD)" TREE_SHA="$(git rev-parse 'HEAD^{tree}')"
stage="$(mktemp -d)"; root_name="o3k-ea-candidate"
mkdir -p "$stage/$root_name"
cp -a dist/o3k-0.4.1-rc.2/. "$stage/$root_name/"
chmod 0755 "$stage/$root_name/packaging/install.sh" \
      "$stage/$root_name/packaging/o3k-storage-disposable-rebuild.sh"
python3 - "$stage/$root_name/manifest.json" "$SOURCE_SHA" "$TREE_SHA" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
assert m["source_commit"] == sys.argv[2] and m["source_tree"] == sys.argv[3]
PY
export O3K_EA_ARTIFACT="$PWD/candidate-bundle.tar.gz"
tar -czf "$O3K_EA_ARTIFACT" -C "$stage" "./$root_name"

export O3K_EA_STATEMENT="$PWD/statement.json"
export O3K_EA_SIGNATURE="$PWD/statement.sig"
export O3K_EA_PUBLIC_KEY="$PWD/admission-pub.pem"
key_dir="$PWD/.admission-key"; mkdir -m 700 -p "$key_dir"
openssl genpkey -algorithm Ed25519 -out "$key_dir/key.pem" >/dev/null 2>&1
openssl pkey -in "$key_dir/key.pem" -pubout -out "$O3K_EA_PUBLIC_KEY" >/dev/null 2>&1

python3 - "$O3K_EA_ARTIFACT" "$root_name" <<'PY'
import hashlib, json, subprocess, sys, tarfile
archive, root_name = sys.argv[1], sys.argv[2]
with tarfile.open(archive) as t:
    m = t.extractfile(f"./{root_name}/manifest.json").read()
    i = t.extractfile(f"./{root_name}/packaging/install.sh").read()
d = {
    "source_sha": __import__("os").environ["SOURCE_SHA"],
    "tree_id": __import__("os").environ["TREE_SHA"],
    "archive_sha256": hashlib.sha256(open(archive, "rb").read()).hexdigest(),
    "bundle_manifest_sha256": hashlib.sha256(m).hexdigest(),
    "installer_sha256": hashlib.sha256(i).hexdigest(),
    "release_acceptance": False,
}
open("statement.json", "w").write(json.dumps(d, separators=(",", ":")))
subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey",
                ".admission-key/key.pem", "-in", "statement.json",
                "-out", "statement.sig"], check=True)
PY
export O3K_EA_EXPECTED_SHA256="$(sha256sum "$O3K_EA_ARTIFACT" | awk '{print $1}')"

# Stage verifier and validators: mode 0700, owned by invoking uid, regular files.
vdir="$PWD/.candidate-validators"; mkdir -m 700 -p "$vdir"
cp tests/verify-ea-admission.py tests/validate-boundary-evidence.py \
   tests/validate-clean-install-evidence.py \
   tests/validate_storage_ownership_evidence.py "$vdir/"
chmod 0700 "$vdir/verify-ea-admission.py" \
   "$vdir/validate-boundary-evidence.py" "$vdir/validate-clean-install-evidence.py"
export O3K_EA_VERIFY_SCRIPT="$vdir/verify-ea-admission.py"
export O3K_EA_VALIDATE_SCRIPT="$vdir/validate-boundary-evidence.py"
export O3K_EA_VERIFY_SCRIPT_SHA256="$(sha256sum "$O3K_EA_VERIFY_SCRIPT" | awk '{print $1}')"
export O3K_EA_VALIDATE_SCRIPT_SHA256="$(sha256sum "$O3K_EA_VALIDATE_SCRIPT" | awk '{print $1}')"
```

Notes verified from code:

- `release_acceptance` **must be `false`** (`verify-ea-admission.py` rejects
  `true`); this development admission is not a release GO.
- `tests/validate-boundary-evidence.py` and
  `tests/validate-clean-install-evidence.py` both import
  `validate_storage_ownership_evidence`, so that module must sit beside the
  staged copies in `$vdir`.
- Both guest runners check that `O3K_EA_VALIDATE_SCRIPT` exists, is non-symlink,
  executable, `uid:700`, and matches `O3K_EA_VALIDATE_SCRIPT_SHA256`.
  For clean-guest runs, also set `O3K_EA_VALIDATE_SCRIPT` and
  `O3K_EA_VALIDATE_SCRIPT_SHA256` to the staged
  `validate-clean-install-evidence.py` copy so the admission check and the
  validator role agree (clean-guest additionally invokes its sibling
  `tests/validate-clean-install-evidence.py` from the checkout directly at its
  final line). Record `sha256sum` of both files in the run manifest.

Base environment exported for all guest runs below:

```bash
export O3K_EA_ALLOW_DISPOSABLE_GUEST=1 O3K_EA_FRESH_GUEST_PER_BOUNDARY=1
export O3K_EA_POOL_TARGET="/absolute/canonical/images-pool-target"  # exact libvirt 'images' pool target path
export O3K_EA_GUEST_IMAGE="$O3K_EA_POOL_TARGET/noble-base.qcow2"
export O3K_EA_GUEST_IMAGE_SHA256="$(sha256sum "$O3K_EA_GUEST_IMAGE" | awk '{print $1}')"
umask 077
```

(Copy or place the Ubuntu 24.04 `noble-base.qcow2` file inside `$O3K_EA_POOL_TARGET`
before exporting `O3K_EA_GUEST_IMAGE_SHA256`.)

## 4. #1268 guest execution sequence

### 4.1 Clean installation (new transaction, no fault injection)

Run with a different `O3K_EA_VALIDATE_SCRIPT` setting than boundary runs:

```bash
export O3K_EA_EVIDENCE_DIR="$PWD/clean-evidence"
mkdir -m 700 -p "$O3K_EA_EVIDENCE_DIR"
O3K_EA_CLEAN_INSTALL=1 \
O3K_EA_VALIDATE_SCRIPT="$vdir/validate-clean-install-evidence.py" \
O3K_EA_VALIDATE_SCRIPT_SHA256="$(sha256sum "$vdir/validate-clean-install-evidence.py" | awk '{print $1}')" \
  bash tests/ea-installer-clean-guest.sh 2>&1 | tee clean-guest.console.log
```

(The clean-guest evidence run directory is
`$O3K_EA_EVIDENCE_DIR/run-XXXXXX`, created with `mktemp -d` by the runner.)

Acceptance:
- process exit 0 and final line `PASS: clean installation evidence <dir>`;
- `<dir>/status` contains `first_status=0` and `fault_injection=disabled`;
- `<dir>/clean-snapshot.json` records `artifact_sha256` equal to
  `O3K_EA_EXPECTED_SHA256` and `foreign_resources_unchanged: true`;
- `<dir>/foreign-before.txt` and `<dir>/foreign-after.txt` are byte-identical
  (already enforced by `validate-clean-install-evidence.py` inside the run);
- record `sha256sum` of every file in `<dir>` (excluding private keys after
  redaction — see §6).

### 4.2 Publication-boundary interruption and resume

Check reserves immediately before starting. For checkpointed evidence (and to
re-run only a failed boundary without re-running proven ones), invoke each
boundary on its own fresh guest explicitly rather than relying on the unset
loop:

```bash
for boundary in payload identity ownership storage manifest activation completion; do
  RESERVE_PHASE=pre-alloc bash check-reserves.sh >> "boundary-${boundary}.reserves.log"
  O3K_EA_EVIDENCE_DIR="$PWD/boundary-evidence/$boundary" \
  O3K_EA_BOUNDARY="$boundary" O3K_EA_VALIDATE_SCRIPT="$vdir/validate-boundary-evidence.py" \
  O3K_EA_VALIDATE_SCRIPT_SHA256="$(sha256sum "$vdir/validate-boundary-evidence.py" | awk '{print $1}')" \
    bash tests/ea-installer-boundary-guest.sh > "boundary-${boundary}.console.log" 2>&1
  # append RESERVE_PHASE=post-boot check output here as a supplementary host sample
done
```

Each invocation:
- allocates its own empty child directory under `O3K_EA_POOL_TARGET` and
  overrides `O3K_EA_POOL_TARGET` internally;
- creates the foreign LVM sentinel LV and foreign PostgreSQL database canaries;
- runs `install.sh` with `O3K_INSTALLER_TEST_MODE=1` and
  `O3K_INSTALLER_FAULT_BOUNDARY=$boundary`, requiring `first_status=97`;
- captures state and a tarball of fault evidence before retry;
- retries and validates state/readiness/migrations/foreign canaries;
- requires `$O3K_EA_EVIDENCE_DIR/run-*/<boundary>/status` last lines `result=PASS` and
  process exit 0 with `PASS: all publication boundaries completed with
  validated retry; evidence retained.`

In `tests/ea-installer-boundary-guest.sh`, the per-invocation evidence root is
`$O3K_EA_EVIDENCE_DIR/run-XXXXXX` (or `$PWD/ea-installer-boundary-evidence/run-XXXXXX`
when `O3K_EA_EVIDENCE_DIR` is unset), created with `mktemp -d`. Export a distinct
`O3K_EA_EVIDENCE_DIR` per boundary (for example
`O3K_EA_EVIDENCE_DIR="$PWD/boundary-evidence/$boundary"`, created mode `0700`)
so the glob `$O3K_EA_EVIDENCE_DIR/run-*/<boundary>/status` identifies the exact
run without ambiguity.

### 4.3 Corrupt / ambiguous / mismatched state refusal scenarios (guest)

Each scenario writes state to the guest and exits early with `exit 0` after
writing `status` (no recovery is attempted). Run each on a fresh guest by
setting a valid unused `O3K_EA_BOUNDARY` (used only to pass the top-level loop
guard) and `O3K_EA_SCENARIO`:

```bash
for scenario in mismatched-artifact corrupt-transaction ambiguous-state conflicting-identity; do
  RESERVE_PHASE=pre-alloc bash check-reserves.sh >> "scenario-${scenario}.reserves.log"
  O3K_EA_EVIDENCE_DIR="$PWD/scenario-evidence/$scenario" \
  O3K_EA_BOUNDARY=payload O3K_EA_SCENARIO="$scenario" \
  O3K_EA_VALIDATE_SCRIPT="$vdir/validate-boundary-evidence.py" \
  O3K_EA_VALIDATE_SCRIPT_SHA256="$(sha256sum "$vdir/validate-boundary-evidence.py" | awk '{print $1}')" \
    bash tests/ea-installer-boundary-guest.sh > "scenario-${scenario}.console.log" 2>&1
done
```

Acceptance per scenario:
- exit 0 and `$O3K_EA_EVIDENCE_DIR/run-*/scenario-<name>/status` containing
  `status=PASS` **and** `recovery_support=NOT_RUN`;
- `scenario-<name>/foreign-after.txt` byte-identical to `foreign-before.txt`.

Never cite a `status=PASS` from `scenario-*` as proof of resume or rebuild:
those records explicitly carry `recovery_support=NOT_RUN`. This is complementary
to local coverage of copied/corrupt `.o3k` transaction/ownership files.

### 4.4 Deterministic clean-rebuild boundary on a disposable guest

`ea-installer-clean-guest.sh` and `ea-installer-boundary-guest.sh` do not call
`packaging/o3k-storage-disposable-rebuild.sh`; execute the rebuild procedure on
a dedicated disposable Ubuntu 24.04 guest where the exact candidate installer
completed with `phase=owned` (for example a guest retained from 4.1 or a manual
guest provisioned with the same harness functions and foreign canaries on
`/dev/vdc`).

1. Before rebuild, capture and save off-guest: `sha256sum` of
   `/dev/<foreign-vg>/sentinel`, `lvs --reportformat json` for the foreign VG,
   `pg_dump` SHA-256 and sentinel table digest of the foreign PostgreSQL DB, and
   SHA-256 of `/etc/o3k/installation-identity.json` plus a separate foreign
   identity marker file not recorded in `.o3k-config-files`.
2. Negative payload/flag refusals (run as root, each must exit 2 with zero LVM
   mutation and byte-identical `lvs --reportformat json` before/after):
   - `--payload file --force` (rejected as invalid force option);
   - a payload with `expiry_unix` in the past (copy correct payload, decrement
     `expiry_unix`, `chmod 0600` and keep root:root);
   - a payload with one altered `pv_uuid`/`vg_uuid`/`pool_uuid` character;
   - a payload file with mode `0644` or non-root owner.
3. Positive rebuild: read exact live fields from
   `/etc/o3k/storage/.transaction/o3k-storage-transaction`
   (`transaction_id`, `pv_uuid`, `vg_uuid`, `pool_uuid`) and device identity
   (`dev_t`, `sysfs_path`, `ID_SERIAL` or `ID_WWN` value). Write a canonical
   single-line JSON object with the exact fields: `operation` =
   `"o3k-disposable-rebuild-v1"`, `config_root` = `"/etc/o3k"`, `device` =
   `{"path":..., "dev_t":..., "sysfs_path":..., "identity_kind":"ID_SERIAL", "identity_value":...}`,
   `transaction_id` (64 lowercase hex), `pv_uuid`, `vg_uuid`, `pool_uuid`
   (native LVM UUID strings copied verbatim from the transaction record, NOT
   canonical 8-4-4-4-12 UUIDs), `reason` (non-empty operator string),
   `expiry_unix` = current `date +%s` + 300. Save as
   `/root/rebuild-payload.json` owned `root:root` mode `0600` on one line.
4. Compute the exact stdin confirmation line from the file (the script compares
   against `json.dumps(value, sort_keys=True, separators=(",", ":"))`):

   ```bash
   canonical="$(python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1])), sort_keys=True, separators=(",",":")))' /root/rebuild-payload.json)"
   sudo -n /path/to/extracted/bundle/packaging/o3k-storage-disposable-rebuild.sh \
     --payload /root/rebuild-payload.json <<<"$canonical"
   ```
   (Run the whole block as root so stdin reaches the script directly.)
5. Rebuild acceptance:
   - exit 0 and a root-owned `0600` `rebuild-audit-*.json` record with schema
     `o3k-disposable-rebuild-audit-v1` and `result` `completed` under
     `/etc/o3k/storage/.transaction/`;
   - only the proven transaction-owned thin pool, VG, and PV were removed; no
     whole-disk wipe of `/dev/vdb` signatures outside the proven PV removal;
   - foreign sentinel LV digest, foreign `lvs` JSON, foreign DB dump digest,
     and foreign identity file hashes are all unchanged;
   - payload and identity expiration/interruption during confirmation fail
     closed (test an interruption by sending SIGTERM while `awaiting-confirmation`
     on a separate disposable attempt and confirm audit record `interrupted` or
     `failed` and no removal — never resume with `O3K_TRANSACTION_TESTING=1`
     test clocks on a real rebuild evidence run).
   The rebuild action itself executes, after the proven rechecks,
   `lvremove --yes "$vg/$pool"`, `vgremove --yes "$vg"`, and
   `pvremove --yes "$device_path"` with post-removal observations for each
   step (lines 373–419 of `packaging/o3k-storage-disposable-rebuild.sh`).
6. Deterministic clean re-install after rebuild: never run manual `wipefs` or
   extra `pvremove` to prepare the disk. Require the post-rebuild device to
   pass the installer's own read-only raw-disk admission (`blkid` rc 2, no
   signatures, no partitions) as left by the rebuild action, then run the
   bundle's `packaging/install.sh` with `O3K_STORAGE_DEVICE=/dev/vdb` and the
   same flags as clean-guest (no fault injection). Require exit 0, a new
   transaction record reaching `phase=owned` with a new `transaction_id` and
   PV/VG/pool UUIDs matching `o3k-storage-scope-v1.json` and live
   `pvs`/`vgs`/`lvs` UUIDs, `_sqlx_migrations` version/checksum rows identical
   to the clean baseline, and all foreign canaries still unchanged. If raw
   admission refuses the rebuilt device or retry diverges, STOP and record
   FAIL/NOT_RUN with the exact installer log — never add manual disk-wiping
   steps to force a pass.

## 5. #1267 real-LVM falsification, native UUID, inspection, and concurrency

Preferred execution is the protected GitHub Actions workflow
`.github/workflows/real-lvm-provider.yml` (`workflow_dispatch`, runner labels
`[self-hosted, linux, x64, kvm, libvirt, o3k-testlab]`, requires
`GITHUB_REPOSITORY=o3kio/o3k` and `GITHUB_REF=refs/heads/main`). It already runs:
`scripts/lvm-testlab-profile.sh provision` (loop-backed VG/pool),
`cargo build -p o3k-storage --example lvm-provider-volume`, and
`scripts/lvm-foreign-category-gate.sh`. Archive its artifacts plus the run's
exact `GITHUB_SHA` and `git rev-parse 'HEAD^{tree}'`.

For manual qualification-host execution on a **disposable loop-backed** LVM
profile only (never an arbitrary host VG):

1. Provision and load profile environment (as root via `sudo -n`, passing env):
   `O3K_LVM_RUN_ID`, `O3K_LVM_STATE_BASE` (non-host-default private path is fine),
   `O3K_LVM_PROVIDER_NAMESPACE`, `O3K_LVM_VG_NAME`, `O3K_LVM_THIN_POOL`.
   Run `bash scripts/lvm-testlab-profile.sh provision`, then
   `eval "$(bash scripts/lvm-testlab-profile.sh env)"`.
   Run `bash scripts/lvm-testlab-profile.sh verify` and confirm exit 0.
2. Build `cargo build -p o3k-storage --example lvm-provider-volume` on that
   candidate commit (requires cargo on this host; absence of cargo on the 7 GB
   worker is why this is guest/runner-bound).
3. Run `O3K_LVM_VOLUME_BINARY="$PWD/target/debug/examples/lvm-provider-volume"
   bash scripts/lvm-foreign-category-gate.sh` as root with the profile env.
   Require exit 0 and `lvm-foreign-categories.json` containing `status=passed`,
   `foreign_mutations=0`, and the 13 exact cases:
   `wrong-installation`, `wrong-site`, `wrong-artifact`, `wrong-namespace`,
   `unrelated-vg`, `unrelated-thin-pool`, `wrong-pv`, `wrong-vg`, `wrong-pool`,
   `wrong-device-path`, `wrong-device-dev-t`, `wrong-device-identity`,
   `wrong-marker` (all `foreign_resource` except `wrong-device-path` which is
   `unavailable`).
4. Fixture-dependent four cases in `tests/lvm-foreign-falsification.sh`
   (`forged-tag`, `wrong-volume`, `wrong-project`, `conflicting`) are **not**
   run by `lvm-foreign-category-gate.sh` and are not created by
   `lvm-testlab-profile.sh provision`. Before setting `O3K_LVM_FALSIFICATION_CASE=all`
   or any of those four names, the operator must create the fixture LVs in the
   disposable `O3K_LVM_VOLUME_GROUP` exactly per the header contract of
   `tests/lvm-foreign-falsification.sh`:
   - `o3k-v-${O3K_LVM_VOLUME_ID without hyphens}` without a marker valid for
     the profile's canonical authority (`forged-tag`); plus a second
     `o3k_owner_`/`o3k_volume_owner_` marker for `conflicting`; or a marker
     bound to `WRONG_PROJECT_ID` for `wrong-project` (mutually exclusive
     fixtures on the same name conflict across a single `all` run — run those
     three as separate invocations recreating the named fixture LV between
     runs, OR run each with `O3K_LVM_FALSIFICATION_CASE=<case>` after resetting
     only that fixture LV inside the dedicated disposable loop VG);
   - `o3k-v-${O3K_LVM_WRONG_VOLUME_ID without hyphens}` whose marker does not
     validate for `O3K_LVM_WRONG_VOLUME_ID` (for example bound to
     `O3K_LVM_VOLUME_ID`).
   Also export the required `tests/lvm-foreign-falsification.sh` environment
   not already supplied by profile `env`: `O3K_LVM_BINARY`, `O3K_LVM_VOLUME_ID`,
   `O3K_LVM_PROJECT_ID`, `O3K_LVM_WRONG_INSTALLATION_ID`,
   `O3K_LVM_WRONG_VOLUME_ID`, `O3K_LVM_WRONG_PROJECT_ID`,
   `O3K_LVM_FOREIGN_CANARY_FILE` (absolute regular non-symlink canary file).
   Expected categories are fixed by `expected_category_for_case`:
   `conflicting` -> `conflict`; `wrong-device-path` -> `unavailable`; every
   other case -> `foreign_resource`. Each case must report `inspect-foreign`
   exit 0 with `rejected=true`, `foreign_mutations=0` and exact `category`,
   `create`/`delete` exit nonzero, canonical `pvs/vgs/lvs --readonly` snapshots
   identical before and after, and unchanged canary bytes and `stat` metadata.
5. Live native PV/VG/thin-pool identity coverage on real LVM comes from
   `wrong-pv`, `wrong-vg`, and `wrong-pool` scope variants in this harness
   against the live loop-backed LVM state, plus the installer-side live UUID
   mismatch checks added to `tests/ea-storage-transaction-negative.sh` (live
   `pv-uuid`/`vg-uuid`/`lv-uuid` replacement and record `vg_uuid`/`pool_uuid`
   mismatch). Do not hand-run `vgcfgrestore`/`pvcreate -u` on a shared host to
   force a UUID change.
6. Failed real-LVM inspection and live concurrency on the disposable loop
   profile (run only against the loop profile's scoped VG/pool env):
   - Failed inspection: run `O3K_LVM_BINARY` actions `inspect-foreign`,
     `create`, and `delete` with a private `PATH` prefix directory containing
     stub `vgs`/`lvs`/`pvs` scripts that either exit 7 with no output or print
     `garbage-not-a-report` (separate runs for each tool). Every action must
     fail closed (nonzero exit for `create`/`delete`; for `inspect-foreign`
     require either nonzero exit or explicit non-success JSON — never a
     `passed`/`created`/`deleted` result and `foreign_mutations` must be 0).
     Verify real `pvs/vgs/lvs --readonly` snapshots outside the stubbed PATH
     are byte-identical after each run, then delete the stub directory.
   - Concurrency: run two concurrent `O3K_LVM_BINARY` `create` processes with
     the identical disposable profile and volume ID environment (no
     falsification harness wrapper). Exactly one ownership outcome may be
     committed; afterwards the provider `inspect` and `pvs/vgs/lvs --readonly`
     show a single consistent LV/pool state and no foreign objects touched.
     Record both exit codes and JSON outputs verbatim; ambiguous duplicate LV
     creation or cross-process state corruption is a FAIL. Clean up the
     created test LV afterward only via the profile's documented cleanup or
     exact scoped teardown — never `vgremove` outside the disposable loop VG.
7. Finally run `sudo -n bash scripts/lvm-testlab-profile.sh cleanup` (with the
   exact same `O3K_LVM_RUN_ID`, `O3K_LVM_STATE_BASE`, `O3K_LVM_VG_NAME`,
   `O3K_LVM_THIN_POOL` env) and confirm the loop image, VG, and temporary
   scope files are gone.

## 6. Evidence manifest, redaction, and retention

- Before starting runs, set `umask 077` so evidence directories, logs, and
  generated SSH private keys are not group/world-readable.
- Both guest lifecycle runners generate unencrypted private SSH keys inside the
  per-run evidence root (`$name-ed25519` and `$name-hostkey`). These must never
  be committed, uploaded, or pasted into issues. Keep raw evidence in a
  root/operator-only `0700` directory on the campaign host.
- Before archiving a shareable evidence bundle, copy it to a staging directory
  and:
  1. remove the private files `*-ed25519` and `*-hostkey` (keep `.pub` files);
  2. assert `grep -rIl -- 'PRIVATE KEY' stage/` returns nothing;
  3. scan staged text files for the hex value of any `ownership.key` or
     `installation-local.key` readable by root on a retained guest or from
     loop-profile `storage/ownership.key` and redact any match with
     `<redacted-hex>` (`O3K_LVM_OWNERSHIP_SECRET` itself must never be echoed
     into logs or command lines recorded in scripts — pass it via environment
     files with mode `0600`, not on argv);
  4. write `SHA256SUMS` over the redacted files, record the source commit,
     tree SHA, guest image SHA-256, artifact SHA-256, statement SHA-256,
     `manifest.json` SHA-256, host kernel (`uname -r`), and the exact command
     and environment variable names (never secret values) used for each run;
  5. store the redacted bundle under a private release-artifact location and
     reference its SHA-256 from a dated file under `docs/evidence/`. Follow
     `docs/evidence/README.md`: committed records are non-authoritative
     observations unless bound to the exact current candidate.
- Retained failed guests (`O3K_EA_PRESERVE_GUEST=1` default) are suspended by
  `ea_guest_preserve_exact` only after UUID match and retained on disk; keep
  them isolated from subsequent runs and account for their RAM/disk before any
  further reserve check. Do not destroy or undefine a domain whose UUID does
  not match the recorded expected UUID.

## 7. Rules for closing #1267 / #1268 and updating status documents

Do **not** change ADR-0193's status line or
`docs/evidence/ISSUE_1268_REBUILD_CONTRACT_PROPOSAL.md` to claim PASS from this
runbook, from local mocked suites alone, or from `64a99576` history.

#1267 may be closed only when all of the following are recorded against the
**same current candidate source commit, tree ID, and artifact SHA-256**, with
protected review and required CI green:
- the 13 fixture-free real-LVM falsification cases pass with `foreign_mutations=0`
  and exact categories (`foreign_resource`/`unavailable`);
- the four fixture cases (`forged-tag`, `wrong-volume`, `wrong-project`,
  `conflicting`) pass against canonical installation authority on current
  candidate (including `conflicting` -> `conflict`);
- native PV/VG/thin-pool UUID mismatch (`wrong-pv`, `wrong-vg`, `wrong-pool` on
  real LVM plus installer transaction UUID binding) and failed LVM inspection
  (`pvs`/`vgs`/`lvs` nonzero exit and malformed JSON) fail closed without
  mutation, and concurrent ownership/admission lock contention is proven;
- foreign LVM JSON and canary bytes remain unchanged throughout.

#1268 may be closed only when, on one exact current candidate commit/tree/artifact:
- clean-install guest evidence PASSes `validate-clean-install-evidence.py`;
- all seven publication boundaries (`payload`, `identity`, `ownership`,
  `storage`, `manifest`, `activation`, `completion`) pass on fresh guests with
  first-run exit 97, validated retry, `result=PASS`, and validator exit 0;
- all four negative scenarios PASS with `status=PASS`, unchanged foreign
  state, and `recovery_support=NOT_RUN` reported accurately (not as recovery
  proof);
- deterministic clean-rebuild guest evidence (§4.4) proves the typed
  operator-only rebuild action, fail-closed payload/confirmation refusals,
  `rebuild-audit` records, untouched foreign PostgreSQL/LVM/identity state,
  and subsequent clean convergence;
- pre-manifest interruption and corrupt/copied ownership-file refusal evidence
  (including PR #1419 suites and the targeted regressions added with this
  runbook) is recorded on the same candidate tree;
- protected branch integration and required CI pass.

Only after that evidence is archived and linked by SHA-256 may a maintainer:
1. edit the `Status:` paragraph of
   `docs/evidence/ISSUE_1268_REBUILD_CONTRACT_PROPOSAL.md` to replace
   "current-candidate Ubuntu 24.04 hosted guest acceptance evidence is NOT_RUN
   and #1268 remains open" with a dated reference to the exact evidence record
   path, commit, tree, and artifact digest (keeping the historical `64a99576`
   caveat as historical context and keeping the explicit statement that the
   ordinary installer has no destructive rebuild path);
2. update ADR-0193's Status annotation only to note that the ADR-0193 §3–4
   executable guest evidence for the exact candidate commit is now recorded
   (citing the evidence file and digest). Activation still remains governed by
   protected integration, required CI, ADR-0196, and SPEC-0052 — never claim
   production readiness, HA, or general edge support from this profile.
