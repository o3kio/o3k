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
| `tests/ea-installer-boundary-guest.sh` | No positional arguments. Environment-controlled. Requires `O3K_EA_ALLOW_DISPOSABLE_GUEST=1` and `O3K_EA_FRESH_GUEST_PER_BOUNDARY=1` (else exit 78). | Runs fault boundaries on fresh guests with `first_status=97`: `payload` and `identity` require `retry_status=2` (`clean_rebuild_required` fail-closed refusal); `ownership`, `storage`, `manifest`, `activation`, and `completion` require `retry_status=0` (resumable validated resume). Or runs one negative `O3K_EA_SCENARIO`. |
| `tests/ea-installer-lvm-interruption-guest.sh` | Environment-controlled (optional `--fault-phase PHASE`, `--help`). Requires the 11 variables documented in §4.2b. | Runs **inside one fresh disposable Ubuntu 24.04 KVM guest** for **one** storage fault phase (`disk-selected`, `pv-created`, `vg-created`, `pool-created`, `owned`) via production `O3K_INSTALL_FAULT_INJECTION` (`first_status=97`), then retries once with fault env unset. Exit `0` only with validated PASS evidence; `77` for `NOT_RUN` prerequisites; `2` for FAIL. Leaves O3K LVM and loop canary intact for host guest teardown. |
| `tests/lvm-foreign-falsification.sh` | No positional arguments. All inputs are required `O3K_LVM_*` environment variables (each declared with `:?`). Optional selector `O3K_LVM_FALSIFICATION_CASE` (default `all`). | Exercises a source-bound provider binary (`O3K_LVM_BINARY`) against a live disposable LVM profile and fixture LVs. Never runs `pvcreate`/`vgcreate`/`lvcreate`/`pvremove`/`vgremove`/`lvremove` itself; writes only temporary scope JSON variants beside `O3K_LVM_SCOPE_FILE` and deletes them on exit. |
| `scripts/lvm-testlab-profile.sh` | Positional subcommand: `provision`, `verify`, `env`, or `cleanup`. | Provisions a dedicated loop-backed image (default `O3K_LVM_IMAGE_BYTES=2147483648`, i.e. 2 GiB; thin pool default 1.5 GiB) and disposable LVM profile plus installation authority and scope projection. Never reuses an arbitrary existing VG. |
| `scripts/lvm-foreign-category-gate.sh` | No positional arguments; environment `O3K_LVM_RUN_ID`, profile env (or internal `eval "$(bash scripts/lvm-testlab-profile.sh env)"`), `O3K_LVM_VOLUME_BINARY`. | Runs the 13 fixture-free falsification cases individually and verifies exact rejection categories and JSON schema. Writes `${O3K_LVM_ARTIFACT_DIR:-target/lvm-provider-artifacts}/lvm-foreign-categories.json`. |
| `packaging/o3k-storage-disposable-rebuild.sh` | Root-only: `--payload FILE` (the only accepted option; `--force`/`--yes`/`-f` and extra args fail with exit 2). Reads confirmation line from **stdin**. | Separate destructive operator action `o3k-disposable-rebuild-v1`. Never called by the installer or retry path. Removes only proven LV, VG, and PV; leaves `/etc/o3k` identity/config and prefix installation in place. |

`tests/ea-installer-interruption-prereq.sh` is **prerequisite-only** and always
ends with exit 77 `NOT_RUN` (its banner points to
`tests/ea-installer-lvm-interruption-guest.sh`). Never count its output as a
guest PASS. The guest runner itself is
`tests/ea-installer-lvm-interruption-guest.sh` (see §4.2b); it executes inside
one fresh disposable guest per invocation for one of the five storage LVM fault
phases and never auto-wipes or uninstalls O3K state.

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
  virt-customize uuidgen openssl python3 tar sha256sum curl readlink realpath`
  (and `unshare` from util-linux for the mount-namespace test in §5).
- Exclusive host window: no other libvirt VM campaigns, loop-LVM profiles, or
  concurrent installers running. Do not run these tests on a host carrying
  production or non-disposable LVM/PostgreSQL state.
- Clean git checkout of the exact candidate commit on the campaign host:
  - `git status --porcelain` is empty;
  - `O3K_EA_SOURCE_SHA="$(git rev-parse HEAD)"` (40 lowercase hex characters —
    `tests/verify-ea-admission.py` enforces `{40}`);
  - `O3K_EA_TREE_SHA="$(git rev-parse 'HEAD^{tree}')"` (40 lowercase hex);
  - The runners **verify** `O3K_EA_SOURCE_SHA` and `O3K_EA_TREE_SHA` with
    `git -C "$(dirname "$(realpath -e -- "$0")")" rev-parse HEAD` and
    `rev-parse 'HEAD^{tree}'` in the checkout containing the invoked runner
    (`tests/ea-installer-guest-lifecycle.sh` `ea_guest_validate_candidate` and
    `tests/ea-installer-boundary-guest.sh`). They do **not** check out or change
    git refs. Invoke the runner from the checkout already at
    `O3K_EA_SOURCE_SHA`, never a copied script outside it.
- For `tests/ea-installer-boundary-guest.sh` only: `O3K_EA_GUEST_IMAGE` must be
  a regular non-symlink qcow2 file **inside** `O3K_EA_POOL_TARGET`
  (`boundary-guest.sh` rejects images outside the pool realpath).
  `tests/ea-installer-clean-guest.sh` creates its disks directly inside
  `O3K_EA_POOL_TARGET` and does not allocate a campaign child subdirectory, so
  clean-guest and boundary-guest runs should use separate pool allocations or
  run sequentially with verified cleanup of non-retained files. Retained guests
  (`O3K_EA_PRESERVE_GUEST=1` by default) hold 4 GiB RAM and disk images (failed
  guests are suspended by `ea_guest_preserve_exact`, which frees host RAM but
  keeps disk files): account for any still-running and retained VMs in capacity
  checks.

### Dual 35 GiB reserve checks (35 GiB RAM reserve and 35 GiB disk reserve)

Per `tests/ea-qualification/README.md` (35 GiB RAM and disk reserves, plus 1 GiB
host/controller overhead per domain) and ADR-0195 ("both 35 GiB reserves
immediately before installation"), protect both reserves and check them twice:
(1) a synchronous budget check before VM allocation (`RESERVE_PHASE=pre-alloc`),
and (2) standing reserve checks while guests run. Because the guest runners SSH
in and run `install.sh` internally without an operator hook between guest boot
and installation, the honest timing for (2) is: execute an explicit labeled
`RESERVE_PHASE=post-boot` baseline sample alongside the `pre-alloc` run (and
post-run samples after runner exit), and run a
**background external reserve watcher** at 2-second intervals across guest
boot, installation, and retry until the runner exits. The watcher verifies that
the external 35 GiB RAM and 35 GiB disk floors were never observed breached; it
is an external high-frequency sample log, not an atomic in-process lock inside
`install.sh`.

Budget formula (aligned with `ea_capacity_budget` in
`tests/ea-qualification/ea-testlab.sh` lines 85–99, with 1 GiB = 1024 MiB and
per-VM overhead 1024 MiB):
- Pre-allocation `MemAvailable` >= `N * guest_memory_mib + N * 1024 MiB + 35 GiB`.
  For `N=1` and this harness's 4 GiB (`4096 MiB`) guest (`--memory 4096`), that is
  `4096 + 1024 + 35840 = 40960 MiB` = **40 GiB** (`MemAvailable`), not 39 GiB.
- Pre-allocation commit headroom (`CommitLimit - Committed_AS`) >=
  `N * guest_memory_mib + N * 1024 MiB` (5 GiB for one 4 GiB VM).
- Per-VM virtual qcow2 capacities in the guest harnesses are **32 GiB root**
  (`qemu-img create -f qcow2 -F qcow2 -b "$O3K_EA_GUEST_IMAGE" "$disk" 32G`),
  **20 GiB storage** (`"$storage_disk" 20G`), and **2 GiB foreign fixture**
  (`"$fixture_disk" 2G`) — see `tests/ea-installer-guest-lifecycle.sh` lines
  135–137 and `tests/ea-installer-boundary-guest.sh` lines 221–223 — totaling
  **54 GiB** of virtual capacity per guest (`ea-testlab.sh` instead models a
  20 GiB root overlay plus `EA_LVM_DISK_GIB` data disk for its own TestLab).
  Disk budget = `N * (54 + CUSHION_GIB) + EXTRA_DISK_GIB + 35` GiB. Default
  `CUSHION_GIB=2` and `EXTRA_DISK_GIB=0`. The qcow2 files are sparse and root
  overlays reference the base image via `-b`, so real host usage is normally
  far below 54 GiB per VM, but the budget conservatively reserves full virtual
  capacity plus growth cushion above the 35 GiB reserve. Set `EXTRA_DISK_GIB=2`
  if a default 2 GiB `lvm-testlab-profile.sh` loop image is created on the same
  filesystem, and increase `N` (`EXPECTED_VMS`) for any additional concurrently
  running guests.

Save these two helpers as `check-reserves.sh` and `watch-reserves.sh` in the
same directory, mode `0700`:

`check-reserves.sh`:
```bash
#!/usr/bin/env bash
set -Eeuo pipefail
pool_path="${O3K_EA_POOL_TARGET:?absolute images pool target path}"
guest_mem_mib="${GUEST_MEM_MIB:-4096}"
num_vms="${EXPECTED_VMS:-1}"
cushion_gib="${CUSHION_GIB:-2}"
extra_disk_gib="${EXTRA_DISK_GIB:-0}"
reserve_kib=$((35 * 1024 * 1024))            # 35 GiB = 36,700,160 KiB
overhead_mib=$((num_vms * 1024))
guest_total_mib=$((num_vms * guest_mem_mib))
required_pre_ram_kib=$(( (guest_total_mib + overhead_mib + 35 * 1024) * 1024 ))
required_commit_kib=$(( (guest_total_mib + overhead_mib) * 1024 ))
required_disk_gib=$(( num_vms * (54 + cushion_gib) + extra_disk_gib + 35 ))
required_pre_disk_kib=$(( required_disk_gib * 1024 * 1024 ))
read -r avail_kib commit_limit_kib committed_kib < <(
  awk '/^MemAvailable:/ {a=$2} /^CommitLimit:/ {l=$2} /^Committed_AS:/ {c=$2}
       END {print a, l, c}' /proc/meminfo
)
commit_headroom_kib=$(( commit_limit_kib - committed_kib ))
disk_avail_kib="$(df -Pk -- "$pool_path" | awk 'NR==2 {print $4}')"
[[ "$avail_kib" =~ ^[0-9]+$ && "$disk_avail_kib" =~ ^[0-9]+$ ]] || exit 2
phase="${RESERVE_PHASE:-pre-alloc}"
if [[ "$phase" == pre-alloc ]]; then
  (( avail_kib >= required_pre_ram_kib )) || { echo "RAM pre-alloc reserve FAIL: avail KiB=$avail_kib need KiB=$required_pre_ram_kib (40 GiB for 1x4GiB VM)"; exit 1; }
  (( commit_headroom_kib >= required_commit_kib )) || { echo "commit headroom FAIL: have KiB=$commit_headroom_kib need KiB=$required_commit_kib"; exit 1; }
  (( disk_avail_kib >= required_pre_disk_kib )) || { echo "disk pre-alloc budget FAIL: free KiB=$disk_avail_kib need KiB=$required_pre_disk_kib"; exit 1; }
else
  # Standing / post-boot floor: 35 GiB RAM reserve and 35 GiB disk reserve remain free.
  (( avail_kib >= reserve_kib )) || { echo "RAM $phase reserve FAIL: avail KiB=$avail_kib < 35 GiB"; exit 1; }
  (( disk_avail_kib >= reserve_kib )) || { echo "disk $phase reserve FAIL: free KiB=$disk_avail_kib < 35 GiB"; exit 1; }
fi
printf 'reserve_check=%s avail_kib=%s disk_avail_kib=%s commit_headroom_kib=%s timestamp_utc=%s\n' \
  "$phase" "$avail_kib" "$disk_avail_kib" "$commit_headroom_kib" \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
```

`watch-reserves.sh` (runs until `WATCH_STOP_FILE` exists or `WATCH_SECONDS` elapses;
writes one `post-boot` line per sample and exits 1 immediately on floor breach):
```bash
#!/usr/bin/env bash
set -Eeuo pipefail
: "${WATCH_LOG:?output log path}" "${WATCH_STOP_FILE:?stop file path}" "${WATCH_SECONDS:=3600}"
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
deadline=$(( $(date +%s) + WATCH_SECONDS ))
: > "$WATCH_LOG"
while [[ ! -e "$WATCH_STOP_FILE" ]] && (( $(date +%s) < deadline )); do
  if ! RESERVE_PHASE=post-boot bash "$script_dir/check-reserves.sh" >> "$WATCH_LOG"; then
    echo "WATCH_FAIL reserve dropped below 35 GiB floor at $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$WATCH_LOG"
    exit 1
  fi
  sleep 2
done
echo "WATCH_COMPLETE samples_finished at $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$WATCH_LOG"
```
Placeholders like `<boundary>` or `<name>` in later prose must never be passed
literally to the shell; substitute real values in each standalone block.

## 3. Candidate artifact, signed statement, and verifier staging

All runs in one campaign record must bind the same 40-character source commit,
tree ID, archive SHA-256, `manifest.json` SHA-256, and `packaging/install.sh`
SHA-256. Build from the exact candidate checkout with a clean worktree (the
build host may differ from the KVM campaign host; copy the resulting bundle
directory intact):

```bash
set -Eeuo pipefail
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
import hashlib, json, os, subprocess, sys, tarfile
archive, root_name = sys.argv[1], sys.argv[2]
with tarfile.open(archive) as t:
    m = t.extractfile(f"./{root_name}/manifest.json").read()
    i = t.extractfile(f"./{root_name}/packaging/install.sh").read()
d = {
    "source_sha": os.environ["SOURCE_SHA"],
    "tree_id": os.environ["TREE_SHA"],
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
export vdir="$PWD/.candidate-validators"; mkdir -m 700 -p "$vdir"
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
  staged copies in `$vdir` (`export PYTHONPATH="$vdir${PYTHONPATH:+:$PYTHONPATH}"`
  is also safe if invoking validators by hand, though the runners invoke the
  staged paths directly).
- Both guest runners check that `O3K_EA_VALIDATE_SCRIPT` exists, is non-symlink,
  executable, `uid:700`, and matches `O3K_EA_VALIDATE_SCRIPT_SHA256`.
  For clean-guest runs, also set `O3K_EA_VALIDATE_SCRIPT` and
  `O3K_EA_VALIDATE_SCRIPT_SHA256` to the staged
  `validate-clean-install-evidence.py` copy so the admission check and the
  validator role agree (clean-guest additionally invokes its sibling
  `tests/validate-clean-install-evidence.py` from the checkout directly at its
  final line). Record `sha256sum` of both files in the run manifest.

Base environment exported for all guest runs below (run in the same shell or
save as `0600` env file; every later standalone block re-states what it needs):

```bash
set -Eeuo pipefail
export O3K_EA_ALLOW_DISPOSABLE_GUEST=1 O3K_EA_FRESH_GUEST_PER_BOUNDARY=1
export O3K_EA_POOL_TARGET="/absolute/canonical/images-pool-target"  # exact libvirt 'images' pool target path
export O3K_EA_GUEST_IMAGE="$O3K_EA_POOL_TARGET/noble-base.qcow2"
export O3K_EA_GUEST_IMAGE_SHA256="$(sha256sum "$O3K_EA_GUEST_IMAGE" | awk '{print $1}')"
export vdir="$PWD/.candidate-validators"
export check_dir="$PWD"   # directory containing check-reserves.sh and watch-reserves.sh
umask 077
```

(Copy or place the Ubuntu 24.04 `noble-base.qcow2` file inside `$O3K_EA_POOL_TARGET`
before exporting `O3K_EA_GUEST_IMAGE_SHA256`.)

## 4. #1268 guest execution sequence

Every runner block below assumes the §3 exports (`O3K_EA_ARTIFACT`,
`O3K_EA_STATEMENT`, `O3K_EA_SIGNATURE`, `O3K_EA_PUBLIC_KEY`, `O3K_EA_EXPECTED_SHA256`,
`O3K_EA_SOURCE_SHA`, `O3K_EA_TREE_SHA`, `O3K_EA_VERIFY_SCRIPT`,
`O3K_EA_VERIFY_SCRIPT_SHA256`, `O3K_EA_POOL_TARGET`, `O3K_EA_GUEST_IMAGE`,
`O3K_EA_GUEST_IMAGE_SHA256`, `O3K_EA_ALLOW_DISPOSABLE_GUEST`,
`O3K_EA_FRESH_GUEST_PER_BOUNDARY`) and `vdir` and `check_dir` are present in the
shell; re-export `vdir="$PWD/.candidate-validators"` if starting a fresh shell.

### 4.1 Clean installation (new transaction, no fault injection)

```bash
set -Eeuo pipefail
vdir="$PWD/.candidate-validators"; check_dir="${check_dir:-$PWD}"
export O3K_EA_EVIDENCE_DIR="$PWD/clean-evidence"
mkdir -m 700 -p "$O3K_EA_EVIDENCE_DIR"
RESERVE_PHASE=pre-alloc bash "$check_dir/check-reserves.sh" | tee pre-alloc-clean.log
RESERVE_PHASE=post-boot bash "$check_dir/check-reserves.sh" | tee -a pre-alloc-clean.log
watch_stop="$PWD/.watch-stop-clean"; rm -f "$watch_stop"
WATCH_LOG="$PWD/watch-clean.log" WATCH_STOP_FILE="$watch_stop" \
  bash "$check_dir/watch-reserves.sh" & watcher_pid=$!
runner_rc=0
O3K_EA_CLEAN_INSTALL=1 \
O3K_EA_VALIDATE_SCRIPT="$vdir/validate-clean-install-evidence.py" \
O3K_EA_VALIDATE_SCRIPT_SHA256="$(sha256sum "$vdir/validate-clean-install-evidence.py" | awk '{print $1}')" \
  bash tests/ea-installer-clean-guest.sh 2>&1 | tee clean-guest.console.log || runner_rc=$?
touch "$watch_stop"; wait "$watcher_pid" || { echo "reserve watcher failed"; exit 1; }
(( runner_rc == 0 ))
```
The explicit `RESERVE_PHASE=post-boot` command above executes immediately after
the `pre-alloc` check (before runner launch, so it is an extra baseline sample,
not yet a running-guest sample); running-guest samples come from `watch-clean.log`
captured concurrently while the runner boots the guest and installs. Explain
this distinction in the evidence note rather than claiming a synchronous
in-runner pre-install gate.

Acceptance:
- runner block exit 0 (`runner_rc == 0`, watcher `wait` exit 0) and final runner
  line `PASS: clean installation evidence <dir>`;
- minimum `avail_kib` and `disk_avail_kib` in `watch-clean.log` are each >=
  36,700,160 KiB (35 GiB);
- `<dir>/status` contains `first_status=0` and `fault_injection=disabled`;
- `<dir>/clean-snapshot.json` records `artifact_sha256` equal to
  `O3K_EA_EXPECTED_SHA256` and `foreign_resources_unchanged: true`;
- `<dir>/foreign-before.txt` and `<dir>/foreign-after.txt` are byte-identical
  (already enforced by `validate-clean-install-evidence.py` inside the run);
- record `sha256sum` of every file in `<dir>` (excluding private keys after
  redaction — see §6).

### 4.2 Publication-boundary interruption and two retry outcomes

Reserves and watcher run per boundary. For checkpointed evidence (and to
re-run only a failed boundary without re-running proven ones), invoke each
boundary on its own fresh guest explicitly rather than relying on the unset
loop:

```bash
set -Eeuo pipefail
vdir="$PWD/.candidate-validators"; check_dir="${check_dir:-$PWD}"
for boundary in payload identity ownership storage manifest activation completion; do
  export O3K_EA_EVIDENCE_DIR="$PWD/boundary-evidence/$boundary"
  mkdir -m 700 -p "$O3K_EA_EVIDENCE_DIR"
  RESERVE_PHASE=pre-alloc bash "$check_dir/check-reserves.sh" >> "boundary-${boundary}.reserves.log"
  watch_stop="$PWD/.watch-stop-$boundary"; rm -f "$watch_stop"
  WATCH_LOG="$PWD/watch-$boundary.log" WATCH_STOP_FILE="$watch_stop" \
    bash "$check_dir/watch-reserves.sh" & watcher_pid=$!
  runner_rc=0
  O3K_EA_BOUNDARY="$boundary" \
  O3K_EA_VALIDATE_SCRIPT="$vdir/validate-boundary-evidence.py" \
  O3K_EA_VALIDATE_SCRIPT_SHA256="$(sha256sum "$vdir/validate-boundary-evidence.py" | awk '{print $1}')" \
    bash tests/ea-installer-boundary-guest.sh > "boundary-${boundary}.console.log" 2>&1 || runner_rc=$?
  touch "$watch_stop"; wait "$watcher_pid" || { echo "reserve watcher failed for $boundary"; exit 1; }
  (( runner_rc == 0 ))
  # One explicit, executed post-run sample too (host recovered after guest cleanup/suspend):
  RESERVE_PHASE=post-boot bash "$check_dir/check-reserves.sh" >> "boundary-${boundary}.reserves.log"
done
```
`watch-$boundary.log` holds the continuously sampled reserve record across
guest boot and both installer attempts; the explicit `post-boot` command at the
end of each iteration is an executed post-run recovery sample. Do not describe
either as a synchronous in-guest pre-`install.sh` gate.

Each invocation:
- allocates its own empty child directory under `O3K_EA_POOL_TARGET` and
  overrides `O3K_EA_POOL_TARGET` internally (evidence root is
  `$O3K_EA_EVIDENCE_DIR/run-XXXXXX`, created with `mktemp -d`);
- creates the foreign LVM sentinel LV and foreign PostgreSQL database canaries;
- runs `install.sh` with `O3K_INSTALLER_TEST_MODE=1` and
  `O3K_INSTALLER_FAULT_BOUNDARY=$boundary`, requiring `first_status=97`;
- copies `state-after-interruption.txt` to `state-before-retry.txt` and captures
  `state-before-retry.tgz` before retry;
- runs retry **without** `O3K_INSTALLER_TEST_MODE` / fault boundary and writes
  `status` with `retry_status`, `expected_retry`, `expected_disposition`, and
  `result=PASS` (`tests/ea-installer-boundary-guest.sh` lines 479–509);
- exits 0 and prints `PASS: all publication boundaries completed with
  validated retry; evidence retained.` (that banner text is shared by both
  outcomes below — always read `status` and per-boundary files too).

The **two retry outcome groups**, verified in `boundary-guest.sh` lines
477–519 and `tests/validate-boundary-evidence.py` lines 37–59:

1. **Resumable group** — `ownership`, `storage`, `manifest`, `activation`,
   `completion`:
   - `expected_disposition=resumable`, `first_status=97`, `retry_status=0`;
   - readiness, `_sqlx_migrations`, storage scope/tags, services, and foreign
     canaries are verified and `post-retry-snapshot.json` is written (required
     by validator; `state-after-retry.txt` shows `.o3k-installed` present and
     `.o3k-install-transaction` absent);
   - validator prints `PASS`; `status` has `result=PASS`.
2. **Fail-closed clean-rebuild-required group** — `payload`, `identity`:
   - `expected_disposition=clean_rebuild_required`, `expected_retry=2`,
     `first_status=97`, and retry exits **`retry_status=2`** (refusal);
   - durable state is untouched by the refused retry:
     `state-before-retry.txt` and `state-after-retry.txt` are byte-identical
     (`cmp -s`, i.e. retry changed nothing relative to its starting state) and
     `state-before-retry.tgz` / `state-after-retry.tgz` exist and are non-empty;
     `foreign-before.txt` and `foreign-after.txt` are byte-identical;
   - **NO `post-retry-snapshot.json` is produced** (its existence makes the
     validator fail at `validate-boundary-evidence.py:43-44`);
   - validator prints `PASS` and `status` has `result=PASS` despite
     `retry_status=2`. Runner process exit is 0.

### 4.2b Storage LVM-phase interruption on fresh guests (issue #1436)

This covers the **five native LVM creation/ownership fault boundaries** inside
`ea-storage-admission.sh` (`o3k_storage_fault` / `storage_fault_phase` ->
`o3k_install_fault` in `packaging/install.sh`). It is distinct from §4.2's seven
publication boundaries: §4.2 stays on `tests/ea-installer-boundary-guest.sh`,
while the five storage phases run on `tests/ea-installer-lvm-interruption-guest.sh`.
The runner drives the production `O3K_INSTALL_FAULT_INJECTION=1` +
`O3K_INSTALL_FAULT_PHASE=<phase>` seam, **never** sets `O3K_TRANSACTION_TESTING=1`
(it unsets it for both attempts and unsets both fault variables before retry),
and does not run `uninstall.sh` or `o3k-storage-disposable-rebuild.sh`.

**All runs in this section are `NOT_RUN` until executed on the real KVM guest
fleet.** The mock suite (`tests/ea-installer-lvm-interruption-guest-test.sh`,
run by `tests/packaging-safety.sh`) proves orchestration logic only, never real
LVM or guest recovery. Passing a fault seam via process `exit 97` also does not
prove power-loss/reboot recovery (`reboot_recovery_proven=false` and
`cross_host_evidence="NOT_RUN"` are explicit in every evidence record).

**Safety boundary: run ONLY on a dedicated disposable guest.** Never run this
runner on a host or VM carrying data you care about. It never wipes O3K storage
or uninstalls O3K after PASS/FAIL: O3K LVM state and the loop canary are left in
place for diagnosis and the **entire guest is destroyed by the host driver**
after evidence retrieval. Its EXIT trap deletes **only** its own private raw-log
scratch directory (`/var/tmp/o3k-lvm-scratch.*`); it never detaches loops
(`losetup -d`), never touches block devices, and never removes LVM metadata.
The canary loop backing directory `/var/tmp/o3k-lvm-canary.*` (mode `0700`),
its `canary.img` file, and the attached loop device remain intentionally
allocated until guest destruction — do not try to clean them mid-guest and do
not reuse that guest for another phase.

Execution rule: **one phase per FRESH disposable Ubuntu 24.04 guest.** Allocate a
new guest (and new blank `O3K_TEST_DEVICE` data disk) for each row below,
retrieve its evidence directory, and destroy the whole guest:

| Fresh guest index | `O3K_TEST_FAULT_PHASE` |
| --- | --- |
| 1 | `disk-selected` |
| 2 | `pv-created` |
| 3 | `vg-created` |
| 4 | `pool-created` |
| 5 | `owned` |

Nested KVM and staging prerequisites:
- **Nested `/dev/kvm` inside the guest is mandatory**: `packaging/ea-preflight.sh`
  fails unless `/dev/kvm` exists and is readable/writable inside the guest
  (`packaging/ea-preflight.sh:63`). The hypervisor host needs `/dev/kvm` with
  nested virtualization enabled and the guest's CPU definition must expose
  `vmx` (Intel) or `svm` (AMD). `tests/ea-qualification/ea-testlab.sh` provisions
  nested-KVM guests and explicitly verifies in-guest `/dev/kvm` character device
  plus `virsh` readiness (lines 437 and 617–625; see
  `tests/ea-qualification/README.md` on the nested-KVM substrate). Provision the
  guest with a dedicated extra blank data disk (e.g. `/dev/vdb`), separate from
  its root disk and from any foreign fixture disk.
- **Release bundles do NOT contain `tests/`** (`packaging/make-release.sh` copies
  `packaging/` files and `bin/` binaries only). Stage BOTH
  `tests/ea-installer-lvm-interruption-guest.sh` and its sibling
  `tests/validate-lvm-interruption-evidence.py` into the **same** private guest
  directory `/root/lvm-ir-runner/` — the runner requires the sibling validator
  beside itself and refuses PASS without it.

Host staging block (run on the campaign host from the clean candidate checkout,
AFTER §3's build produced `dist/o3k-0.4.1-rc.2` under `$ROOT_DIR` and §3's tar
step produced `$PWD/candidate-bundle.tar.gz`). Set the five connection values
at the top from `tests/ea-qualification/ea-testlab.sh` output (or your campaign
driver's host-IP/pinned-key record) for the **first** fresh guest; repeat the
host staging block with a NEW guest IP/target and key alias for each of the
other 4 fresh guests. There are no unexecuted staging steps: this block streams
the bundle directory itself to `/root/release-bundle`, writes and installs
`host-pins.env` (`0600`, root-owned), and installs both runner and validator
into `/root/lvm-ir-runner/`:

```bash
set -Eeuo pipefail
umask 077
# Set these per fresh guest from the ea-testlab.sh / campaign VM allocation:
guest_ip=192.0.2.10
guest_user=eaoperator
guest_ssh_target="${guest_user}@${guest_ip}"
host_key_alias=o3k-lvm-ir-phase1
ssh_key="$PWD/.campaign-ssh/id_ed25519"
known_hosts="$PWD/.campaign-ssh/known_hosts"
[[ -f "$ssh_key" && -f "$known_hosts" ]] || { echo "campaign ssh key / pinned known_hosts missing" >&2; exit 1; }

# Exact bundle dir and archive path produced by §3:
# make-release.sh sets OUT_DIR="${O3K_RELEASE_DIST_DIR:-$ROOT_DIR/dist}/o3k-$VERSION".
bundle_dir="$PWD/dist/o3k-0.4.1-rc.2"
archive_file="${O3K_EA_ARTIFACT:-$PWD/candidate-bundle.tar.gz}"
[[ -d "$bundle_dir" && ! -L "$bundle_dir" && -f "$bundle_dir/manifest.json" && -f "$archive_file" ]] || {
  echo "§3 bundle directory or candidate-bundle.tar.gz is missing" >&2; exit 1;
}

O3K_EA_SOURCE_SHA="$(git rev-parse HEAD)"
O3K_EA_TREE_SHA="$(git rev-parse 'HEAD^{tree}')"
O3K_RELEASE_ARTIFACT_SHA256="$(sha256sum "$archive_file" | awk '{print $1}')"
# O3K_EXPECTED_INSTALLER_SHA256 is manifest.installer_sha256: sha256 of the outer
# get-o3k.sh installer asset, cross-checked against the real file below.
O3K_EXPECTED_INSTALLER_SHA256="$(sha256sum "$bundle_dir/packaging/get-o3k.sh" | awk '{print $1}')"
python3 -B - "$bundle_dir/manifest.json" "$O3K_EA_SOURCE_SHA" "$O3K_EA_TREE_SHA" "$O3K_EXPECTED_INSTALLER_SHA256" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
assert m["source_commit"] == sys.argv[2] and m["source_tree"] == sys.argv[3]
assert m["installer_sha256"] == sys.argv[4]
# Note: §3 dev builds omit release_artifact_sha256 in manifest; archive sha is
# still pinned independently via O3K_RELEASE_ARTIFACT_SHA256 in host-pins.env.
PY

host_pins="$PWD/host-pins.env"
(umask 077; cat >"$host_pins" <<EOF
O3K_EA_SOURCE_SHA=$O3K_EA_SOURCE_SHA
O3K_EA_TREE_SHA=$O3K_EA_TREE_SHA
O3K_RELEASE_ARTIFACT_SHA256=$O3K_RELEASE_ARTIFACT_SHA256
O3K_EXPECTED_INSTALLER_SHA256=$O3K_EXPECTED_INSTALLER_SHA256
EOF
)
chmod 0600 "$host_pins"

ssh_opts=(-i "$ssh_key" -o BatchMode=yes -o ConnectTimeout=10
  -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known_hosts"
  -o HostKeyAlias="$host_key_alias")
ssh "${ssh_opts[@]}" "$guest_ssh_target" \
  'sudo -n sh -c "test ! -e /root/release-bundle && install -d -m 0700 /root/release-bundle /root/lvm-ir-runner"'
# Stream the extracted bundle directory itself (manifest.json and SHA256SUMS at
# /root/release-bundle top level, which O3K_TEST_BUNDLE as a directory requires):
tar -C "$bundle_dir" -cf - . | ssh "${ssh_opts[@]}" "$guest_ssh_target" 'sudo -n tar -C /root/release-bundle -xf -'
# Stage host-pins.env and both scripts:
scp "${ssh_opts[@]}" "$host_pins" "$guest_ssh_target:/tmp/host-pins.env"
scp "${ssh_opts[@]}" tests/ea-installer-lvm-interruption-guest.sh \
  tests/validate-lvm-interruption-evidence.py "$guest_ssh_target:/tmp/"
ssh "${ssh_opts[@]}" "$guest_ssh_target" \
  'sudo -n install -m 0600 -o root -g root /tmp/host-pins.env /root/lvm-ir-runner/host-pins.env && sudo -n install -m 0755 -o root -g root /tmp/ea-installer-lvm-interruption-guest.sh /tmp/validate-lvm-interruption-evidence.py /root/lvm-ir-runner/ && rm -f /tmp/host-pins.env /tmp/ea-installer-lvm-interruption-guest.sh /tmp/validate-lvm-interruption-evidence.py'
```

For the **next** phase, discard this guest, provision a FRESH guest (so
`guest_ip`, `guest_ssh_target`, and `host_key_alias` point to the new guest),
and re-run this host staging block from scratch — never reuse a guest across
the 5 phases. `host-pins.env` is non-secret (hex digests only), mode `0600`,
root-owned, and carries the host-verified pins to the guest independently of
any `manifest.json` under test.

Guest preparation block (run as **root** on each fresh guest, AFTER the bundle
is unpacked at the path below and BEFORE the runner; mirrors
`tests/ea-qualification/dev-package-guest-install.sh`: `ea-preflight.sh` runs
before `apt-get install postgresql-16` creates a cluster, then packages and
services, libvirt preflight, and TLS bootstrap so `install.sh` passes its
`/etc/o3k/tls` gate and reaches the storage fault seam):

```bash
set -Eeuo pipefail
bundle=/root/release-bundle                 # extracted bundle directory on the guest
export O3K_TEST_BUNDLE="$bundle"           # set BEFORE any reference to it
export DEBIAN_FRONTEND=noninteractive
[[ -d "$O3K_TEST_BUNDLE" && ! -L "$O3K_TEST_BUNDLE" ]]
[[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]] || { echo "nested /dev/kvm unavailable in guest" >&2; exit 1; }
bash "$O3K_TEST_BUNDLE/packaging/ea-preflight.sh"
apt-get update
apt-get install -y \
  ca-certificates curl openssl openssh-client binutils coreutils time \
  libvirt-daemon-system libvirt-clients qemu-utils qemu-kvm iproute2 dnsmasq-base \
  polkitd genisoimage python3 python3-openstackclient postgresql-16 lvm2
systemctl enable --now libvirtd postgresql
bash "$bundle/packaging/preflight.sh" --profile libvirt --data-dir /var/lib/o3k
bash "$bundle/packaging/bootstrap-certs.sh" --output-dir /etc/o3k/tls \
  --server-name o3k-control-plane --agent-id compute-agent
```

Guest invocation block (run as **root** ONCE on one fresh guest per phase;
substitute ONE of `disk-selected`, `pv-created`, `vg-created`, `pool-created`,
`owned` for `phase=` on that guest — host campaign driver runs a **separate
fresh guest per phase**, never a 5-iteration loop on the same guest). Default
binding is bundle-only `bundle-manifest` (no `.git` needed on the guest); all
four candidate pins come from the staged, validated `host-pins.env`, never from
parsing the guest `manifest.json` under test. Attestation is computed on the
guest from the canonical device and `udevadm` stable ID:

```bash
set -Eeuo pipefail
umask 077
runner_dir=/root/lvm-ir-runner
bundle=/root/release-bundle
device=/dev/vdb                              # dedicated blank raw disk, never root/loop
phase=disk-selected                          # ONE of: disk-selected pv-created vg-created pool-created owned
pins_file="$runner_dir/host-pins.env"

[[ -d "$runner_dir" && ! -L "$runner_dir" && -d "$bundle" && ! -L "$bundle" ]]
[[ -f "$pins_file" && ! -L "$pins_file" ]]
[[ "$(stat -c '%u:%a' "$pins_file")" == "0:600" ]] || { echo "host-pins.env must be root-owned mode 0600" >&2; exit 2; }
# Strictly allow ONLY the 4 hex KEY=value lines before sourcing (no shell syntax):
python3 -B - "$pins_file" <<'PY' || { echo "host-pins.env content validation failed" >&2; exit 2; }
import re, sys
expected = {
    "O3K_EA_SOURCE_SHA": 40,
    "O3K_EA_TREE_SHA": 40,
    "O3K_RELEASE_ARTIFACT_SHA256": 64,
    "O3K_EXPECTED_INSTALLER_SHA256": 64,
}
seen = {}
for line in open(sys.argv[1], encoding="utf-8").read().splitlines():
    m = re.fullmatch(r"([A-Z0-9_]+)=([0-9a-f]+)", line)
    if not m or m.group(1) not in expected or len(m.group(2)) != expected[m.group(1)] or int(m.group(2), 16) == 0:
        raise SystemExit(f"invalid host-pins line: {line!r}")
    if m.group(1) in seen:
        raise SystemExit(f"duplicate key in host-pins: {m.group(1)}")
    seen[m.group(1)] = m.group(2)
if set(seen) != set(expected):
    raise SystemExit("host-pins.env missing required pin keys")
PY
set -a
# shellcheck disable=SC1090
source "$pins_file"
set +a

canonical_device="$(readlink -f -- "$device")"
stable_id="$(udevadm info --query=property --name "$canonical_device" | awk -F= '/^(ID_SERIAL|ID_WWN)=/{print $2; exit}')"
[[ -n "$stable_id" ]] || { echo "target device lacks stable udev identity" >&2; exit 1; }
attestation=/root/lvm-ir-attestation.txt
printf 'authorized_disposable=true\ncanonical_device=%s\nstable_id=%s\n' \
  "$canonical_device" "$stable_id" > "$attestation"
chmod 0600 "$attestation"

export O3K_TEST_BUNDLE="$bundle"
export O3K_TEST_DEVICE="$canonical_device"
export O3K_TEST_DEVICE_ATTESTATION="$attestation"
export O3K_TEST_FAULT_PHASE="$phase"
export O3K_INTERRUPTION_EVIDENCE_DIR="/var/tmp/lvm-ir-evidence-${phase}-$(date +%s%N)"  # fresh unused per guest, outside /etc
export O3K_LVM_VOLUME_GROUP=o3kvg                 # dedicated VG, distinct from canary VG and pool name
export O3K_LVM_THIN_POOL=o3kpool                  # strict charset ^[A-Za-z0-9][A-Za-z0-9_.+-]*$
# O3K_EA_SOURCE_SHA, O3K_EA_TREE_SHA, O3K_RELEASE_ARTIFACT_SHA256, and
# O3K_EXPECTED_INSTALLER_SHA256 are already exported from host-pins.env above.

# Default bundle-only binding mode (no git checkout staged on guest):
export O3K_EA_BIND_FROM_MANIFEST=1
unset O3K_EA_CANDIDATE_REPO

rc=0
bash "$runner_dir/ea-installer-lvm-interruption-guest.sh" > /root/lvm-interruption-console.log 2>&1 || rc=$?
if (( rc == 0 )); then
  python3 -B "$runner_dir/validate-lvm-interruption-evidence.py" "$O3K_INTERRUPTION_EVIDENCE_DIR/evidence.json"
fi
# 0 => verified PASS; 77 => NOT_RUN (never a PASS); 2 => FAIL (snapshots/status retained).
printf 'runner_rc=%s evidence_dir=%s\n' "$rc" "$O3K_INTERRUPTION_EVIDENCE_DIR"
```

Alternative checkout binding mode (use instead of `O3K_EA_BIND_FROM_MANIFEST=1`
only when a real git checkout is staged on the guest): `git archive` output has
no `.git` and is NOT sufficient. Either clone the repository on the guest at the
exact candidate and keep BOTH runner and validator from that checkout's `tests/`
directory, or set `O3K_EA_CANDIDATE_REPO` to the checkout:

```bash
set -Eeuo pipefail
repo_url=https://github.com/o3kio/o3k.git     # or local host mirror URL reachable from guest
O3K_EA_SOURCE_SHA="$O3K_EA_SOURCE_SHA"        # already exported from host pins above
O3K_EA_TREE_SHA="$O3K_EA_TREE_SHA"
git clone --no-checkout "$repo_url" /root/candidate-checkout
git -C /root/candidate-checkout checkout --detach "$O3K_EA_SOURCE_SHA"
[[ "$(git -C /root/candidate-checkout rev-parse HEAD)" == "$O3K_EA_SOURCE_SHA" ]]
[[ "$(git -C /root/candidate-checkout rev-parse 'HEAD^{tree}')" == "$O3K_EA_TREE_SHA" ]]
[[ -z "$(git -C /root/candidate-checkout status --porcelain)" ]]
export O3K_EA_CANDIDATE_REPO=/root/candidate-checkout
unset O3K_EA_BIND_FROM_MANIFEST
# In checkout mode either run /root/candidate-checkout/tests/ea-installer-lvm-interruption-guest.sh
# (its sibling validator in that checkout's tests/ dir is found automatically),
# or keep running /root/lvm-ir-runner/ea-installer-lvm-interruption-guest.sh (also fine:
# runner only verifies O3K_EA_CANDIDATE_REPO's git HEAD/tree and its own sibling validator).
```

Source binding and manifest verification (before any LVM or `/etc` mutation):
- `manifest.json` (regular non-symlink) is ALWAYS verified with duplicate-key
  rejection: `source_commit == O3K_EA_SOURCE_SHA`,
  `source_tree == O3K_EA_TREE_SHA`, and `installer_sha256 ==
  O3K_EXPECTED_INSTALLER_SHA256`, plus
  `sha256(packaging/get-o3k.sh) == manifest.installer_sha256`. When
  `release_artifact_sha256` is present in `manifest.json` it must equal
  `O3K_RELEASE_ARTIFACT_SHA256`; evidence records
  `release_artifact_sha256_in_manifest: true/false` accordingly. With §3's default build
  (`make-release.sh` run without a pre-sealed `O3K_RELEASE_ARTIFACT_SHA256`),
  that manifest key is absent: the runner records
  `release_artifact_sha256_in_manifest: false` and still binds the exact
  `candidate-bundle.tar.gz` archive digest via `O3K_RELEASE_ARTIFACT_SHA256`
  from `host-pins.env` together with `verify-release-bundle.sh` (`SHA256SUMS`)
  and the manifest/installer digests above — no guest-side fallback reads the
  missing manifest key. Bundle
  `packaging/install.sh` remains covered by bundle `SHA256SUMS` (verified in
  both full and `--integrity-only` modes) and its digest is recorded separately
  as `candidate.bundle_installer_script_sha256`.
- Source binding NEVER silently skips git checks: if `O3K_EA_CANDIDATE_REPO` is
  set (and `O3K_EA_BIND_FROM_MANIFEST` is not `1`), the runner requires
  `git rev-parse HEAD` and `git rev-parse 'HEAD^{tree}'` in that repo to equal
  the source/tree pins and records `source_binding_mode:
  "git-checkout-and-bundle-manifest"`. Otherwise it requires explicit
  `O3K_EA_BIND_FROM_MANIFEST=1` (and unset `O3K_EA_CANDIDATE_REPO`), records
  `source_binding_mode: "bundle-manifest"`, and fails with exit 2 otherwise.
  The runner reads **no** `O3K_TEST_OS_RELEASE` / config-dir / prefix env test
  overrides; its OS check reads real `/etc/os-release` on a production run.

Retry outcomes and code-verified semantics: installation identity
(`installation-identity.json` and its Ed25519 trust anchor
`installation-local.key`) is provisioned BEFORE the storage transaction, while
`storage/ownership.key` is published after storage creation; interrupted
admission therefore validates installation identity/local-key pairing and
signature whenever identity is present without requiring `ownership.key`, and
requires `ownership.key` only to pair with (and scope-digest against) that
verified identity. In `ea-storage-admission.sh`,
`o3k_storage_transaction_execute` resumes from the recorded transaction `phase`
for all five phases (`disk-selected` re-checks blankness before PV creation,
`pv-created` proceeds to VG creation, `vg-created` to pool creation,
`pool-created` verifies scope ownership and proceeds to ownership tags/handoff,
and `owned` re-observes ownership and finishes publication), so source
inspection expects `resumed` (`retry.status=0`, phase `owned`, completion marker
present) on healthy state. Fail-closed admission/ownership failures can instead
return exit 2 (`deterministic clean rebuild is required` / `clean rebuild is
required`). The runner accepts **either** coherent terminal outcome and rejects
everything else with exit 2:
- `resumed`: `retry.status=0`, completion marker present (the real marker is
  `$PREFIX/share/o3k/.o3k-installed`, with `/etc/o3k/.o3k-installed` also
  checked), durable `phase` = `owned`, and unchanged
  `transaction_id`/`installation_id`;
- `clean_rebuild_required`: `retry.status=2` **and** clean-rebuild message in
  the redacted logs **and** byte-identical transaction record hash plus
  unchanged O3K VG/PV/LV object set (including sizes and attrs) before vs after
  refusal (refusal never mutates LVM or rewrites the transaction record).

Both outcomes prove foreign state through the loop-backed canary PV/VG/LV and
full-LV bytes: canary LV **full 16 MiB** SHA-256 (not a prefix) unchanged after
fault and after retry, canary PV/VG/LV UUIDs unchanged, and all non-O3K
(foreign) PV/VG/LV tuples `(pv_name,vg_name,pv_uuid,pv_size)`,
`(vg_name,vg_uuid,vg_size,vg_attr)`, `(lv_name,vg_name,lv_uuid,lv_attr,lv_size)`
identical to the pre-fault baseline. No separate "foreign metadata sentinel
file" is claimed; LVM metadata and full-LV byte hashes are the canary proof.
Evidence never deletes O3K storage or edits transaction records to force
convergence.

Evidence layout in `$O3K_INTERRUPTION_EVIDENCE_DIR` (directory `0700`, files
`0600`):
- `evidence.json` (atomic write via fsync + rename; validated on PASS by the
  sibling validator's CLI in on-disk mode — exits `0` only for valid PASS and
  `2` for invalid/tampered input; `--self-test` is also available):
  - top-level exact keys: `artifact_type`
    (`"o3k-lvm-interruption-evidence-v1"`), `schema_version` (`1`), `candidate`,
    `fault`, `retry`, `storage`, `transaction`, `canary`,
    `foreign_lvm_unchanged` (`true`), `result` (`"PASS"`),
    `single_host_phase_evidence` (`true`), `reboot_recovery_proven` (`false`),
    `cross_host_evidence` (`"NOT_RUN"`);
  - `candidate`: `source_sha`, `tree_sha`, `artifact_sha256`, `installer_sha256`
    (equals `manifest.installer_sha256` / `get-o3k.sh` digest),
    `bundle_installer_script_sha256` (bundle `packaging/install.sh` digest),
    `bundle_manifest_sha256`, `bundle_sha256sums_sha256`, `source_binding_mode`
    (`"bundle-manifest"` or `"git-checkout-and-bundle-manifest"`),
    `release_artifact_sha256_in_manifest` (bool);
  - `fault`: `phase`, `first_status` (`97`), `fault_reached` (`true`), `log_sha256`;
  - `retry`: `status` (`0` for `resumed`, `2` for `clean_rebuild_required`),
    `outcome`, `log_sha256` (digest over `stdout + "\n--stderr--\n" + stderr`
    of the redacted logs, cross-checked on disk by the validator);
  - `storage`: `device` (canonical path), `stable_id_sha256` (SHA-256 of
    `ID_SERIAL`/`ID_WWN` — raw hardware serial is not stored in evidence JSON);
  - `transaction`: `transaction_id`, `installation_id`, `phase_before_retry`,
    `phase_after_retry`, `record_sha256_before_retry`;
  - `canary`: `vg`, `lv`, `pv_uuid`, `vg_uuid`, `lv_uuid`,
    `byte_sha256_before`, `byte_sha256_after` (full 16 MiB), `unchanged` (`true`).
- `status`: shell-friendly `key=value` lines (`result=PASS`, `status=PASS`,
  `fault_phase=`, `first_status=97`, `retry_status=`, `retry_outcome=`, etc.).
- `lvm-before-{pvs,vgs,lvs}.json`, `lvm-after-fault-{pvs,vgs,lvs}.json`,
  `lvm-after-retry-{pvs,vgs,lvs}.json`: read-only JSON reports (requested
  columns include `pv_size`, `vg_size`/`vg_attr`, `lv_attr`/`lv_size`).
- `fault.stdout.log`, `fault.stderr.log`, `retry.stdout.log`, `retry.stderr.log`:
  redacted logs (`password=`, `token=`, `secret=` and prefixed names such as
  `O3K_TOKEN=` / `O3K_PASSWORD=` values replaced by `<redacted>`); raw
  unredacted captures live in a private `0700` scratch dir and are deleted
  immediately after redaction.
- `SHA256SUMS`: covers every regular file in the evidence directory except
  `SHA256SUMS` itself. Validator CLI re-checks in pure Python that `SHA256SUMS`
  matches every listed file byte digest and lists exactly the directory's files
  (no unlisted extras), and that `fault.log_sha256` / `retry.log_sha256` match
  the redacted log files on disk. Running the runner without its sibling
  validator fails with exit 2 before LVM mutation.

### 4.3 Corrupt / ambiguous / mismatched state refusal scenarios (guest)

Each scenario writes state to the guest and exits early with `exit 0` after
writing `status` (no recovery is attempted). Run each on a fresh guest by
setting a valid unused `O3K_EA_BOUNDARY` (used only to pass the top-level loop
guard) and `O3K_EA_SCENARIO`:

```bash
set -Eeuo pipefail
vdir="$PWD/.candidate-validators"; check_dir="${check_dir:-$PWD}"
for scenario in mismatched-artifact corrupt-transaction ambiguous-state conflicting-identity; do
  export O3K_EA_EVIDENCE_DIR="$PWD/scenario-evidence/$scenario"
  mkdir -m 700 -p "$O3K_EA_EVIDENCE_DIR"
  RESERVE_PHASE=pre-alloc bash "$check_dir/check-reserves.sh" >> "scenario-${scenario}.reserves.log"
  watch_stop="$PWD/.watch-stop-scenario-$scenario"; rm -f "$watch_stop"
  WATCH_LOG="$PWD/watch-scenario-$scenario.log" WATCH_STOP_FILE="$watch_stop" \
    bash "$check_dir/watch-reserves.sh" & watcher_pid=$!
  runner_rc=0
  O3K_EA_BOUNDARY=payload O3K_EA_SCENARIO="$scenario" \
  O3K_EA_VALIDATE_SCRIPT="$vdir/validate-boundary-evidence.py" \
  O3K_EA_VALIDATE_SCRIPT_SHA256="$(sha256sum "$vdir/validate-boundary-evidence.py" | awk '{print $1}')" \
    bash tests/ea-installer-boundary-guest.sh > "scenario-${scenario}.console.log" 2>&1 || runner_rc=$?
  touch "$watch_stop"; wait "$watcher_pid" || { echo "reserve watcher failed"; exit 1; }
  (( runner_rc == 0 ))
done
```

Acceptance per scenario:
- exit 0 and `$O3K_EA_EVIDENCE_DIR/run-*/scenario-<name>/status` containing
  `status=PASS` **and** `recovery_support=NOT_RUN`;
- `scenario-<name>/foreign-after.txt` byte-identical to `foreign-before.txt`.

Never cite a `status=PASS` from `scenario-*` as proof of resume or rebuild:
those records explicitly carry `recovery_support=NOT_RUN`.

### 4.4 Deterministic clean-rebuild boundary on a disposable guest

`ea-installer-clean-guest.sh` and `ea-installer-boundary-guest.sh` do not call
`packaging/o3k-storage-disposable-rebuild.sh`; execute the rebuild procedure on
a dedicated disposable Ubuntu 24.04 guest where the exact candidate installer
completed with `phase=owned` (`prove_ownership` in the rebuild script enforces
`phase == owned`, line 347), for example a guest retained from 4.1. Keep the
guest running or console-accessible and record the path to the rebuilt storage
qcow2 from `<evidence>/README` (`storage_disk=...`) and guest domain name/UUID
before starting.

Run steps 1–5 in a **root shell on the guest** (`sudo -i`). Never set
`O3K_TRANSACTION_TESTING=1` for rebuild tests: test mode enables
`o3k_rebuild_test_hook`/`O3K_REBUILD_TEST_CLOCK_FILE` and relaxes the payload
root:root ownership check (`o3k-storage-disposable-rebuild.sh` lines 69–80 and
109–115). With test mode unset, `o3k_rebuild_test_hook awaiting-confirmation`
(line 352) is a no-op, so the only place an operator can pause before
confirmation is inside `IFS= read -r confirmation` (line 354).

1. Before rebuild, capture and save off-guest: `sha256sum` of
   `/dev/<foreign-vg>/sentinel`, `lvs --reportformat json` for the foreign VG,
   `pg_dump` SHA-256 and sentinel table digest of the foreign PostgreSQL DB, and
   SHA-256 of `/etc/o3k/installation-identity.json` plus a separate foreign
   identity marker file not recorded in `.o3k-config-files`. Also capture full
   read-only LVM baseline on the guest as root:
   `pvs --reportformat json > /root/pvs-base.json`,
   `vgs --reportformat json > /root/vgs-base.json`,
   `lvs --reportformat json > /root/lvs-base.json`.
2. Negative payload/flag refusals (run as root, each must exit 2 with zero LVM
   mutation and byte-identical `lvs --reportformat json` before/after):
   - `--payload file --force` (rejected as invalid force option);
   - a payload with `expiry_unix` in the past (copy correct payload, decrement
     `expiry_unix`, `chmod 0600` and keep root:root);
   - a payload with one altered `pv_uuid`/`vg_uuid`/`pool_uuid` character;
   - a payload file with mode `0644` or non-root owner.
3. Build a fresh positive payload (needed per attempt after any LVM-changing
   run; pre-confirmation refusal attempts leave LVM intact so the same base
   payload values work, with refreshed `expiry_unix`). Read exact live fields
   from `/etc/o3k/storage/.transaction/o3k-storage-transaction`
   (`transaction_id`, `pv_uuid`, `vg_uuid`, `pool_uuid`) and device identity
   (`dev_t`, `sysfs_path`, `ID_SERIAL` or `ID_WWN` value). Write a single-line
   JSON object with the exact keys: `operation` =
   `"o3k-disposable-rebuild-v1"`, `config_root` = `"/etc/o3k"`, `device` =
   `{"path":..., "dev_t":..., "sysfs_path":..., "identity_kind":"ID_SERIAL", "identity_value":...}`,
   `transaction_id` (64 lowercase hex), `pv_uuid`, `vg_uuid`, `pool_uuid`
   (native LVM UUID strings copied verbatim from the transaction record — they
   must match regex `[A-Za-z0-9!#]{6}(-[A-Za-z0-9!#]{4}){5}-[A-Za-z0-9!#]{6}`, NOT
   canonical 8-4-4-4-12 UUIDs), `reason` (1–512 chars from
   `[A-Za-z0-9 .,:;()/_+-]`), `expiry_unix` (integer, current `date +%s` + 600).
   Save as `/root/rebuild-payload.json` owned `root:root` mode `0600`.
4. Compute the exact stdin confirmation line from the file (the script compares
   against `json.dumps(value, sort_keys=True, separators=(",", ":"))`):

   ```bash
   set -Eeuo pipefail
   canonical="$(python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1])), sort_keys=True, separators=(",",":")))' /root/rebuild-payload.json)"
   printf '%s\n' "$canonical" > /root/canonical.txt
   chmod 0600 /root/canonical.txt
   # Positive run (executes lvremove/vgremove/pvremove — run LAST, after 4a/4b refusal tests):
   # bash /path/to/extracted/bundle/packaging/o3k-storage-disposable-rebuild.sh \
   #   --payload /root/rebuild-payload.json < /root/canonical.txt
   ```

   `packaging/o3k-storage-disposable-rebuild.sh` is included in the release
   bundle by `packaging/make-release.sh` (line 174), so its extracted path is
   `/home/eaoperator/o3k-ea-1268/bundle/packaging/o3k-storage-disposable-rebuild.sh`
   when copied into the guest bundle, or from the checkout directly.

   **4a. Pre-confirmation SIGTERM while blocked in `read` (no test mode):**
   Use a FIFO held open by a writer that sends no bytes, so `read` blocks after
   the prompt is printed. Without test mode `cleanup_rebuild` sees audit state
   `none` (no `started` record was ever written — `audit_write started` is line
   360, after `read` at line 354) and writes **nothing**.

   ```bash
   set -Eeuo pipefail
   rebuild=/home/eaoperator/o3k-ea-1268/bundle/packaging/o3k-storage-disposable-rebuild.sh
   lvs --reportformat json > /root/pre-term-lvs-before.json
   ls /etc/o3k/storage/.transaction/rebuild-audit-*.json 2>/dev/null | sort > /root/pre-term-audits-before.txt || true
   rm -f /root/rebuild.fifo; mkfifo -m 0600 /root/rebuild.fifo
   # Writer holds FIFO open 120 s without sending a newline; clean it up afterward.
   bash -c 'exec 3>/root/rebuild.fifo; sleep 120' & writer_pid=$!
   bash "$rebuild" --payload /root/rebuild-payload.json < /root/rebuild.fifo > /root/pre-term.out 2>&1 & rebuild_pid=$!
   for _ in $(seq 1 100); do
     grep -Fq 'Retype the exact canonical payload to confirm disposable rebuild:' /root/pre-term.out && break
     sleep 0.1
   done
   grep -Fq 'Retype the exact canonical payload to confirm disposable rebuild:' /root/pre-term.out
   kill -TERM "$rebuild_pid"
   rc=0; wait "$rebuild_pid" || rc=$?
   kill "$writer_pid" 2>/dev/null || true; wait "$writer_pid" 2>/dev/null || true
   rm -f /root/rebuild.fifo
   lvs --reportformat json > /root/pre-term-lvs-after.json
   ls /etc/o3k/storage/.transaction/rebuild-audit-*.json 2>/dev/null | sort > /root/pre-term-audits-after.txt || true
   printf 'pre_term_rc=%s\n' "$rc"
   ```
   Acceptance for 4a: `pre_term_rc=143` (TERM trap `exit 143` at line 57),
   `cmp -s /root/pre-term-lvs-before.json /root/pre-term-lvs-after.json` (zero
   LVM mutations), and
   `cmp -s /root/pre-term-audits-before.txt /root/pre-term-audits-after.txt` (NO
   new `started`/`completed` or any other audit record written).

   **4b. Post-confirmation interruption and expiry `failed` audit evidence
   (FRESH guest / fresh audit directory per sub-case):**

   Each destructive-audit sub-case below must run on its **own fresh disposable
   guest** with a clean `phase=owned` transaction and **ZERO pre-existing
   `rebuild-audit-*.json` files** in `/etc/o3k/storage/.transaction/` (the only
   allowed sharing is running 4b-1 SIGTERM-after-started on the guest that just
   passed 4a pre-confirmation SIGTERM, because 4a leaves LVM and audit files
   completely untouched — and 4b-1's own zero-audit precondition verifies it).
   **Never hand-delete `rebuild-audit-*.json` files on an existing guest to
   force this state.** Reusing an already-audited guest for a new `started`
   attempt (for example running SIGTERM-after-started AFTER the expiry case)
   creates a second `started` record for the same `transaction_id` and triggers
   `fail("multiple started audit records")` in `cmd_rebuild_audit_state`
   (`packaging/ea-storage-admission.sh:1526`); `cleanup_rebuild` in
   `packaging/o3k-storage-disposable-rebuild.sh` then hits its `! state=$(audit_state)`
   branch (lines 30–33) setting `final_rc=2` and exits **rc=2** (lines 50–52),
   NOT 143. Any run with pre-existing audits (or any `rc != 143` from this
   recipe) must be REJECTED, never accepted as a PASS. Run the SIGTERM-after-started
   case BEFORE the expiry case below.

   - *4b-1. SIGTERM after THIS run's `started` audit record is on disk (FRESH
     guest, run BEFORE expiry and positive rebuild):* use an unexpired payload
     (`expiry_unix` >= now+300) matching `/root/canonical.txt` for the current
     `transaction_id`:

     ```bash
     set -Eeuo pipefail
     rebuild=/home/eaoperator/o3k-ea-1268/bundle/packaging/o3k-storage-disposable-rebuild.sh
     tx_file=/etc/o3k/storage/.transaction/o3k-storage-transaction
     tx_id="$(sed -n 's/^transaction_id=//p' "$tx_file")"
     [[ "$tx_id" =~ ^[0-9a-f]{64}$ ]]
     audit_count_before="$(find /etc/o3k/storage/.transaction -maxdepth 1 -type f -name 'rebuild-audit-*.json' | wc -l)"
     if [[ "$audit_count_before" != "0" ]]; then
       echo "REFUSE: $audit_count_before pre-existing audit files; use a fresh guest (never delete audit files by hand)" >&2
       exit 1
     fi
     payload_tx="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["transaction_id"])' /root/rebuild-payload.json)"
     [[ "$payload_tx" == "$tx_id" ]]
     # Canonical confirmation must equal canonical JSON of this payload:
     python3 -c 'import json,sys; v=json.load(open(sys.argv[1])); assert open(sys.argv[2]).read().rstrip("\n")==json.dumps(v,sort_keys=True,separators=(",",":"))' /root/rebuild-payload.json /root/canonical.txt
     lvs --reportformat json > /root/sig2-lvs-before.json
     bash "$rebuild" --payload /root/rebuild-payload.json < /root/canonical.txt > /root/sig2.out 2>&1 & rp=$!
     seen=0
     for _ in $(seq 1 2000); do
       poll_rc=0
       python3 - "$tx_id" 1 <<'PYEOF' || poll_rc=$?
import glob, json, sys
tx, want = sys.argv[1], int(sys.argv[2])
started = 0
for path in glob.glob("/etc/o3k/storage/.transaction/rebuild-audit-*.json"):
    try:
        with open(path) as fh:
            r = json.load(fh)
    except Exception:
        continue
    if r.get("transaction_id") == tx and r.get("result") == "started":
        started += 1
sys.exit(0 if started == want else (2 if started > want else 1))
PYEOF
       if (( poll_rc == 0 )); then seen=1; break; fi
       (( poll_rc == 2 )) && break
       sleep 0.01
     done
     if [[ "$seen" != "1" ]]; then
       kill -TERM "$rp" 2>/dev/null || true
       rc0=0; wait "$rp" || rc0=$?
       echo "FAIL: no exact single fresh started record (poll_rc=$poll_rc, child_rc=$rc0)" >&2
       exit 1
     fi
     signal_sent=0
     if kill -0 "$rp" 2>/dev/null; then
       if kill -TERM "$rp" 2>/dev/null; then signal_sent=1; fi
     fi
     rc=0; wait "$rp" || rc=$?
     lvs --reportformat json > /root/sig2-lvs-after.json
     sample_ok=0
     if [[ "$signal_sent" == "1" && "$rc" == "143" ]]; then
       audit_rc=0
       python3 - "$tx_id" <<'PYEOF' || audit_rc=$?
import glob, json, sys
tx = sys.argv[1]
recs = []
for p in glob.glob("/etc/o3k/storage/.transaction/rebuild-audit-*.json"):
    with open(p) as fh:
        r = json.load(fh)
    if r.get("transaction_id") == tx:
        recs.append(r)
started = [r for r in recs if r.get("result") == "started"]
term = [r for r in recs if r.get("result") in ("completed", "failed")]
sys.exit(0 if len(recs) == 2 and len(started) == 1 and len(term) == 1 and term[0].get("result") == "failed" and term[0].get("phase") == "interrupted" else 1)
PYEOF
       if [[ "$audit_rc" == "0" ]]; then
         if cmp -s /root/sig2-lvs-before.json /root/sig2-lvs-after.json; then
           sample_ok=1
         fi
       fi
     fi
     printf 'post_started_sigterm signal_sent=%s rc=%s sample_ok=%s\n' "$signal_sent" "$rc" "$sample_ok"
     (( sample_ok == 1 ))
     ```
     Acceptance for 4b-1 (all enforced by the block): `signal_sent=1` (`kill -0`
     and `kill -TERM` both succeeded while child was still alive) AND **`rc=143`**
     (never masked with `|| true`; reaped via `rc=0; wait "$rp" || rc=$?`) AND
     exactly 2 audit records for this `transaction_id`: one `started` and one
     terminal record with **`.result == "failed"` and `.phase == "interrupted"`**
     (`cleanup_rebuild` calls `audit_write failed "interrupted"` at line 35), AND
     `sig2-lvs-before.json` / `sig2-lvs-after.json` byte-identical (`sample_ok=1`).
     If `kill -0` fails before signaling, the child already exited (raced
     completion): sample is discarded (`sample_ok=0`), never counted as PASS.
     If `rc=0` (child finished before signal was handled — completed-before-signal
     race), or any `rc != 143` (including `rc=2` from `multiple started audit records`
     on an already-audited guest or early-failure exit), the sample is **discarded
     and must NOT be accepted**; verify LVM/audit state and rerun on a FRESH guest.
     Because `lvremove` could theoretically be in flight if signal handling raced
     past `started`, the zero-LVM-mutation proof is claimed ONLY when
     `cmp -s` on the LVM snapshots passes (`sample_ok=1`); otherwise record the
     observed LVM state and audit chain, classify the sample as a raced in-flight
     outcome, and rerun on a fresh guest for clean pre-mutation proof.

   - *4b-2. Deterministic post-confirmation expiry on its OWN fresh guest:*
     use another fresh disposable guest with `phase=owned` LVM and zero
     pre-existing `rebuild-audit-*.json` files (create a copy payload with
     `expiry_unix = $(date +%s) + 15`), then feed confirmation on stdin after a
     25-second delay so initial expiry (line 217) passes but post-confirmation
     expiry (line 371) fails. Confirm stdin matches the regenerated payload's
     canonical JSON (recompute `canonical` from `/root/rebuild-exp.json`):

     ```bash
     set -Eeuo pipefail
     rebuild=/home/eaoperator/o3k-ea-1268/bundle/packaging/o3k-storage-disposable-rebuild.sh
     python3 - /root/rebuild-payload.json /root/rebuild-exp.json <<'PYEOF'
import json, sys, time
v = json.load(open(sys.argv[1]))
v["expiry_unix"] = int(time.time()) + 15
open(sys.argv[2], "w").write(json.dumps(v, separators=(",", ":")) + "\n")
PYEOF
     chmod 0600 /root/rebuild-exp.json; chown root:root /root/rebuild-exp.json
     audit_count_before="$(find /etc/o3k/storage/.transaction -maxdepth 1 -type f -name 'rebuild-audit-*.json' | wc -l)"
     [[ "$audit_count_before" == "0" ]]
     lvs --reportformat json > /root/exp-lvs-before.json
     exp_rc=0
     ( sleep 25; python3 -c 'import json; print(json.dumps(json.load(open("/root/rebuild-exp.json")), sort_keys=True, separators=(",",":")))' ) \
       | bash "$rebuild" --payload /root/rebuild-exp.json > /root/exp.out 2>&1 || exp_rc=$?
     lvs --reportformat json > /root/exp-lvs-after.json
     echo "exp_rc=$exp_rc"
     ```
     Acceptance: `exp_rc=2`, `cmp -s /root/exp-lvs-before.json /root/exp-lvs-after.json`
     (zero LVM mutations), and the audit chain in `.transaction` has exactly
     one `result="started", phase="proof-verified"` record and one terminal
     `result="failed", phase="expiry-recheck"` record (`audit_state` ->
     `failed`, so EXIT cleanup does not duplicate the terminal record). This
     proves audit-chain `failed` handling with phase `expiry-recheck`; 4b-1
     proved `phase="interrupted"`.

   Then run the **positive rebuild** from step 4 on **another fresh disposable
   guest** with `phase=owned` LVM and an empty `rebuild-audit-*.json` set (never
   on a guest that already recorded a failed/interrupted rebuild attempt, which
   would make `started`/`completed` audit-chain validation fail with multiple
   `started` or conflicting terminal audit records). Never run manual
   `wipefs`/`pvremove` or delete audit files to reuse a guest.

5. Positive rebuild acceptance:
   - exit 0 and a root-owned `0600` `rebuild-audit-*.json` record with schema
     `o3k-disposable-rebuild-audit-v1` and `result` `completed` (and matching
     `started` record) under `/etc/o3k/storage/.transaction/`;
   - exact `lvremove --yes "$vg/$pool"`, `vgremove --yes "$vg"`, and
     `pvremove --yes "$device_path"` removed ONLY the proven thin pool, VG, and
     PV (lines 373–419); post-removal observations find no remaining PV on the
     device;
   - foreign sentinel LV digest, foreign `lvs` JSON, foreign DB dump digest,
     and foreign identity file hashes are all unchanged.
6. Re-install boundary and deterministic clean convergence:
   - **What rebuild leaves behind:** rebuild removes ONLY LVM objects. It leaves
     `/etc/o3k/installation-identity.json`, `/etc/o3k/storage/o3k-storage-scope-v1.json`,
     `o3k-storage.env`, `ownership.key`, and the old `phase=owned`
     `.o3k-storage-transaction` record plus installed `/usr/local` payload in
     place on that guest. **Do NOT re-run `install.sh` expecting a fresh clean
     transaction on this retained guest without clearing prior state:** the
     surviving `phase=owned` record points to PV/VG/LV UUIDs that no longer
     exist, so `o3k_storage_transaction_verify` fails and the installer must
     refuse. Verify and record that expected refusal on Guest A once
     (`sudo -n` with fault injection unset): require nonzero installer exit and
     zero new LVM objects (`lvs` still shows no thin pool) and STOP on any
     other behavior. Never run manual `wipefs`/`pvremove` or hand-delete files
     in `/etc/o3k` to force a pass.
   - **Clean baseline for the re-install convergence proof:** use a fresh
     clean-OS guest whose system disk and `/etc/o3k` have no prior O3K
     installation state, attached to the **same rebuilt storage disk** (or an
     exact byte copy of it after Guest A is cleanly shut down) so the storage
     device under test is the rebuilt device. Exact safe procedure: cleanly
     power off Guest A (`virsh -c qemu:///system shutdown "$domain"` and wait
     for `shut off`), copy its rebuilt storage qcow2 to a new unused filename
     inside `$O3K_EA_POOL_TARGET` (`cp --reflink=auto "$storage_disk" "$new_storage_disk"`),
     and provision a fresh guest with a fresh root qcow2 from
     `O3K_EA_GUEST_IMAGE` using the same `virt-install` parameters as
     `ea_guest_provision` (new `expected_uuid`, fresh `/dev/vdb` path =
     `$new_storage_disk`, fresh seed ISO, no cloud-init commands touching
     `/dev/vdb`). Confirm on the fresh guest before installing: `/etc/o3k/storage`
     and `/etc/o3k/installation-identity.json` are absent, `/usr/local/share/o3k/.o3k-installed`
     is absent, and `/dev/vdb` is a single `disk` with `blkid` rc 2 and no
     signatures. This is a clean baseline with the rebuilt LVM device, without
     manual disk wiping or hand-deleting config files.
   - **Run the clean re-install with full storage env:** `install.sh` only sets
     `STORAGE_ENABLED=1` when `EA_INSTALL=1`, `PROFILE=libvirt`, and BOTH
     `O3K_LVM_VOLUME_GROUP` and `O3K_LVM_THIN_POOL` are non-empty
     (`packaging/install.sh` lines 181–185). Run as root via SSH `sudo -n env`
     with explicit fresh names (different from the destroyed names if
     re-checking non-collision, or the same dedicated names now that old VG is
     gone — use fresh names `cleanvg<N>`/`cleanpool<N>` matching `^[A-Za-z0-9_.+~-]+$`):
     ```bash
     sudo -n env O3K_STORAGE_DEVICE=/dev/vdb \
       O3K_LVM_VOLUME_GROUP=cleanvg1268 O3K_LVM_THIN_POOL=cleanpool1268 \
       bash /path/to/extracted/bundle/packaging/install.sh \
       --profile libvirt --installation-security-profile early-access-v1 \
       --noninteractive --release-artifact-sha256 "$O3K_EA_EXPECTED_SHA256"
     ```
     Run this on the fresh guest (`O3K_INSTALL_FAULT_INJECTION` and
     `O3K_INSTALLER_FAULT_BOUNDARY` unset). Explicitly do **NOT** set
     `O3K_TRANSACTION_TESTING=1` (leave unset or `0`) for this production-posture
     re-install: `O3K_TRANSACTION_TESTING=1` relaxes parent owner/mode checks
     in `packaging/ea-storage-admission.sh` (`TESTING` at line 36 and `owner_ok`/
     `dir_ok` at lines 108–117) and enables test-mode seams in the rebuild
     helper. Note honestly that `tests/ea-installer-clean-guest.sh` and
     `tests/ea-installer-boundary-guest.sh` DO pass `O3K_TRANSACTION_TESTING=1`
     on their remote installer invocations (clean-guest line 49, boundary-guest
     lines 469 (first run) and 489 (retry)), whereas running as root on a clean root-owned `/etc` tree
     works without test mode — so production-posture evidence should leave it
     unset and record that distinction. (If `install.sh` refuses because of
     residual non-LVM state or unexpected admission, STOP and record
     FAIL/NOT_RUN with exact log.)
   - Acceptance for clean convergence: installer exit 0, new transaction
     record at `phase=owned` with a **new `transaction_id`** (new installation
     identity from fresh guest) and new PV/VG/pool UUIDs matching published
     `o3k-storage-scope-v1.json` and live `pvs`/`vgs`/`lvs` UUIDs, `_sqlx_migrations`
     version/checksum rows identical to the 4.1 clean baseline, `o3kd`
     `/healthz` ready, and all foreign canaries (on the fresh guest or original
     foreign VG if re-attached) unchanged. Archive the rebuild and re-install
     evidence together as one rebuild-contract record.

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
profile only (never an arbitrary host VG). **Plain `sudo -n` resets the
environment (`env_reset`)**, which would drop `O3K_LVM_RUN_ID` (causing
`profile run identity mismatch` at lines 434/712 and default-timestamp
`RUN_ID` at line 30) and `O3K_LVM_STATE_BASE` (causing `STATE_FILE` and
`IDENTITY_FILE`/`TX_FILE` path mismatches at lines 29–48 and 449–454). Always
pass `--preserve-env` with the exact profile variables and `env KEY=VAL`
after `sudo` for binary overrides (the pattern used in
`.github/workflows/real-lvm-provider.yml`).

Define the preserved variable list once (add any custom overrides used at
provision time, e.g. `O3K_LVM_PROVIDER_NAMESPACE` if overridden from its
`testlab-<slug>` default, so provision, env, verify, gate, and cleanup all
agree):

1. Provision, load env, and verify:
   ```bash
   set -Eeuo pipefail
   export O3K_LVM_RUN_ID="run-$(date +%s)" O3K_LVM_STATE_BASE="/var/lib/o3k-lvm-testlab-manual"
   export O3K_LVM_VG_NAME="o3k-lvm-manual-${RANDOM}" O3K_LVM_THIN_POOL="o3k-thin-manual-${RANDOM}"
   preserve="O3K_LVM_RUN_ID,O3K_LVM_STATE_BASE,O3K_LVM_VG_NAME,O3K_LVM_THIN_POOL"
   sudo -n --preserve-env="$preserve" bash scripts/lvm-testlab-profile.sh provision
   # emit_env validates state run_id == RUN_ID and paths derived from STATE_BASE + run slug;
   # it emits export lines including O3K_LVM_OWNERSHIP_SECRET.
   eval "$(sudo -n --preserve-env=O3K_LVM_RUN_ID,O3K_LVM_STATE_BASE,O3K_LVM_VG_NAME,O3K_LVM_THIN_POOL bash scripts/lvm-testlab-profile.sh env)"
   sudo -n --preserve-env="$preserve" bash scripts/lvm-testlab-profile.sh verify
   ```
   **Secret-handling warning:** `emit_env` outputs
   `export O3K_LVM_OWNERSHIP_SECRET=<64-hex>` (lines 457–474). Never run this
   block under `set -x`/`bash -x`, never run `env`/`printenv`/`set` into a log,
   and never commit shell transcripts containing the evaluated secret. Use the
   evaluated `O3K_LVM_*` variables only in-process or passed to `sudo` via
   `--preserve-env` (or env file mode `0600`).
2. Build `cargo build -p o3k-storage --example lvm-provider-volume` on that
   candidate commit (requires cargo on this host; absence of cargo on the 7 GB
   worker is why this is guest/runner-bound). Binary path is
   `$PWD/target/debug/examples/lvm-provider-volume`.
3. Run the 13-case category gate under sudo with preserved profile env (the
   gate itself calls `lvm-testlab-profile.sh env` as root when
   `O3K_LVM_SCOPE_FILE` is unset, which now succeeds because `O3K_LVM_RUN_ID`
   and `O3K_LVM_STATE_BASE` are preserved):
   ```bash
   set -Eeuo pipefail
   preserve="O3K_LVM_RUN_ID,O3K_LVM_STATE_BASE,O3K_LVM_VG_NAME,O3K_LVM_THIN_POOL"
   export O3K_LVM_ARTIFACT_DIR="$PWD/target/lvm-provider-artifacts"
   sudo -n --preserve-env="$preserve,O3K_LVM_ARTIFACT_DIR" \
     env O3K_LVM_VOLUME_BINARY="$PWD/target/debug/examples/lvm-provider-volume" \
     bash scripts/lvm-foreign-category-gate.sh
   ```
   Require exit 0 and
   `${O3K_LVM_ARTIFACT_DIR:-target/lvm-provider-artifacts}/lvm-foreign-categories.json`
   containing `status="passed"`, `foreign_mutations=0`, and the 13 exact cases:
   `wrong-installation`, `wrong-site`, `wrong-artifact`, `wrong-namespace`,
   `unrelated-vg`, `unrelated-thin-pool`, `wrong-pv`, `wrong-vg`, `wrong-pool`,
   `wrong-device-path`, `wrong-device-dev-t`, `wrong-device-identity`,
   `wrong-marker` (all `foreign_resource` except `wrong-device-path` which is
   `unavailable`).
4. Fixture-dependent four cases in `tests/lvm-foreign-falsification.sh`
   (`forged-tag`, `wrong-volume`, `wrong-project`, `conflicting`) are **not**
   run by `lvm-foreign-category-gate.sh` and are not created by
   `lvm-testlab-profile.sh provision`. Before running any of those four (or
   `all`), the operator must create the fixture LVs in the disposable loop VG
   per the header contract of `tests/lvm-foreign-falsification.sh`. Because
   `forged-tag`, `conflicting`, and `wrong-project` share the same LV name
   `o3k-v-${O3K_LVM_VOLUME_ID without hyphens}` but require different marker
   states, run each of those three as its **own separate invocation** with
   `O3K_LVM_FALSIFICATION_CASE=<case>` and recreate only that fixture LV in the
   disposable loop VG between invocations to match the header contract for that
   case (`forged-tag`: no marker valid for profile's canonical authority;
   `conflicting`: also carries a second `o3k_owner_`/`o3k_volume_owner_` marker;
   `wrong-project`: carries marker bound to `WRONG_PROJECT_ID`), rather than
   running `all` against a single fixture LV that cannot satisfy all three
   mutually exclusive tag layouts. The `wrong-volume` fixture is the separate
   LV `o3k-v-${O3K_LVM_WRONG_VOLUME_ID without hyphens}` whose marker does not
   validate for `O3K_LVM_WRONG_VOLUME_ID` (for example bound to
   `O3K_LVM_VOLUME_ID`).

   Pass the required `tests/lvm-foreign-falsification.sh` environment through
   `--preserve-env` to sudo (or run as root with preserved profile vars):
   `O3K_LVM_BINARY`, `O3K_LVM_VOLUME_ID`, `O3K_LVM_PROJECT_ID`,
   `O3K_LVM_WRONG_INSTALLATION_ID`, `O3K_LVM_WRONG_VOLUME_ID`,
   `O3K_LVM_WRONG_PROJECT_ID`, `O3K_LVM_FOREIGN_CANARY_FILE` (absolute regular
   non-symlink canary file) plus the `O3K_LVM_*` variables already exported by
   `emit_env` (`O3K_LVM_VOLUME_GROUP`, `O3K_LVM_THIN_POOL`,
   `O3K_LVM_PROVIDER_NAMESPACE`, `O3K_LVM_OWNERSHIP_SECRET`,
   `O3K_LVM_INSTALLATION_ID`, `O3K_LVM_SITE_ID`,
   `O3K_LVM_RELEASE_ARTIFACT_SHA256`, `O3K_LVM_SCOPE_FILE`). Expected categories
   are fixed by `expected_category_for_case`: `conflicting` -> `conflict`;
   `wrong-device-path` -> `unavailable`; every other case -> `foreign_resource`.
   Each case must report `inspect-foreign` exit 0 with `rejected=true`, exact
   `category` matching `O3K_LVM_EXPECTED_CATEGORY`, `create`/`delete` exit
   nonzero, canonical `pvs/vgs/lvs --readonly` snapshots identical before and
   after (the external snapshots — not the JSON constant — are the mutation
   proof), and unchanged canary bytes and `stat` metadata.
5. Live native PV/VG/thin-pool identity coverage on real LVM comes from
   `wrong-pv`, `wrong-vg`, and `wrong-pool` scope variants in this harness
   against the live loop-backed LVM state, plus the installer-side live UUID
   mismatch checks in `tests/ea-storage-transaction-negative.sh` (live
   `pv-uuid`/`vg-uuid`/`lv-uuid` replacement and record `vg_uuid`/`pool_uuid`
   mismatch). Do not hand-run `vgcfgrestore`/`pvcreate -u` on a shared host to
   force a UUID change.
6. Provider `lvm-provider-volume` environment, failed LVM inspection, and live
   concurrency on the disposable loop profile.

   **Required environment for every `lvm-provider-volume` invocation**
   (`crates/o3k-storage/examples/lvm-provider-volume.rs` lines 14–24 and
   86–101):
   - `O3K_LVM_PROVIDER_ACTION` (`inspect-foreign`, `inspect`, `create`, `delete`, …);
   - `O3K_LVM_VOLUME_ID` (must parse as a UUID — canonical `uuid::Uuid` text);
   - `O3K_LVM_PROJECT_ID` (non-empty project identity);
   - Full `LvmConfig` env: `O3K_LVM_VOLUME_GROUP`, `O3K_LVM_THIN_POOL`,
     `O3K_LVM_PROVIDER_NAMESPACE`, `O3K_LVM_OWNERSHIP_SECRET` (64-hex lowercase
     secret loaded via `emit_env` — never log it), `O3K_LVM_INSTALLATION_ID`,
     `O3K_LVM_SITE_ID`, `O3K_LVM_RELEASE_ARTIFACT_SHA256` (64-hex),
     `O3K_LVM_SCOPE_FILE` (path to valid scope projection — profile `emit_env`
     already supplies all `LvmConfig` values above);
   - **Only for `inspect-foreign`:** `O3K_LVM_EXPECTED_CATEGORY`, which must be
     one of `foreign_resource`, `conflict`, or `unavailable`
     (`expected_falsification_category()`, lines 17 and 35–42 of the example).
     Other actions do NOT require `O3K_LVM_EXPECTED_CATEGORY` (and setting it
     for `create`/`delete` has no effect).

   **Important: `PATH` stubs do NOT affect the provider.** `SystemLvmCommandRunner`
   hardcodes absolute trusted executables `/usr/sbin/pvs`, `/usr/sbin/vgs`,
   `/usr/sbin/lvs`, `/usr/sbin/lvcreate`, `/usr/sbin/lvremove`,
   `/usr/sbin/lvchange` (`crates/o3k-storage/src/lib.rs` lines 2087–2095)
   specifically to prevent `PATH` shadowing. Therefore a `PATH` prefix stub
   directory will never be invoked by `lvm-provider-volume` and any run using
   one proves nothing.

   **Error-to-category mapping in provider code** (verified in `lib.rs` and the
   example): `checked_command` maps nonzero LVM exit status to
   `StorageProviderError::CommandFailed` (`lib.rs:2324–2327`) and
   `parse_lvm_report` maps empty or malformed JSON to `CommandFailed`
   (`lib.rs:2884–2904`); `provider_error_category` maps that to string
   `"command_failed"` (`lvm-provider-volume.rs:24`). `command_failed` is NOT in
   `FALSIFICATION_EXPECTED_CATEGORIES` (`foreign_resource|conflict|unavailable`),
   so `validate_falsification_category` (`lvm-provider-volume.rs:45–56`) returns
   an error and **`inspect-foreign` exits NONZERO** (no success JSON) for these
   LVM failures — regardless of which of the three allowed values you pass in
   `O3K_LVM_EXPECTED_CATEGORY` (still required so startup validation passes).
   `unavailable` (`LvmCommandError::Unavailable`) is used for runner/shutdown
   unavailability (`lib.rs:2115`), not normal nonzero `vgs`/`lvs` exit.

   **Safe failed-inspection execution inside a private mount namespace**
   (run as root ONLY inside a disposable guest or disposable loop-profile test
   VM — never alter host `/usr/sbin` outside a private namespace): bind-mount
   ONE dispatcher script over `/usr/sbin/lvm` inside `unshare --mount
   --propagation private` — on Ubuntu 24.04 `/usr/sbin/pvs`, `/usr/sbin/vgs`,
   and `/usr/sbin/lvs` are all symlinks to `/usr/sbin/lvm`, so three separate
   `mount --bind` calls would stack on the SAME inode and every invocation
   would run only the last-mounted stub. Binding one dispatcher over the
   shared target `/usr/sbin/lvm` works because the kernel passes the invoked
   path in `$0`, so `basename "$0"` is `pvs`, `vgs`, or `lvs` respectively
   (verified locally on this host).
   Take the real `pvs/vgs/lvs --readonly` snapshots **outside** the namespace
   before and after each run:

   After loading the profile `env` in the current shell (step 1 `eval`), also
   explicitly export `O3K_LVM_VOLUME_ID` and `O3K_LVM_PROJECT_ID` — `emit_env`
   (`scripts/lvm-testlab-profile.sh` lines 457–475) does **not** export either
   one, and without them `lvm-provider-volume.rs:84–85` exits 1 at startup
   before any LVM command runs. Use fresh canonical UUIDs that do not name an
   existing LV (profile creates only VG and thin pool, no volume LVs):

   ```bash
   set -Eeuo pipefail
   export O3K_LVM_VOLUME_ID="11111111-1111-4111-8111-111111111111"
   export O3K_LVM_PROJECT_ID="33333333-3333-4333-8333-333333333333"
   [[ "$O3K_LVM_VOLUME_ID" =~ ^[0-9a-f-]{36}$ && "$O3K_LVM_PROJECT_ID" =~ ^[0-9a-f-]{36}$ ]]
   : "${O3K_LVM_VOLUME_GROUP:?load profile env first}" "${O3K_LVM_SCOPE_FILE:?load profile env first}" "${O3K_LVM_OWNERSHIP_SECRET:?load profile env first}"

   # Standalone strict validator for exit-0 JSON rejection shape ONLY:
   # CLI contract: exactly 3 args (path, rc, expected_category).
   #   exit 2: wrong argc (including unset/omitted rc), non-numeric rc, or invalid expected category
   #   exit 0: rc == 0 AND existing non-empty file parses as JSON with result.action=inspect-foreign,
   #           result.status=passed, result.rejected=true, result.category == expected
   #   exit 1: rc != 0 (never a silent pass), missing/empty/malformed file, or JSON/field mismatch
   check_inspect_result() {
     if (( $# != 3 )); then
       echo "usage: check_inspect_result <path> <rc> <expected_category>" >&2
       return 2
     fi
     python3 - "$1" "$2" "$3" <<'PYEOF'
import json, os, sys
path, rc_raw, expected = sys.argv[1:4]
if not rc_raw.isdigit() or expected not in ("foreign_resource", "conflict", "unavailable"):
    raise SystemExit(2)
if int(rc_raw) != 0:
    raise SystemExit(1)
if not os.path.isfile(path) or os.path.getsize(path) == 0:
    raise SystemExit(1)
try:
    with open(path, encoding="utf-8") as fh:
        v = json.load(fh)
except Exception:
    raise SystemExit(1)
r = v.get("result") if isinstance(v, dict) else None
ok = (isinstance(r, dict) and r.get("action") == "inspect-foreign"
      and r.get("status") == "passed" and r.get("rejected") is True
      and r.get("category") == expected)
raise SystemExit(0 if ok else 1)
PYEOF
   }

   stub_dir="$(mktemp -d)"; chmod 0755 "$stub_dir"
   real_dir="$stub_dir/real"
   mkdir -m 0755 "$real_dir"
   bin="$(realpath -e -- "$PWD/target/debug/examples/lvm-provider-volume")"

   # ONE dispatcher bound over /usr/sbin/lvm (the shared symlink target of pvs/vgs/lvs).
   # Uses basename "$0" to know which tool was invoked and dispatches on STUB_TARGET_TOOL.
   stub_dispatch="$stub_dir/dispatch"
   cat > "$stub_dispatch" <<'EOF'
#!/bin/sh
t="$(basename "$0")"
if [ "$t" = "$STUB_TARGET_TOOL" ]; then
  echo "STUB_FAIL $t mode=$STUB_MODE $*" >> "$STUB_HIT_LOG"
  if [ "$STUB_MODE" = nonzero ]; then exit 7; fi
  printf 'garbage-not-a-report\n'
  exit 0
fi
echo "exec $t $*" >> "$STUB_HIT_LOG"
exec "$STUB_REAL_DIR/$t" "$@"
EOF
   chmod 0755 "$stub_dispatch"
   # Real LVM is one multipurpose binary dispatching on argv[0] basename, so copies
   # MUST be named exactly pvs/vgs/lvs (a name like real-pvs fails rc=2 'No such command').
   for t in pvs vgs lvs; do cp -L --preserve=mode "/usr/sbin/$t" "$real_dir/$t"; done
   export STUB_REAL_DIR="$real_dir" STUB_DISPATCH="$stub_dispatch"

   evidence_parent="${INSPECT_EVIDENCE_DIR:-$PWD/inspect-failure-evidence}"
   mkdir -m 0700 -p "$evidence_parent"
   evidence_run="$(mktemp -d "$evidence_parent/run-XXXXXX")"
   : > "$stub_dir/results.tsv"

   fail_count=0
   for target in /usr/sbin/pvs /usr/sbin/vgs /usr/sbin/lvs; do
     tool="${target##*/}"
     for mode in nonzero malformed; do
       export STUB_TARGET_TOOL="$tool" STUB_MODE="$mode"
       for action in inspect-foreign create delete; do
         expected_cat="foreign_resource"   # valid startup value for inspect-foreign; command_failed fails validation either way
         hit_log="$stub_dir/hit-${tool}-${mode}-${action}.log"; : > "$hit_log"
         out_file="$stub_dir/out-${tool}-${mode}-${action}.out"
         err_file="$stub_dir/err-${tool}-${mode}-${action}.log"
         export STUB_HIT_LOG="$hit_log"

         # External real snapshots BEFORE (absolute /usr/sbin paths outside namespace):
         { /usr/sbin/pvs --readonly --reportformat json; /usr/sbin/vgs --readonly --reportformat json; /usr/sbin/lvs --readonly --reportformat json; } > "$stub_dir/before.json"

         rc=0
         unshare --mount --propagation private bash -c '
           mount --bind "$STUB_DISPATCH" /usr/sbin/lvm || exit 97
           exec env O3K_LVM_PROVIDER_ACTION="$1" O3K_LVM_EXPECTED_CATEGORY="$2" "$3"
         ' _ "$action" "$expected_cat" "$bin" >"$out_file" 2>"$err_file" || rc=$?

         { /usr/sbin/pvs --readonly --reportformat json; /usr/sbin/vgs --readonly --reportformat json; /usr/sbin/lvs --readonly --reportformat json; } > "$stub_dir/after.json"
         snap_ok=1; cmp -s "$stub_dir/before.json" "$stub_dir/after.json" || snap_ok=0
         target_hit=0; grep -Fq "STUB_FAIL $tool mode=$mode" "$hit_log" && target_hit=1
         non_target_hit=0
         if [[ "$tool" == pvs ]]; then
           non_target_hit=1   # pvs is the first scope probe; for pvs target itself target_hit proves execution
         elif [[ "$tool" == vgs ]]; then
           grep -Fq "exec pvs " "$hit_log" && non_target_hit=1
         else
           if grep -Fq "exec pvs " "$hit_log" && grep -Fq "exec vgs " "$hit_log"; then non_target_hit=1; fi
         fi

         case_ok=1
         [[ "$snap_ok" == "1" && "$target_hit" == "1" && "$non_target_hit" == "1" && "$rc" != "0" ]] || case_ok=0
         if [[ "$action" == inspect-foreign ]]; then
           if [[ "$rc" != "0" ]]; then
             [[ ! -s "$out_file" ]] || case_ok=0
             grep -Fxq 'Error: "foreign falsification returned disallowed category: command_failed"' "$err_file" || case_ok=0
           else
             check_inspect_result "$out_file" "$rc" "$expected_cat" || case_ok=0
           fi
         else
           # create/delete fail before printing success JSON:
           [[ ! -s "$out_file" ]] || case_ok=0
         fi
         (( case_ok == 1 )) || fail_count=$((fail_count + 1))
         printf 'tool=%s\tmode=%s\taction=%s\trc=%s\tstub_hit=%s\tnon_target_passthrough=%s\tsnapshot_unchanged=%s\tcase_ok=%s\n' \
           "$tool" "$mode" "$action" "$rc" "$target_hit" "$non_target_hit" "$snap_ok" "$case_ok" >> "$stub_dir/results.tsv"
       done
     done
   done

   # Persist ALL evidence BEFORE deleting any temporary stub directory, and hash
   # every file EXCEPT SHA256SUMS itself (-r keeps an empty dir from reading stdin;
   # in normal runs results.tsv plus per-case logs are always present):
   cp "$stub_dir"/results.tsv "$stub_dir"/err-*.log "$stub_dir"/out-*.out "$stub_dir"/hit-*.log "$evidence_run/"
   (cd "$evidence_run" && find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%P\0' | sort -z | xargs -0 -r sha256sum > SHA256SUMS)
   (cd "$evidence_run" && if [[ -s SHA256SUMS ]]; then sha256sum -c SHA256SUMS > /dev/null; fi)
   rm -rf -- "$stub_dir"
   echo "failed-inspection evidence preserved at $evidence_run; fail_count=$fail_count"
   (( fail_count == 0 ))
   ```
   Notes on how the block guarantees non-vacuous execution:
   - `O3K_LVM_VOLUME_ID` and `O3K_LVM_PROJECT_ID` are exported explicitly, so
     the binary passes startup env parsing (`lvm-provider-volume.rs:84–85`)
     and `LvmStorageProvider::new` (which only reads the local scope file and
     validates bindings, running no LVM commands). `verify_scope` probes `pvs`
     first (`lib.rs:2403–2406`), then `vgs` (line 2434), then `lvs` inside scope
     checks: for a `vgs` target failure `exec pvs` is in the hit log before
     `STUB_FAIL vgs`; for an `lvs` target failure both `exec pvs` and `exec vgs`
     are logged before `STUB_FAIL lvs`; for a `pvs` target failure
     `STUB_FAIL pvs` itself is logged. The failing command exits 7 or prints
     garbage and NEVER execs the real binary, so it cannot silently succeed.
   - On Ubuntu 24.04 `pvs`, `vgs`, and `lvs` are all symlinks to `lvm`
     (`/usr/sbin/lvm`), and `lvm` is a multipurpose binary that dispatches on
     its `argv[0]` basename. Binding ONE dispatcher over `/usr/sbin/lvm` inside
     `unshare --mount --propagation private` makes `/usr/sbin/pvs`, `vgs`, and
     `lvs` all execute that dispatcher with `$0` equal to the invoked symlink
     path (so `basename "$0"` is `pvs`, `vgs`, `lvs` respectively — verified
     empirically with `pvs`/`vgs`/`lvs` invocations in a private namespace).
     Exporting `STUB_TARGET_TOOL="$tool"` and `STUB_MODE="$mode"` per case makes
     only the target tool emit `STUB_FAIL` and fail; non-target invocations log
     `exec <tool>` and `exec "$STUB_REAL_DIR/$t"` (outside `/usr/sbin/lvm`, so no
     recursion) into pre-copied real binaries named exactly `pvs`, `vgs`, `lvs`
     (copying as `real-pvs` fails rc=2 `No such command` — verified empirically;
     basename-preserved `pvs` returns normal `rc=0` read-only JSON). The single
     `mount --bind` is private to the child mount namespace and vanishes when
     `unshare` exits; host `/usr/sbin` on disk is never modified. Run this as
     root on a disposable loop-profile host or VM.
   - Distinct `err-${tool}-${mode}-${action}.log` and `out-...` files are kept per
     case (never overwritten across cases), and `results.tsv` plus every stderr,
     stdout, and hit-log file plus `SHA256SUMS` are copied to `$evidence_run`
     BEFORE `rm -rf -- "$stub_dir"`.

   Real stderr format verified from Rust std and `lvm-provider-volume.rs`:
   `main() -> Result<(), Box<dyn std::error::Error>>` returns the boxed
   `format!(...)` `String` from `validate_falsification_category` (line 51:
   `"foreign falsification returned disallowed category: {actual}"` with
   `actual = "command_failed"`). Rust `Termination for Result` prints
   `format_args_nl!("Error: {err:?}")` (`library/std/src/process.rs:2456`) and
   exits with `ExitCode::FAILURE` (1); for a `String` converted into
   `Box<dyn Error>`, std's `StringError` `Debug` calls `fmt::Debug::fmt(&self.0, f)`
   on the inner `String` (`library/alloc/src/boxed/convert.rs:628–631`), which
   wraps it in double quotes. Therefore the verbatim stderr line is:

   ```text
   Error: "foreign falsification returned disallowed category: command_failed"
   ```

   Pass criteria for every `(tool, mode, action)` row in `results.tsv`:
   - `case_ok=1` and `fail_count=0` for the whole run.
   - For `inspect-foreign` in this `command_failed` test matrix: `rc != 0`,
     empty stdout (`! -s`), exact full-line stderr match via `grep -Fxq` on
     the verbatim `Error: "foreign falsification returned disallowed category: command_failed"`
     line above, `target_hit=1` (that specific `vgs`/`lvs`/`pvs` stub logged
     `STUB_FAIL`), non-target pass-through hit checks per probe order, and
     `snapshot_unchanged=1` (`cmp -s` on external real `pvs`/`vgs`/`lvs`
     snapshots). An `inspect-foreign` `rc == 0` JSON rejection is not expected
     for `command_failed` (since `command_failed` is disallowed); if an operator
     separately exercises a case whose error DOES map into an allowed category,
     `check_inspect_result <path> <rc> <expected_category>` is the standalone
     validator for that JSON shape and never treats `rc != 0` or unset `rc` as
     success.
   - The JSON field `"foreign_mutations": 0` in `lvm-provider-volume` output is a
     **constant literal** hardcoded in `emit_result` (`lvm-provider-volume.rs`
     line 73) — it is NEVER evidence of zero mutation. The real mutation proof
     is the external `pvs`/`vgs`/`lvs --readonly` byte-identical comparison plus
     unchanged foreign canary bytes. Use the same external-snapshot check for
     any inspection failure test of installer shell helpers (`o3k_lvm_json_rows`
     in `packaging/ea-storage-admission.sh` DOES resolve `pvs`/`vgs`/`lvs` via
     `PATH` and returns 2 on nonzero exit — already covered locally).

   **Concurrency (two concurrent provider `create` calls):**
   Export the full provider environment above (`O3K_LVM_VOLUME_ID` a canonical
   UUID distinct from fixture LVs, `O3K_LVM_PROJECT_ID` set, NO `O3K_LVM_EXPECTED_CATEGORY`
   needed) and run two `O3K_LVM_PROVIDER_ACTION=create "$bin"` processes in
   parallel (`p1`/`p2`), saving stdout/stderr and exit codes separately. Also
   run two concurrent `O3K_LVM_PROVIDER_ACTION=inspect-foreign` calls with
   `O3K_LVM_EXPECTED_CATEGORY` set. After `wait`, verify with external
   `pvs/vgs/lvs --readonly` snapshots that at most one LV named
   `o3k-v-<volume_id simple hex>` exists, its tags are consistent for the single
   profile ownership authority, and `O3K_LVM_PROVIDER_ACTION=inspect` with the
   same `O3K_LVM_VOLUME_ID`/`O3K_LVM_PROJECT_ID` exits 0 with `owned` verified by
   the binary. Record both exit codes and JSON outputs verbatim; duplicate LVs,
   wrong-owner adoption, or state corruption is a FAIL. Clean up the created
   test LV before profile cleanup by running `O3K_LVM_PROVIDER_ACTION=delete`
   with the same `O3K_LVM_VOLUME_ID`/`O3K_LVM_PROJECT_ID` environment (exit 0),
   then confirm external `lvs` matches the pre-concurrency baseline (never
   `vgremove` outside the disposable loop VG).

7. Finally run cleanup with the preserved profile variables (NOT plain `sudo`
   which would lose `O3K_LVM_RUN_ID`/`O3K_LVM_STATE_BASE`):
   ```bash
   set -Eeuo pipefail
   preserve="O3K_LVM_RUN_ID,O3K_LVM_STATE_BASE,O3K_LVM_VG_NAME,O3K_LVM_THIN_POOL"
   sudo -n --preserve-env="$preserve" bash scripts/lvm-testlab-profile.sh cleanup
   ```
   Confirm exit 0 and that the loop image, loop device attachment, VG, and
   temporary scope files are gone.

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
     files with mode `0600`, not on argv, and never print the `eval`'d `env`
     output of `lvm-testlab-profile.sh`);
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
  corroborated by unchanged external LVM/canary snapshots and exact categories
  (`foreign_resource`/`unavailable`);
- the four fixture cases (`forged-tag`, `wrong-volume`, `wrong-project`,
  `conflicting`) pass against canonical installation authority on current
  candidate (including `conflicting` -> `conflict`), each run against a
  matching fixture LV per the harness header contract;
- native PV/VG/thin-pool UUID mismatch (`wrong-pv`, `wrong-vg`, `wrong-pool` on
  real LVM plus installer transaction UUID binding) and failed LVM inspection
  (`pvs`/`vgs`/`lvs` nonzero exit and malformed JSON, mapped per provider
  `CommandFailed` behavior) fail closed with unchanged external LVM snapshots,
  and concurrent ownership/admission lock contention is proven;
- foreign LVM JSON and canary bytes remain unchanged throughout.

#1268 may be closed only when, on one exact current candidate commit/tree/artifact
(all items below are **NOT_RUN** until their real guest evidence exists — neither
`tests/ea-installer-lvm-interruption-guest.sh` nor
`tests/ea-installer-boundary-guest.sh` has produced that proof merely by being
implemented or passing its local mock suite):
- clean-install guest evidence PASSes `validate-clean-install-evidence.py`;
- all five native storage LVM phases (`disk-selected`, `pv-created`,
  `vg-created`, `pool-created`, `owned`) pass on **five separate fresh guests**
  via `tests/ea-installer-lvm-interruption-guest.sh` (§4.2b), each exiting 0 with
  `result=PASS`, `first_status=97`, `retry_outcome` matching `retry_status`,
  unchanged canary/foreign LVM state, and exit 0 from
  `python3 tests/validate-lvm-interruption-evidence.py <dir>/evidence.json`
  (reporting the actual per-phase `resumed` vs `clean_rebuild_required` mix);
- all seven publication boundaries pass on fresh guests via
  `tests/ea-installer-boundary-guest.sh` with first-run exit 97,
  `result=PASS` and validator exit 0, **stating each group's actual outcome**:
  `ownership`, `storage`, `manifest`, `activation`, `completion` require
  `retry_status=0` resumable resume with `post-retry-snapshot.json` and
  validated readiness/migrations; `payload` and `identity` require
  `retry_status=2` (`clean_rebuild_required` fail-closed refusal) with
  unchanged `state-before-retry.txt` vs `state-after-retry.txt` (`cmp -s`) and
  foreign canaries and **no** `post-retry-snapshot.json`;
- all four negative scenarios PASS with `status=PASS`, unchanged foreign
  state, and `recovery_support=NOT_RUN` reported accurately (not as recovery
  proof);
- deterministic clean-rebuild guest evidence (§4.4) proves the typed
  operator-only rebuild action, fail-closed payload/confirmation refusals
  (exit 143 and zero new audit records for pre-confirmation SIGTERM; exit 143
  with `failed`/`interrupted` audit record and unchanged LVM for post-`started`
  SIGTERM on a fresh zero-audit guest, and exit 2 with `failed`/`expiry-recheck`
  audit record for post-confirmation expiry on its own fresh guest), untouched
  foreign PostgreSQL/LVM/identity state, and subsequent clean convergence on a clean-baseline guest attached
  to the rebuilt storage device with explicit LVM env and without test-mode
  overrides;
- pre-manifest interruption and corrupt/copied ownership-file refusal evidence
  (including PR #1419 suites and the targeted regressions added with this
  runbook) is recorded on the same candidate tree; local script coverage such as
  `tests/ea-premanifest-uninstall-recovery.sh` and the unprivileged mock suite
  `tests/ea-installer-lvm-interruption-guest-test.sh` remains local/mock
  evidence only and is never counted as pre-manifest guest uninstall or real
  KVM LVM interruption proof;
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
