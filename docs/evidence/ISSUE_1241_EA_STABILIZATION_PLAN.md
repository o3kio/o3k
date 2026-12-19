# Issue #1241 — Early Access stabilization plan

Status: Active execution plan; not qualification evidence. Updated after protected merges of #1245 and #1246; main commit `166ff450f8c721f6ac6396eee77ee324e17c8441` post-merge CI is still running.

## Intent and bounded profile

- **Issue:** [#1241](https://github.com/o3kio/o3k/issues/1241), which remains open through exact-artifact SPEC-0052 acceptance and owner GO. ADR-0196 removes the separate independent-security-review prerequisite for this EA campaign.
- **Deployment/evidence profile:** `o3k-early-access-v1`; Ubuntu 24.04 LTS x86_64, one active controller, PostgreSQL 16, KVM/libvirt, one to three hypervisors.
- **Canonical domains:** Cloud Kernel/IAM, compute, network, storage, placement, operations/reconciliation, installer and release governance.
- **Compatibility adapter:** existing advertised OpenStack compatibility operations only; no profile expansion.
- **Authority mode:** O3K-implemented Cloud Kernel and resources; host compute/network/storage components remain bounded execution providers; EA installation uses authenticated `early-access-v1` / `installation-local` authority. C1 remains separate and unchanged.
- **Public actions/resources:** canonical init/join, host enrollment and lifecycle, IAM-scoped resource lifecycle, operation replay/reconciliation, and currently advertised VM/network/storage actions. No new route is planned.

## Normative sources consulted

- `README.md`, `docs/PROJECT_CHARTER.md`, `docs/CLEAN_IMPLEMENTATION.md`, `docs/ARCHITECTURE.md`, `docs/NORMATIVE_SOURCES.md`, `docs/TEST_STRATEGY.md`, and the supplied `AGENTS.md`.
- ADR-0191 and SPEC-0052, especially the exact-artifact and all-16-check acceptance gate.
- ADR-0165/0166/0167/0160/0162/0163; SPEC-0020/0021/0022/0024/0025; `compatibility/product-profiles.yaml`; `contracts/execution-boundaries.md`; and `contracts/core-architecture-boundaries.toml`.
- Constraints carried into execution: O3K remains canonical resource authority; auth must precede provider mutation; existing profiles and C1 are preserved; release claims bind to executable evidence; protected review/CI and owner GO remain required; no HA/DR/production certification claim.

## Execution scope

- **Cargo packages/binaries:** release build targets `o3kd`, `o3k`, `o3k-compute-bin` with `libvirt`, and `o3k-network-bin`; focused review/test targets include `o3k-store` and `o3k-image`. No guest-side source builds.
- **Expected repository files:** existing EA installer and release files under `packaging/`, `.github/workflows/release.yml`, operator/release docs, and a campaign-owned `tests/ea-qualification/` harness plus `docs/evidence/` records. Rust source changes are limited to a reproduced blocker and its regression test. Unrelated untracked files in the shared worktree are out of scope.
- **Provider/database assumptions:** real KVM/libvirt and authenticated host agents; PostgreSQL 16 on the control-plane guest; tenant workloads use nested KVM. SQLite remains the portable default outside this selected EA profile. For native storage, the operator creates a dedicated VG and thin pool on a disposable device and exports them as `O3K_LVM_VOLUME_GROUP`/`O3K_LVM_THIN_POOL`; the installer claims that scope for O3K by applying the provider namespace scope tags (`o3k_storage_<sha256(namespace)>` on the VG, `o3k_pool_<sha256(namespace)>` on the pool) that the executor's `verify_scope` ownership validation requires, before the executor service starts.
- **Cross-service dependencies/compensation:** canonical enrollment and Placement before scheduling; persist operations before provider effects; observe after uncertain outcomes; cleanup only O3K-owned resources and preserve foreign state.
- **Evidence tier:** exact authenticated release candidate; real nested-host installation and workload paths; campaigns A–E; machine-readable, redacted, replayable evidence bound to release version/source/artifact/SBOM/provenance/signature and environment. Candidate evidence does not transfer to changed artifact bytes.
- **Required tests/checks:** installer contract and negative tests, package-level regression tests for any changed Rust code, worker snapshot checks, bundle/signature verification, package checks before the workspace gate, protected CI and release workflow, then all SPEC-0052 campaigns against the exact artifact.
- **Known uncertainties:** no authenticated RC artifact or exact-artifact §8 campaign evidence is recorded in this historical plan. A separate integrated engineering review found that packaged `o3kd` could not execute the native LVM path under its installed service identity; this was recorded as an open storage acceptance blocker requiring the already-accepted ADR-0169 executor boundary. This plan's historical source identity is not current campaign evidence.
- **Non-goals:** PP.5/PP.6/PP.7 certification, S5/S10/S20/K-min/K-full, five-host support, HA, automatic evacuation, live migration, advanced DR, broad OpenStack parity, and unrelated feature work.

## Residual risks

- **Storage executor device-mapper class grant.** The EA installer grants the
  storage executor systemd unit exact PV and thin-pool mapper nodes plus
  `DeviceAllow=block-device-mapper rw` because tenant `o3k-v-*` thin-LV mapper
  nodes are created only after the unit starts and systemd `DeviceAllow` has
  no `/dev` path wildcards. On the RPC/provider surface, the executor validates
  every provider reference against the dedicated, installation-bound,
  scope-tagged VG/thin pool and live identity before any mutation; that
  compensating control is backed by scripted-runner rejection tests in
  `crates/o3k-storage/src/lib.rs`, including create and delete regressions
  proving no `lvcreate`/`lvremove` is issued on a rejected foreign-scope or
  forged-marker path.
  Accepted residual risk: a compromised root executor process (root plus
  `CAP_SYS_ADMIN`) could open any device-mapper node directly, bypassing RPC
  validation. The operator-facing statement is in
  [`docs/operator/EARLY_ACCESS.md`](../operator/EARLY_ACCESS.md#security-notes-and-residual-risk).
  Follow-up hardening direction: narrow per-device grants regenerated as
  `o3k-v-*` mapper nodes appear, or a non-root executor.
- **Aborted storage stage recovery (campaign finding `ea241127c-dev1`).** The
  install ownership manifest is written only after the storage block, so an
  abort during storage configuration (e.g. the fixed `dmsetup` VG/LV
  resolution defect) leaves installed files without a manifest:
  `packaging/uninstall.sh` refuses to run ("refusing to remove files without
  an installation ownership manifest"), and EA fresh-target admission
  intentionally refuses re-install on existing state. Operators must remove
  the partial state manually before retrying: `/usr/local/bin/{o3kd,o3k,o3k-compute,o3k-network,o3k-storage-bin,o3k-enrollment-issuer}`,
  `/usr/local/share/o3k`, `/usr/local/libexec/o3k-sync-storage-epoch`,
  `/etc/sudoers.d/o3k-sync-storage-epoch`, `/etc/o3k`, `/var/lib/o3k`,
  `/etc/systemd/system/o3k-*.service{,.d}` (then `systemctl daemon-reload`).
  The storage config subtree update is now covered: `packaging/uninstall.sh`
  removes ledger-owned `/etc/o3k/storage` files and exact known
  `.transaction` records, with symlink/unknown-state fail-closed coverage in
  `tests/ea-storage-purge.sh`. Remaining follow-up: manifest-independent
  handling of pre-manifest abort state is still refused and belongs to #1268;
  no unmanifested uninstall path is claimed here.
- **Native attachment reconciliation projection (campaign finding
  `ea241127c-dev9`).** Commit
  `e267a12b2b355f6894de323d354063d5a7e1954e` (`fix(storage): terminalize
  attachment reconciliation projection`) updates the generic
  `native_volume_attachment` projection to `attached`/`attached` on attach
  finalization and `deleted`/`deleted` with `provider_id = None` on detach
  finalization in `crates/o3k-reconciler/src/storage_workflow.rs`
  (`finish_success`, `finish_detached`, `project_attachment_resource_state`).
  Existing tests `attach_persists_before_side_effect_and_replays_equivalent_request`
  and `delete_detaches_once_releases_the_volume_and_replays_idempotently` assert
  those projections, while
  `server_delete_finalizes_deleted_attachment_with_recoverable_command` and
  `native_storage_detach_finalizes_deleted_attachment_with_nonterminal_command`
  cover server-delete and recovery finalization. This fixes forward lifecycle
  convergence, not retroactive cleanup: an already-`Deleted` canonical
  attachment with no recoverable command makes `detach_intent_for` return
  `None`, and terminal command replay does not rewrite the projection. The
  campaign-cycle-9 rows were projection-only staleness with no active leak;
  cleaning pre-existing stale rows remains a non-blocking follow-up and is not
  claimed here.

## Smallest falsification checks and scope widening

- Current source checks: `bash tests/ea-installer-contract.sh`; `cargo test -p o3k-store --all-features deleted_executable_identity_fails_closed`; `cargo test -p o3k-image --all-features`.
- Check-12 accepted amendment repository/real-process evidence (not installed-host qualification) is recorded in [`ISSUE_1241_CHECK12_OPERATOR_BOOTSTRAP.md`](ISSUE_1241_CHECK12_OPERATOR_BOOTSTRAP.md), including PostgreSQL 16 verified-EA race/fencing coverage, SQLite/PostgreSQL store conformance, the `ea-check12-operator-bootstrap` protected CI lane, and the completed `0068` migration renumber after merged #1352 (`0066`/`0067`).
- Expand code scope only when a concrete failing test, review finding, contract mismatch, protected CI failure, or real-host acceptance failure identifies the affected boundary. Do not serialize or disable tests to conceal a concurrency issue.
- Provisioning and campaign evidence are kept separate from release evidence until the exact signed candidate is installed and verified.
