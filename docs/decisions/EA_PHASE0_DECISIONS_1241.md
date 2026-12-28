# EA Phase 0 decision record — issue #1241

**Date:** 2026-12-28
**Status:** Owner-approved Phase 0 governance decisions recorded. This record
grants no release approval, support status, or runtime acceptance. All
unexecuted qualification work remains `NOT_RUN` and candidate identity remains
`PENDING`.
**Issue authority:** EA adoption epic [#1241](https://github.com/o3kio/o3k/issues/1241).
**Tracking issues cited:** [#1425](https://github.com/o3kio/o3k/issues/1425)
(ADR-0194 compute-role installer orchestration), [#1426](https://github.com/o3kio/o3k/issues/1426)
(supplemental 4-host test-lab qualification), and [#1427](https://github.com/o3kio/o3k/issues/1427)
(bounded external Horizon compatibility witness).
**Profile and authority:** SPEC-0052 Early Access profile (Ubuntu 24.04,
PostgreSQL 16, single active controller, 1–3 hypervisor envelope); canonical
Cloud Kernel authority remains `o3k-implemented` in `o3kd`, with Horizon and
OpenStack clients acting only as external compatibility clients/witnesses.
`docs/status/current-state.yaml` and SPEC-0052 normative text are unchanged.

## 1. Public compatibility claim wording and claim boundaries

**Owner-approved target post-evidence wording only — NOT a current release claim:**

> Verified operation-level compatibility with the selected OpenStack 2026.1 profile for the resources and operations listed in `compatibility/openstack-targets.yaml`, `docs/compatibility/matrix.yaml`, and the applicable compatibility contracts; verified with OpenTofu/Terraform and a bounded unmodified Horizon witness. Not full OpenStack parity.

As of this record, the Horizon EA-candidate witness (#1427) is **OPEN /
`NOT_RUN`** and the verified IaC run on an EA candidate has **not yet been
executed**. This wording therefore **must not be published publicly as a
current claim** until every listed evidence family exists for the exact
authenticated candidate. In particular, for `docs/compatibility/matrix.yaml`,
only the **`verified` operation subset** (the 13 `verified` entries) may be
claimed as verified: "listed operations" for any verified claim means the
`verified` entries of that matrix, and the 14 `implemented` entries are **not**
`verified` and must not be implied by the claim.

Claim boundaries that govern interpretation of that target wording:

- `compatibility/openstack-targets.yaml` defines **2 target profiles**:
  `gazpacho-2026.1` (primary, OpenStack 2026.1 Gazpacho) and `flamingo-2025.2`
  (secondary, 2025.2 Flamingo). Its services carry
  `protected_runner_status: not-verified` (and bounded
  `portable_contract_status`), so the target manifest records intended target
  scope, not protected-runner verification.
- `docs/compatibility/matrix.yaml` holds the **27 per-operation entries**:
  **13 `verified`** and **14 `implemented`**. `implemented` entries are not
  verified operations and must not be presented as verified.
- `contracts/iac-openstack-profile-v1.yaml` lists IaC resources, of which only
  the verified subsets are covered by verified IaC evidence — never claim all
  listed resources (or "all 13") are verified. Five network resources are
  explicitly marked `provider_evidence: provider-unverified` with
  `route_evidence` values of `missing`:
  `openstack_networking_secgroup_v2`, `openstack_networking_secgroup_rule_v2`,
  `openstack_networking_router_v2`,
  `openstack_networking_router_interface_v2`, and
  `openstack_networking_floatingip_v2`.
  - Precision note on file counts: the owner decision describes 13 IaC
    resources with 8 verified managed/data items and 5 unverified network
    resources. Inspection of the current YAML at `06e213fe` shows 14
    `resources` entries (12 `managed`, 2 `data`): 5 are `provider-unverified`
    (the network resources above) and 9 carry verified-level
    `provider_evidence` labels (2 `data` sources, 5 core P13.2 lifecycle
    resources, plus `openstack_blockstorage_volume_v3` and
    `openstack_compute_volume_attach_v2` marked
    `bounded-provider-lifecycle-verified`). Whichever grouping is cited, only
    the evidenced verified subsets may be claimed, and the 5 unverified
    network resources are excluded.
- The words **"100% OpenStack compliant"** (or any percentage/full-parity
  equivalent) must never be used.

## 2. Four-host topology (1 controller + 3 compute)

- The 4-host topology (domain `a` = controller; domains `b`, `c`, `d` =
  compute) is a **supplemental test-lab qualification target only**, tracked
  in **#1426** and prepared in
  `docs/decisions/supplemental-matrix-4domain-template.json`.
- Harness: `tests/ea-qualification/ea-testlab.sh provision 4`. That command
  provisions disposable Ubuntu guests only; it does not enroll O3K compute
  nodes or establish O3K qualification.
- Product envelope: SPEC-0052 EA claims stay within the **1–3 hypervisor**
  envelope (the RC2 mandatory gate topology is 3 domains total: 1 controller
  plus 2 compute hypervisors). **No advertised 4-host support claim** is made
  without a separate, explicit owner claim decision.

## 3. Horizon place

- Horizon is a **bounded external compatibility witness on the exact EA
  candidate**, tracked in **#1427**, using:
  - image `quay.io/openstack.kolla/horizon:2026.1-ubuntu-noble@sha256:723903d16317c53172f08c7f930b2c326f8b7fa16da98bf032e05ef287e0b048`;
  - script `tests/pp4-core-campaign/horizon-witness.sh` (unmodified pinned
    Kolla Horizon image; no O3K fork or patch).
- It is release-adjacent compatibility evidence and an **external witness**.
  It is **not** a Cloud Kernel dependency, **not** a replacement for any
  SPEC-0052 §8 check, does **not** add a 17th mandatory §8 check, and does
  **not** expand the EA product profile.
- **Why SPEC-0052 normative text is left untouched:** SPEC-0052 §8 fixes the
  16 mandatory release-acceptance checks (enforced by
  `tests/ea-qualification/test-acceptance-matrix-rc2.py`). Adding witness
  language to the normative spec risks implying a new gate, a changed check
  count, or a broader product profile. Recording the witness's external,
  non-gating status in this decision record and the EA traceability pointer
  keeps §8 and the profile boundary unambiguous.

## 4. Deferred non-gating enhancements and closed #433

- **#1355** (`o3kd` process metrics; see also proposed ADR-0199/SPEC-0053) and
  **#1358** (CPU model / q35 machine type) are **deferred until after EA
  release**. They are non-gating enhancements and are not merged, so they are
  excluded from EA release scope and are not release blockers.
- **#433** is already **CLOSED** (claim-validation scripts and workflows
  exist). Runbooks and release checklists must cite and run the existing
  claim validator rather than "complete #433":
  `python3 scripts/validate-profile-state.py --root .` (also invoked by
  `packaging/make-release.sh` and `tests/profile-state.sh`; related release
  architecture check: `python3 scripts/validate-current-release-claims.py`).

## 5. ADR-0194 compute-role installer orchestration

- Installer orchestration for the ADR-0194 authenticated remote compute role
  is tracked under **#1425**. It is tracked work, not a completed or verified
  capability in this record.

## Non-goals and immutability boundaries

- No "100% OpenStack compliant" or full OpenStack parity claim.
- No HA (including multi-controller HA), disaster recovery (DR), evacuation,
  live migration, or enterprise SLA claim. The EA profile is single active
  controller.
- No advertised 4-host support claim and no expansion of the 1–3 hypervisor EA
  envelope without a separate explicit owner decision.
- No 17th SPEC-0052 §8 check; Horizon does not replace any §8 check.
- Immutable `v0.4.0` artifacts and `v0.4.1-rc.2` (candidate tag identity,
  immutable release artifacts, and the existing RC2 acceptance record
  `tests/ea-qualification/acceptance-matrix-rc2.json`) remain untouched.
- No change to release status (`docs/status/current-state.yaml` unchanged),
  no `PASS`/closure implication, and no fabricated evidence: every unexecuted
  check in the supplemental matrix stays `NOT_RUN` with `evidence: []` and
  candidate identity `PENDING`.
