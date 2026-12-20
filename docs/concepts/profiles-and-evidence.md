# Profiles and evidence posture

!!! info "Page metadata"
    - title: Profiles and evidence posture
    - canonical_path: docs/concepts/profiles-and-evidence.md
    - authority: explanatory
    - lifecycle: current
    - claim_scope: current
    - audience: architect/security-reviewer, operator/admin, deployer/SRE, tenant, api-terraform-openstack-compatibility-user, contributor
    - type: concept
    - domain: governance, deployment, compatibility
    - service: cloud-kernel
    - related_adrs: ADR-0163, ADR-0182, ADR-0191, ADR-0196, ADR-0184
    - related_specs: SPEC-0024, SPEC-0022, SPEC-0052, SPEC-0039, SPEC-0047, SPEC-0048
    - related_contracts: contracts/iac-openstack-profile-v1.yaml, contracts/execution-boundaries.md
    - profile: governed by compatibility/product-profiles.yaml and docs/status/current-state.yaml

!!! note "Explanatory page — governed claim state wins"
    This page explains how to read profiles and evidence. It intentionally
    links rather than copies mutable claim tables. The registry is
    [`compatibility/product-profiles.yaml`](../../compatibility/product-profiles.yaml),
    the current state record is
    [`docs/status/current-state.yaml`](../status/current-state.yaml), and the
    compatibility advertisement is
    [`docs/compatibility/matrix.yaml`](../compatibility/matrix.yaml) with
    [`compatibility/openstack-targets.yaml`](../../compatibility/openstack-targets.yaml).

## One product, many profiles

O3K has one product identity (**O3K Cloud OS**) and separate deployment,
compatibility, and evidence profiles because a single-node TestLab, an
external-service testbed, a bounded Early Access installation, and larger edge
or datacenter profiles have different dependencies, databases, maturity, and
evidence requirements. Profiles share the Cloud Kernel model where selected,
but **evidence in one profile does not automatically prove another**.

The accepted framing and profile rules are in
[ADR-0163](../adr/ADR-0163-product-profiles-and-deployment-posture.md),
[SPEC-0024](../specs/SPEC-0024-product-profiles-and-claims.md), and
[ADR-0182](../adr/ADR-0182-edge-to-datacenter-building-block-cloud-os.md) /
[SPEC-0039](../specs/SPEC-0039-edge-to-datacenter-building-block-cloud.md).
Profile IDs, parents, database/execution selections, and limitations are
recorded in
[`compatibility/product-profiles.yaml`](../../compatibility/product-profiles.yaml).

## How to read a claim

Use this order instead of prose summaries:

1. **Identify the profile ID** in
   [`compatibility/product-profiles.yaml`](../../compatibility/product-profiles.yaml).
2. **Inspect compatibility advertisement** in
   [`docs/compatibility/README.md`](../compatibility/README.md),
   [`matrix.yaml`](../compatibility/matrix.yaml), and
   [`compatibility/openstack-targets.yaml`](../../compatibility/openstack-targets.yaml).
   Only verified operations for the selected profile may be presented as
   supported; route existence is not advertisement.
3. **Inspect governed state** in
   [`docs/status/current-state.yaml`](../status/current-state.yaml) for the
   recorded evidence state, explicit unproven claims, blockers, and claim
   reconciliation status. The record currently marks
   `claim_reconciliation.status` as `not-executed`; mechanical cross-check is
   owned by issue #433, not by this page.
4. **Inspect evidence scope and lifecycle** before relying on an artifact.
   [Evidence records](../evidence/) are historical observations, not current
   claim authority by themselves.
5. **Inspect the owning ADR/SPEC/contract** for the rule being claimed. See
   [ADR index](../adr/README.md), [specification index](../specs/index.md),
   and [contract governance](../contracts/README.md).

## Evidence posture and current boundaries

- **Early Access objective:** the current owner-directed objective is O3K
  v0.4.1 Early Access for the bounded Ubuntu 24.04 / PostgreSQL 16 /
  one-active-controller / 1–3-hypervisor profile under
  [ADR-0191](../adr/ADR-0191-owner-directed-early-access-adoption-and-installation-trust.md),
  [ADR-0196](../adr/ADR-0196-owner-directed-ea-security-review-gate-removal.md),
  and
  [SPEC-0052](../specs/SPEC-0052-early-access-profile-and-acceptance.md). The
  governed status record states that implementation/review is in progress,
  no exact-artifact host gate has passed, and customer deployment remains
  prohibited until the acceptance gate and owner release GO.
- **Historical release context:** the older `v0.2.0-alpha.1` TestLab release
  gate is historical context, not the current release objective; see
  [current-state.yaml](../status/current-state.yaml) and
  [SPEC-0024](../specs/SPEC-0024-product-profiles-and-claims.md).
- **Footprint target:** approximately 50 MB is an unmeasured target, not a
  guarantee. Profile-specific measurement is required before any footprint
  claim; see [ADR-0163](../adr/ADR-0163-product-profiles-and-deployment-posture.md),
  [SPEC-0024](../specs/SPEC-0024-product-profiles-and-claims.md), and the
  `claim_rules` in
  [`compatibility/product-profiles.yaml`](../../compatibility/product-profiles.yaml).
- **Open architecture gaps:** the P15 gap register and governed E2D status
  record a bounded set of remaining gaps. E2D-18 (mechanically singular
  repository truth) remains `PARTIAL`; see
  [current-state.yaml](../status/current-state.yaml) and the explicitly
  historical snapshot [P15 E2D gap register](../architecture/p15-e2d-gap-register.md).
- **No unsupported expansion:** architecture summaries and concept pages do
  not create support for production HA, PostgreSQL/Kubernetes HA, native
  storage boot-from-volume, broad federation, complete OpenStack parity, or
  larger host/scale envelopes beyond their accepted and evidenced profiles.

## Compatibility and contract boundaries

API/Terraform/OpenStack compatibility users should use the
[Use O3K journey](../documentation/journeys/use-o3k.md) as their primary entry
and inspect the manifests above. The Terraform/OpenTofu boundary is jointly
defined by
[SPEC-0032](../specs/SPEC-0032-openstack-terraform-opentofu-compatibility-profile-v1.md)
and
[`contracts/iac-openstack-profile-v1.yaml`](../../contracts/iac-openstack-profile-v1.yaml);
general service API evidence gates are in
[SPEC-0022](../specs/SPEC-0022-service-api-baseline-and-evidence-gates.md).
Contract-review questions route through the
[Review authority journey](../documentation/journeys/review.md).

## Provenance and historical records

- Snapshot labels: [P15.0 audit](../architecture/p15-0-post-araf-current-state-audit.md)
  and [P15 E2D gap register](../architecture/p15-e2d-gap-register.md) describe
  the repository at their stated baseline SHA; they are historical snapshots
  and point to current claim state rather than superseding it.
- Provenance and evidence handling:
  [`docs/PROVENANCE.md`](../PROVENANCE.md) and
  [`docs/CLEAN_IMPLEMENTATION.md`](../CLEAN_IMPLEMENTATION.md).
- Source ownership map:
  [`docs/NORMATIVE_SOURCES.md`](../NORMATIVE_SOURCES.md).
