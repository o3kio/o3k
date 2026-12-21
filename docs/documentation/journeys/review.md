# Review authority: Architect / security reviewer

!!! info "Page metadata"
    - title: Review authority — Architect / security reviewer
    - canonical_path: docs/documentation/journeys/review.md
    - authority: explanatory
    - lifecycle: current
    - claim_scope: current
    - audience: architect/security-reviewer, api-terraform-openstack-compatibility-user
    - type: index/projection
    - domain: governance, cloud-kernel, compatibility
    - service: cloud-kernel
    - related_adrs: ADR-0154, ADR-0163, ADR-0165, ADR-0166, ADR-0175
    - related_specs: SPEC-0020, SPEC-0022, SPEC-0024, SPEC-0032, SPEC-0039, SPEC-0052
    - related_contracts: contracts/execution-boundaries.md, contracts/iac-openstack-profile-v1.yaml
    - profile: all profiles; governed claims remain compatibility/product-profiles.yaml and docs/status/current-state.yaml

!!! note "Bounded journey — status-labeled sources own every claim"
    This is a bounded navigation landing page for the Reviewer / architect /
    security reviewer journey and the contract-review fallback for
    API/Terraform/OpenStack compatibility users. The DOCS.2 concepts and
    architecture orientation is available at the
    [concepts and architecture journey](../../concepts/README.md); final
    documentation convergence, scoped claim review, and residual follow-ups
    are recorded in the non-normative
    [DOCS.6 audit record](../audit.md#docs6-convergence-and-acceptance). This
    page routes to existing sources and invents no claim.

## Persona

Architect / security reviewer. Start from subject ownership, then inspect the
owning ADR/spec/contract, the governed claim/profile, and the evidence
boundary. Summaries, site pages, and indexes are explanatory and never
override accepted normative sources.

## Bounded path: authority to claim state

1. Establish subject ownership in
   [Normative source ownership](../../NORMATIVE_SOURCES.md) and the
   [repository documentation map](../../README.md).
2. Inspect lifecycle in the [ADR index](../../adr/README.md) and
   [specification index](../../specs/index.md); confirm proposed vs accepted
   vs superseded status and do not infer status for specs with undeclared
   metadata.
3. Read the owning ADR/SPEC/contract via
   [contract governance](../../contracts/README.md) and
   [repository contracts](../../../contracts/).
4. Check governed profile and claim state in
   [product profiles](../../../compatibility/product-profiles.yaml),
   [compatibility profiles and manifests](../../compatibility/README.md), and
   [current state and claim records](../../status/current-state.yaml).
5. Check evidence scope and lifecycle in [evidence records](../../evidence/) —
   historical observations, not current claim authority.

Use the [Human concepts and architecture journey](../../concepts/README.md) for
orientation only: it explains Cloud OS / Cloud Kernel, IAM and Keystone
compatibility boundary, authority modes, profiles and evidence posture,
service catalog/composability, and Cloud Kernel reuse invariants while
deferring to owning accepted sources and governed state.

## Start with existing sources

- [Normative source ownership](../../NORMATIVE_SOURCES.md)
- [ADR index](../../adr/README.md) — proposed vs accepted and superseded history
- [Specification collection index](../../specs/index.md) — spec lifecycle and
  declared source statuses
- [Contract governance](../../contracts/README.md) and
  [repository contracts](../../../contracts/)
- [Compatibility profiles and manifests](../../compatibility/README.md)
- [Product profiles](../../../compatibility/product-profiles.yaml)
- [Current state and claim records](../../status/current-state.yaml)
- [Architecture summaries](../../architecture/O3K_CLOUD_OS_SUMMARY.md) —
  non-normative labeled current-versus-target summary
- [P15.0 audit snapshot](../../architecture/p15-0-post-araf-current-state-audit.md)
  and [P15 E2D gap register snapshot](../../architecture/p15-e2d-gap-register.md)
  — historical records, not current claim authority
- [Evidence records](../../evidence/) — historical observations, not current
  claim authority
- [Repository agent contract](../../../AGENTS.md) and
  [repository documentation map](../../README.md)

## Contract-review fallback

API / Terraform / OpenStack compatibility users who need to review the
contract boundary can return to the [Use O3K journey](use-o3k.md) or continue
with the [compatibility target manifest](../../../compatibility/openstack-targets.yaml),
[product profiles](../../../compatibility/product-profiles.yaml),
[IaC compatibility contract](../../../contracts/iac-openstack-profile-v1.yaml),
[contract governance](../../contracts/README.md), and the
[public contracts](../../../contracts/).
