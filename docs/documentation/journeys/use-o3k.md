# Use O3K: Tenant / cloud user + API / Terraform / OpenStack compatibility user

!!! info "Page metadata"
    - title: Use O3K — Tenant and compatibility journey
    - canonical_path: docs/documentation/journeys/use-o3k.md
    - authority: explanatory
    - lifecycle: current
    - claim_scope: current
    - audience: tenant, api-terraform-openstack-compatibility-user
    - type: index/projection
    - domain: governance, compatibility, deployment
    - service: cloud-kernel
    - related_adrs: ADR-0163, ADR-0175, ADR-0182
    - related_specs: SPEC-0022, SPEC-0023, SPEC-0024, SPEC-0032, SPEC-0039, SPEC-0052
    - related_contracts: contracts/iac-openstack-profile-v1.yaml, contracts/execution-boundaries.md
    - profile: selected by the reader; governed claims remain compatibility/product-profiles.yaml and docs/status/current-state.yaml

!!! note "DOCS.1 bounded journey"
    This is the primary bounded navigation landing page for the Use O3K
    journey and remains the tenant/compatibility entry. Task-oriented tenant
    and compatibility guidance belongs to DOCS.3
    ([#1389](https://github.com/o3kio/o3k/issues/1389)); the DOCS.2
    [concepts and architecture journey](../../concepts/README.md) provides
    optional orientation only. This page routes to existing sources and
    invents no product or support claim.

## Personas

Tenant / cloud user and API / Terraform / OpenStack compatibility user.
Authenticate, check the catalog and advertised compatibility profile, select a
public API, Terraform/OpenTofu, or OpenStack workflow, operate and clean up
resources, and defer to the compatibility manifest for what is actually
advertised. Contract-review questions fall back to the
[Review authority journey](review.md) and
[contract governance](../../contracts/README.md).

## Start with existing sources

- [Compatibility profiles and manifests](../../compatibility/README.md) — the
  current advertised-operation source, not duplicated here
- [Compatibility target manifest](../../../compatibility/openstack-targets.yaml)
  and [product profiles](../../../compatibility/product-profiles.yaml)
- [Contract governance](../../contracts/README.md)
- [Repository public contracts](../../../contracts/) and
  [protocol definitions](../../../proto/)
- [OpenStack compatibility evidence gates](../../specs/SPEC-0022-service-api-baseline-and-evidence-gates.md)
- [OpenStack ecosystem and IaC compatibility boundary](../../specs/SPEC-0032-openstack-terraform-opentofu-compatibility-profile-v1.md)
- [Terraform/OpenTofu OpenStack profile contract](../../../contracts/iac-openstack-profile-v1.yaml)

## Authority, compatibility, and contract-review scope

- [Normative source ownership](../../NORMATIVE_SOURCES.md)
- [Specification collection index](../../specs/index.md)
- [Product profiles](../../../compatibility/product-profiles.yaml)
- [Current state and claim records](../../status/current-state.yaml)
- [Review authority journey](review.md) — Reviewer/Contracts compatibility and
  contract-review fallback
- [Concepts and architecture journey](../../concepts/README.md) — optional
  orientation, not independent authority
- [Repository documentation map](../../README.md)
