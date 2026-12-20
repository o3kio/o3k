# Human concepts and architecture journey

!!! info "Page metadata"
    - title: Human concepts and architecture journey
    - canonical_path: docs/concepts/README.md
    - authority: explanatory
    - lifecycle: current
    - claim_scope: current
    - audience: architect/security-reviewer, contributor, service-developer, operator/admin, deployer/SRE, tenant, api-terraform-openstack-compatibility-user, agent/LLM
    - type: index/projection
    - domain: governance
    - service: cloud-kernel
    - related_adrs: ADR-0165, ADR-0166, ADR-0163, ADR-0182
    - related_specs: SPEC-0020, SPEC-0024, SPEC-0039, SPEC-0052
    - related_contracts: contracts/execution-boundaries.md, contracts/core-architecture-boundaries.toml
    - profile: all profiles; current governed claims live in compatibility/product-profiles.yaml and docs/status/current-state.yaml

This section is a **non-normative explanatory journey** for readers who need to
understand O3K before changing, reviewing, operating, or building on it. It
explains the accepted architecture and separates **current implementation and
governed claim state** from **accepted architecture direction and future
targets**. It does not amend an ADR, specification, contract, compatibility
manifest, profile registry, or claim record.

Start with authority when the question is "what is binding?":

- [Normative source ownership](../NORMATIVE_SOURCES.md) — subject-to-authority
  map.
- [Repository documentation map](../README.md) — all documentation
  collections.
- [ADR index](../adr/README.md) and [specification index](../specs/index.md) —
  lifecycle and status records.
- [Contract governance](../contracts/README.md) — public contracts and
  execution boundaries.
- [Compatibility profiles and manifests](../compatibility/README.md),
  [product profiles](../../compatibility/product-profiles.yaml), and
  [current state and claim records](../status/current-state.yaml) — governed
  profile, compatibility, and claim state.

## Concepts topics

| Topic | What it explains |
|---|---|
| [Cloud OS and Cloud Kernel](cloud-os-and-cloud-kernel.md) | Why O3K is a Cloud Operating System rather than a historical OpenStack service topology, and what the shared kernel layer owns. |
| [IAM and Keystone compatibility boundary](iam-and-keystone-boundary.md) | How canonical O3K IAM/AuthContext relates to the Keystone-compatible northbound adapter and catalog projection. |
| [Authority modes](authority-modes.md) | The difference between O3K-implemented services, external-hosted services, execution providers, and future delegated/federated connectors. |
| [Profiles and evidence posture](profiles-and-evidence.md) | How one product identity supports profile-scoped deployment, compatibility, and evidence claims without cross-profile promotion. |
| [Service catalog and composability](service-catalog-and-composability.md) | How catalog entries declare ownership modes and how deployment profiles compose services without turning registration into implementation. |
| [Cloud Kernel reuse invariants](cloud-kernel-reuse-invariants.md) | The shared contracts a new first-class service must reuse instead of creating a parallel cloud framework. |

## Reader routes

- **Architect / security reviewer** — start at
  [Normative source ownership](../NORMATIVE_SOURCES.md), use the topic pages
  as orientation, then inspect the owning ADR/SPEC/contract and the governed
  claim state in
  [current-state.yaml](../status/current-state.yaml) and
  [product-profiles.yaml](../../compatibility/product-profiles.yaml). The
  [Review authority journey](../documentation/journeys/review.md) is the site
  entry point.
- **API / Terraform / OpenStack compatibility user** — keep the
  [Use O3K journey](../documentation/journeys/use-o3k.md) as the primary
  compatibility entry, then consult
  [compatibility profiles and manifests](../compatibility/README.md),
  [compatibility target manifest](../../compatibility/openstack-targets.yaml),
  [product profiles](../../compatibility/product-profiles.yaml), and the
  [IaC compatibility contract](../../contracts/iac-openstack-profile-v1.yaml)
  instead of copying advertised-operation lists into explanatory pages.
- **Contributor / service developer** — treat the topic pages as orientation
  and return to [`AGENTS.md`](../../AGENTS.md), the relevant accepted ADR/SPEC,
  and the [reuse invariants](cloud-kernel-reuse-invariants.md) before
  designing or reviewing a change.

## Current-versus-target discipline

Every concept page labels the accepted architecture separately from current
implementation and profile-specific support. Key diagrams are explanatory
sources under [`docs/architecture/`](../architecture/O3K_CLOUD_OS_SUMMARY.md);
their alt text, SVG titles/descriptions, and source links are retained, and
they never replace accepted authority. A conceptual boundary is **not** a
claim that every component is already an independent daemon, that every
profile is verified, or that a future feature is supported.
