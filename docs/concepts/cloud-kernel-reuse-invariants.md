# Cloud Kernel reuse invariants

!!! info "Page metadata"
    - title: Cloud Kernel reuse invariants
    - canonical_path: docs/concepts/cloud-kernel-reuse-invariants.md
    - authority: explanatory
    - lifecycle: current
    - claim_scope: future
    - audience: service-developer, contributor, architect/security-reviewer
    - type: concept
    - domain: cloud-kernel, governance
    - service: cloud-kernel
    - related_adrs: ADR-0165, ADR-0166, ADR-0160, ADR-0174, ADR-0182
    - related_specs: SPEC-0020, SPEC-0021, SPEC-0030, SPEC-0031, SPEC-0039, SPEC-0025
    - related_contracts: contracts/execution-boundaries.md, contracts/core-architecture-boundaries.toml, contracts/service-manifest-v1.schema.json, contracts/cloud-kernel-actions.yaml, contracts/cloud-kernel-services.yaml
    - profile: all first-class O3K services; implementation/evidence remain profile-scoped in docs/status/current-state.yaml

!!! note "Explanatory page — accepted invariants live in ADRs/specs/contracts"
    This page is a navigational checklist for service developers. Each item
    defers to the owning accepted source; it does not add a new architecture
    rule. Read the relevant ADR/SPEC/contract before applying a checklist item.

## Reuse instead of a parallel cloud framework

A new O3K first-class service should consume shared Cloud Kernel contracts for
identity, authorization, ownership, service registration, operations,
quota/limits where selected, audit/events, location identity, and
reconciliation. Reimplementing that plumbing locally is the extensibility tax
the Cloud Kernel exists to remove. The accepted direction is
[ADR-0165](../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md) and
[SPEC-0025](../specs/SPEC-0025-rust-rewrite-and-architecture-convergence.md);
the cross-service workflow rules are in
[SPEC-0021](../specs/SPEC-0021-cross-service-workflows-and-compensation.md).

## Checklist mapped to authority

| Invariant | What to reuse or prove | Owning authority |
|---|---|---|
| One validated identity context | Consume the normalized `AuthContext`; preserve original actor/scope and authenticated service principal for cross-service work; never parse Keystone wire credentials as domain state. | [ADR-0166](../adr/ADR-0166-o3k-iam-and-keystone-compatibility-boundary.md), [SPEC-0020](../specs/SPEC-0020-keystone-trust-catalog-and-auth-context.md) |
| Typed authorization vocabulary | Declare resource types/actions/ownership requirements and evaluate through the shared `Principal × Action × Resource × Context` semantics; default deny; authorize before provider mutation. | [ADR-0166](../adr/ADR-0166-o3k-iam-and-keystone-compatibility-boundary.md), [`cloud-kernel-actions.yaml`](../../contracts/cloud-kernel-actions.yaml) |
| Durable ownership and identity | Store stable public O3K IDs, resource type, and owner/security scope independently of display names or caller-supplied path parameters. | [ADR-0165](../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md), [ADR-0173](../adr/ADR-0173-native-o3k-resource-api-and-resource-model.md), [SPEC-0030](../specs/SPEC-0030-native-o3k-resource-api-v1.md) |
| Service registration/catalog identity | Register through the service-manifest/controller contracts and declare ownership mode, API surface, capabilities, resource/action vocabulary, and health/readiness. | [ADR-0174](../adr/ADR-0174-service-manifest-and-resource-provider-controller.md), [SPEC-0031](../specs/SPEC-0031-service-extension-controller-v1.md), [`service-manifest-v1.schema.json`](../../contracts/service-manifest-v1.schema.json), [`cloud-kernel-services.yaml`](../../contracts/cloud-kernel-services.yaml) |
| Durable operations and recovery | Persist intent/phase before external side effects where recovery requires it; use deterministic operation/idempotency identity; treat timeout/unknown outcome as unknown and observe before retrying destructive or duplicating mutations. | [ADR-0160](../adr/ADR-0160-service-topology-and-execution-boundaries.md), [SPEC-0021](../specs/SPEC-0021-cross-service-workflows-and-compensation.md), [`execution-boundaries.md`](../../contracts/execution-boundaries.md) |
| Quotas/limits and location | Reuse shared quota/limit and location/region/AZ identity contracts where the profile selects them rather than creating local substitutes. | [ADR-0165](../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md), [ADR-0181](../adr/ADR-0181-canonical-location-identity.md), [SPEC-0038](../specs/SPEC-0038-canonical-location-discovery-v1.md), [SPEC-0039](../specs/SPEC-0039-edge-to-datacenter-building-block-cloud.md) |
| Audit/events and metering | Use shared actor/action/resource/request/event identity and authoritative metering contracts where selected; never log secrets/tokens/private keys/unredacted provider payloads. | [ADR-0183](../adr/ADR-0183-authoritative-metering-and-bounded-usage-aggregation.md), [SPEC-0042](../specs/SPEC-0042-durable-audit-v1.md), [SPEC-0046](../specs/SPEC-0046-native-metering-v1.md) |
| Bounded provider/execution boundary | Keep provider/client/libvirt/protobuf types outside the core domain; execution providers perform bounded mutation/observation and never authorize callers or invent public O3K IDs. | [ADR-0160](../adr/ADR-0160-service-topology-and-execution-boundaries.md), [`execution-boundaries.md`](../../contracts/execution-boundaries.md), [`core-architecture-boundaries.toml`](../../contracts/core-architecture-boundaries.toml) |
| Profile and evidence discipline | Define a profile before claiming support; evidence in one profile does not prove another; architecture is not release evidence. | [ADR-0163](../adr/ADR-0163-product-profiles-and-deployment-posture.md), [SPEC-0024](../specs/SPEC-0024-product-profiles-and-claims.md), [authority modes](authority-modes.md), [profiles and evidence](profiles-and-evidence.md) |

## Current versus target

- **Current governed state:** the kernel/domain crates, shared contracts, and
  accepted convergences exist in bounded form; current implementation status,
  unproven claims, and profile evidence are recorded in
  [`docs/status/current-state.yaml`](../status/current-state.yaml) and
  [`compatibility/product-profiles.yaml`](../../compatibility/product-profiles.yaml).
  Do not assume every accepted contract has complete runtime evidence.
- **Target discipline:** new services reuse the accepted contracts and prove
  behavior through their profile's evidence ladder. The
  [test strategy](../TEST_STRATEGY.md), [AGENTS.md](../../AGENTS.md), and
  [clean implementation](../CLEAN_IMPLEMENTATION.md) / [provenance](../PROVENANCE.md)
  obligations remain binding.
- **Related service model:** see
  [service catalog and composability](service-catalog-and-composability.md) and
  the
  [Build a service journey](../documentation/journeys/build-service.md) for the
  current navigation entry; detailed contributor/service-developer guidance is
  outside this concepts page.
