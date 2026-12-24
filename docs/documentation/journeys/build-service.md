# Build a service: Service-developer journey

!!! info "Page metadata"
    - title: Build a service — Service-developer journey
    - canonical_path: docs/documentation/journeys/build-service.md
    - authority: explanatory
    - lifecycle: current
    - claim_scope: future
    - audience: service-developer, contributor, architect/security-reviewer
    - type: guide
    - domain: governance, cloud-kernel, identity
    - service: cloud-kernel
    - related_adrs: ADR-0160, ADR-0163, ADR-0165, ADR-0166, ADR-0167, ADR-0173, ADR-0174, ADR-0181, ADR-0183
    - related_specs: SPEC-0020, SPEC-0021, SPEC-0024, SPEC-0025, SPEC-0030, SPEC-0031, SPEC-0038, SPEC-0039, SPEC-0042, SPEC-0043, SPEC-0046
    - related_contracts: contracts/execution-boundaries.md, contracts/core-architecture-boundaries.toml, contracts/cloud-kernel-actions.yaml, contracts/service-manifest-v1.schema.json
    - profile: all first-class O3K services; implementation/evidence remain profile-scoped in docs/status/current-state.yaml

!!! note "Bounded explanatory journey — status-labeled sources own every invariant"
    Build a first-class O3K service by reusing the Cloud Kernel contracts instead
    of creating a parallel cloud framework. Each checklist row links its accepted
    or governed source separately from any related proposed or status-unconfirmed
    source. This page is a navigation checklist and invents no architecture rule;
    if wording differs, the linked source and its declared status prevail. The
    [Cloud Kernel reuse invariants concept](../../concepts/cloud-kernel-reuse-invariants.md)
    provides optional explanatory orientation.

## Persona and outcome

Service developer. Starting from the docs home, identify the service domain,
declare its resource/action/ownership/service-manifest boundaries, prove it
through the profile's evidence ladder, and integrate it with the shared kernel
instead of duplicating IAM, authorization, ownership, operations, quota, audit,
or reconciliation plumbing. Return to the
[repository documentation map](../../README.md) or the
[documentation site home](../site-home.md) for another route.

## 1. Start with canonical authority

- [Repository agent contract](../../../AGENTS.md) — mandatory operating contract
- [Normative source ownership](../../NORMATIVE_SOURCES.md) — which source owns a subject
- [Cloud OS and Cloud Kernel — ADR-0165](../../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md)
- [O3K IAM and Keystone compatibility boundary — ADR-0166](../../adr/ADR-0166-o3k-iam-and-keystone-compatibility-boundary.md)
- [Kubernetes-native control-plane deployment — ADR-0167](../../adr/ADR-0167-kubernetes-native-control-plane-deployment.md)
- [Service topology and execution boundaries — ADR-0160](../../adr/ADR-0160-service-topology-and-execution-boundaries.md)
- [ADR index](../../adr/README.md), [specification index](../../specs/index.md),
  and [contract governance](../../contracts/README.md)
- [Core architecture boundaries](../../../contracts/core-architecture-boundaries.toml)
  and [execution boundaries](../../../contracts/execution-boundaries.md)
- [Product profiles](../../../compatibility/product-profiles.yaml) and
  [current state and claim records](../../status/current-state.yaml)

The mandatory reading order and required agent plan remain in
[`AGENTS.md`](../../../AGENTS.md); product-scope, IAM, topology, workflow, and
execution-boundary work must read the sources listed there before editing.

## 2. Reuse checklist mapped to accepted/governed and related sources

Each row names a reusable Cloud Kernel invariant. The owning source column links
accepted or normative ADR/SPEC/contract sources, governed profile/claim records,
and specifications with a declared lifecycle status (for example
`Implemented + evidenced`) treated as governed/declared-status sources rather
than accepted or normative; the last column separately lists related
**proposed or status-unconfirmed** sources so no proposed or unconfirmed source
is presented as accepted. Read the linked source and its declared status before
applying the item; the "check against" text is a task reminder, not a new rule.

| Invariant | Check against the owning source | Owning accepted, normative, governed, or declared-status source(s) | Related proposed or status-unconfirmed source(s) |
|---|---|---|---|
| IAM / auth context | Consume the normalized typed `AuthContext`; preserve original actor/scope and authenticated service principal for cross-service work; never parse Keystone wire credentials as domain state. | [ADR-0166](../../adr/ADR-0166-o3k-iam-and-keystone-compatibility-boundary.md), [SPEC-0020](../../specs/SPEC-0020-keystone-trust-catalog-and-auth-context.md) | — |
| Authorization | Declare resource types, actions, ownership requirements, accepted principal classes, and context semantics; evaluate through shared `Principal × Action × Resource × Context` policy (default deny) before provider mutation. | [ADR-0166](../../adr/ADR-0166-o3k-iam-and-keystone-compatibility-boundary.md), [`cloud-kernel-actions.yaml`](../../../contracts/cloud-kernel-actions.yaml) | — |
| Ownership | Store the public O3K ID, resource type, and durable owner/security scope independently of display names or caller-supplied path parameters. | [ADR-0165](../../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md), [ADR-0173](../../adr/ADR-0173-native-o3k-resource-api-and-resource-model.md), [SPEC-0030](../../specs/SPEC-0030-native-o3k-resource-api-v1.md) | — |
| Operations / idempotency | Persist intent/phase before external side effects where recovery requires it; use deterministic operation/idempotency identity; treat timeout/unknown outcome as unknown and observe before retrying destructive or duplicating mutations. | [ADR-0160](../../adr/ADR-0160-service-topology-and-execution-boundaries.md), [ADR-0165](../../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md), [SPEC-0030](../../specs/SPEC-0030-native-o3k-resource-api-v1.md) | [SPEC-0021](../../specs/SPEC-0021-cross-service-workflows-and-compensation.md) (Proposed), [`execution-boundaries.md`](../../../contracts/execution-boundaries.md) (Proposed) |
| Compensation / reconciliation | Define compensation for cross-service mutations and reconcile desired versus observed state with durable phase/operation identity; do not lose ownership of unknown outcomes. | [ADR-0160](../../adr/ADR-0160-service-topology-and-execution-boundaries.md), [ADR-0165](../../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md) | [SPEC-0021](../../specs/SPEC-0021-cross-service-workflows-and-compensation.md) (Proposed) |
| Quota / limit | Reuse the shared quota/limit vocabulary and enforcement hooks where selected instead of inventing service-local quota semantics; keep scope and audit authority in the kernel. | [ADR-0165](../../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md), [SPEC-0043](../../specs/SPEC-0043-native-quota-v1.md) | [`native-quota-v1.schema.json`](../../../contracts/native-quota-v1.schema.json) (status metadata not declared) |
| Audit / event | Use shared actor/action/resource/request/event identity and durable audit ordering/redaction contracts; never log secrets, tokens, private keys, user-data, or unredacted provider payloads. | [ADR-0165](../../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md), [SPEC-0042](../../specs/SPEC-0042-durable-audit-v1.md) | — |
| Service registry | Register through the service-manifest/controller contracts and declare ownership mode, API surface, capabilities, resource/action vocabulary, endpoints, and health/readiness. | [ADR-0174](../../adr/ADR-0174-service-manifest-and-resource-provider-controller.md), [SPEC-0031](../../specs/SPEC-0031-service-extension-controller-v1.md), [`service-manifest-v1.schema.json`](../../../contracts/service-manifest-v1.schema.json), [`controller-protocol-v1.md`](../../../contracts/controller-protocol-v1.md), [`cloud-kernel-services.yaml`](../../../contracts/cloud-kernel-services.yaml) | — |
| Metering / usage | Reuse authoritative bounded usage aggregation/metering contracts where the profile selects them rather than creating a separate accounting truth. | [ADR-0183](../../adr/ADR-0183-authoritative-metering-and-bounded-usage-aggregation.md), [SPEC-0046](../../specs/SPEC-0046-native-metering-v1.md), [`native-metering-v1.schema.json`](../../../contracts/native-metering-v1.schema.json) | — |
| Location / region / AZ | Reuse canonical location identity and discovery contracts for placement metadata instead of service-local region/AZ vocabularies. | [ADR-0181](../../adr/ADR-0181-canonical-location-identity.md), [SPEC-0038](../../specs/SPEC-0038-canonical-location-discovery-v1.md), [SPEC-0039](../../specs/SPEC-0039-edge-to-datacenter-building-block-cloud.md), [`native-location-discovery-v1.schema.json`](../../../contracts/native-location-discovery-v1.schema.json) | — |
| Contract-first provider boundary | Keep provider/client/libvirt/protobuf/wire types outside the core domain; execution providers perform bounded mutation/observation only and never authorize callers or invent public O3K IDs. | [ADR-0160](../../adr/ADR-0160-service-topology-and-execution-boundaries.md), [SPEC-0025](../../specs/SPEC-0025-rust-rewrite-and-architecture-convergence.md), [`core-architecture-boundaries.toml`](../../../contracts/core-architecture-boundaries.toml) | [`execution-boundaries.md`](../../../contracts/execution-boundaries.md) (Proposed) |
| Profile / evidence discipline | Define the product/deployment profile and authority mode before claiming support; evidence from one profile does not prove another, and architecture is not release evidence. | [ADR-0163](../../adr/ADR-0163-product-profiles-and-deployment-posture.md), [SPEC-0024](../../specs/SPEC-0024-product-profiles-and-claims.md), [product profiles](../../../compatibility/product-profiles.yaml), [current state](../../status/current-state.yaml) | — |

Status notes verified against the source headers rather than inferred from this
page:

- Accepted or normative ADRs/specs/contracts linked by this journey or its
  table: ADR-0160/0163/0165/0166/0167/0173/0174/0181/0183,
  SPEC-0020/0024/0025/0030/0031/0038/0046, and the contract
  inventories/schemas marked `status: accepted`, `status: "accepted"`,
  `Status: Accepted`, or `x-o3k-status: accepted`.
  [SPEC-0039](../../specs/SPEC-0039-edge-to-datacenter-building-block-cloud.md)
  declares `Status: Normative` and is listed under accepted end-to-end scale
  sources; [SPEC-0042](../../specs/SPEC-0042-durable-audit-v1.md) declares
  `Status: accepted implementation contract for the B0 native northbound
  closure`.
- Governed or declared-status sources:
  [SPEC-0043](../../specs/SPEC-0043-native-quota-v1.md) declares
  `Status: Implemented + evidenced` based on recorded implementation evidence;
  issue [#1404](https://github.com/o3kio/o3k/issues/1404) remains open for
  owner/spec-governance review and closure. It is listed as a
  governed/declared-status source, not accepted or normative.
  [product profiles](../../../compatibility/product-profiles.yaml) and
  [current state](../../status/current-state.yaml) are governed profile and
  claim records.
- Related proposed sources: [SPEC-0021](../../specs/SPEC-0021-cross-service-workflows-and-compensation.md)
  and [`execution-boundaries.md`](../../../contracts/execution-boundaries.md)
  both declare `Status: Proposed`.
  [ADR-0162](../../adr/ADR-0162-contract-first-staged-runner-validation.md) is
  also `Status: Proposed` and is not described here as accepted.
- Status-unconfirmed sources:
  [`native-quota-v1.schema.json`](../../../contracts/native-quota-v1.schema.json)
  declares no `Status:`/`status` metadata. This contract metadata boundary
  remains status-unconfirmed.
- [`docs/NORMATIVE_SOURCES.md`](../../NORMATIVE_SOURCES.md) now lists proposed
  sources (including SPEC-0021, SPEC-0022, and `contracts/execution-boundaries.md`)
  in its non-normative proposed-sources section rather than the authority map,
  preserving their `Status: Proposed` headers. The specification lifecycle
  status declaration for
  [SPEC-0043](../../specs/SPEC-0043-native-quota-v1.md) was recorded under
  issue [#1404](https://github.com/o3kio/o3k/issues/1404) (`Status:
  Implemented + evidenced`, pending owner/spec-governance review and closure),
  while
  [`native-quota-v1.schema.json`](../../../contracts/native-quota-v1.schema.json)
  remains status-unconfirmed; recorded in the
  [DOCS.6 audit record](../audit.md#docs6-convergence-and-acceptance) and the
  [documentation map follow-ups](../../README.md#known-documentation-follow-ups).

## 3. Contract-first workflow and deployment boundaries

1. Confirm one issue, the selected product/deployment profile, authority mode
   (`o3k-implemented`, `external-hosted`, execution provider, or explicitly
   accepted delegated/federated), canonical O3K service/domain, compatibility
   adapter if any, expected files, affected contracts/specs, public reference
   inputs, database/execution assumptions, cross-service dependencies and
   compensation, evidence tier, and non-goals in the required agent plan from
   [`AGENTS.md`](../../../AGENTS.md).
2. Use [ADR-0165](../../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md)
   for Cloud Kernel ownership and the [service catalog concept](../../concepts/service-catalog-and-composability.md)
   for orientation; do not let historical OpenStack service names define a new
   process, crate, store, or domain boundary without an independent
   architectural reason.
3. Add or amend the owning ADR/spec/contract with human review for
   architecture, security, persistence, public-contract, or release-governance
   changes; follow the [ADR index](../../adr/README.md),
   [specification index](../../specs/index.md), and
   [contract governance](../../contracts/README.md).
4. Keep HTTP/OpenStack representations, provider/external client types, and
   Kubernetes APIs outside the core domain; Kubernetes operates the control
   plane but is not the tenant-resource database, and PostgreSQL plus durable
   work ownership/fencing are required before any Kubernetes HA claim
   ([ADR-0167](../../adr/ADR-0167-kubernetes-native-control-plane-deployment.md),
   [Kubernetes deployment guidance](../../kubernetes-deployment.md)).
5. Treat existing clouds (another OpenStack, vSphere, Proxmox, KubeVirt, public
   cloud) as requiring a separate accepted delegated/federated authority model,
   not a libvirt-like execution provider
   ([ADR-0165](../../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md)).
6. Prove behavior through the evidence ladder in
   [test strategy](../../TEST_STRATEGY.md) and
   [`AGENTS.md`](../../../AGENTS.md): contract/schema checks, domain/store/
   migration/policy tests, provider conformance with stateful fakes, portable
   simulated integration, process-level tests, then only the real-host gates
   and failure/restart matrix required by the issue/profile. Fake or skipped
   results are not real-host evidence.

## 4. Local development loop: TestLab/SQLite versus EA/PostgreSQL

- **Local/TestLab default:** SQLite is the supported minimal TestLab/portable
  store; the local fake-provider workflow is in
  [TestLab](../../TESTLAB.md) and [durable store](../../STORE.md). Start with
  the package-level validation ladder in
  [`AGENTS.md`](../../../AGENTS.md), use `tests/testlab.sh` for the bounded
  fake-provider workflow, and keep real-libvirt runs explicit per
  [real-libvirt testing](../../real-libvirt-testing.md). A skipped real-host
  run is not coverage.
- **EA/Kubernetes path:** the bounded Early Access profile uses Ubuntu 24.04,
  PostgreSQL 16, one active controller, KVM/libvirt, and one to three
  hypervisors; see [Early Access operator guide](../../operator/EARLY_ACCESS.md)
  and [SPEC-0052](../../specs/SPEC-0052-early-access-profile-and-acceptance.md).
  Kubernetes requires PostgreSQL 16 and rejects SQLite; single-controller
  deployment precedes any HA claim
  ([ADR-0167](../../adr/ADR-0167-kubernetes-native-control-plane-deployment.md),
  [Kubernetes deployment](../../kubernetes-deployment.md)). Do not treat
  TestLab/SQLite evidence or assumptions as EA/PostgreSQL evidence.
- **Existing runbooks and operator entrypoints:** use the
  [installation and health runbook](../../operator/INSTALLATION_AND_HEALTH.md),
  [diagnostics and capacity runbook](../../operator/DIAGNOSTICS_AND_CAPACITY.md),
  [operator runbooks and inventories](../../operations/), and (only within its
  declared profile scope) [PP.5 planned host maintenance](../../operations/pp5-host-maintenance.md).
  Verify governed profile/claim state before relying on any runbook claim.

## 5. Review, checks, and completion

- Use the required completion checks from
  [`AGENTS.md`](../../../AGENTS.md) (`cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets --all-features -- -D warnings`,
  `cargo test --workspace --all-features`) plus issue-specific gates.
- Classify any new `tests/` or `scripts/` file in
  [`test-script-classification.json`](../../maintainability/test-script-classification.json)
  and follow the [maintainability guide](../../maintainability/README.md).
- Apply [clean implementation](../../CLEAN_IMPLEMENTATION.md) and
  [provenance](../../PROVENANCE.md) obligations; record material AI use,
  public source inputs, Go O3K pinned commit/paths/reuse/attribution when
  consulted, and no secrets or private data.
- Include the PR response fields and definition-of-done evidence required by
  [`AGENTS.md`](../../../AGENTS.md), including profile/authority model,
  compatibility impact, database/footprint, contracts, workflow/compensation,
  tests, evidence, risks, provenance, and follow-ups.

See the [Contribute journey](contribute.md) for the full contributor reading
order, change workflow, and local/TestLab check loop.
