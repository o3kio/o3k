# O3K Cloud OS — Architecture Summary

!!! info "Page metadata"
    - title: O3K Cloud OS — Architecture Summary
    - canonical_path: docs/architecture/O3K_CLOUD_OS_SUMMARY.md
    - authority: explanatory
    - lifecycle: current
    - claim_scope: current
    - audience: architect/security-reviewer, contributor, service-developer, operator/admin, deployer/SRE, tenant, api-terraform-openstack-compatibility-user
    - type: architecture-summary
    - domain: governance, cloud-kernel
    - service: cloud-kernel
    - related_adrs: ADR-0160, ADR-0163, ADR-0165, ADR-0166, ADR-0167, ADR-0168, ADR-0169, ADR-0182, ADR-0191, ADR-0196
    - related_specs: SPEC-0020, SPEC-0021, SPEC-0023, SPEC-0024, SPEC-0025, SPEC-0026, SPEC-0027, SPEC-0039, SPEC-0052
    - related_contracts: contracts/execution-boundaries.md, contracts/core-architecture-boundaries.toml
    - profile: architecture summary across profiles; governed claims live in compatibility/product-profiles.yaml and docs/status/current-state.yaml

!!! warning "Explanatory summary — accepted sources and governed state win"
    This summary explains accepted architecture direction and bounded posture.
    It is not normative authority and does not establish a support claim.
    Accepted ADRs/specs/contracts and the governed state in
    [`compatibility/product-profiles.yaml`](../../compatibility/product-profiles.yaml)
    and [`docs/status/current-state.yaml`](../status/current-state.yaml) own
    normative rules, profile maturity, and evidence status.

> **O3K is a lightweight, open, Rust-native Cloud Operating System with an
> OpenStack-compatible northbound surface.**

The central design decision is simple: preserve useful OpenStack compatibility,
without making historical OpenStack service/process topology the internal
architecture of O3K.

## 1. Product architecture

![O3K Cloud Operating System architecture](o3k-cloud-os.svg)

_Source: [`o3k-cloud-os.svg`](o3k-cloud-os.svg). Explanatory architecture
diagram; accepted authority remains
[ADR-0165](../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md) and
[ADR-0160](../adr/ADR-0160-service-topology-and-execution-boundaries.md), and
the diagram establishes no support claim._

The northbound compatibility mapping is:

```text
Keystone  -> O3K IAM
Glance    -> O3K Image
Nova      -> O3K Compute
Neutron   -> O3K Network
Placement -> O3K Capacity / Placement
Cinder    -> O3K Volume compatibility
```

Under those adapters, O3K owns a canonical cloud model and shared Cloud Kernel
semantics: principal identity, authorization context, resource ownership,
durable IDs, operations, scheduling, quotas/limits, audit/event identity,
failure semantics, compensation, and reconciliation.

Service/domain logic stays specialized. Infrastructure mutation crosses a typed
provider boundary.

## 2. Bounded runtime topology and current-versus-target posture

The accepted architecture must not be confused with a claim that every
conceptual boundary already exists as an independent daemon or that every
accepted capability is verified in every profile. The diagram below is a
bounded alpha/TestLab composition snapshot; profile composition and current
evidence are governed by
[`compatibility/product-profiles.yaml`](../../compatibility/product-profiles.yaml)
and [`docs/status/current-state.yaml`](../status/current-state.yaml).

![O3K bounded runtime topology](o3k-runtime-topology.svg)

_Source: [`o3k-runtime-topology.svg`](o3k-runtime-topology.svg). Bounded
composition snapshot, not an exhaustive or permanent process topology and not
runtime evidence by itself._

Bounded current-versus-target posture:

- `bins/o3kd` composes the HTTP compatibility layer, identity/domain logic,
  durable state, scheduling, and reconciliation in the minimal TestLab
  composition;
- SQLite remains the supported minimal/TestLab store; PostgreSQL is the
  production-oriented target, and the Early Access profile selects PostgreSQL
  16 under [SPEC-0052](../specs/SPEC-0052-early-access-profile-and-acceptance.md).
  PostgreSQL availability and HA claims remain profile- and evidence-gated in
  the governed state record;
- direct local libvirt execution exists behind the provider boundary only
  through the `o3k-compute` host agent (the in-daemon direct libvirt path is
  deliberately fail-closed per ADR-0086);
- remote compute execution uses the `bins/o3k-compute` host agent
  (`o3k-compute-agent` crate) over gRPC + mTLS;
- native network and persistent-storage authority are accepted and bounded
  execution components (`bins/o3k-network`, `bins/o3k-storage`) exist for their
  accepted profiles under
  [ADR-0168](../adr/ADR-0168-o3k-routed-fabric-and-network-execution.md) /
  [SPEC-0026](../specs/SPEC-0026-o3k-routed-fabric-v1.md) and
  [ADR-0169](../adr/ADR-0169-native-persistent-storage-and-o3k-storage-boundary.md) /
  [SPEC-0027](../specs/SPEC-0027-native-persistent-storage-v1.md). Their
  presence is **not** a universal support claim: availability, maturity, and
  evidence remain profile-scoped in
  [`compatibility/product-profiles.yaml`](../../compatibility/product-profiles.yaml)
  and [`docs/status/current-state.yaml`](../status/current-state.yaml);
- external/hosted Cinder remains an independently authoritative service in the
  service-testbed profile
  ([SPEC-0023](../specs/SPEC-0023-external-cinder-service-under-test.md)), not
  native O3K storage authority.

`o3kd` is therefore a composition shell for the minimal current release
topology, not a requirement that the future system become a monolith. Process
separation follows privilege and failure domains, not historical OpenStack
service names.

## 3. Durable authority flow

![O3K durable control loop](o3k-control-loop.svg)

_Source: [`o3k-control-loop.svg`](o3k-control-loop.svg). Explanatory
control-loop semantics; normative cross-service workflow and compensation rules
are in
[SPEC-0021](../specs/SPEC-0021-cross-service-workflows-and-compensation.md).
This diagram is not runtime evidence._

For an O3K-owned resource:

```text
client intent
-> compatibility/native adapter
-> AuthContext + authorization
-> durable desired state + operation identity
-> scheduling/provider resolution
-> typed provider command
-> bounded infrastructure mutation
-> observation
-> reconciliation / compensation
-> durable status projection
```

The provider does not become the source of public cloud identity or ownership.
The control plane remains authoritative for desired state and resource identity;
the provider is authoritative only for what it actually observed/executed.

A timeout is an **unknown outcome**, not proof that the side effect failed. O3K
must observe and reconcile before retrying an operation whose effect may already
have happened.

Current-versus-target authorization posture: O3K has validated `AuthContext`
handling, Keystone-compatible token verification with project-scoped
isolation, and kernel authorization vocabulary/types/ports composed into its
control plane. Complete service-neutral convergence of every protected path
onto the shared `Principal × Action × Resource × Context` authorization engine
remains accepted target work under
[ADR-0166](../adr/ADR-0166-o3k-iam-and-keystone-compatibility-boundary.md) and
[SPEC-0020](../specs/SPEC-0020-keystone-trust-catalog-and-auth-context.md).
Type/module or contract existence is not proof that every compatibility path
has converged or that a broader runtime claim is evidenced.

## 4. O3K IAM and Keystone

O3K IAM is the canonical internal identity/authorization architecture. Keystone
is the OpenStack-compatible authentication/catalog projection where the selected
product profile requires it.

Conceptually, protected actions converge on:

```text
Principal × Action × Resource × Context -> Allow | Deny
```

The safety properties previously associated with Keystone integration remain:
validated authentication context, fail-closed behavior, tenant isolation,
service identity, and durable ID/name separation. They are O3K invariants rather
than reasons to make Keystone the internal topology.

## 5. Cloud Kernel boundary

The Cloud Kernel may contain only semantics that are genuinely shared across
first-class cloud domains. Examples include:

- IAM / service principals / authorization context;
- resource identity and ownership;
- durable operations and idempotency identity;
- service registry and API/catalog projections;
- quotas and limits;
- region/AZ identity;
- audit/event identity;
- failure and unknown-outcome semantics;
- compensation and reconciliation.

Compute boot semantics, image transformation, network behavior, and other
domain-specific rules stay in their services/domains. A shared kernel must reduce
reimplementation without becoming a dumping ground.

## 6. Infrastructure authority

For O3K-owned resources:

```text
O3K Cloud Kernel / domain
        |
        v
typed execution contract
        |
        v
libvirt / host agent / future native provider
```

An already-running OpenStack, vSphere/vCenter, Proxmox, KubeVirt, or public
cloud is not just another execution provider: it may already own scheduling,
quotas, policy, public identity, and lifecycle. Such integration requires a
future delegated/federated authority model.

## 7. Release honesty

The Cloud OS architecture does **not** change the accepted current release
objective: O3K v0.4.1 — Early Access under
[ADR-0191](../adr/ADR-0191-owner-directed-early-access-adoption-and-installation-trust.md),
[ADR-0196](../adr/ADR-0196-owner-directed-ea-security-review-gate-removal.md),
and [SPEC-0052](../specs/SPEC-0052-early-access-profile-and-acceptance.md).
Early Access work is in progress; no public Early Access release exists and
customer deployment remains prohibited until the exact authenticated release
passes the SPEC-0052 acceptance gate and the owner approves publication.

The architecture must not be presented as evidence for features that have not
been implemented and proved in the selected profile. In particular, it does not
imply current support for production HA, blanket PostgreSQL availability,
native persistent-volume boot profiles, broad federation, or complete
OpenStack parity. Current governed claims and gaps remain in
[`docs/status/current-state.yaml`](../status/current-state.yaml),
[`compatibility/product-profiles.yaml`](../../compatibility/product-profiles.yaml),
and the historical [P15 E2D gap register](p15-e2d-gap-register.md) (which is a
snapshot and does not replace current claim state).

## Governing and related documents

- [Architecture](../ARCHITECTURE.md)
- [Human concepts and architecture journey](../concepts/README.md)
- [Current state and claim records](../status/current-state.yaml)
- [Product profiles](../../compatibility/product-profiles.yaml)
- [Compatibility profiles and manifests](../compatibility/README.md)
- [ADR index](../adr/README.md) and [specification index](../specs/index.md)
- [ADR-0165 — O3K Cloud Operating System and Cloud Kernel](../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md)
- [ADR-0166 — O3K IAM and Keystone compatibility boundary](../adr/ADR-0166-o3k-iam-and-keystone-compatibility-boundary.md)
- [ADR-0167 — Kubernetes-native control-plane deployment](../adr/ADR-0167-kubernetes-native-control-plane-deployment.md)
- [SPEC-0020 — O3K IAM, Keystone compatibility, catalog, and authorization context](../specs/SPEC-0020-keystone-trust-catalog-and-auth-context.md)
- [SPEC-0024 — product profiles and claims](../specs/SPEC-0024-product-profiles-and-claims.md)
- [SPEC-0052 — Early Access profile and acceptance](../specs/SPEC-0052-early-access-profile-and-acceptance.md)
