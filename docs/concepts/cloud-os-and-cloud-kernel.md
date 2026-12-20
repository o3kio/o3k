# Cloud OS and Cloud Kernel

!!! info "Page metadata"
    - title: Cloud OS and Cloud Kernel
    - canonical_path: docs/concepts/cloud-os-and-cloud-kernel.md
    - authority: explanatory
    - lifecycle: current
    - claim_scope: future
    - audience: architect/security-reviewer, contributor, service-developer, operator/admin, deployer/SRE
    - type: concept
    - domain: governance, cloud-kernel
    - service: cloud-kernel
    - related_adrs: ADR-0165, ADR-0160, ADR-0182, ADR-0167
    - related_specs: SPEC-0025, SPEC-0039, SPEC-0047, SPEC-0052
    - related_contracts: contracts/execution-boundaries.md, contracts/core-architecture-boundaries.toml, contracts/cloud-kernel-services.yaml
    - profile: architecture direction across profiles; current support is governed by docs/status/current-state.yaml

!!! note "Explanatory page — not independent authority"
    This page explains the accepted architecture. The binding decisions remain
    [ADR-0165](../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md),
    [ADR-0160](../adr/ADR-0160-service-topology-and-execution-boundaries.md),
    [ADR-0182](../adr/ADR-0182-edge-to-datacenter-building-block-cloud-os.md),
    and their linked specifications and contracts.

## What "Cloud OS" means here

O3K is one **Cloud Operating System**: a Rust-native control plane with
OpenStack-compatible APIs northbound and typed infrastructure execution
southbound. "Cloud OS" is an architectural and product-direction statement,
not a production-readiness or full OpenStack parity claim.

The central idea is that O3K owns the cloud model it provides (identity,
authorization context, resource ownership, desired state, operations,
scheduling, reconciliation, and provider mappings) while historical OpenStack
service names stay at compatibility boundaries. The authoritative statement is
[ADR-0165](../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md);
the edge-to-datacenter continuity constraint is
[ADR-0182](../adr/ADR-0182-edge-to-datacenter-building-block-cloud-os.md) and
[SPEC-0039](../specs/SPEC-0039-edge-to-datacenter-building-block-cloud.md).

## What the Cloud Kernel is for

The Cloud Kernel is the shared platform layer that makes future first-class
services cheaper to build without duplicating common cloud plumbing. It owns or
defines contracts for shared identity/principal and authorization semantics,
resource ownership and durable identity, service registry/catalog projection,
operations and reconciliation, quotas/limits, audit/event identity, location
identity, and failure/unknown-outcome semantics.

Domain rules such as compute boot behavior, image transformation, network
behavior, or storage lifecycle stay in the owning service/domain; the kernel is
not a dumping ground. See
[ADR-0165 §2 and §5](../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md),
[SPEC-0025](../specs/SPEC-0025-rust-rewrite-and-architecture-convergence.md),
and [Cloud Kernel reuse invariants](cloud-kernel-reuse-invariants.md).

## Conceptual layers

```text
OpenStack-compatible APIs / O3K-native APIs
                    |
                    v
       O3K Cloud Kernel shared contracts
                    |
                    v
  IAM / Image / Compute / Network / Capacity / Storage domains
                    |
                    v
 typed execution contracts -> host-local providers/agents
```

The diagram sources are explanatory:

![O3K Cloud Operating System architecture](../architecture/o3k-cloud-os.svg)

_Source: [`docs/architecture/o3k-cloud-os.svg`](../architecture/o3k-cloud-os.svg).
Accepted authority remains ADR-0165/ADR-0160; the diagram does not establish a
support claim._

![O3K bounded alpha/TestLab runtime topology](../architecture/o3k-runtime-topology.svg)

_Source: [`docs/architecture/o3k-runtime-topology.svg`](../architecture/o3k-runtime-topology.svg).
This is a bounded composition snapshot, not an exhaustive or permanent process
topology._

## Current implementation versus architecture target

- **Current governed composition:** `o3kd` is the control-plane composition
  shell; host-local execution is delegated through typed boundaries such as
  `o3k-compute`, with bounded `o3k-network` and `o3k-storage` execution
  components present in the tree for their accepted profiles. Process
  separation follows privilege and failure domains, not OpenStack project
  names. See
  [ADR-0160](../adr/ADR-0160-service-topology-and-execution-boundaries.md) and
  [execution-boundaries.md](../../contracts/execution-boundaries.md).
- **Current versus target storage/network:** accepted architecture includes
  native network and persistent-storage authority
  ([ADR-0168](../adr/ADR-0168-o3k-routed-fabric-and-network-execution.md),
  [ADR-0169](../adr/ADR-0169-native-persistent-storage-and-o3k-storage-boundary.md),
  [SPEC-0026](../specs/SPEC-0026-o3k-routed-fabric-v1.md),
  [SPEC-0027](../specs/SPEC-0027-native-persistent-storage-v1.md)), and bounded
  execution binaries exist, but support is profile-scoped and governed by
  [product-profiles.yaml](../../compatibility/product-profiles.yaml) and
  [current-state.yaml](../status/current-state.yaml). Do not infer a current
  claim from a component or concept existing.
- **Cloud-native deployment target:** Kubernetes is an accepted deployment
  target for the control plane, not the Cloud Kernel or tenant-resource
  database; PostgreSQL plus durable work ownership/fencing are prerequisites
  for an HA claim under
  [ADR-0167](../adr/ADR-0167-kubernetes-native-control-plane-deployment.md).
  Current profile evidence remains governed by the status record.
- **Architecture summary drift label:** read
  [the O3K Cloud OS summary](../architecture/O3K_CLOUD_OS_SUMMARY.md) for the
  labeled current-versus-target overview. The
  [P15 snapshot and gap register](../architecture/p15-e2d-gap-register.md) are
  historical planning records and do not replace current claim state.

## Compatibility and reviewer pointers

- OpenStack compatibility boundary and evidence gates:
  [SPEC-0022](../specs/SPEC-0022-service-api-baseline-and-evidence-gates.md),
  [compatibility manifests and targets](../compatibility/README.md), and
  [`compatibility/openstack-targets.yaml`](../../compatibility/openstack-targets.yaml).
- API/Terraform/OpenStack users should start at the
  [Use O3K journey](../documentation/journeys/use-o3k.md); contract-review
  questions route through the
  [Review authority journey](../documentation/journeys/review.md).
- Accepted decision and claim state:
  [ADR index](../adr/README.md), [specification index](../specs/index.md),
  [product profiles](../../compatibility/product-profiles.yaml), and
  [current-state.yaml](../status/current-state.yaml).
