# Authority modes

!!! info "Page metadata"
    - title: Authority modes
    - canonical_path: docs/concepts/authority-modes.md
    - authority: explanatory
    - lifecycle: current
    - claim_scope: future
    - audience: architect/security-reviewer, service-developer, contributor, api-terraform-openstack-compatibility-user, operator/admin
    - type: concept
    - domain: governance, service-registry, deployment
    - service: service-registry
    - related_adrs: ADR-0165, ADR-0160, ADR-0163, ADR-0174, ADR-0182
    - related_specs: SPEC-0023, SPEC-0031, SPEC-0039
    - related_contracts: contracts/execution-boundaries.md, contracts/service-manifest-v1.schema.json, contracts/controller-protocol-v1.md
    - profile: all profiles; mode selection is governed by compatibility/product-profiles.yaml and service-manifest/catalog contracts

!!! note "Explanatory page — not independent authority"
    The authority distinctions are owned by
    [ADR-0165](../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md),
    [ADR-0160](../adr/ADR-0160-service-topology-and-execution-boundaries.md),
    [ADR-0174](../adr/ADR-0174-service-manifest-and-resource-provider-controller.md),
    and
    [SPEC-0039](../specs/SPEC-0039-edge-to-datacenter-building-block-cloud.md).
    This page names the modes and links their owning contracts.

## Why authority mode matters

"Available in the catalog" or "has an endpoint" is not an implementation or
support claim. Every service/catalog entry must make its authority/ownership
mode explicit so operators and reviewers can distinguish an O3K-implemented
cloud capability from a hosted external service, a bounded execution mechanism,
or a future delegated/federated integration.

## The four modes

| Mode | Who owns canonical resource state, lifecycle, and policy? | What O3K does | Current examples and authority |
|---|---|---|---|
| **O3K-implemented** | O3K Cloud Kernel/domain owns public identity, ownership, desired state, operations, scheduling, reconciliation, and lifecycle for the declared profile. | Projects compatibility/native APIs over canonical domains and dispatches bounded execution. | Native O3K IAM/image/compute/network/capacity/storage domains where selected; see [ADR-0165](../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md), [SPEC-0025](../specs/SPEC-0025-rust-rewrite-and-architecture-convergence.md), and [product profiles](../../compatibility/product-profiles.yaml). |
| **External-hosted** | The external service owns its own database, message bus, workers, migrations, upgrades, and service lifecycle. O3K may host compatibility endpoints and catalog entries for the selected profile. | Provides declared O3K compatibility/native surfaces the external service consumes; does not own external-service state or claim to implement it. | The bounded external Cinder service-under-test profile: [SPEC-0023](../specs/SPEC-0023-external-cinder-service-under-test.md), [compatibility targets](../../compatibility/openstack-targets.yaml), and the OpenStack service-testbed product profile. |
| **Execution provider** | O3K owns the cloud resource identity and desired state. | Sends bounded typed mutation/observation commands across an execution contract; provider/agent owns only what it executes or observes. | Host-local compute/network/storage execution boundaries and libvirt/CellHV/Linux/LVM/Ceph providers under [`contracts/execution-boundaries.md`](../../contracts/execution-boundaries.md) and [ADR-0160](../adr/ADR-0160-service-topology-and-execution-boundaries.md). |
| **Delegated/federated** | An existing external cloud/control plane may retain scheduling, quotas, policy, public identity, or lifecycle authority; explicit trust/authority mapping is required. | Future connector model only after its own accepted authority/trust decision; not a libvirt-like provider shortcut. | Architecture direction only in [ADR-0165 §7](../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md); no generic current support claim. Related identity-only federated ingress is separately bounded by [ADR-0179](../adr/ADR-0179-o3k-federated-identity-ingress.md) and [SPEC-0036](../specs/SPEC-0036-federated-identity-ingress-v1.md). |

The service-manifest/controller extension model is defined by
[ADR-0174](../adr/ADR-0174-service-manifest-and-resource-provider-controller.md),
[SPEC-0031](../specs/SPEC-0031-service-extension-controller-v1.md),
[`contracts/service-manifest-v1.schema.json`](../../contracts/service-manifest-v1.schema.json),
and
[`contracts/controller-protocol-v1.md`](../../contracts/controller-protocol-v1.md).

## Current versus target

- **Current governed state:** O3K-owned domains and bounded execution
  components are present for accepted profiles; the external-hosted Cinder
  testbed is a bounded service-under-test profile. Operate only within the
  profile and evidence state recorded in
  [`compatibility/product-profiles.yaml`](../../compatibility/product-profiles.yaml)
  and [`docs/status/current-state.yaml`](../status/current-state.yaml).
- **Not current claims:** a general delegated/federated cloud connector,
  generic hosted-service lifecycle machinery, broad external-cloud
  interchangeability, or any "connect to another OpenStack" feature. These
  require separate accepted authority models and profile evidence under
  [ADR-0165 §7](../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md),
  [ADR-0182](../adr/ADR-0182-edge-to-datacenter-building-block-cloud-os.md),
  and
  [SPEC-0039](../specs/SPEC-0039-edge-to-datacenter-building-block-cloud.md).

## Reviewer checklist

1. Identify the mode from the service manifest/catalog entry and the owning
   ADR/SPEC, not from the display name.
2. Confirm who owns durable resource identity, desired state, ownership scope,
   scheduling, and lifecycle.
3. Confirm that provider/agent code performs bounded execution only and that
   authorization and ownership checks happen before mutation.
4. Confirm that any external-hosted entry is not described as O3K-implemented
   and that support claims stay profile-scoped.
5. For API/Terraform/OpenStack compatibility questions, route through the
   [Use O3K journey](../documentation/journeys/use-o3k.md),
   [compatibility profiles and manifests](../compatibility/README.md), and
   [Review authority journey](../documentation/journeys/review.md).
