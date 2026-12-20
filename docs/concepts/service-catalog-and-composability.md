# Service catalog and composability

!!! info "Page metadata"
    - title: Service catalog and composability
    - canonical_path: docs/concepts/service-catalog-and-composability.md
    - authority: explanatory
    - lifecycle: current
    - claim_scope: future
    - audience: architect/security-reviewer, service-developer, contributor, api-terraform-openstack-compatibility-user, operator/admin
    - type: concept
    - domain: service-registry, governance, deployment
    - service: service-registry
    - related_adrs: ADR-0182, ADR-0174, ADR-0166, ADR-0165
    - related_specs: SPEC-0039, SPEC-0031, SPEC-0020, SPEC-0022
    - related_contracts: contracts/service-manifest-v1.schema.json, contracts/controller-protocol-v1.md, contracts/cloud-kernel-services.yaml, contracts/openstack-compatibility-projection-v1.schema.json
    - profile: composable per profile; catalog advertisement and support are governed by compatibility manifests and docs/status/current-state.yaml

!!! note "Explanatory page — accepted composition model"
    The composable catalog direction is owned by
    [ADR-0182](../adr/ADR-0182-edge-to-datacenter-building-block-cloud-os.md)
    and
    [SPEC-0039](../specs/SPEC-0039-edge-to-datacenter-building-block-cloud.md);
    the service-manifest/controller model is owned by
    [ADR-0174](../adr/ADR-0174-service-manifest-and-resource-provider-controller.md)
    and
    [SPEC-0031](../specs/SPEC-0031-service-extension-controller-v1.md). This
    page explains their relationship and does not invent catalog entries or
    support claims.

## Why the catalog is a composition boundary

A deployment should be able to select the cloud services it needs instead of
installing every possible service at every site. The catalog therefore
declares service identity, endpoints/regions, capabilities/versions,
ownership mode, health/readiness, dependencies, support/evidence profile, and
whether a service is required or optional. Every entry also declares its
authority mode — native O3K, external-hosted, or a future separately specified
mode — so registration never implies that O3K implements the service.

See [authority modes](authority-modes.md) for the mode vocabulary and
[SPEC-0039 §6–§7](../specs/SPEC-0039-edge-to-datacenter-building-block-cloud.md)
for the owned catalog requirements.

## Registry, catalog projection, and deployment composition

Three ideas must not be conflated:

1. **O3K service registry / service manifest** — the canonical service
   identity and metadata model, including ownership mode, API surfaces,
   capabilities, resource types/actions, endpoints, and health/readiness.
   Contracts:
   [`service-manifest-v1.schema.json`](../../contracts/service-manifest-v1.schema.json),
   [`cloud-kernel-services.yaml`](../../contracts/cloud-kernel-services.yaml),
   and [`controller-protocol-v1.md`](../../contracts/controller-protocol-v1.md).
2. **OpenStack catalog projection** — a compatibility view containing only
   fields and services the selected OpenStack compatibility profile may
   advertise. It is a projection of the richer registry, not a second authority;
   see [ADR-0166](../adr/ADR-0166-o3k-iam-and-keystone-compatibility-boundary.md),
   [SPEC-0020](../specs/SPEC-0020-keystone-trust-catalog-and-auth-context.md),
   and
   [`openstack-compatibility-projection-v1.schema.json`](../../contracts/openstack-compatibility-projection-v1.schema.json).
3. **Declarative deployment composition** — an operator-selected description of
   which versioned services, dependencies, and profiles a site should run.
   Runtime catalog publication follows readiness; it does not install a
   service. Accepted direction is in
   [ADR-0182](../adr/ADR-0182-edge-to-datacenter-building-block-cloud-os.md)
   and
   [SPEC-0039](../specs/SPEC-0039-edge-to-datacenter-building-block-cloud.md).

## Current versus target

- **Current governed state:** O3K has compatibility catalogs/manifests, the
  native resource/service-manifest extension model, and bounded profiles such
  as the external Cinder service-under-test and native O3K domains. Consult
  [`compatibility/product-profiles.yaml`](../../compatibility/product-profiles.yaml),
  [`docs/status/current-state.yaml`](../status/current-state.yaml), and
  [`docs/compatibility/matrix.yaml`](../compatibility/matrix.yaml) for what is
  actually advertised or supported.
- **Known convergence work:** the P15 gap register classifies service-registry
  authority convergence, declarative deployment composition, and generic
  hosted-service machinery as remaining E2D gaps; consult the governed E2D
  status record in
  [`current-state.yaml`](../status/current-state.yaml) and the historical
  [P15 E2D gap register](../architecture/p15-e2d-gap-register.md). Do not treat
  a catalog entry or route as proof that a service is implemented, hosted, or
  supported.
- **External-hosted extension boundary:** hosting a real upstream OpenStack
  service such as Octavia, Designate, or Barbican against O3K's compatibility
  surface requires an exact dependency-contract discovery and conformance
  profile before publication for a proven profile. These are architectural
  examples, not current support claims; see
  [ADR-0182 §5](../adr/ADR-0182-edge-to-datacenter-building-block-cloud-os.md)
  and
  [SPEC-0039 §6–§8](../specs/SPEC-0039-edge-to-datacenter-building-block-cloud.md).

## Compatibility and reviewer pointers

- API/Terraform/OpenStack compatibility users enter through the
  [Use O3K journey](../documentation/journeys/use-o3k.md), then verify
  [compatibility profiles and manifests](../compatibility/README.md),
  [`compatibility/openstack-targets.yaml`](../../compatibility/openstack-targets.yaml),
  and the
  [IaC compatibility contract](../../contracts/iac-openstack-profile-v1.yaml).
- Reviewers route through the
  [Review authority journey](../documentation/journeys/review.md) and inspect
  [contract governance](../contracts/README.md), [ADR index](../adr/README.md),
  and [specification index](../specs/index.md).
- Builders of a first-class service should apply the
  [Cloud Kernel reuse invariants](cloud-kernel-reuse-invariants.md) and the
  service extension contracts rather than creating a parallel service model.
