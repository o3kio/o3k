# IAM and Keystone compatibility boundary

!!! info "Page metadata"
    - title: IAM and Keystone compatibility boundary
    - canonical_path: docs/concepts/iam-and-keystone-boundary.md
    - authority: explanatory
    - lifecycle: current
    - claim_scope: future
    - audience: architect/security-reviewer, service-developer, contributor, api-terraform-openstack-compatibility-user
    - type: concept
    - domain: identity, governance
    - service: identity, cloud-kernel
    - related_adrs: ADR-0166, ADR-0165, ADR-0179
    - related_specs: SPEC-0020, SPEC-0036, SPEC-0022
    - related_contracts: contracts/cloud-kernel-actions.yaml, contracts/cloud-kernel-services.yaml, contracts/openstack-compatibility-projection-v1.schema.json
    - profile: all profiles that select Keystone compatibility; current claims are profile-scoped in compatibility/product-profiles.yaml and docs/status/current-state.yaml

!!! note "Explanatory page — not independent authority"
    [ADR-0166](../adr/ADR-0166-o3k-iam-and-keystone-compatibility-boundary.md)
    and
    [SPEC-0020](../specs/SPEC-0020-keystone-trust-catalog-and-auth-context.md)
    own the IAM/Keystone boundary. This page only explains the separation and
    routes to that authority.

## The boundary in one view

O3K IAM is the canonical internal identity and authorization architecture.
Keystone remains an important **northbound OpenStack-compatible adapter** where
the selected profile requires it. It is not the internal domain model: O3K
services consume a normalized, validated `AuthContext` and do not parse
Keystone wire credentials or treat a syntactically valid token as
authorization.

Conceptually, protected actions are expressed through the shared decision
shape:

```text
Principal × Action × Resource × Context -> Allow | Deny
```

The exact model, typed actions, ownership rules, policy semantics, catalog
projection, and safety requirements are defined by
[ADR-0166](../adr/ADR-0166-o3k-iam-and-keystone-compatibility-boundary.md)
and
[SPEC-0020](../specs/SPEC-0020-keystone-trust-catalog-and-auth-context.md).
Machine action/service vocabularies and public contracts live in
[`contracts/cloud-kernel-actions.yaml`](../../contracts/cloud-kernel-actions.yaml),
[`contracts/cloud-kernel-services.yaml`](../../contracts/cloud-kernel-services.yaml),
and
[`contracts/openstack-compatibility-projection-v1.schema.json`](../../contracts/openstack-compatibility-projection-v1.schema.json).

## Canonical IAM versus Keystone projection

| Concern | O3K canonical side | Keystone-compatible side |
|---|---|---|
| Authenticated caller | `Principal` + validated `AuthContext` (user, service, future workload/delegation metadata) | Keystone user/project/domain/role/token compatibility projection |
| Ownership scope | Stable O3K ownership/security scope recorded with the resource | OpenStack project/domain path projection; path parameters are not standalone authority |
| Authorization | Shared service/action/resource/context decision contract, default deny | Policy names and legacy role conventions translated at the compatibility edge where required |
| Service discovery | O3K service registry with ownership/version/capability/health metadata | OpenStack catalog projection containing only selected, profile-verified services |
| Federated ingress | Bounded external subject binding and scope exchange when the profile selects it | Not a Keystone token-parsing rule; see [ADR-0179](../adr/ADR-0179-o3k-federated-identity-ingress.md) and [SPEC-0036](../specs/SPEC-0036-federated-identity-ingress-v1.md) |

For cross-service work, the accepted boundary preserves the original actor and
scope plus authenticated service identity; a service principal does not inherit
administrator authority. See ADR-0166 §6 and
[SPEC-0021](../specs/SPEC-0021-cross-service-workflows-and-compensation.md).

## Current implementation versus architecture target

- **Current governed state:** O3K has a validated `AuthContext`, project-scoped
  isolation, Keystone-compatible authentication/catalog behavior, and kernel
  authorization vocabulary/types. Not every path is the complete shared
  authorization engine described as the long-term Cloud Kernel convergence
  target. The authoritative maturity/claim state is
  [current-state.yaml](../status/current-state.yaml) and
  [product-profiles.yaml](../../compatibility/product-profiles.yaml); do not
  infer full engine completion from type or module existence.
- **Accepted direction:** first-class services converge on the shared
  action/resource/ownership decision contract instead of inventing local
  tenant-isolation semantics. The owning decisions are
  [ADR-0165](../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md),
  [ADR-0166](../adr/ADR-0166-o3k-iam-and-keystone-compatibility-boundary.md),
  and
  [SPEC-0020](../specs/SPEC-0020-keystone-trust-catalog-and-auth-context.md).
- **Federated identity:** OIDC/federated ingress is a separately accepted,
  profile-specific boundary, not a general claim of external-cloud federation.
  See [ADR-0179](../adr/ADR-0179-o3k-federated-identity-ingress.md),
  [SPEC-0036](../specs/SPEC-0036-federated-identity-ingress-v1.md), and
  [authority modes](authority-modes.md).

## Compatibility user route

API/Terraform/OpenStack compatibility users should keep the
[Use O3K journey](../documentation/journeys/use-o3k.md) as their primary entry
and verify the advertised operation set from
[compatibility profiles and manifests](../compatibility/README.md) and
[`compatibility/openstack-targets.yaml`](../../compatibility/openstack-targets.yaml).
Contract-review questions route through the
[Review authority journey](../documentation/journeys/review.md) and
[contract governance](../contracts/README.md).

Owning authority and current state:

- [ADR-0166](../adr/ADR-0166-o3k-iam-and-keystone-compatibility-boundary.md)
- [SPEC-0020](../specs/SPEC-0020-keystone-trust-catalog-and-auth-context.md)
- [SPEC-0022](../specs/SPEC-0022-service-api-baseline-and-evidence-gates.md)
- [current-state.yaml](../status/current-state.yaml)
- [product-profiles.yaml](../../compatibility/product-profiles.yaml)
