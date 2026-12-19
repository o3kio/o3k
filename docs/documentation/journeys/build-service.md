# Build a service

!!! note "DOCS.1 scaffold route"
    This is a bounded navigation landing page for the Service developer
    journey. The task-oriented service-developer checklist belongs to DOCS.4
    ([#1390](https://github.com/o3kio/o3k/issues/1390)); this page only routes
    to accepted sources and invents no architecture rule.

## Persona

Service developer. Reuse the Cloud Kernel invariants and shared IAM,
authorization, ownership, operation/idempotency, quota/limit, audit/event,
service-registry, compensation/reconciliation, and provider-boundary contracts
instead of creating a parallel cloud framework. Accepted ADRs, specs, and
contracts remain the only normative rules.

## Start with accepted authority

- [Cloud OS and Cloud Kernel — ADR-0165](../../adr/ADR-0165-o3k-cloud-operating-system-and-cloud-kernel.md)
- [O3K IAM and Keystone compatibility — ADR-0166](../../adr/ADR-0166-o3k-iam-and-keystone-compatibility-boundary.md)
- [Kubernetes-native control-plane deployment — ADR-0167](../../adr/ADR-0167-kubernetes-native-control-plane-deployment.md)
- [Service topology and execution boundaries — ADR-0160](../../adr/ADR-0160-service-topology-and-execution-boundaries.md)
- [Keystone trust, catalog, and auth context — SPEC-0020](../../specs/SPEC-0020-keystone-trust-catalog-and-auth-context.md)
- [Cross-service workflows and compensation — SPEC-0021](../../specs/SPEC-0021-cross-service-workflows-and-compensation.md)
- [Core architecture boundaries](../../../contracts/core-architecture-boundaries.toml)
- [Execution boundaries](../../../contracts/execution-boundaries.md)
- [Normative source ownership](../../NORMATIVE_SOURCES.md) and
  [repository documentation map](../../README.md)
