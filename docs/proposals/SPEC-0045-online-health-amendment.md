# Proposal — SPEC-0045 online health projection extension

Status: **Proposal only — not an accepted contract**

This proposal is raised by the Workstream B implementation for review under
the existing SPEC/ADR governance process. It must not be advertised, enabled
in a release profile, or used as authenticated release evidence until the
maintainers accept a SPEC-0045 amendment and the corresponding contract/schema
changes.

## Scope

Add one read-only projection, `GET /o3k/v1/operator/health`, to the existing
`operator:ReadDiagnostics` System-scoped authorization policy. It would extend
the current diagnostics authority without changing `o3k doctor` or its
offline-exclusive-store semantics.

The response would contain bounded, secret-free observations for:

- PostgreSQL readiness through a controller-owned readiness probe (never a
  connection string, password, SQL error, or direct client credential);
- native storage readiness through the canonical storage executor/ownership
  authority (never host paths, device names, volume contents, or provider
  payloads);
- canonical provider identity as the durable provider ID and its bounded
  lifecycle status; and
- agent freshness as a status/reason and observation timestamp/age bucket.

Raw agent epochs, enrollment tokens, session IDs, private topology, credentials,
and unbounded exception text remain excluded. If an epoch is required by an
acceptance check, governance must explicitly approve a bounded freshness
projection rather than exposing the epoch itself.

## Status and failure semantics

The projection uses the existing `healthy`, `degraded`, `unavailable`,
`stale`, and `unknown` vocabulary and existing bounded reasons. Missing or
unconfigured authorities return `unknown`/`not_configured`; failed probes return
`unavailable`/`dependency_unavailable` or `readiness_failed`; stale agent
observations return `stale`/`observation_stale`; administratively disabled
providers return `unavailable`/`administratively_disabled`. Timeout and
transport errors are never reported healthy. Partial results remain
component-scoped and the aggregate is the documented worst status.

The endpoint returns machine-readable JSON and a non-zero CLI status for
unhealthy, unauthorized, unavailable, or unknown results. Secrets are absent
from both JSON and errors.

## Required approval and implementation gates

1. Accept this amendment to SPEC-0045 and add the response schema.
2. Amend SPEC-0052 to reference the accepted projection for its online health
   check, while retaining the mandatory offline D8 check.
3. Confirm canonical storage and PostgreSQL readiness authorities and their
   freshness thresholds.
4. Add API authorization, redaction, timeout, negative, and integration tests.
5. Obtain independent review and required protected CI before merge.

Until those gates pass, the current `o3k health` implementation reports only
the accepted SPEC-0045 projections and honestly marks PostgreSQL-specific,
storage-specific, and raw epoch checks as unavailable to the contract rather
than inferring them locally.
