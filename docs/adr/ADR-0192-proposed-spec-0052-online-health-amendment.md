# ADR-0192 — SPEC-0052 §8.15 Online Health Amendment

Affected-services: diagnostics, o3k-cli, iam, governance
Status: Accepted — owner decision; protected integration, required CI, and SPEC-0052 exact-artifact evidence remain gated (independent-review prerequisite removed by ADR-0196)
Date: 2026-12-02
Human decision: O3K project owner, explicit decision supplied 2026-12-24 for #1241

Amends: SPEC-0052
Related: ADR-0191, SPEC-0045, SPEC-0052

## Decision

Amend SPEC-0052 §8 check 15 to require authenticated, read-only online
operator-health evidence from the supported Early Access deployment:

> **15. Online operator diagnostics:** against the exact authenticated release
> artifact, `o3k health --json` uses the configured API endpoint, supported
> TLS validation and an authorized operator credential to report controller,
> compute, storage/service and Placement diagnostic projections. The command
> must distinguish healthy, unhealthy, unauthorized, unavailable and unknown
> results, redact credentials and response secrets, and return a nonzero exit
> status for an unhealthy aggregate. Evidence must include the exact source,
> artifact digest, endpoint configuration, sanitized JSON result and exit status.

This decision adopts the status vocabulary, component semantics, aggregate
precedence, and machine-readable behavior specified by
`docs/archive/proposals/SPEC-0045-online-health-amendment.md`: component statuses are
`healthy`, `degraded`, `unavailable`, `stale`, or `unknown`, with bounded
reasons; the aggregate is the documented worst component status. In
particular, unauthorized authentication is represented in JSON as an
`unauthorized` failure result, dependency failure as `unavailable`, and an
absent or unsupported projection as `unknown`; none may be inferred healthy.
The CLI returns zero only for an aggregate accepted as healthy (including any
explicitly documented degraded/advisory result), and returns nonzero for
unhealthy, unauthorized, unavailable, or unknown aggregates. JSON remains the
source of the precise distinction; exit status is only the automation gate.
These mappings are accepted together for this bounded §8 check 15 contract.
The archived SPEC-0045 proposal remains non-normative as a separate
projection-extension proposal; this ADR does not by itself accept a new
endpoint or schema, and PostgreSQL or storage health may be claimed only when
represented by supported diagnostic projections.

This amendment does not make `o3k health` an offline diagnostic tool and does
not alter the accepted D8 semantics. `o3k doctor` remains the mandatory
offline, exclusive-store-lock, deep installation diagnostic. Online `o3k health`
and offline `o3k doctor` are separate checks; neither substitutes for the
other. A passing doctor result is not online operator-health evidence, and a
passing health result is not offline installation-integrity evidence.

The operator credential must satisfy the existing diagnostic authorization
contract, including required system scope and operator role. Project-scoped
credentials that receive HTTP 401/403 remain negative evidence and must not be
reinterpreted as healthy. PostgreSQL and storage health may only be claimed
when represented by supported diagnostic projections; absent projections are
reported as unknown rather than inferred healthy.

## Governance and evidence boundary

This ADR is accepted as the SPEC-0052 §8 check 15 online-health contract and
is linked from SPEC-0052. Owner acceptance records the contract decision; it
does not establish implementation, protected integration, exact-artifact
evidence, check-15 completion, or release acceptance. Exact-artifact evidence
must record the source, artifact digest, endpoint configuration, sanitized
JSON result, and exit status. Any unresolved critical security,
data-integrity, leak, foreign-state mutation, or secret-redaction failure
remains NO-GO.
