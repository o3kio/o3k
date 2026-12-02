# ADR-0192 — Proposed SPEC-0052 §8.15 Online Health Amendment

Status: Proposal; not accepted and not normative until owner and independent
review approval are recorded through the governance process.

Related: ADR-0191, SPEC-0045, SPEC-0052

## Decision proposal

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

This file is a proposal only. The accepted SPEC-0052 text is intentionally
unchanged pending review. No release acceptance may cite this proposal as an
approved contract until the amendment is accepted and linked from SPEC-0052.

