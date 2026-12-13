# ADR-0196 — Owner-directed removal of the EA independent security-review gate

Affected-services: governance, installer, storage, compute, iam, operations

Status: Accepted — explicit project-owner decision; effective after protected integration
Date: 2026-12-13
Human decision: O3K project owner, explicit instruction supplied 2026-12-13 for #1241
Amends: ADR-0191, ADR-0193, ADR-0194, ADR-0195, SPEC-0052
Related: #1241

## Context

The accepted Early Access governance currently requires a separate qualified
independent human security review before activating installer-managed native
storage, remote host enrollment, and the EA/C1 installation boundary. The
project owner has directed that this external review prerequisite be removed.
This is a governance change; it does not change the EA profile's technical
security controls or convert missing qualification evidence into a pass.

## Decision

1. Remove the separate independent human security-review prerequisite from the
   EA activation and release gates in ADR-0191, ADR-0193, ADR-0194, ADR-0195,
   and SPEC-0052. No external security reviewer or independent-acceptance
   disposition is required for this bounded EA campaign.
2. Keep protected branch integration, required CI, accepted architecture
   decisions, the complete executable SPEC-0052 checks, source-bound evidence,
   artifact authentication, fresh installation authorization, and explicit
   owner release GO mandatory.
3. Keep all technical security and data-integrity conditions unchanged.
   Authorization must precede provider mutation; disk and foreign-state
   boundaries remain fail-closed; credentials and diagnostics remain bounded
   and redacted; the EA/C1 separation and all negative tests remain required.
   Any unresolved critical security, ownership, or data-integrity defect is
   still NO-GO.
4. Do not claim that independent security review or independent acceptance was
   performed. The accepted governance state is that the owner removed that
   separate process requirement; it is not a security certification. AI
   engineering review and ordinary protected GitHub approval remain distinct
   from qualified independent security acceptance; none may be mislabeled as
   another.
5. Apply this amendment only after protected integration. It does not authorize
   installation, disk mutation, release publication, issue closure, or customer
   deployment by itself. Existing source/artifact-bound installation
   authorizations expire when their pinned source or artifact changes. Repeat
   host ownership, canary, and reserve admission before any authorized disk
   mutation.
6. This amendment is limited to the owner-directed EA scope in SPEC-0052. It
   does not amend independent-review requirements in unrelated ADRs or specs,
   including SPEC-0020 identity semantics.

## Consequences

- The EA campaign can proceed without sourcing an external security reviewer.
- Protected review, CI, runtime negatives, host qualification, artifact
  authentication, exact-release evidence, and owner release GO remain gates.
- No evidence is promoted by this governance change. Unrun SPEC-0052 checks
  remain `NOT_RUN` or `BLOCKED` until run against the exact authenticated
  candidate.

## Acceptance record

The project owner explicitly directed creation of this amendment for #1241 on
2026-12-13. It becomes active when integrated through the protected branch
process. The existing EA security controls, evidence requirements, artifact
trust, and owner release decision remain in force.
