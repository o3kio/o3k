# ADR-0195 — Owner security disposition for the #1241 development lab

Affected-services: governance, installer, storage, compute
Status: Proposed
Date: 2026-12-12
Related: ADR-0191, ADR-0193, ADR-0194, SPEC-0052, #1241

## Decision record

On 2026-12-12 the project owner gave explicit owner-level security approval
for the current #1241 campaign and requested a three-domain run. The owner
also requested an override of the pending security gate. This records the
owner's risk decision. Independent security acceptance under ADR-0191 §6
remains outstanding.

The reviewed scope requested here is protected source
`385cd060783e774a41f72e285ed954be28f1af07`, tree
`94a8e995f2ab08002e333aff4d849e2d11dee7fa`. PR #1328 recorded owner
acceptance of the designs. ADR-0191 §6 requires independent security review.
ADR-0193 and ADR-0194 require it before activation. The owner request conflicts
with those terms. This proposal has no activation authority.

## Proposed limited change

Allow the team to collect disposable installation evidence before final
independent disposition of the complete EA design. To change the review
sequence, the protected decision must explicitly amend ADR-0191 §6,
ADR-0193 activation terms (§§3–4) and the SPEC-0052 activation paragraph. Apply the current
independent review rule to the change itself. Require a qualified reviewer
to resolve the ADR-0193 device identity, locking, durability and recovery
questions before any disk mutation. Keep the existing rules in force until
the amendment is accepted through protected review and integrated. The
disposable installation may begin only after both that integration and the
focused independent storage disposition.

Limit any such authorization to one fresh installation on the controller
of run `ea12411212b` with two compute guests reserved for subsequent tests.
The controller UUID is `dfd64592-a92c-48bc-835a-58b0ecdb34aa`.
Pin the development archive to SHA-256
`ca2aa2e4460e934f3deba0301babe9a362117a6f7c067fb39b13c7328e90c247`
and require the authenticated statement to bind the source and tree above
with `release_acceptance=false`. Reject any substitution. Recheck campaign
ownership, the live and persistent disk mapping, the dedicated standalone
24 GiB blank disk with serial `ea12411212b-lvma`, the separate canary and
both 35 GiB reserves immediately before installation. Only the authenticated
installer may initialize storage. Stop on mismatch or unknown outcome.
Preserve the transaction journal and observe durable state before retry.

The authorization expires on completion, campaign retirement, source or
artifact change, or a failed admission check. Preserve all prior evidence.

## Unchanged boundaries

Keep ADR-0194 remote enrollment disabled pending its own independent review
and implementation gates. Owner approval covers the owner's security
decision for both designs. It supplies no independent finding about either.
The separate IAM and doctor decisions remain outstanding. Keep all 16
SPEC-0052 checks and the evidence requirements for three eligible hypervisors.
No development result counts toward exact RC2 acceptance. Release publication
and customer deployment still require the applicable protected process and
explicit owner GO.

## Verification

Record the independent reviewer's qualifications, source, findings, evidence,
scope and disposition in #1241 or the protected PR. Check the ADR index and
governance tests. Require the existing admission and disk-ownership checks,
installer negative matrix and live canary comparison. Retain all failures
and document any unrun checks. No runtime change accompanies this proposal.
