# ADR-0195 — Owner security disposition for the #1241 development lab

Affected-services: governance, installer, storage, compute
Status: Accepted — owner-approved development-lab disposition, amended by ADR-0196
Date: 2026-12-12
Related: ADR-0191, ADR-0193, ADR-0194, SPEC-0052, #1241

Amendment note: ADR-0196 supersedes every independent-review requirement and
reviewer-assignment step in this record for EA activation. The review sequence
below is retained as a historical record of the 2026-12-12 decision and is no
longer operative after ADR-0196 is integrated. Fresh source/artifact-bound
installation authorization and host-admission requirements remain in force;
the run-specific authorization below does not transfer to a changed source or
artifact.

## Decision record

On 2026-12-12 the project owner approved the security disposition and
the review sequence below for the three-domain #1241 development lab.
PR #1328 recorded owner acceptance of ADR-0193 and ADR-0194.
Independent security review under ADR-0191 §6 remains outstanding.

This decision covers the development artifact built from protected source
`385cd060783e774a41f72e285ed954be28f1af07`, tree
`94a8e995f2ab08002e333aff4d849e2d11dee7fa`.

## Owner-approved decision

The owner approves collecting evidence from one disposable installation
before independent review of the entire EA design concludes. For this run
only, the following sequence applies to ADR-0191 §6, ADR-0193 §§3–4 and
the SPEC-0052 activation requirements.

1. Complete focused independent review of this change and integrate it
   through the protected branch process.
2. Obtain a qualified independent storage review resolving the ADR-0193
   device identity, locking, durability and recovery questions.
3. After both gates pass, repeat the admission checks below before any
   disk mutation. Keep the existing activation restrictions in force
   until then.

The owner authorizes one fresh installation on the controller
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

The authorization expires on completion, campaign retirement, a change to
the pinned build source or artifact, or a failed admission check. Preserve all prior evidence.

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
and document any unrun checks. No runtime change accompanies this decision.
