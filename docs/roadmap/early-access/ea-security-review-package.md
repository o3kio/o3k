# EA contract security review package

Historical review input: ADR-0196 removes the separate independent-review
prerequisite for EA. This analysis remains preserved as non-acceptance input;
it is not a qualified independent security acceptance or a current gate.

Status: **Review input only — NOT an acceptance decision and NOT an independent
human security review.**
Reviewed baseline: protected `main` `d6a2d7b6256dd0efe758639cbb988f9f86ecd67e`
Campaign: Early Access adoption epic, issue [#1241](https://github.com/o3kio/o3k/issues/1241)
Companion documents: [ea-contract-acceptance-amendment.md](ea-contract-acceptance-amendment.md), [ea-architecture-review-package.md](ea-architecture-review-package.md)

## Reviewer identity and qualification

- **Reviewer identity:** Kimi Code coding agent (automated analysis) —
  explicitly NOT an independent human review under ADR-0191 §6.
- **Reviewer qualification statement:** automated analysis without security
  accreditation or independent judgment authority. Per ADR-0191 §6 these
  findings "are useful input but do not count as an independent human review";
  the focused independent technical/security review for these security
  architecture changes remains a separate, outstanding human gate. ADR-0190's
  interim single-maintainer substitution expired 2026-11-30, is superseded
  for EA, and is not invoked. No approval — human or automated — is recorded
  or implied by this package.
- **Review method:** threat-surface review of the exact blob content listed
  below: trust boundaries, credential lifecycle, race/TOCTOU windows, error
  and audit surfaces, downgrade paths, and conflicts with ADR-0166/SPEC-0020
  and ADR-0165/SPEC-0021 invariants. No code was executed or changed.

## Reviewed source identity

Identical baseline and blob-SHA table to the architecture package; the
security-relevant artifacts are ADR-0193 (`55276b10…`), ADR-0194 (`c2c9521c…`),
SPEC-0052 (`1b54e32a…`), SPEC-0044 (`2a8efad2…`),
`contracts/openapi/remote-enrollment.yaml` (`99aceeae…`), the PR #1304
handoff (`f4ae689b…`), and the historical proposal (`554ba005…`).

## Findings

Severity: High = blocks acceptance; Medium = must be resolved before or at
acceptance; Low = should be recorded; Info = editorial/hygiene.

### SF-1 (Medium) Rate-limit posture contradicts between ADR, schema, and implementation plan

- **Contract section:** ADR-0194 threat table row 1 vs
  `contracts/openapi/remote-enrollment.yaml` `init` responses ('429') vs
  ADR-0194 implementation sequence step 4.
- **Finding:** the ADR disclaims "rate limiting or denial-of-service
  resistance", the schema documents a `429` enrollment rate-limit result, and
  step 4 requires "attempt limits". A conforming implementation cannot satisfy
  all three texts simultaneously as written. The clean resolution is to keep
  bounded credential-attempt limits (and `429`) in contract while remaining
  silent on flood resistance.
- **Disposition:** requires-amendment (B.3 item 1 in the companion amendment).

### SF-2 (Medium) `422` binding-mismatch surface differs between ADR and schema

- **Contract section:** ADR-0194 "Proposed protocol" error list vs
  `remote-enrollment.yaml` responses for `/issue` and `/join`.
- **Finding:** the ADR defines `422` for "a certificate/CSR/epoch binding
  mismatch" as a server-wide error rule; the schema documents `422` only on
  `replace` (`Old identity is not durably fenced…`), not on `issue` or `join`,
  where binding mismatches are instead mapped to `400`/`409`/`410`. Clients
  written against the schema and clients written against the ADR will classify
  the same failure differently.
- **Disposition:** requires-amendment (decision B6; amendment B.3 item 2).

### SF-3 (Medium) Out-of-band bootstrap-credential delivery channel is a declared open trust question

- **Contract section:** ADR-0194 "Proposed transport and bootstrap authority";
  threat table row 2.
- **Finding:** the per-attempt credential's confidentiality and integrity rest
  entirely on an unspecified "existing authenticated operator/install channel".
  The ADR honestly defers "the trust and compromise assumptions of the
  out-of-band delivery channel" to reviewers, but no minimal property set
  (operator authentication, channel integrity, target owner-only write,
  non-echo in shell history/process listings) is enumerated in the contract
  itself; only storage-side properties are. Theft before delivery plus
  out-racing the legitimate agent at `init` binds the grant to the attacker's
  tuple — bounded by expiry and attempt binding, but still an enrollment
  primitive.
- **Disposition:** owner-question (decision B2). Suggested (not decided):
  enumerate minimum channel properties in the ADR at acceptance.

### SF-4 (Medium) Host integrity and capability truthfulness excluded by design — confirm explicitly

- **Contract section:** ADR-0194 threat table row 7; join `capabilities`
  schema.
- **Finding:** mTLS proves possession of the bound private key; it does not
  prove the host runs unmodified O3K or truthful inventory. A compromised
  enrolled host can declare false capabilities and receive scheduling. The ADR
  asks reviewers to confirm the attestation exclusion is intentional; until
  recorded as an explicit operator-facing limitation, the EA security model is
  ambiguous about what enrollment actually guarantees.
- **Disposition:** owner-question (decision B3; amendment B.3 item 4 drafts the
  operator-material sentence).

### SF-5 (Low) Advisory lock does not fence privileged external LVM writers

- **Contract section:** ADR-0193 §2/§3/§3.2.
- **Finding:** the contract is explicit and consistent: `flock` serializes O3K
  installers only, rechecks close the destructive race window, and ambiguous
  state blocks rather than cleans up. The residual is integrity-sound but
  availability-hostile: a racing privileged writer can force a blocked
  transaction whose only documented exit is operator-led disposable rebuild.
  No silent data destruction path was found in the text.
- **Disposition:** owner-question (decisions A1/A5 — confirm blocked-state exit
  is the accepted EA posture).

### SF-6 (Low) Scope-projection TOCTOU controls are sound

- **Contract section:** ADR-0193 §3.1.
- **Finding:** the projection is non-secret, root:`o3k` `0640`, atomically
  replaced, opened with `O_NOFOLLOW`, size-bounded, with pre/post `fstat`
  identity checks and fail-closed disposition; credentials and ownership keys
  stay root-only. No credential-bearing group-readable surface is introduced;
  no privilege expansion is authorized. The required installed-account
  regression (including symlink replacement, writable-parent, and
  mid-read-rejection cases) is specified.
- **Disposition:** accepted-as-is, contingent on the installed-account
  regression evidence.

### SF-7 (Low) One-time credential-secret delivery state machine is sound; channel definition is thin

- **Contract section:** SPEC-0052 check 12; SPEC-0044 extension.
- **Finding:** exactly-once delivery with `pending`/`delivered`/
  `delivery-uncertain`, no redelivery, and mandatory rotation after an
  uncertain outcome is a correct fail-closed design; request identity reuse
  rules prevent replay and cross-existence disclosure. The phrase "dedicated
  authenticated TLS response" does not define whether this is the same
  listener, a distinct channel, or a response envelope; that underspecification
  is acceptable for a proposed contract only because any alternative requires
  explicit review.
- **Disposition:** accepted-as-is for the state machine; owner-question for the
  channel definition (decision C2).

### SF-8 (Low) 900-second token bound keeps SPEC-0020 authority intact

- **Contract section:** SPEC-0052 check 12 ("No SPEC-0020 amendment is
  proposed…").
- **Finding:** the cap is profile-bound (`0 < exp - iat <= 900`, immutable
  integer timestamps, recorded per token), does not alter canonical credential
  validation or disabled-identity semantics, and introduces no
  immediate-revocation architecture. The four identity boundaries (credential
  disable, membership removal, principal/project disable, agent fencing) are
  specified to be tested independently, preventing evidence conflation. No
  conflict with ADR-0166/SPEC-0020 was found.
- **Disposition:** accepted-as-is (decision C3/C5).

### SF-9 (Low) Doctor handoff security posture is sound; implementation precedes acceptance

- **Contract section:** SPEC-0052 doctor section; PR #1303 merge `d6a2d7b`.
- **Finding:** the projection carries no credentials (password-free peer DSN),
  fails closed on every invalid class, never infers SQLite, never substitutes
  environment values, and preserves root-only `o3kd.env`. The governance
  wrinkle is that the implementation merged (PR #1303, including installed-
  account projection-failure tests) while the contract text remains "a
  proposed minimum handoff contract, not implementation authorization".
  Security acceptance must therefore verify the merged behavior matches this
  contract rather than assume the contract describes the code.
- **Disposition:** requires-implementation-evidence (decision D2/D3).

### SF-10 (Info) "base-62" misnomer for the 64-character LVM alphabet

- **Contract section:** ADR-0193 §3; SPEC-0052 storage section.
- **Finding:** `0-9a-zA-Z!#` is 64 characters; "base-62" is wrong and could
  mislead a future grammar implementation or test vector. The accompanying
  regex is correct.
- **Disposition:** requires-amendment (A.3 item 1).

### SF-11 (Info) Historical proposal diverges from ADR-0194 and is not marked superseded

- **Contract section:** `docs/archive/proposals/ADR-0191-remote-ea-enrollment-amendment.md`
  (`554ba005…`) vs ADR-0194.
- **Finding:** three divergences: (i) the proposal stores "the opaque grant
  value … as a salted digest" while ADR-0194 makes `grant_id` a non-secret
  durable identifier and stores only the bootstrap credential as a verifier;
  (ii) the proposal rejects credential reuse "after successful `init`" while
  ADR-0194 permits exact-tuple `issue` retrieval after certificate binding;
  (iii) the proposal issues with "the same authenticated installation
  bootstrap authority" while ADR-0194 uses the per-attempt credential remotely
  and reserves the bootstrap secret for the local workflow. An unmarked
  superseded proposal invites implementation against stale authority.
- **Disposition:** requires-amendment (B.3 item 3 — prepend a supersession
  note naming ADR-0194 as authoritative).

### SF-12 (Info) ADR-0194's governance self-disclosure is exemplary and accurate

- **Contract section:** ADR-0194 threat-analysis traceability note.
- **Finding:** the ADR records that on protected source `8a4605e7` "the only
  recorded approval on that PR was by its author" and that checks 6 and 11 are
  `BLOCKED`, not PASS. This matches the merge history (`8a4605e7` = PR #1300)
  and preserves the ADR-0191 §6 distinction between review input and
  independent human review. No correction needed.
- **Disposition:** accepted-as-is.

## Summary of dispositions

| Finding | Severity | Disposition |
|---|---|---|
| SF-1 rate-limit posture contradiction | Medium | requires-amendment (B.3 item 1) |
| SF-2 `422` surface mismatch | Medium | requires-amendment (B.6/B.3 item 2) |
| SF-3 delivery-channel trust open | Medium | owner-question (B2) |
| SF-4 host-attestation exclusion | Medium | owner-question (B3) |
| SF-5 advisory-lock fencing limit | Low | owner-question (A1/A5) |
| SF-6 projection TOCTOU controls | Low | accepted-as-is |
| SF-7 secret-delivery state machine | Low | accepted-as-is + owner-question (C2) |
| SF-8 900-second bound vs SPEC-0020 | Low | accepted-as-is |
| SF-9 doctor implementation precedes acceptance | Low | requires-implementation-evidence (D2/D3) |
| SF-10 base-62 misnomer | Info | requires-amendment (A.3 item 1) |
| SF-11 stale proposal not superseded | Info | requires-amendment (B.3 item 3) |
| SF-12 governance self-disclosure | Info | accepted-as-is |

## Non-assertion

This package is automated analysis input only. It asserts no acceptance, no
security approval, no PASS, and no residual-risk sign-off. The focused
independent human technical/security review required by ADR-0191 §6 remains
outstanding for every package in the companion amendment at the reviewed
historical baseline. ADR-0196 supersedes that separate review prerequisite for
the EA campaign; no qualified independent security acceptance is claimed.
