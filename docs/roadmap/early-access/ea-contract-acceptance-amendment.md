# EA contract-acceptance amendment (consolidated)

Status: **Historical proposal — its contract dispositions were superseded by
accepted ADR-0193, ADR-0194 and SPEC-0052; ADR-0196 removes its separate EA
independent-review prerequisite. This document asserts no acceptance and is
not an active gate.**
Baseline: protected `main` `d6a2d7b6256dd0efe758639cbb988f9f86ecd67e`
Campaign: Early Access adoption epic, issue [#1241](https://github.com/o3kio/o3k/issues/1241)
Prepared by: Kimi Code coding agent (automated analysis) — explicitly NOT an
independent human review under ADR-0191 §6.

This amendment consolidates, into one protected decision artifact, the
acceptance packages for the four proposed EA contracts that currently gate the
SPEC-0052 evidence gate:

- **Package A** — ADR-0193 EA installer-managed native-storage transaction;
- **Package B** — ADR-0194 authenticated remote EA host enrollment and bounded
  remote host lifecycle;
- **Package C** — SPEC-0052 check 12 native administrative IAM and bounded
  token authority (with the SPEC-0044 EA qualification extension);
- **Package D** — the installed-doctor database-profile handoff.

Governance basis:

- ADR-0191 (Accepted) §6 requires focused independent technical/security
  review for security architecture changes; agent and automated findings are
  input only and do not count as independent human review.
- ADR-0190's interim single-maintainer substitution expired 2026-11-30 and, per
  ADR-0191 §6 and ADR-0190's own supersession note, does not apply to EA.
  No document here invokes it.
- ADR-0194 records that its only PR approval was by its author; generic or
  empty GitHub approvals do not establish contract acceptance and are not
  claimed anywhere in this amendment.
- Each source below is identified by repository path **and** git blob SHA at
  the baseline commit `d6a2d7b` (`git rev-parse d6a2d7b:<path>`), so the
  protected decision binds exact reviewed content.

How to use this document: for each package, the owner and the independent
reviewers must record a decision (accept / amend-and-accept / reject) against
the numbered decisions. The doc-level amendments needed to resolve known
findings are pre-drafted in each package's "Amendment text" block and in
§"Cross-cutting amendments". Applying them and flipping any Status field is
part of the protected acceptance action, not of this proposal.

---

## Package A — ADR-0193 installer-managed native storage

### A.1 Reviewed source identity

| Document | Path | Blob SHA at `d6a2d7b` |
|---|---|---|
| ADR-0193 (Proposed) | `docs/adr/ADR-0193-proposed-ea-installer-managed-native-storage.md` | `55276b10303b46a5968553240a35216d8b56524c` |
| SPEC-0052 proposed sections ("Owner-approved proposed amendment", "Proposed ADR-0193 acceptance detail") | `docs/specs/SPEC-0052-early-access-profile-and-acceptance.md` | `1b54e32ad7e5233e9cd7b88ad8fdba86fc951637` |
| PR #1304 acceptance handoff | `docs/roadmap/early-access/adr-0193-acceptance-amendment-handoff.md` | `f4ae689b58a85cf9d0380525769c11ba5eec4d07` |
| Storage authority being amended | `docs/specs/SPEC-0027-native-persistent-storage-v1.md` | `ca3fe1c39fbb3ef7fc3f1a64955ac229cf722b42` |
| Storage ADR being amended | `docs/adr/ADR-0169-native-persistent-storage-and-o3k-storage-boundary.md` | `033c87e7208d92a7c85adbc94908fe86d4f13d0c` |

### A.2 Decisions the reviewer must make

The ADR names these decisions explicitly; they are restated here so the
protected decision record can answer them one by one:

- **A1 (race boundaries).** ADR-0193 threat-analysis preamble: "independent
  reviewers must resolve whether the stated recheck and transaction-locking
  boundaries close device replacement/concurrent-installer races". The lock is
  an installation-scoped advisory `flock` that serializes O3K installers only
  and "does not claim to fence an unrelated privileged LVM writer"; identity
  and blank-state rechecks repeat after lock acquisition and immediately
  before each mutation (§2, §3, §3.2). Decision needed: accept that the
  recheck plus fail-closed post-mutation observation is the EA minimum, or
  name a replacement boundary with equivalent negative evidence.
- **A2 (evidence sufficiency).** Same preamble: "whether the evidence is
  sufficient for every PV/VG/thin-pool identity and unknown-outcome case".
  Current campaign evidence (candidate `716aae26`) is self-recorded as
  incomplete: remaining PV/VG/thin-pool identity and ambiguity cases are open,
  and the seven-boundary #1268 evidence is from `64a99576`, not the current
  candidate. Decision needed at acceptance time against the final exact
  candidate evidence manifest.
- **A3 (provider-scope handoff authority).** ADR-0193 §3.1: "A reviewer must
  decide whether this existing local configuration handoff is an acceptable
  authenticated authority boundary". This concerns the root:`o3k` mode-`0640`
  atomically published `o3k-storage-scope-v1` projection consumed by the
  in-process provider running as `o3k:o3k`, including its `O_NOFOLLOW`/
  bounded-read/fstat-pairing TOCTOU controls.
- **A4 (provider failure categories).** ADR-0193 §3.1: "which exact provider
  failure category is required for each record-invalid case; this amendment
  does not claim that decision has been made." The candidate categories named
  are `ForeignResource`/`Unavailable` for missing, stale, malformed,
  duplicate, unreadable, permission-invalid, artifact-mismatched,
  installation-mismatched, or membership-ambiguous records; the per-case
  mapping must be decided, not inferred.
- **A5 (minimum contract).** ADR-0193 §3.2 recommended reviewer decision:
  accept the §3.2 lock, durability, output-grammar, UUID, and
  disposable-rebuild boundaries "as the minimum EA contract", or reject by
  "naming the replacement lock, durability, output grammar, or
  destructive-action boundary and providing equivalent negative evidence; no
  implementation may proceed on an unstated alternative."
- **A6 (SPEC-0027 reconciliation).** ADR-0193 §1 makes the installer the sole
  authority that publishes the PV, VG, and thin pool, while SPEC-0027's
  provider contract expects an explicitly configured dedicated VG and lets the
  *protected LVM gate* (not the installer) provision one. ADR-0193 declares it
  amends ADR-0169/SPEC-0027 but the SPEC-0027 text is not amended in-tree.
  Decision needed: record the reconciling wording (drafted in A.7) so the EA
  profile has exactly one LVM provisioning authority.
- **A7 (editorial).** "Seven base-62 groups" (ADR-0193 §3; mirrored in
  SPEC-0052) misnames the alphabet: `0-9a-zA-Z!#` has 64 characters. Amendment
  text: "seven groups over the 64-character LVM alphabet
  `0-9a-zA-Z!#` (`6-4-4-4-4-4-6`)".
- **A8 (baseline labeling).** The PR #1304 handoff records
  "Baseline: protected `main` `940c12d7`", but ADR-0193 §3.1/§3.2 entered in
  the same PR #1304 (`b1cc291f`) and does not exist at `940c12d7`. The reviewed
  identity for this package is the blob SHA table above, not the handoff's
  baseline label.

### A.3 Amendment text (to apply at acceptance)

1. ADR-0193 §3 (and the SPEC-0052 mirror): replace "seven base-62 groups"
   with "seven groups over the 64-character LVM alphabet `0-9a-zA-Z!#`
   (`6-4-4-4-4-4-6`)".
2. SPEC-0027 provider contract: add one EA-profile sentence: "For the
   `o3k-early-access-v1` profile only, the authenticated installer may
   provision the dedicated VG/thin pool on one explicitly selected blank disk
   under ADR-0193's transaction contract; the provider continues to accept
   only that dedicated VG and proves ownership by the O3K-managed metadata
   marker. Non-EA profiles are unchanged."
3. Handoff document: annotate its baseline label to reference PR #1304 merge
   `b1cc291f` / blob `55276b10303b46a5968553240a35216d8b56524c` as the
   reviewed identity, or state that `940c12d7` labels only the pre-amendment
   merge.
4. ADR-0193 §3.1: after the owner/reviewer decides A3/A4, record the accepted
   authority-boundary statement and the per-case failure-category mapping in
   `contracts/installer-v1.yaml` when it publishes the accepted inputs
   (per the PR #1304 required-files list).

### A.4 Historical pending statement

At this proposal's baseline ADR-0193 remained **Status: Proposed**. No storage
acceptance, RC2 or release claim, or SPEC-0052 check 3/14/16 credit was asserted
by this package. The owner has since accepted ADR-0193; ADR-0196 removes the
separate EA independent-review prerequisite. The negative and evidence gates
in ADR-0193 §4 and SPEC-0052 remain authoritative.

---

## Package B — ADR-0194 remote enrollment and bounded host lifecycle

### B.1 Reviewed source identity

| Document | Path | Blob SHA at `d6a2d7b` |
|---|---|---|
| ADR-0194 (Proposed) | `docs/adr/ADR-0194-authenticated-remote-ea-host-enrollment.md` | `c2c9521c67e9a940f0fca9357cd6844821389171` |
| Companion OpenAPI contract (proposed) | `contracts/openapi/remote-enrollment.yaml` | `99aceeae68b549635b04bf6742a2a71b3fa7595d` |
| SPEC-0052 §2 and "Proposed ADR-0194 EA dependency decision" | `docs/specs/SPEC-0052-early-access-profile-and-acceptance.md` | `1b54e32ad7e5233e9cd7b88ad8fdba86fc951637` |
| Amended agent-identity ADR | `docs/adr/ADR-0188-stable-host-compute-and-network-agent-identity-separation.md` | `df8dc0bf1ad52db21661c762a8e499a6a0ae79e6` |
| Superseded direction input (divergent, see B.3) | `docs/archive/proposals/ADR-0191-remote-ea-enrollment-amendment.md` | `554ba005b00bf23e52833fda88c54b2656860056` |

### B.2 Decisions the reviewer must make

- **B1 (listener exposure and abuse controls).** ADR-0194 threat table: "Review
  whether exposure limits and abuse controls are sufficient; this proposal
  does not claim rate limiting or denial-of-service resistance." The companion
  schema documents `429` on `init`, and the implementation sequence (step 4)
  requires "bounded request sizes, expiry, attempt limits, and a configured
  management-network allowlist". Decision needed: accept bounded
  credential-guessing controls (attempt limits/`429`) as in-contract while
  explicitly remaining silent on DoS resistance — and align the ADR wording so
  the three documents do not contradict each other.
- **B2 (credential-delivery trust).** Threat table: "Review the trust and
  compromise assumptions of the out-of-band delivery channel." The
  per-attempt bootstrap credential is delivered through the operator/install
  channel, stored owner-only on the target, and never logged; the controller
  keeps only a salted verifier. Decision needed: accept the operator channel
  as the EA provisioning boundary, or require an added integrity mechanism.
- **B3 (host integrity exclusion).** Threat table: "Review whether the EA
  claim intentionally excludes measured boot/host attestation and physical-
  host identity." mTLS proves possession of the bound private key, not host
  integrity; capabilities are self-declared. Decision needed: record the
  attestation exclusion as an explicit EA limitation in the operator material
  (SPEC-0052 §10) if accepted.
- **B4 (authorization matrix).** Threat table: test wrong installation/site/
  host role, disabled profile, non-root/local-channel denial, remote
  issuance/revocation attempts, changed tuple, cross-install credential use;
  verify audit of operator outcome without credential bytes. No
  implementation or matrix evidence exists yet; acceptance binds this
  evidence.
- **B5 (revocation with durable provider intent).** ADR-0194 transport
  section: if no provider-operation intent exists, revocation marks credential
  and grant `revoked` and `join` is rejected before provider mutation; if an
  intent is durable, revocation preserves it and an applied mutation is
  reconciled as an enrollment, "never described as rolled back". Decision
  needed: confirm this split disposition as the check-11 contract.
- **B6 (error-surface alignment).** ADR-0194 defines `422` for
  certificate/CSR/epoch binding mismatch; the OpenAPI contract documents
  `422` only on `replace`. Decision needed: either document `422` on
  `issue`/`join` or scope the ADR's `422` sentence to the operations that
  return it; the protected acceptance records the choice.
- **B7 (bounded lifecycle).** Confirm the drain/remove/replace contract —
  durable scheduling exclusion, blocker-terminal removal gate, two-identity
  fencing, `unknown`-never-Ready rule — as the check 6/11 acceptance contract,
  including the six executable negative criteria (a)–(f) in ADR-0194.
- **B8 (proposal-doc supersession).** The older proposal doc
  (`554ba005…`) diverges from ADR-0194: it stores "the opaque grant value …
  as a salted digest" (ADR-0194: `grant_id` is a non-secret durable database
  identifier; only the bootstrap credential is a verifier), it rejects
  credential reuse "after successful `init`" (ADR-0194 allows exact-tuple
  `issue` retrieval after binding), and it issues with "the same authenticated
  installation bootstrap authority" (ADR-0194: remote `issue` uses the
  per-attempt credential). Decision needed: mark the proposal as a historical
  input superseded by ADR-0194.

### B.3 Amendment text (to apply at acceptance)

1. ADR-0194 threat table row 1: replace "this proposal does not claim rate
   limiting or denial-of-service resistance" with "bounded credential-attempt
   limits and a `429` result are part of this contract; flood resistance and
   denial-of-service hardening remain out of EA scope".
2. `contracts/openapi/remote-enrollment.yaml`: after the B6 decision, either
   add `422` responses to `/o3k/v1/bootstrap/issue` and `/o3k/v1/bootstrap/join`
   or record in the ADR that `422` is returned only where the schema documents
   it.
3. `docs/archive/proposals/ADR-0191-remote-ea-enrollment-amendment.md`: prepend a
   status note — "Status: historical input to ADR-0194. Where this proposal
   and ADR-0194 differ, ADR-0194 is authoritative. Not an accepted contract."
4. SPEC-0052 §10 operator material (at B3 acceptance): add "EA remote
   enrollment authenticates the enrolled host's installation-scoped identity;
   it does not attest host integrity or measured boot, and declared
   capabilities are operator-visible inventory, not a security guarantee."

### B.4 Pending statement

ADR-0194 remains **Status: Proposed**; the listener stays disabled, remote
enrollment stays fail-closed, and SPEC-0052 checks 6 and 11 remain
`BLOCKED`/`NOT_RUN` as the ADR itself records. No acceptance, implementation
authorization beyond the already-merged Proposed text, or qualification claim
is asserted by this package.

---

## Package C — SPEC-0052 check 12 native administrative IAM

### C.1 Reviewed source identity

| Document | Path | Blob SHA at `d6a2d7b` |
|---|---|---|
| SPEC-0052 "Check 12 IAM qualification contract" | `docs/specs/SPEC-0052-early-access-profile-and-acceptance.md` | `1b54e32ad7e5233e9cd7b88ad8fdba86fc951637` |
| SPEC-0044 "EA qualification extension (protected contract required)" | `docs/specs/SPEC-0044-native-iam-governance-v1.md` | `2a8efad24196f6570b8ca8dbbcc3c198e39ebbe4` |
| Canonical IAM authority | `docs/specs/SPEC-0020-keystone-trust-catalog-and-auth-context.md` | `55d81be57c1c0d5aa4d70794e0d29524b9afe058` |
| IAM boundary ADR | `docs/adr/ADR-0166-o3k-iam-and-keystone-compatibility-boundary.md` | `91fa8117082b9e98f29b673ff096f8edb110dbbe` |

### C.2 Decisions the reviewer must make

- **C1 (workflow and actions).** Accept the bounded system-scoped native
  workflow (create enabled project/principal, register credential, issue
  project-scoped token, assign/remove membership, disable identity) with the
  registered actions `governance:ManageProject`, `governance:ManagePrincipal`,
  `governance:ManageCredential`, `governance:IssueProjectToken`,
  `governance:DisableIdentity` on the `governance:governance` resource type,
  membership remaining under `governance:ManageAssignment`. The contract
  states this extends canonical O3K governance and adds no Keystone
  administration routes; the reviewer confirms that boundary against
  ADR-0166/SPEC-0020.
- **C2 (one-time secret delivery).** Accept the proposed delivery protocol —
  new credential secret returned exactly once over a dedicated authenticated
  TLS response, durable record holding only a verifier/reference and delivery
  state (`pending`/`delivered`/`delivery-uncertain`), no redelivery, explicit
  rotation/revocation after an uncertain outcome, and any alternative channel
  requiring explicit architecture and security review. The reviewer decides
  whether "dedicated authenticated TLS response" needs a more precise channel
  definition before implementation.
- **C3 (900-second profile cap).** Accept the EA access-token bound
  `0 < exp - iat <= 900` seconds as a SPEC-0052 profile authority without a
  SPEC-0020 amendment, keeping SPEC-0020 authoritative for credential
  validation, disabled-identity rejection, scope checks, and the absence of a
  general immediate-revocation guarantee. Any future change to canonical
  identity semantics requires a separate SPEC-0020 amendment.
- **C4 (first-operator provisioning).** The contract requires an enabled
  durable `operator_assignments` record with the `operator-console` profile
  and effective `System` scope, but neither SPEC-0052 nor SPEC-0044 states how
  the first such record is established on a fresh install. The reviewer must
  require implementation evidence (or an accepted sentence) that the
  installer's administrator credential bootstrap establishes this record
  without a parallel IAM store or authentication bypass.
- **C5 (independent identity-boundary tests).** Accept the executable split:
  credential disable (blocks new issuance; existing token retains bounded
  authority), membership removal (new scopes blocked; role re-derivation;
  owner-scoped token authority bounded by recorded expiry, at most 900 s),
  principal/project disable (immediate rejection per SPEC-0020), and agent
  fencing (tested independently of token behavior). The reviewer confirms the
  four boundaries cannot be conflated in evidence.

### C.3 Amendment text (to apply at acceptance)

1. SPEC-0044 extension section: after the C4 decision, add the first-operator
   provisioning sentence (for example: "On EA install, the authenticated
   installer records the initial `operator_assignments` row for the created
   administrator principal through the same governance store; this bootstrap
   writes no Keystone-compatible administration route and is itself audited."),
   or attach the issue/PR that proves it.
2. No other text changes: the SPEC-0020 non-amendment posture and the
   `NOT_RUN` status of check 12 stand until the protected decision.

### C.4 Pending statement

Check 12 remains `NOT_RUN`/blocked. No IAM acceptance, no token-lifetime
change to canonical SPEC-0020 semantics, and no pass claim is asserted by this
package.

---

## Package D — installed-doctor database-profile handoff

### D.1 Reviewed source identity

| Document | Path | Blob SHA at `d6a2d7b` |
|---|---|---|
| SPEC-0052 "Proposed installed-doctor database-profile handoff" | `docs/specs/SPEC-0052-early-access-profile-and-acceptance.md` | `1b54e32ad7e5233e9cd7b88ad8fdba86fc951637` |
| Merged implementation (conformance to be verified, see D2) | PR #1303 merge `d6a2d7b` | `d6a2d7b6256dd0efe758639cbb988f9f86ecd67e` |

### D.2 Decisions the reviewer must make

- **D1 (handoff contract).** Accept `/etc/o3k/doctor-profile.json`
  (root:`o3k`, mode `0640`, strict `o3k-doctor-profile-v1` schema,
  password-free local-socket PostgreSQL DSN present only for PostgreSQL,
  atomic write/fsync/rename, ownership-ledger record) as the EA doctor
  handoff, including fail-closed behavior: doctor never infers SQLite, never
  substitutes process-environment values, and fails redacted on missing,
  unreadable, malformed, duplicate-key, unknown-field, symlinked, wrong-owner,
  wrong-mode, inconsistent, or secret-bearing projections.
- **D2 (implementation-before-acceptance reconciliation).** PR #1303 merged
  the doctor projection implementation (including installer handoff and
  installed-account validation) while this section remains a "proposed minimum
  handoff contract, not implementation authorization". The reviewer must
  either verify the merged implementation conforms to the proposed contract
  and record that verification, or amend the contract to the merged behavior
  through the same protected decision. This reconciliation is a precondition
  for treating the doctor handoff as accepted.
- **D3 (installed acceptance).** Bind the installed-account acceptance run:
  valid SQLite and PostgreSQL projections recognized as `o3k`; every invalid
  projection class fails closed without printing contents or attempting a
  different backend; a valid PostgreSQL projection reaches peer
  authentication as `o3k`; an unreadable root-only `o3kd.env` causes no
  SQLite fallback; credential-bearing files retain protected permissions.

### D.3 Amendment text (to apply at acceptance)

1. SPEC-0052 doctor section: replace "This is a proposed minimum handoff
   contract, not implementation authorization or accepted normative behavior"
   with the recorded D2 outcome (accepted as implemented at `<merge/SHA>` and
   conformance-verified, or amended per decision).
2. No schema or permission relaxation is authorized by this package.

### D.4 Pending statement

The doctor handoff remains **proposed**. No acceptance and no check 15
diagnostics credit is asserted by this package.

---

## Cross-cutting amendments

The following doc-level findings are resolved by this amendment package and
must be applied together with the package decisions above (they are collected
here so one protected decision covers every known inconsistency):

1. **Alphabet misnomer** — Package A.7 (`base-62` → 64-character alphabet).
2. **SPEC-0027 reconciliation sentence** — Package A.3 item 2 (single EA LVM
   provisioning authority).
3. **Handoff baseline label** — Package A.3 item 3.
4. **ADR-0194 / OpenAPI 429 wording** — Package B.3 item 1.
5. **ADR-0194 / OpenAPI 422 mapping** — Package B.3 item 2 (decision B6).
6. **Proposal-doc supersession note** — Package B.3 item 3.
7. **Attestation-exclusion operator note** — Package B.3 item 4 (decision B3).
8. **First-operator provisioning sentence** — Package C.3 item 1 (decision C4).
9. **Doctor section status sentence** — Package D.3 item 1 (decision D2).

## Non-goals

- No Status field of any ADR or SPEC is changed by this document; none may be
  changed except through the protected acceptance decision this amendment
  feeds.
- No release, RC, check-pass, or product-support claim is made or implied.
- No code or contract-schema change is included; companion contract edits
  (`contracts/installer-v1.yaml`, `contracts/openapi/remote-enrollment.yaml`)
  are listed as acceptance-time amendments only.
- ADR-0190's expired interim route is not invoked; no manufactured approval is
  recorded anywhere in this package.
