# EA contract architecture review package

Historical review input: ADR-0196 removes the separate independent-review
prerequisite for EA. This analysis remains preserved as non-acceptance input;
it is not a qualified independent security acceptance or a current gate.

Status: **Review input only — NOT an acceptance decision.**
Reviewed baseline: protected `main` `d6a2d7b6256dd0efe758639cbb988f9f86ecd67e`
Campaign: Early Access adoption epic, issue [#1241](https://github.com/o3kio/o3k/issues/1241)
Companion document: [ea-contract-acceptance-amendment.md](ea-contract-acceptance-amendment.md)

## Reviewer identity and qualification

- **Reviewer identity:** Kimi Code coding agent (automated analysis) —
  explicitly NOT an independent human review under ADR-0191 §6.
- **Reviewer qualification statement:** automated code/documentation analysis
  agent operating on the public O3K repository at the reviewed baseline. It
  has no security-reviewer accreditation, no independent judgment authority,
  and produces findings that are input to — never a substitute for — the
  focused independent human technical/security review required by ADR-0191 §6
  for security architecture changes. ADR-0190's interim single-maintainer
  substitution (expired 2026-11-30) is not invoked.
- **Review method:** line-by-line reading of the proposed contract text at the
  blob SHAs below; cross-check against accepted authorities ADR-0165,
  ADR-0167, ADR-0169, ADR-0188, SPEC-0020, SPEC-0021, SPEC-0024, SPEC-0027,
  and `contracts/core-architecture-boundaries.toml`; conflict, ambiguity, and
  underspecification search. No code was executed or changed; no runtime
  behavior is claimed.

## Reviewed source identity

All content reviewed is exactly the git blob at baseline `d6a2d7b`
(`git rev-parse d6a2d7b:<path>`):

| Document | Path | Blob SHA |
|---|---|---|
| ADR-0193 | `docs/adr/ADR-0193-proposed-ea-installer-managed-native-storage.md` | `55276b10303b46a5968553240a35216d8b56524c` |
| ADR-0194 | `docs/adr/ADR-0194-authenticated-remote-ea-host-enrollment.md` | `c2c9521c67e9a940f0fca9357cd6844821389171` |
| SPEC-0052 (§2, §8, and all proposed sections) | `docs/specs/SPEC-0052-early-access-profile-and-acceptance.md` | `1b54e32ad7e5233e9cd7b88ad8fdba86fc951637` |
| SPEC-0044 (EA qualification extension) | `docs/specs/SPEC-0044-native-iam-governance-v1.md` | `2a8efad24196f6570b8ca8dbbcc3c198e39ebbe4` |
| remote-enrollment OpenAPI | `contracts/openapi/remote-enrollment.yaml` | `99aceeae68b549635b04bf6742a2a71b3fa7595d` |
| PR #1304 handoff | `docs/roadmap/early-access/adr-0193-acceptance-amendment-handoff.md` | `f4ae689b58a85cf9d0380525769c11ba5eec4d07` |
| Remote-enrollment proposal (historical) | `docs/archive/proposals/ADR-0191-remote-ea-enrollment-amendment.md` | `554ba005b00bf23e52833fda88c54b2656860056` |
| ADR-0191 / ADR-0190 (governance) | `docs/adr/ADR-0191-owner-directed-early-access-adoption-and-installation-trust.md` / `docs/adr/ADR-0190-pp6-interim-single-maintainer-review-gate.md` | `33845b01cd77be697cf4f905116f7dd39895a5b5` / `f2cd5b040ac5ad7f32496095e404e34f75b68d90` |
| ADR-0165 / ADR-0167 / ADR-0169 / ADR-0188 | under `docs/adr/` | `e40409edc6d113be8135e579b0ba2a47551fa7d` / `165bd4d8bde8a7f272a249a558dd7aa37a059218` / `033c87e7208d92a7c85adbc94908fe86d4f13d0c` / `df8dc0bf1ad52db21661c762a8e499a6a0ae79e6` |
| SPEC-0020 / SPEC-0021 / SPEC-0024 / SPEC-0027 | under `docs/specs/` | `55d81be57c1c0d5aa4d70794e0d29524b9afe058` / `ec53659f64118dcd0429993fe37a4a7602ec7719` / `e03b1d75dea6d258317266cc634b6c3bd6cd03e6` / `ca3fe1c39fbb3ef7fc3f1a64955ac229cf722b42` |
| Core architecture boundaries | `contracts/core-architecture-boundaries.toml` | `46ec842f2ffc7e973a231d83bf9ecd193de2a2b6` |

## Scope

Architecture review of the four proposed EA contracts consolidated in the
companion amendment: ADR-0193 (installer-managed native storage), ADR-0194
(remote enrollment + bounded lifecycle), SPEC-0052 check 12 (native
administrative IAM), and the doctor database-profile handoff. Security-specific
findings are in [ea-security-review-package.md](ea-security-review-package.md).

## Findings

Severity: High = blocks acceptance; Medium = must be resolved before or at
acceptance; Low = should be recorded; Info = editorial.

### AF-1 (Medium) Two LVM provisioning authorities for the EA profile

- **Contract section:** ADR-0193 §1 vs SPEC-0027 "Provider contract"
  (`ca3fe1c3…`).
- **Finding:** ADR-0193 §1 makes the authenticated installer "the sole
  authority that publishes the PV, VG, thin pool, installation ownership
  markers, and provider-scope tags". SPEC-0027 says `LvmStorageProvider`
  "accepts only a dedicated configured volume group", that the "protected LVM
  gate may provision" that VG, and that "operator deployments may provide an
  explicitly configured dedicated VG". ADR-0193 declares it amends SPEC-0027
  and ADR-0169, but no in-tree SPEC-0027 text reflects the amendment, so a
  reader of SPEC-0027 alone still sees the provider/gate — not the installer —
  as the provisioning path. The EA profile currently has two normative-looking
  provisioning authorities.
- **Disposition:** requires-amendment. Resolved by amendment A.3 item 2
  (single reconciling sentence restricting installer provisioning to
  `o3k-early-access-v1`), decision A6 in the companion amendment.

### AF-2 (Medium) Provider-scope handoff left as an open authority-boundary decision

- **Contract section:** ADR-0193 §3.1.
- **Finding:** the ADR itself defers two architecture decisions: whether the
  existing local configuration handoff is "an acceptable authenticated
  authority boundary" and "which exact provider failure category is required
  for each record-invalid case". The candidate categories
  (`ForeignResource`/`Unavailable`) are named only as a pair; the per-case
  mapping is unspecified. Until decided, provider behavior for invalid records
  is not contractually pinned.
- **Disposition:** owner-question (named reviewer decisions A3/A4). No
  amendment text is drafted here because the decision itself is the owner's.

### AF-3 (Low) Lock/recheck model's liveness posture must be confirmed as the EA minimum

- **Contract section:** ADR-0193 §2, §3, §3.2; handoff "Proposed normative
  wording".
- **Finding:** the transaction lock is advisory and installation-scoped; it
  serializes O3K installers but does not fence unrelated privileged writers.
  Integrity is closed by post-lock rechecks and fail-closed observation, but
  the resulting liveness guarantee for raced or ambiguous state is "blocked
  until operator-led disposable rebuild". That is a defensible EA minimum but
  is an architecture posture choice, not a derived fact; the ADR asks
  reviewers to resolve exactly this (device replacement/concurrent-installer
  races).
- **Disposition:** owner-question (decisions A1/A5).

### AF-4 (Low) Durable grant store is consistent with Cloud Kernel authority

- **Contract section:** ADR-0194 "Proposed protocol"; SPEC-0052 §2.
- **Finding:** the enrollment grant/attempt store adds a new durable
  controller-DB surface. This is consistent with ADR-0165 (control plane owns
  desired state and operation identity) and ADR-0167/SPEC-0052 (single active
  controller; PostgreSQL EA backend), and the migration rules are
  additive/versioned with no provider rewrite. No parallel canonical state is
  introduced; the issuer stays a root-only local Unix socket.
- **Disposition:** accepted-as-is.

### AF-5 (Medium) First System-scope operator record provisioning is unspecified

- **Contract section:** SPEC-0052 "Check 12 IAM qualification contract";
  SPEC-0044 "EA qualification extension".
- **Finding:** both documents require an enabled durable `operator_assignments`
  record (`operator-console` profile, effective `System` scope) as a
  precondition of every protected action, but neither states how the first
  such record comes to exist on a fresh EA install. Left unspecified, an
  implementation could quietly introduce a seeded parallel IAM path — exactly
  what the contract forbids ("must not introduce a parallel IAM store,
  database seeding, authentication bypass").
- **Disposition:** requires-implementation-evidence (decision C4; amendment
  C.3 item 1 drafts the acceptance sentence).

### AF-6 (Low) Doctor projection duplicates live service configuration

- **Contract section:** SPEC-0052 "Proposed installed-doctor database-profile
  handoff".
- **Finding:** `/etc/o3k/doctor-profile.json` is a second copy of effective
  service configuration (backend, data dir, listen address, provider fields,
  DSN). Drift between the projection and the live configuration is possible in
  principle; the contract mitigates it with "values must match the installed
  service profile" validation and regeneration on reinstall, and the file is
  non-secret. The residual is operational (a stale but well-formed projection
  fails closed only if values are validated against the installed profile —
  which the contract requires).
- **Disposition:** accepted-as-is, with D3's installed acceptance binding the
  match-validation evidence.

### AF-7 (Low) PR #1304 handoff baseline label does not identify the reviewed §3.1/§3.2 content

- **Contract section:** handoff header ("Baseline: protected `main`
  `940c12d7`").
- **Finding:** `940c12d7` is the merge before PR #1304; ADR-0193 §3.1/§3.2
  entered in PR #1304 itself (`b1cc291f`). The handoff's normative references
  to "ADR-0193 §3.2" therefore point at content that did not exist at its
  recorded baseline. The reviewed identity is the blob SHA table above.
- **Disposition:** requires-amendment (A.3 item 3 — annotate the baseline
  label).

### AF-8 (Info) ADR-0194 amendment of ADR-0188 is coherent

- **Contract section:** ADR-0194 header and "Bounded remote host lifecycle
  contract"; ADR-0188 (`df8dc0bf…`).
- **Finding:** enrollment binds a canonical agent ID + epoch and separates it
  from execution identities; removal fences the old tuple and never reuses the
  provider identity. This advances ADR-0188's separation rather than
  contradicting it; no display-name identity is introduced anywhere.
- **Disposition:** accepted-as-is.

## Summary of dispositions

| Finding | Severity | Disposition |
|---|---|---|
| AF-1 two LVM provisioning authorities | Medium | requires-amendment (A.3 item 2) |
| AF-2 handoff authority/failure-category open decisions | Medium | owner-question (A3/A4) |
| AF-3 lock/recheck liveness posture | Low | owner-question (A1/A5) |
| AF-4 durable grant store vs Cloud Kernel authority | Low | accepted-as-is |
| AF-5 first operator record provisioning unspecified | Medium | requires-implementation-evidence (C4) |
| AF-6 doctor projection drift surface | Low | accepted-as-is |
| AF-7 handoff baseline label mismatch | Low | requires-amendment (A.3 item 3) |
| AF-8 ADR-0188 amendment coherence | Info | accepted-as-is |

## Non-assertion

This package asserts no acceptance, no PASS, and no implementation
authorization. Its findings are automated analysis input to the owner and the
focused independent human reviewers named by ADR-0191 §6 at the reviewed
historical baseline. ADR-0196 supersedes that separate review prerequisite for
the EA campaign; no qualified independent security acceptance is claimed.
