# #433 release-claim acceptance audit

!!! info "Page metadata"
    - title: #433 release-claim acceptance audit
    - canonical_path: docs/architecture/433-release-claim-acceptance-audit.md
    - authority: historical
    - lifecycle: historical
    - claim_scope: evidence
    - audience: architect/security-reviewer, contributor, operator/admin
    - type: historical-record
    - domain: governance, cloud-kernel
    - service: cloud-kernel
    - related_adrs: ADR-0182, ADR-0184, ADR-0191, ADR-0196
    - related_specs: SPEC-0023, SPEC-0024, SPEC-0047, SPEC-0052
    - related_contracts: contracts/execution-boundaries.md, contracts/core-architecture-boundaries.toml
    - profile: repository snapshot at merge 2fb42887; governed claims live in compatibility/product-profiles.yaml and docs/status/current-state.yaml

## Audit identity and scope

- **Issue:** #433 — release-claim validation against compatibility evidence.
- **Audited tree:** branch `docs/433-acceptance-audit` at merge commit
  `2fb42887` (merged implementation `4019dc91`, PR #1409).
- **Audit posture:** docs-only governance audit. It does not modify the
  validator, tests, status claims, or release code, and it is not release,
  qualification, or execution evidence.
- **Authority consulted:** issue #433, `docs/status/current-state.yaml`,
  `compatibility/product-profiles.yaml`, `compatibility/openstack-targets.yaml`,
  `docs/compatibility/matrix.yaml`, the E2D gap register, and the checked-in
  CI/release wiring.

## Executive finding

**The #433 acceptance criteria are not fully closed.** The bounded
implementation provides substantial, deterministic enforcement for the
mechanical claim families and runs the same validator in CI and release
generation. However, three closure requirements remain incomplete:

1. Release generation (`packaging/make-release.sh` and the protected release
   workflow) runs the claim validator but does **not** invoke
   `packaging/release-gate.sh` or require its required evidence/approval
   artifacts (`--e2e`, `--install-ubuntu`, `--install-debian`, `--recovery`,
   `--benchmark`, `--human-review`, `--documentation`,
   `--candidate-evidence-manifest`). Claim drift fails closed, but absent
   candidate evidence or human-review approval does not fail release
   generation itself.
2. The validator checks that recorded `source_commit` values resolve in git
   history, but does not check evidence freshness, ancestry relative to the
   current commit, or the rejected-candidate commit set. Stale historical
   passed evidence on a resolvable commit is therefore not mechanically
   rejected by this validator path.
3. Public README, ROADMAP, E2D, and known-limitations statements remain
   hand-authored and are checked by targeted phrase/section/table
   reconciliation rules rather than generated from current state. That is the
   bounded "where practical" cross-check, not complete derivation.

Accordingly:

- `claim_reconciliation.status` remains **`not-executed`**.
- E2D-18 remains **`PARTIAL`**.
- General PostgreSQL support remains **planned**; the Early Access selection
  of PostgreSQL 16 under SPEC-0052 is profile-specific and is not a general
  support claim.
- Historical development, alpha, or run-bound external-Cinder evidence does
  not qualify a current `v0.4.1-rc.2` qualification candidate or any release.
  `release_context` continues to state that no current supported release or
  Early Access (`v0.4.1`) release exists and customer deployment is prohibited.
- **Recommendation: keep #433 open** until the residual gaps below are
  addressed.

## Requirement-to-enforcement map

The issue's remaining closure scope is mapped below to the single validator
extended by `4019dc91` (`scripts/validate-profile-state.py`) and the single
mutation/test harness (`tests/profile-state.sh`). No parallel claim database or
competing evidence vocabulary was introduced.

### 1. `volumev3` only advertised with satisfied external-service evidence

**Status: enforced for the governed profiles and public compatibility inputs.**

- Service identity/alias detection: `scripts/validate-profile-state.py:2500-2637`
  (`is_volumev3_service` at 2568-2637).
- Gating: `scripts/validate-profile-state.py:2639-2763`
  (`validate_volumev3_gating`) requires `volumev3` to stay in
  `external_hosted_services` with `service_ownership: external-hosted`, pinned
  Cinder and Tempest versions, the `openstack-service-testbed` profile, and
  passed portable, protected-component, and full-profile
  `service-testbed-live-profile` evidence. It rejects placement in the
  O3K-implemented catalog and advertisement under `native-rust-testlab`.
- Compatibility matrix cannot advertise O3K-implemented volume/Cinder
  operations: `scripts/validate-profile-state.py:2447-2466`.
- Positive/negative tests: `tests/profile-state.sh:230-541` (baseline pass,
  missing/degraded evidence failure, external-hosted ownership failure,
  native-profile placement failure, negative/pending wording failures), plus
  volumev3-specific regression examples in the mixed cross-family sections
  `6a-6i` (`tests/profile-state.sh:2224-4156`): split identity/version aliases
  at `2411-2443`, negative passed evidence at `2624-2655`, split API aliases
  at `2739-2777`, matrix volume claim at `2853-2869`, and negative-evidence
  synonyms at `3190-3255`.
- Governed source: `compatibility/openstack-targets.yaml:39-40,52-53`.

### 2. Nova advertised microversion range bounded by the verified contiguous range

**Status: enforced against the governed implemented window, including the
single narrow 2.89/attachment deviation.**

- Window and target checks: `scripts/validate-profile-state.py:2244-2342`
  enforce ordered contiguous `implemented_microversion_window`, sane
  advertised min/max/default, and advertised bounds inside the implemented
  window.
- Matrix checks: `scripts/validate-profile-state.py:2354-2434` reject compute
  microversions outside advertised bounds and only allow the narrow 2.89
  attachment GET deviation for the declared operations/profile/status with
  all required deviations (`113-124`, `2384-2405`).
- Positive/negative tests: `tests/profile-state.sh:542-911` (excess advertised
  range rejected, in-window matrix entry accepted, non-allowlisted 2.89
  rejected, case/alias/below-min/above-max bypasses rejected).
- Governed source: `compatibility/openstack-targets.yaml:37,50` and
  `docs/compatibility/matrix.yaml:412-430`.

The validator enforces the declared governed `implemented_microversion_window`;
it does not independently re-verify server behavior for that window. That
verification remains compatibility-test ownership, and the validator prevents
advertised claims from exceeding the declared window and matrix entries.

### 3. Metadata HTTP not claimed while config-drive is the only proven mechanism

**Status: enforced across targets, matrix, status evidence, and public
projections.**

- Target catalog: compute `supported_extensions` and
  `unsupported_operations` checks at `scripts/validate-profile-state.py:2329-2352`.
- Compatibility matrix operation/field/service/deviations checks:
  `scripts/validate-profile-state.py:2467-2497`.
- Status evidence and public projections: `metadata_http_claim`,
  `metadata_http_claim_in_value`, and projection scans at
  `scripts/validate-profile-state.py:1090-1300`, `3095-3172`.
- Positive/negative tests: `tests/profile-state.sh:912-1384` (target catalog
  metadata extension/synonym rejection, README positive claim rejection,
  negated README accepted, matrix field/service/operation/deviations
  rejection, negation/grammar regressions).
- Governed source: `compatibility/openstack-targets.yaml:37,50`
  (`metadata-API` unsupported); known limitations retain config-drive as the
  proven mechanism.

### 4. PostgreSQL support requires named-profile adapter/conformance evidence

**Status: enforced for claim prerequisites and prose; general support remains
planned.**

- Registry rule and profile claims: `scripts/validate-profile-state.py:2766-2861`
  (`validate_postgresql_claims`) requires
  `may_be_claimed_supported_only_after_adapter_and_conformance: true`,
  rejects known non-claim postures only when they are not support claims,
  rejects unproven/blocker contradictions, and requires affirmative named
  passed adapter/conformance evidence matching the profile.
- Public/public-projection prose scans: `scripts/validate-profile-state.py:1638-1973`,
  `3115-3182`.
- Positive/negative tests: `tests/profile-state.sh:1385-1766` (claim on
  unproven profile rejected, claim with named-profile evidence accepted,
  unqualified README/prose claims rejected, negative/grammar regressions).
- Governed source: `compatibility/product-profiles.yaml:418-431`. Profile
  records retain non-claim postures (`planned`, `optional-not-required-for-demo`)
  at `compatibility/product-profiles.yaml:93,115,144,208,337`; the Early Access
  profile's PostgreSQL 16 requirement at line 383 is explicitly
  `support_is_profile_specific: true`.

### 5. Footprint claims require measured artifacts/budgets; #431 owns measurement

**Status: enforced; no profile currently claims a measured footprint.**

- Registry rule, measurement artifact, budget, source-commit, named-evidence,
  and public-projection checks: `scripts/validate-profile-state.py:2864-3055`
  (`validate_footprint_claims`), plus `claim_rules` at `3057-3084` and public
  status/prose checks at `3125-3159`, `3040-3054`.
- Positive/negative tests: `tests/profile-state.sh:1767-2223` (unqualified
  50 MB/guarantee claims rejected, qualified unmeasured target accepted,
  missing/unresolvable artifact and evidence mutations rejected, rounding/
  qualification regressions).
- Governed fixture artifact: `tests/fixtures/profile-state-footprint-measurement.json`.
- Governed posture: profiles use `unmeasured` or
  `unmeasured-target-approximately-50mb` (`compatibility/product-profiles.yaml:32,71,96,122,151,284,361,416`);
  the ~50 MB target remains unmeasured and not a guarantee.

### 6. README / ROADMAP / E2D / profile / catalog mechanical cross-checks

**Status: mechanically cross-checked "where practical"; not fully derived.**

- Claim reconciliation bounds and source inputs:
  `scripts/validate-profile-state.py:2141-2242`
  (`validate_claim_reconciliation`) hard-pins
  `claim_reconciliation.status == "not-executed"`, E2D-18 to `PARTIAL`,
  checks all six governed sources exist, checks every E2D status row in the
  gap register against current-state, and checks the README E2D table row
  coverage and E2D-18 disclosure.
- Public projection checks: `scripts/validate-profile-state.py:3086-3430`
  (`validate_public_claim_projections`) checks metadata, PostgreSQL,
  footprint, release/Early Access claims, governed milestone markers
  (`P15`, `P14`, `P13`, `P12-IAM`), release-context customer-deployment
  prohibition, and known-limitations reconciliation.
- Entry wiring: `scripts/validate-profile-state.py:3600-3609` calls all #433
  validators from `validate`; CLI/live-run wiring at `3583-3695`.
- Positive/negative tests: `tests/profile-state.sh:98-173` helpers and claim
  YAML setup, `176-182` governed baseline positive, `183-228` empty-YAML and
  fail-closed reconciliation/E2D promotion cases; mixed cross-family
  release/claim sections `6a-6i` at `tests/profile-state.sh:2224-4156`.
- CI wiring: `.github/workflows/ci.yml:283-287` runs Markdown link checks and
  `.github/workflows/ci.yml:309-310` runs `bash tests/profile-state.sh`.
- Residual: README/ROADMAP/E2D prose and tables are still hand-authored and
  protected by mechanical checks, not generated from one source. This is the
  remaining E2D-18 delta documented at
  `docs/architecture/p15-e2d-gap-register.md:521-548`, and
  `claim_reconciliation` is intentionally not promoted by this slice.

### 7. Release generation fails closed when required evidence/approval is absent

**Status: partially enforced — claim/profile drift fails closed, but the
release-gate evidence/approval artifacts are not required by release
generation.**

- Implemented claim preflight: `packaging/make-release.sh:34-40` requires a
  clean tree and runs `scripts/validate-profile-state.py --root "$ROOT_DIR"`
  before building or mutating output.
- Release workflow: `.github/workflows/release.yml:8-22` uses the
  approval-gated `release` environment; lines `28-43` verify the exact tag and
  clean source; lines `45-59` run same-commit release documentation
  verification; lines `61-70` install Python/PyYAML and build binaries; lines
  `72-108` package and verify the bundle. CI runs the full claim harness at
  `.github/workflows/ci.yml:309-310`.
- Deterministic positive/negative test: `tests/profile-state.sh:4202-4325`
  proves injected README release-claim drift causes `make-release.sh` to fail
  with a validator error before invoking cargo or creating `dist`; a restored
  valid tree proceeds past claim validation to the next gate without invoking
  cargo. It is covered by the CI harness at `.github/workflows/ci.yml:309-310`.
- Existing but unwired release gate: `packaging/release-gate.sh:22-49` requires
  artifacts including `--e2e`, `--install-ubuntu`, `--install-debian`,
  `--recovery`, `--benchmark`, `--benchmark-raw`, `--source-commit`,
  `--human-review`, `--documentation`, and
  `--candidate-evidence-manifest`; it rejects missing/malformed/stale/reused
  evidence (for example max age at `63-85`, rejected commit `952dcf9c...` at
  `64-69`, source/review binding at `314-340,423-424`). However neither
  `packaging/make-release.sh` nor `.github/workflows/release.yml` invokes it
  (search finds only the bundle copy at `packaging/make-release.sh:176`).
  `docs/RELEASE.md:242-254` documents it as a separate libvirt-alpha
  requirement. Because the gate consumes candidate binaries/bundle evidence,
  its natural insertion point is after packaging/bundle verification (and
  provenance/signing/self-verification) and before `gh release create`
  (`.github/workflows/release.yml:135` onward), or it needs an explicit
  accepted scope-out; the workflow currently goes directly to publication.
  Therefore absent candidate evidence or human-review approval does not stop
  release generation itself.

### 8. Human-readable known limitations derived/reconciled from governed state

**Status: reconciled by bounded section/phrase checks, not derived.**

- Governed section and phrase reconciliation:
  `scripts/validate-profile-state.py:3310-3430` requires the profile sections,
  config-drive/metadata wording, PostgreSQL planned/not-supported wording for
  native, unmeasured footprint target wording, external-hosted volumev3
  wording, small-edge no-release boundary, and P15.7 multi-host reconciliation,
  plus `4157-4178` test coverage in `tests/profile-state.sh`.
- P15.7 reconciliation test: `tests/profile-state.sh:4180-4200`.
- Residual: the document remains a hand-authored historical
  candidate-scoped document (`docs/releases/v0.2.0-alpha.1-known-limitations.md`).
  The validator rejects drift in its governed claims but does not derive it
  from current state; derivation remains an E2D-18 follow-up.
- Historical evidence qualification boundary: the document states at
  `docs/releases/v0.2.0-alpha.1-known-limitations.md:1-10,34-37` that it is
  candidate-scoped, not shipped, and historical evidence is stale after
  rejected-candidate remediation; `docs/status/current-state.yaml:64-81`
  records the rejected commit and no current release, and `388-396` records
  that run-bound real-Cinder evidence is not current-commit evidence. Neither
  qualifies `v0.4.1-rc.2` or any current release.

## Acceptance criteria mapping

| Acceptance criterion | Assessment | Evidence |
|---|---|---|
| Each claim family has a deterministic positive and negative test. | **Met for the enumerated mechanical families.** The harness uses deterministic `expect_pass`/`expect_fail` over fixture overrides without editing governed inputs. Release-gate artifact absence itself has no positive/negative release-generation test because it is not wired into generation. | `tests/profile-state.sh:98-173` helpers, `176-182` baseline positive, `183-228` empty/promotion fail-closed cases; families at `230-541` (volumev3), `542-911` (Nova), `912-1384` (metadata), `1385-1766` (PostgreSQL), `1767-2223` (footprint), `2224-4156` (mixed cross-family projections/regressions), `4157-4200` (known limitations/P15.7), `4202-4325` (release claim preflight). |
| README/roadmap/profile/catalog changes that exceed evidence fail CI/release generation. | **Met for governed mechanical claim/projection rules.** Drift is rejected by the same validator in CI and before `make-release.sh` build/output mutation. Unrestricted prose coverage beyond modeled rule families is not claimed. | CI `.github/workflows/ci.yml:309-310`; release `packaging/make-release.sh:38-40`; validator calls `scripts/validate-profile-state.py:3600-3609`; mutation test `tests/profile-state.sh:4202-4325`. |
| Missing/stale evidence fails closed rather than silently downgrading to a claim. | **Partially met.** Missing, non-passed, explicitly negative, pending, or unaffirmative evidence fails closed for the claim families. Staleness is not enforced by the validator: `commit_resolves` only checks that a commit exists in history (`scripts/validate-profile-state.py:793-804`, used at `3498-3500` and `2993-3004`), not ancestry/freshness; the separate release gate has age/rejected-commit checks but is not wired into release generation. | Positive/negative claim evidence tests throughout `tests/profile-state.sh:230-4156`; freshness checks only in unwired `packaging/release-gate.sh:63-85,559-562,764-767`. |
| P15.7 claim changes pass the same mechanism; no special-case bypass for P15. | **Met.** P15.7 evidence downgrade breaks inherited small-edge claim; P15 completion requires protected run URL matched in ROADMAP; known-limitations reconciliation is checked; promotion of `claim_reconciliation`/E2D-18 is rejected. | `scripts/validate-profile-state.py:3195-3229,3410-3429`; tests `tests/profile-state.sh:4180-4200`; status/source requirements `docs/status/current-state.yaml:8-20,88-115`; immutable hard bounds `scripts/validate-profile-state.py:2141-2242` tested at `tests/profile-state.sh:199-228`. |
| Closure includes an explicit audit mapping every original acceptance item to code/test/evidence. | **Met by this document**, but the audit does **not** prove full closure. Residual gaps remain open. | This document; issue #433. |

## Residual gaps and corrective direction

1. **Wire the evidence/approval gate into the release workflow at the correct
   stage, or explicitly scope it out by an accepted authority decision.**
   `packaging/release-gate.sh` consumes candidate binaries/bundle evidence, so
   it belongs in the protected release workflow after packaging/bundle
   verification and before `gh release create`
   (`.github/workflows/release.yml:135` onward), or it needs an explicit
   accepted scope-out. The current workflow goes from bundle
   verification/signing directly to publication without invoking the gate,
   and the current release path invokes only claim/profile validation plus
   workflow tag/docs checks. If "release generation fails closed when required
   evidence/approval is absent" means the candidate
   E2E/install/recovery/benchmark/human-review/documentation manifest set, the
   workflow must require it at that stage (for example by invoking or reusing
   the existing `packaging/release-gate.sh` checks), with deterministic
   missing/negative/positive tests. Until then, keep #433 open.
2. **Add evidence freshness/source-binding rejection to the claim validator
   (or reuse the release-gate rules).** Require evidence to bind to the
   advertised source commit/current candidate as required by the profile, and
   reject stale/rejected/run-bound evidence rather than only checking that a
   commit SHA resolves.
3. **Finish E2D-18 derivation or equivalent validation.** Keep
   `claim_reconciliation.status: not-executed` and E2D-18 `PARTIAL` until all
   status tables/projections are demonstrably derived or equivalently
   validated. This audit does not promote either status.
4. **Retain the profile-specific PostgreSQL boundary.** General PostgreSQL
   support remains `planned`; do not convert the Early Access PostgreSQL 16
   selection into a broader support claim without the required adapter and
   conformance evidence.

## Validation executed for this audit

All checks were run in `/root/git/o3k-wt-433-audit` on the audited tree before
this document was added; no cargo command was run, and no claim reconciliation
was executed or promoted.

- `python3 scripts/validate-profile-state.py` — passed:
  `Product-profile status validated: profile set, field contract, evidence
  vocabulary, native alpha isolation, source commits, release-tracker
  consistency, and #433 claim families all pass.`
- `bash tests/release-claims.sh` — passed: current release claim validation
  and regression checks.
- `python3 scripts/validate-current-release-claims.py` — passed.
- `bash tests/profile-state.sh` — passed, including P15 guards, PP.0
  contracts, all mutation/claim-family positive and negative cases, P15.7
  reconciliation, and release preflight fixture; final line:
  `Product-profile status governance tests passed`.
- `python3 scripts/check-markdown-links.py` — passed after adding this
  document: `Markdown link check passed: 529 Markdown files, 0 broken links.`

## Post-audit bounded follow-up (2026-12-23)

This section is appended after the original audit text above, which is
preserved as the historical audit record. This bounded follow-up does not close
#433 and does not promote any claim or evidence status.

- **Structured commit anchoring and rejected-candidate enforcement:**
  `scripts/validate-profile-state.py` validates the explicitly validated
  governed structured commit fields consumed by that validator fail-closed
  (top-level `source_commit`, `milestones.*.source_commit`,
  `profiles.*.source_commit`, `vertical_lifecycle` source/last-protected-run/
  completed-evidence-basis commits, and `footprint_evidence.source_commit`).
  Each value must be a full 40-character lowercase SHA that resolves in git,
  is not the permanently rejected historical libvirt candidate
  `952dcf9c4a1ae958996e4ae9444763e5524eddc5`, and is an ancestor of (or equal
  to) current HEAD. Historical anchored evidence remains accepted when it is a
  true ancestor. Deterministic positive and negative tests in
  `tests/profile-state.sh` cover the baseline historical ancestor evidence,
  rejected-candidate rejection across the validated fields, malformed/short/
  null/non-string SHAs, and a resolvable non-ancestor commit in a disposable
  fixture repository (including footprint evidence). Prose mentions of the
  rejected SHA and unrelated `fabric_v3_neutron_port_status` product/harness
  SHAs are not treated as governed structured source commits. Fields outside
  this validator path, including frozen-registry descriptive
  `o3k-demo-v1.fresh_install_evidence.source_commit` (the historical
  v0.4.0-rc.5 commit is not resolvable in this clone) and unrelated files such
  as `contracts/araf-compatibility-v1.yaml`, are intentionally not validated
  here and would require separate provenance reconciliation if desired.
- **Explicit release-gate scope boundary:** `docs/RELEASE.md` now states that
  `packaging/release-gate.sh` remains the historical libvirt-alpha candidate
  evidence/approval gate and is not the Early Access qualification or
  promotion gate. `v0.4.1-rc.N` remains qualification-only against published
  immutable rc artifacts; `v0.4.1` stages a signed draft, and final
  publication is gated by the protected `promote-ea-release.yml` /
  `packaging/promote-ea-release.sh` verification chain. Claim drift remains
  fail-closed before build, and same-commit documentation plus bundle/signature
  self-verification still precede publication. This documentation does not
  claim that the historical libvirt-alpha release-gate wiring is complete or
  required pre-publication for Early Access.
- **Status boundary unchanged:** `claim_reconciliation.status` remains
  `not-executed`, E2D-18 remains `PARTIAL`, and the full E2D-18 derivation
  remains not executed. No release, qualification, or closure claim is added.

## Non-claims

This audit is documentation only. It does not change runtime, release,
validation, or status behavior; does not create release evidence; does not
qualify any RC; does not assert that all prose in the repository is
mechanically covered; and does not close #433.
