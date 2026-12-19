# DOCS.0 documentation framework comparison and decision

Status: non-normative planning decision for issue
[#944](https://github.com/o3kio/o3k/issues/944). It selects the documentation
tooling candidate for DOCS.1; it is not an implemented site or CI behavior and
does not amend any ADR, SPEC, contract, or product claim.

Evaluation date: 2026-12-19. The comparison is based on the public feature and
license posture of the candidate projects. DOCS.1 must pin exact versions and
record licenses/notices in its dependency review; no candidate is claimed to
have been built or audited as a dependency tree yet.

## Candidates

1. **Docusaurus** (default candidate) — MIT-licensed Node.js/React static-site
   generator with MDX, native docs versioning, and a large plugin ecosystem.
2. **MkDocs Material** — Markdown-first Python static-site generator (MkDocs
   with the Material for MkDocs theme; core themes/tools under permissive
   licenses) with built-in offline client-side search and a small configuration
   surface. It lacks native multi-version support; versioned deployment relies
   on a pinned external companion such as `mike`. The paid/private Insiders
   features are out of scope.
3. **mdBook** — MPL-2.0 Rust documentation generator producing a self-contained
   static book with built-in search and minimal dependencies.

## Scoring

Scale: 1 (weak/expensive) to 5 (strong/cheap for O3K's needs). Scores are
qualitative planning judgments for this repository, not vendor benchmarks.
All candidates must satisfy the hard requirements in the binding implementation
constraints below; the score only chooses the smallest suitable implementation.

| Criterion | Docusaurus | MkDocs Material | mdBook | O3K fit notes |
|---|---:|---:|---:|---|
| Markdown / MDX | 5 | 4 | 4 | O3K needs structured Markdown, tables, code, and existing SVGs; React/MDX is not required. |
| Versioned / static builds | 5 | 3 | 2 | Docusaurus has native versioning; MkDocs Material also lacks native multi-versioning and relies on a pinned external companion (`mike` or equivalent) for versioned deployment; mdBook needs custom version-switcher glue. |
| Navigation / search | 4 | 5 | 3 | MkDocs Material has configurable nav and built-in offline search; Docusaurus local search needs an extra plugin; mdBook nav is book-shaped. |
| Diagrams | 5 | 4 | 3 | Existing O3K SVGs work everywhere; Mermaid is built-in/plugin-supported in Docusaurus/Material (Material must vendor/pin runtime assets offline if used), extra tooling for mdBook. |
| Code highlighting | 4 | 5 | 4 | All support highlighted code blocks; Material's build-time highlighting avoids a client-side highlighting dependency. |
| Generated-reference integration | 5 | 4 | 3 | Deterministic pre-build Markdown generation fits all; MDX components help Docusaurus, while mdBook needs preprocessors/custom glue for richer reference pages. |
| Deterministic CI / offline / no SaaS | 2 | 4 | 5 | Docusaurus brings a large Node dependency tree and default Algolia is SaaS (a local plugin is required); Material needs fonts/analytics disabled and Python versions pinned; mdBook is one small binary with built-in offline search. |
| Accessibility / mobile | 4 | 5 | 3 | Material has mature responsive navigation, keyboard/focus support, and theme auditability; Docusaurus is also strong; mdBook is serviceable but simpler. |
| Link checking | 5 | 4 | 4 | Docusaurus has built-in broken-link checks; Material `--strict` plus the existing source checker and a built-HTML checker covers all needs; mdBook relies on external checks. |
| GitHub Pages / static hosting | 5 | 5 | 4 | All emit static files; mdBook needs care with base paths/site layout. |
| Maintenance / supply-chain cost | 2 | 4 | 5 | Docusaurus has the largest runtime/dependency churn (Node/React/webpack/plugins); Material is moderate Python; mdBook is minimal Rust. |
| Apache-2.0-compatible usage / licensing | 5 | 5 | 4 | MIT/BSD-style core usage is straightforward with notices preserved; MPL-2.0 mdBook is usable as a separate build tool but adds file-level notice/review overhead if modified or vendored. |
| **Total (unweighted)** | **51** | **52** | **44** | Material leads narrowly (52 vs 51) on fit; mdBook loses on versioned builds/extension/accessibility. |

## Decision

**Select MkDocs Material as the documentation framework for DOCS.1.**

Rationale:

- O3K's documentation is Markdown-first with existing SVG diagrams, long tables,
  schemas, and generated projections. It does not need React pages or MDX
  components.
- Material is the smallest candidate that still meets the complete must-have
  set: offline client-side search, configurable persona-oriented navigation,
  built-in code highlighting, static builds, straightforward Python pre-build
  generation for references and LLM projections, and a well-established pinned
  external companion (`mike` or equivalent) if versioned deployment is needed.
  Material also lacks native multi-versioning; DOCS.1 must record the
  companion's exact version and license if it is used.
- It avoids the larger Node/React dependency and upgrade surface of Docusaurus,
  while mdBook lacks native versioned documentation and would require custom
  navigation/versioning/accessibility work that exceeds the tool's savings.
- Python is already used for repository validation scripts and CI, so the
  build runtime adds no new language ecosystem. Docusaurus would add a second
  JavaScript toolchain (the repository currently uses Node only for the
  packaging worker test).
- All selected core components are usable under Apache-2.0-compatible terms.
  Material's paid/private Insiders features are explicitly excluded, and any
  dependency license/notice review must pass the repository's existing
  supply-chain policy before DOCS.1 merges.

This is a tooling decision recorded in the repository plan; **no new ADR is
required** because it does not change product authority, security/privacy
rules, architecture, release criteria, or public contracts. If DOCS.1 discovers
that the chosen tool fails a must-have or that the documentation site becomes a
repository-wide governance/release gate beyond publishing checks, stop and open
an explicit amendment/ADR discussion rather than silently switching frameworks.

## Binding implementation constraints for DOCS.1

1. **Source of truth unchanged.** Build from the repository Markdown sources and
   existing authority collections. Do not copy normative text into a second
   editable docs tree, and do not move accepted ADR/SPEC/contract files.
2. **Minimal pinned stack.** Use MkDocs plus Material core; if versioned
   deployment is required, use an explicitly pinned external versioning
   companion (for example `mike`) and record its exact version and license in
   the lockfile/notice review. Commit a lockfile with exact versions (and
   hashes where supported), review licenses/notices, and avoid plugins that
   duplicate existing link/classification checks. Do not use Insiders or paid
   plugins.
3. **No SaaS / no remote runtime fetches.** Disable analytics, external comment
   systems, remote font/CDN loading (`font: false` or equivalent), and any
   remote search service. Search and navigation must work offline from the
   static build. If Material Mermaid diagram support is enabled, vendor or pin
   the Mermaid runtime and assets into the static build with no CDN/remote
   fetch, or use pre-rendered SVG; diagrams must work offline. Build must
   succeed without network access once locked dependencies are present.
4. **Deterministic offline CI.** Pin the build runtime/dependencies, set a
   deterministic timezone/locale where relevant, use `mkdocs build --strict`,
   and verify two clean builds produce identical output or a deterministic
   digest manifest. Exclude build output from commits unless DOCS.5 explicitly
   commits a generated projection.
5. **Persona navigation.** Configure the home/nav around the six journeys in
   [audit.md](audit.md) covering all required functional personas through the
   explicit mappings there, and keep `docs/README.md` as the repository map.
   The site must not become a second authority hierarchy.
6. **Link and quality gates.** Keep
   `scripts/check-markdown-links.py` as the source-level check. Add a
   built-site link/anchor check and a11y/mobile smoke check (keyboard
   navigation, skip link, landmarks, color contrast, responsive nav) using
   pinned/minimal tooling; classify any new script/test in
   `docs/maintainability/test-script-classification.json` and update
   `tests/ci-workflow.sh` if CI assertions change.
7. **Hosting.** Produce a static artifact suitable for GitHub Pages or any
   static host with a configurable base path. Publishing/deployment remains a
   separate reviewed step; DOCS.1 must not claim a deployed site or public
   support surface before the workflow and owner approval exist.
8. **Generated surfaces deferred.** `/llms.txt`, `/docs-index.json`, and
   optional `/llms-full.txt` are generated by DOCS.5 into the static output
   using the rules in [audit.md](audit.md); DOCS.1 only provides the build hook
   and deterministic staging directory.
9. **Fallback guard.** If a must-have cannot be met with the minimal pinned
   stack, record the failing criterion and stop for review; do not silently add
   a heavy framework or bypass no-SaaS/determinism rules.
