# Documentation site scaffold and checks

!!! info "Page metadata"
    - title: Documentation site scaffold and checks
    - canonical_path: docs/documentation/site.md
    - authority: explanatory
    - lifecycle: current
    - claim_scope: current
    - audience: contributor, architect/security-reviewer, deployer/SRE, agent/LLM
    - type: guide
    - domain: governance, deployment
    - service: cloud-kernel
    - related_adrs: ADR-0154, ADR-0165
    - related_specs: SPEC-0024
    - related_contracts: contracts/execution-boundaries.md
    - profile: publication tooling; not a product profile or support claim

Status: non-normative publication tooling description for issues
[#1387](https://github.com/o3kio/o3k/issues/1387) (DOCS.1),
[#1388](https://github.com/o3kio/o3k/issues/1388) (DOCS.2),
[#1389](https://github.com/o3kio/o3k/issues/1389) (DOCS.3),
[#1390](https://github.com/o3kio/o3k/issues/1390) (DOCS.4),
[#1391](https://github.com/o3kio/o3k/issues/1391) (DOCS.5), and
[#1392](https://github.com/o3kio/o3k/issues/1392) (DOCS.6). This describes a
derived static-site projection of the repository Markdown sources. It is not a
deployed site, a public support claim, or a second authority hierarchy; the
DOCS.6 record explicitly keeps `site_deployed: false`.
[`AGENTS.md`](../../AGENTS.md), [`docs/NORMATIVE_SOURCES.md`](../NORMATIVE_SOURCES.md),
accepted ADRs/specs/contracts, and governed profile/claim records remain the
only authority sources. [`docs/README.md`](../README.md) remains the repository
documentation map.

## What is built

The selected framework is MkDocs Material as decided in
[framework-decision.md](framework-decision.md). The build is configured by the
root [`mkdocs.yml`](../../mkdocs.yml) and orchestrated by
[`scripts/docs/build-site.py`](../../scripts/docs/build-site.py).

`build-site.py` does not create a second editable docs tree or move accepted
sources. For each build it:

- stages a temporary source mirror from the existing `docs/`, `contracts/`,
  `proto/`, `compatibility/`, and `brand/` trees plus the root contract/notice
  files, excluding the committed generated projection directory
  `docs/generated/` from the normal MkDocs tree so generated exports are
  staged only at the static-site root (and refusing a direct staged link to a
  `docs/generated/` source path) rather than published as a second unvalidated
  copy;
- maps the dedicated non-normative home page
  [`docs/documentation/site-home.md`](site-home.md) to the site root
  `index.md`, while staging the repository `README.md` as
  `repository-README.md` so its content stays reachable without becoming the
  site home;
- follows local links from staged Markdown to include referenced files outside
  those trees (for example scripts, tests, deployment manifests, and workflow
  files needed by existing source links) without modifying their repository
  paths, and fails closed if lexical staging path inspection encounters a
  symlinked source path or component (including linked file/directory symlink
  targets);
- excludes prompt body Markdown pages under `docs/prompts/` from the staged
  site, built HTML, navigation, and search index while retaining the labeled
  prompt-set directory landing pages (`docs/prompts/README.md` and
  `docs/prompts/{p12-iam,p14,p15}/README.md`); links from other staged pages to
  an excluded prompt body are rewritten only in the staged copy to that prompt
  set's labeled landing page so repository sources remain unchanged and no
  prompt body page is built or indexed;
- excludes all `docs/evidence/**` raw Markdown/JSON/log/text/YAML/checksum and
  artifact files (plus assets) from static-site staging, built pages, and the
  search index while retaining only the boundary landing page
  `docs/evidence/README.md`; links from other staged pages to excluded evidence
  files or directories are rewritten only in the staged copy to that landing
  page, repository links remain intact, and linked-file discovery skips
  excluded evidence paths so raw evidence cannot be pulled back in;
- generates temporary, clearly marked directory index pages for collection
  directories that are linked and have neither `README.md` nor `index.md`;
- rewrites only the staged copy's mapped/re-based links and directory-form
  links to its staged index/README pages, and replaces remote image embeds in
  staged Markdown with deterministic text placeholders (for example the
  repository README badges) so the offline build makes no remote media
  request;
- runs `mkdocs build --strict --clean --quiet` with deterministic `TZ=UTC`,
  `LC_ALL=C.UTF-8`, and `PYTHONHASHSEED=0`, then copies explicitly staged
  dot-path files (such as linked workflow files) that MkDocs excludes from
  normal page processing.

Build output goes under `target/` by default and is not committed. The build
script refuses symlinked output, digest-manifest, and DOCS.5 generated-output
paths (including any symlinked path component), and refuses any path inside
the repository tree that is outside `target/` even when `TMPDIR` points into
the checkout. Output and digest-manifest paths outside `target/` are accepted
only under an explicitly safe temporary directory; digest manifests inside the
output site are refused, and non-empty external temporary output directories
are refused rather than deleted. Only repository-`target/` outputs are
replaced recursively; an existing empty external temporary output directory may
be removed before the build. Digest manifests must also be regular files under
an allowed location and cannot overwrite repository sources. No accepted ADR,
SPEC, contract, compatibility manifest, or claim record is rewritten or moved.

## Persona navigation and authority legend

The site home starts from the six bounded journeys in
[the documentation audit](audit.md), mapping every required functional
persona: tenants and API/Terraform/OpenStack compatibility users in
[Use O3K](journeys/use-o3k.md); operators/admins and deployers/SREs in
[Operate](journeys/operate.md); contributors in
[Contribute](journeys/contribute.md); service developers in
[Build a service](journeys/build-service.md); architects/security reviewers
in [Review authority](journeys/review.md) (also the contract-review fallback
for compatibility users); and LLM/coding agents in
[Agent / LLM](journeys/agent.md).

These journey pages are bounded navigation and task-pointer routes. They link
to existing authority sources and explicitly state profile/lifecycle/evidence
scope rather than duplicating mutable claims. DOCS.6 records the final persona
acceptance, claim review, residual follow-ups, and same-commit release
documentation verification in the
[DOCS.6 audit record](audit.md#docs6-convergence-and-acceptance); all six
journeys are linked directly from [`docs/README.md`](../README.md) and the
site home, and the repository-map journey target checks include a negative
self-test. DOCS.2 adds the explanatory
[concepts and architecture journey](../concepts/README.md) to site navigation,
the site home, the repository map, and the Reviewer journey, together with the
non-normative [specification index](../specs/index.md). DOCS.4 makes
[Contribute](journeys/contribute.md) and
[Build a service](journeys/build-service.md) task-oriented pointer journeys
and makes [Agent / LLM](journeys/agent.md) a canonical-pointer route to
[`AGENTS.md`](../../AGENTS.md) and
[`docs/NORMATIVE_SOURCES.md`](../NORMATIVE_SOURCES.md), while
[`docs/LLM_DEVELOPMENT.md`](../LLM_DEVELOPMENT.md) remains explanatory and
defers to them. Active [prompt sets](../prompts/README.md) are labeled
process/implementation inputs rather than public standalone architecture or
LLM export payloads; only their labeled directory landing pages are published
in the static site, and prompt body pages are excluded from staged sources,
built HTML, navigation, and the search index. The Build a service journey
also labels proposed and status-unconfirmed sources without promoting them;
DOCS.6 resolved the authority-map inconsistency by listing proposed
`SPEC-0021`/`SPEC-0022`/`SPEC-0023` and `contracts/execution-boundaries.md` in
the non-normative proposed-sources section of `docs/NORMATIVE_SOURCES.md`
without changing their status headers. The Reviewer journey reaches
authority and governed claim state in bounded steps, while API/Terraform/OpenStack compatibility users
retain the [Use O3K](journeys/use-o3k.md) primary entry and can reach the
Reviewer/contracts path and compatibility manifests without duplication.
DOCS.3 makes [Operate](journeys/operate.md) a profile/lifecycle-scoped
operator/admin and deployer/SRE journey (profile/release selection, exact
artifact verification, installation/health, diagnostics/capacity, planned
maintenance, backup/recovery where supported, and cleanup) and
[Use O3K](journeys/use-o3k.md) a tenant/compatibility journey (authenticate,
catalog/advertised-profile check, public-API/Terraform/OpenStack workflow,
operations/cleanup, and unsupported boundaries). Both display explicit
profile/lifecycle/evidence scope, link governed claim state and profile-scoped
guides, and keep historical TestLab and qualification-only material labeled.
The home page also carries the normative/governance/explanatory/evidence/historical
source legend and links directly to [`AGENTS.md`](../../AGENTS.md) and
[`docs/NORMATIVE_SOURCES.md`](../NORMATIVE_SOURCES.md). Navigation never
promotes an explanatory page or generated projection to authority.

## Dependencies and offline policy

Exact build dependencies and transitive hashes are pinned in
[`requirements-site.txt`](requirements-site.txt); licenses, notices, selected
versions, and supply-chain review inputs are recorded in
[site-dependencies.md](site-dependencies.md). Install into an isolated
environment with:

```bash
python3 -m venv /tmp/o3k-docs-venv
/tmp/o3k-docs-venv/bin/python -m pip install \
  --require-hashes --no-deps -r docs/documentation/requirements-site.txt
```

The site configuration disables remote fonts (`font: false`), uses MkDocs
Material's built-in offline client-side search, and configures no analytics,
comments, feedback service, remote search service, or paid Insiders features.
Existing diagrams stay local SVG files. Mermaid is not enabled, so no Mermaid
runtime or remote CDN asset is requested. Bundled MkDocs Material JavaScript
contains dormant Mermaid CDN fallback strings that are not loaded for this
site; the built-site checker scans generated HTML/CSS (including inline
`<style>`/`style=` CSS and `url(...)`/`@import` references) for remote or
escaping resource-loading references and does not treat dormant
JavaScript fallback strings as enabled features. If a later issue enables
Mermaid, it must vendor/pin the runtime assets offline and extend the
built-site checker to guard the emitted JavaScript/runtime references before
enabling it. The external versioning companion `mike` is not used because
versioned deployment is not enabled by DOCS.1. External hyperlinks remain
ordinary links; they are not fetched at build or browse time.

## Build, base path, and reproducibility

Build locally (after installing the pinned requirements into the active Python
environment):

```bash
python3 scripts/docs/build-site.py \
  --output target/docs-site \
  --digest-manifest target/docs-site.sha256
```

For a GitHub Pages-style project subpath, set any base path such as `/o3k/`:

```bash
python3 scripts/docs/build-site.py \
  --base-path /o3k/ \
  --site-origin https://example.invalid \
  --output target/docs-site-o3k \
  --digest-manifest target/docs-site-o3k.sha256
```

`--base-path`/`--site-origin` (or the `O3K_DOCS_SITE_URL` environment
variable) set MkDocs `site_url` including the subpath; MkDocs emits relative
asset/navigation links so the same static tree is suitable for GitHub Pages or
another static host at that configured base path. Base paths are validated and
normalized by the shared build/check helper before use: `.`/`..` segments,
empty segments, control characters/whitespace, backslashes, query strings, and
fragments (including percent-encoded traversal) are rejected, while validated
percent-encoded segments are canonicalized in the site URL and decoded
consistently for containment checks. Root-relative HTML links/resources and
CSS URLs must remain inside that configured base path. Publishing or deployment
is not wired in DOCS.1 and remains a separate reviewed step.

The digest manifest is a sorted `sha256sum`-compatible listing of every built
file using output-relative paths. The CI test
([`tests/docs-site.sh`](../../tests/docs-site.sh)) performs two clean builds
and compares both the full built trees and digest manifests for determinism.
Locally, activate the pinned virtual environment or pass
`O3K_DOCS_PYTHON=/tmp/o3k-docs-venv/bin/python bash tests/docs-site.sh`.

## Built-site checks

[`scripts/docs/check-site.py`](../../scripts/docs/check-site.py) validates a
built site:

- every local `href`/`src` (including directory/index and asset targets) and
  every local fragment/anchor resolves in the built tree, root-relative HTML
  links/resources must stay inside the configured base path, and duplicate
  HTML attribute names are rejected fail-closed; only exact
  `rel="canonical"` links are exempt from resource checking, and `<base href>`,
  `<iframe srcdoc>`, meta refresh, and `ping` attributes are rejected;
- no remote resource-loading references appear in generated HTML/CSS, no
  analytics/remote-font URLs are configured, all required assets are local, and
  the built-in offline search index (`search/search_index.json`) is present;
  resource attributes cover `src`/`href`/`srcset`/`imagesrcset`, `poster`,
  `data`, form `action`/`formaction`, SVG `href`/`xlink:href` elements and
  URL-bearing SVG presentation attributes (`fill`, `stroke`, `filter`,
  `clip-path`, `mask`, marker, and cursor attributes), and legacy `background`
  attributes (`body`/`table`/`thead`/`tbody`/`tfoot`/`tr`/`td`/`th`) in
  addition to scripts, stylesheets, media, and frames; CSS
  `url(...)`, `@import`, and resource-bearing function string arguments
  (`image-set`, `-webkit-image-set`, `cross-fade`, `-webkit-cross-fade`,
  `image`) in stylesheets, inline `<style>` blocks, and `style=` attributes are
  resolved against the containing stylesheet or page, with root-relative paths
  resolved against the configured site base path, and must remain local and
  inside the site root. Every `srcset` candidate is checked, including mixed
  data-URL and remote/local candidates; the `data:` scheme is matched
  case-insensitively. `var()` references inside resource-bearing functions are
  resolved fail-closed against all collected custom-property definitions across
  all stylesheets and inline styles (not selector-flattened), validating every
  reachable definition; unresolved references, cycles, and excessive nesting are
  rejected. Quoted values, escaped quotes/identifiers, and whitespace/comments
  in import syntax are parsed fail-closed, including malformed imports or
  `url(...)` constructs;
- the a11y/mobile smoke checks find a page language, responsive viewport meta,
  a working skip link and focus styling, main/header/navigation landmarks,
  a page heading, image alt attributes, responsive navigation toggle and CSS
  breakpoint rules, and default light-theme foreground/background/link color
  contrast of at least 4.5:1;
- the site home links the six persona journeys, the concepts/architecture
  landing page, the specification index, all required functional persona
  labels are present, the authority legend is present, and the links to
  `AGENTS.md` and `docs/NORMATIVE_SOURCES.md` exist and resolve;
- the concepts landing and topic pages link to authority/claim-state records,
  the Reviewer journey links authority, specification index, concepts, and
  governed claim state (product profiles and current state), and the Use O3K
  journey links the Reviewer fallback, compatibility/contract boundaries,
  governed claim state, profile-scoped guides, and required profile/lifecycle/
  evidence scope markers; the Operate journey links operator/installer/health/
  diagnostics/maintenance targets and governed claim state with the same
  fail-closed scope markers. Both journey assertions and the scoped operator
  guide page checks (Early Access, diagnostics/capacity, installer,
  installation/health, PP.5 maintenance, and CirrOS walkthrough) are scoped to
  the built `<article>` content, and their required profile/lifecycle/evidence
  markers and governed claim-state links must appear in the single
  `Profile, lifecycle, and evidence scope` warning admonition itself, not in
  unrelated article body text;
- the Contributor journey links canonical mandatory-reading, authority,
  test/check, maintainability/tests-classification, provenance, and local
  TestLab/SQLite versus EA/PostgreSQL runbook targets; the Service-developer
  journey links accepted ADR-0165/0166/0167/0160 sources and contracts/specs,
  and its reuse checklist table verifies the expected header and each invariant
  row independently: the owning accepted/normative/governed/declared-status
  column must link that row's own owning sources, the related column must link
  that row's own proposed or status-unconfirmed sources,
  proposed/status-unconfirmed sources are rejected in the owning column (and
  owning sources in the related column), and links elsewhere in the article or
  in another row cannot satisfy a row. The Agent / LLM journey links canonical
  agent/authority pointers and
  required checks; `docs/LLM_DEVELOPMENT` links and explicitly defers to
  `AGENTS.md`/`docs/NORMATIVE_SOURCES.md`; prompt directory pages carry the
  process/implementation-input and no-LLM-export labels with both canonical
  `AGENTS.md`/`docs/NORMATIVE_SOURCES.md` pointers; built HTML contains no
  prompt body pages under `docs/prompts/` outside the four labeled directory
  landing pages, the offline search index contains no `docs/prompts/`
  locations outside those landing pages (including their landing-page
  fragments), and the built site publishes no `docs/evidence/` raw page,
  artifact, or search-index location other than the boundary README landing
  page (`docs/evidence/index.html` and `docs/evidence/`); and the repository
  map plus maintainability README expose the
  required provenance, deployment, measurements, governance/baseline, prompt,
  decision, `governance.md`, and all six persona-journey links. These
  home/journey/concept/page content and checklist-row/table-cell assertions are
  scoped to the built `<article>` element and parsed table rows, so links in
  the global theme navigation, sibling prose, or other rows cannot satisfy
  them.

The checker has a `--self-test` with negative fixtures for a seeded broken
link, broken anchor, missing alt/skip-link/landmark/viewport, insufficient
contrast, remote resource/CSS URL, CSS `@import`/URL root escape (including
quoted-whitespace, apostrophe/escaped-quote, escaped-identifier, no-space, and
comment forms), malformed imports/`url(...)` constructs, remote or escaping
inline `<style>`/`style=` references, remote/missing-local `image-set`/
`cross-fade`/nested/custom-property targets (including cross-file inline use,
duplicate selectors, chains longer than eight, cycles, unresolved names,
comment-only values, and nesting limits), mixed `srcset` data/remote candidates,
duplicate HTML attributes (`src`, `srcset`, `href`, `style`, including
case-insensitive duplicates), mixed canonical/resource `rel` tokens, `<base href>`,
`<iframe srcdoc>`, meta refresh, `imagesrcset`, form/action surfaces, `ping`,
legacy `thead`/`tbody`/`tfoot` background attributes, SVG presentation URL
attributes and gradient/pattern `href` references, malformed base paths,
missing persona journey/links, missing concepts/specification-index home
links, missing concepts pages, missing reviewer claim-state or use-O3K
compatibility/reviewer links, missing Operate/Use O3K or scoped operator-guide
profile/lifecycle/evidence scope markers or required profile-scoped guide
links/claim-state links (including an unscoped profile banner, markers or
claim links satisfied only outside the profile-scope warning admonition, and a
fixture mirroring the real duplicate body marker), missing
contributor/service-developer/agent
journey canonical targets or service-developer invariant label/row links,
including removing one duplicate source from its own row while leaving it
elsewhere in the article, stripping all source links from one row, removing a
related source from its own row, moving a proposed source into the accepted
column, or changing the table header; missing LLM-development deference
link/marker, missing prompt-input label, separately missing either the
`AGENTS.md` or `docs/NORMATIVE_SOURCES.md` canonical pointer on a prompt
landing page, a published prompt body HTML page, an offline search-index
prompt body location, a published raw evidence page or artifact, an offline
search-index evidence location outside the boundary landing page, malformed
search-index JSON, missing repository-map
discoverability, a missing repository-map journey target
(`missing-repository-map-journey-target`), or maintainability `governance.md`
links, and concepts pages without authority/claim-state links; positive
self-tests cover root-relative
local CSS
URLs/imports, uppercase/lowercase `data:` URLs, HTML root-relative links inside
the configured base path, cross-file local custom properties, comment-delimited
token values, mixed `srcset` data/local candidates, fragment/local SVG resource
references, percent-encoded base paths, and configured base-path builds.
`tests/docs-site.sh` also verifies the real built site has only the four
labeled prompt landing pages and no prompt body/location in the offline search
index, verifies it has only the evidence boundary landing page and no raw
evidence files/paths/search locations, builds a seeded raw-evidence probe to
confirm linked raw evidence is not staged or discovered while repository links
stay unchanged, seeds a broken link into a real built site, seeds prompt-body
and raw-evidence HTML pages/artifacts/search-index locations, and seeds unscoped profile
banner markers and missing banner claim-state links for the real Operate
journey, Early Access guide, and diagnostics/capacity guide in the built site
to prove the live checker fails closed.

Source Markdown checking remains
[`scripts/check-markdown-links.py`](../../scripts/check-markdown-links.py); it
is reused rather than duplicated by the site build and is run by CI together
with its self-test.

## Same-commit release documentation verification

DOCS.6 adds a thin deterministic helper,
[`scripts/docs/verify-release-docs.py`](../../scripts/docs/verify-release-docs.py),
that reuses the existing checks instead of introducing a duplicate checker. It
resolves the checkout `HEAD` (`git rev-parse HEAD`), requires any supplied
`--source-commit` to match that exact 40-character lowercase SHA, requires a
clean `git status --porcelain` before and after the checks, fails if `HEAD`
changes while they run, and accepts only side-effect-free output destinations
outside the checkout or under ignored, untracked `target/` paths without
symlink components. The record is written atomically after those checks. It
then runs:

- `scripts/docs/generate-exports.py --check`;
- `scripts/check-markdown-links.py --root <repository-root>`;
- `scripts/docs/check-site.py --self-test`;
- `bash tests/docs-site.sh` (the full deterministic build, built-site links/
  anchors, a11y/mobile, generated-export, and negative test suite) using the
  Python interpreter with the pinned site dependencies.

It emits a deterministic JSON record with `artifact_type:
"release-documentation-verification"`, `schema_version: 1`, the declared
`source_commit`, fixed check statuses, `status` (`passed` only when
every check passed), and `site_deployed: false`. The record contains no
timestamp, host path, or console output, so the same reported result for the
same source tree produces identical bytes. The protected
[`release.yml`](../../.github/workflows/release.yml) workflow runs this step
after the tag/source-identity check and before building or publishing release
artifacts, with the pinned hashed site requirements installed into an isolated
virtual environment. It writes
`target/release-documentation-verification.json`; no new release asset is
uploaded and no site is published or deployed.

[`packaging/release-gate.sh`](../../packaging/release-gate.sh) requires a
distinct `--documentation` artifact, validates its type/schema/status/exact
`source_commit`/`site_deployed: false`/all four passed checks, rejects
missing/failed/mismatched or reused evidence, and binds a compact
`documentation` record into `release-evidence.json`. See
[Release verification](../RELEASE.md#release-documentation-verification) and
[Release evidence schema](../release-evidence-schema.md) for the required
invocation and schema; `tests/release-gate.sh` covers positive and negative
cases. The gate validates the record's declared type, schema, status, source
commit, and check fields; it does not rerun the documentation checks or
authenticate the record. The record therefore reports the verification
helper's declared result at that commit; it makes no deployed-site,
released-artifact, or support claim.

## CI wiring

The `docs-site` job in [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml)
runs on the pinned Ubuntu 24.04 Python 3.12 runner, installs
`python3-venv`/`python3-pip` through the hardened
[`scripts/ci/apt-provision.sh`](../../scripts/ci/apt-provision.sh) helper,
installs the hashed lockfile, and runs:

```bash
bash tests/docs-site.sh
```

That test runs the build/link/a11y/determinism/base-path/DOCS.5-hook checks
and negative tests, including refusal of unsafe output/manifest paths, paths
in repository sources even when `TMPDIR` overlaps the checkout, symlinked
outputs/generated directories, non-empty external output directories,
symlinked linked-source targets, and source symlinks, plus prompt-body and
raw-evidence static-site exclusion/search-index checks and seeded live
built-site negative checks. The job also runs the
existing source Markdown link checker and test-script classification
self-tests/live checks; the existing rust job likewise keeps them mandatory.
`tests/ci-workflow.sh` structurally guards the exact ordered `docs-site` step
set, pinned checkout action, read-only workflow permissions, read-only
permissions (without `pages`/`id-token`) on every job, pins every
non-`docs-site` job's non-permission structure to an explicit reviewed
signature allowlist (so adding, removing, or changing any other job or step
fails until the allowlist is intentionally updated), recursively scans job keys
and all job/step string
values (including `env` and `with`) for Pages/publish/deploy markers, restricts
non-`docs-site` reusable workflows and actions to explicit read/build/test
allowlists, and rejects extra step keys. Regression tests cover shell-obfuscated
publication commands (split variables, base64/printf decoding, matrix/anchor
splits) and allowlisted artifact uploads targeting the built site.
Any failure in build, link, a11y/mobile, or unclassified script/test fails CI.
The job produces the built static site under `target/` for validation only; it
does not upload, deploy, or publish the site.

## DOCS.5 generated exports and staging hook

DOCS.5 provides deterministic generated projections of existing repository
Markdown sources and publishes them at the static-site root through the
DOCS.1 staging hook:

- [`scripts/docs/generate-exports.py`](../../scripts/docs/generate-exports.py)
  reads the explicit Page metadata blocks in source Markdown plus the
  checked-in allowlist
  [`scripts/docs/exports-manifest.json`](../../scripts/docs/exports-manifest.json)
  and emits `docs-index.json`, `llms.txt`, and optional bounded
  `llms-full.txt`. It uses only the Python standard library and never fetches
  network resources or calls an external SaaS, model, or embedding service.
- `docs-index.json` is a sorted, source-linked metadata projection. Every
  entry carries `title`, canonical/source path, `canonical_site_path`
  (site-root-relative published file path for the entry), controlled
  `audience` values from [`audit.md`](audit.md) §1, canonical `type` (no
  `audience_type` alias), `authority`, `lifecycle`, `claim_scope`
  (`current`/`future`/`evidence`), `related_adrs`, `related_specs`,
  `related_contracts` (ADR/SPEC tokens and normalized paths must resolve in
  the repository), `domain`, `service`, profile scope where applicable, and
  provenance fields. Proposed ADRs/specs such as ADR-0197, ADR-0199,
  SPEC-0053, SPEC-0021, and the proposed `contracts/execution-boundaries.md`
  are classified `explanatory`/`proposed`/`future`; only sources whose own
  accepted status authorizes them may be marked `normative`. Missing or
  unknown metadata, unlisted Page metadata pages, invalid normative promotion,
  and unresolved related paths fail closed. Both the generator and the
  built-site checker enforce strict allowlists for top-level, entry, and
  provenance fields, `canonical_site_path` equality, presence parity for the
  `docs-index.json`/`llms.txt` pair whenever any export exists, and manifest
  byte/entry budgets. When repository/manifest context is available, shared
  validation also verifies every `docs-index.json` entry exactly against the
  committed manifest allowlist and source metadata truth, verifies the full
  `docs-index.json` payload including its top-level warning against the
  deterministic manifest/source projection, runs
  `validate_authority_classification` for authority-record entries against the
  repository source status, and verifies `llms.txt`/`llms-full.txt` against
  the manifest selections and deterministic rendered bytes. This rejects
  proposed-source promotion, non-authority normative classification,
  fabricated title/audience/domain/service/claim-scope metadata, dropped or
  substituted entries (including non-allowlisted `README.md` substitutions),
  and provenance mismatches such as a normative page claiming
  `metadata_source=page-metadata`, null `source_status`, or `not-listed`
  authority-map provenance.
- `llms.txt` is a concise curated index with explicit pointers to
  `AGENTS.md` and `docs/NORMATIVE_SOURCES.md`, a generated-projection warning,
  and a hard byte/entry budget. Its committed links are genuinely valid
  relative to the committed `docs/generated/` location (for example
  `../../AGENTS.md`, `../ARCHITECTURE.md`, and `../concepts/...`); when staged
  into the built site, links are rewritten to site-root-relative published
  paths (for example `AGENTS/index.html` and `docs/.../index.html`) so they
  resolve under both `/` and configured base paths without changing the
  committed source projection bytes. `llms-full.txt` uses the same
  source-to-published link rewrite for local Markdown links in allowlisted page
  bodies. The built-site checker also fails closed if a duplicate
  `/docs/generated/` export copy is published under the site's
  `docs/generated/` path.
- `llms-full.txt` is optional and enabled by the manifest. When enabled it is
  a hard-budgeted concatenation of explicitly allowlisted public stable
  (`explanatory`, `current` lifecycle/claim scope) pages only, with the same
  warning/pointers; ADR/spec/evidence/release/archive bodies, prompt paths,
  and proposed pages are link-only or excluded. Setting `enabled: false`
  requires an empty allowlist, suppresses the output and any stale file, and
  fails closed if entries are left configured.
- All outputs are checked for forbidden content classes: prompt bodies under
  `docs/prompts/**` (only the four labeled landing pages may be indexed, never
  concatenated), chain-of-thought/reasoning traces (including Markdown
  emphasis/heading variants), credentials/tokens/private keys/admin-openrc/
  clouds.yaml content (including inline assignments and case/whitespace
  variants), absolute local paths, private hostnames/loopback addresses (IPv4
  and IPv6), personal data, and raw evidence/provider-log dumps. Scanning runs
  on the raw text and normalized variants that iteratively decode
  percent/HTML encodings, apply NFKC/case folding, remove zero-width/control
  syntax, strip inline tags (including `<wbr>` token splits) and Markdown
  syntax, unify slashes, remove whitespace around path separators, and collapse
  repeated slashes; a decoded pre-tag-stripping variant preserves HTML-encoded
  reasoning tags such as `&lt;think&gt;` so tag stripping cannot hide them.
  Patterns targeting private key markers, credential assignments (including
  `:=`), bearer tokens with alphabetic-only values, `github_pat_`/`glpat-`/
  `sk-proj-` token variants, prompt paths with spaced separators, `<wbr>`
  splits, or filenames outside the basic alphanumeric/dot/dash/underscore
  class (for example `body(1).md`), loopback endpoints, absolute host paths,
  and raw log lines are broadened accordingly. Prompt paths under
  `docs/prompts/` reject body-extension continuations (including uppercase,
  `_`, alphanumeric, dot, dash, punctuation, and subpath continuations) rather
  than relying on a word boundary. `README.md` landing paths remain exempt only
  for simple prompt-set directory segments (no traversal, body-extension or
  README continuation, or Markdown delimiter) and only when followed by
  end/whitespace or trailing sentence or Markdown punctuation/ellipsis without
  further path or extension text; the full path token is validated before that
  exemption.
  Bracketed and bare IPv6 literals are parsed with `ipaddress`, including
  compressed forms ending in `::`, zone-scoped link-local forms, the
  unspecified `::` address, expanded forms, and IPv4-mapped loopback/private
  forms; bare candidates also recognize trailing sentence punctuation including
  periods followed immediately by words or digits, leading or label-separator
  colons, and extra trailing punctuation, while preserving longest-token
  handling for public and longer IPv6 forms. This is a fail-closed guard for
  the documented classes, not a general-purpose DLP or secret scanner, and does
  not prove absence of every possible encoding or secret type. Raw
  evidence/release/archive paths are not exportable bodies; `llms-full.txt` is
  bounded by explicit allowlist and hard byte budget.
- The reviewed projection is committed under `docs/generated/` so stale
  generation is detectable. It is generated output and must not be hand-edited
  or treated as authority. `docs/documentation/audit.md`, `AGENTS.md`,
  `docs/NORMATIVE_SOURCES.md`, and accepted authority records remain
  authoritative; #944 remains the sole documentation-system authority. DOCS.6
  resolved the pre-existing authority-map/status discrepancy by listing
  proposed sources (including SPEC-0021, SPEC-0022, SPEC-0023, and
  `contracts/execution-boundaries.md`) in the non-normative proposed-sources
  section of `docs/NORMATIVE_SOURCES.md` without changing their status headers
  or acceptance decisions.

Regenerate and review locally:

```bash
python3 scripts/docs/generate-exports.py --output-dir target/docs-generated
python3 scripts/docs/generate-exports.py --output-dir docs/generated
python3 scripts/docs/generate-exports.py --check
python3 scripts/docs/generate-exports.py --self-test
```

When source Markdown metadata or the manifest allowlists change, run the
generator to update `docs/generated/`, review the byte diff for unintended
classification/exclusion changes, and commit the regenerated files with the
source change. Do not edit `docs/generated/` by hand. `--check` and output
writing fail closed on unexpected extra entries in the compared or output
directory (only the three allowlisted export names are accepted), in addition
to stale bytes and disabled-output leftovers. `tests/docs-site.sh` runs the
generator self-tests, regenerates to a temporary directory and fails on any
diff from the committed projection, builds the site with `--generated-dir`,
and runs built-site checks that fail closed on stale, malformed, modified,
duplicate, or forbidden generated outputs, including seeded promotion,
allowlist substitution, metadata fabrication, provenance mismatch, truncation,
and dropped-entry regressions. The `check-site.py --self-test` fixture uses its
own fixture manifest and source tree so it is independent of mutable repository
manifest configuration (for example `llms_full.enabled=false, entries=[]`).

The staging hook accepts generated files from a staging directory (default
`target/docs-generated/` or an explicit `--generated-dir`); the generated
directory itself must be under repository `target/` or a safe temporary
directory and must not traverse a symlinked path component. `build-site.py`
accepts only regular files named `docs-index.json`, `llms.txt`, or
`llms-full.txt` (no symlinks or unexpected names), copies `docs-index.json`
byte-for-byte, and stages `llms.txt`/`llms-full.txt` after deterministically
rewriting their source-relative local links to published site-root-relative
paths at the static-site root after the MkDocs build. If the directory is
absent, the hook is a no-op; unsupported entries or unstaged invalid links fail
closed. `check-site.py` validates generated exports when present in a built
site using the same schema, strict allowlists, warning, pointer, budget,
forbidden-content, related-path, manifest/source-truth,
authority-classification, and deterministic docs-index/llms-parity rules as the
generator, and checks that `canonical_site_path` targets exist, that no duplicate
`/docs/generated/` copy is published, and that published local links (and
anchors) in `llms.txt` and `llms-full.txt` resolve for the effective base
path.
