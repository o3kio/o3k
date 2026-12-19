# Documentation site dependency and supply-chain review

Status: non-normative dependency review input for DOCS.1
([#1387](https://github.com/o3kio/o3k/issues/1387)). It records the selected
build stack for the static documentation site; it does not amend the Rust
workspace policy in `deny.toml` or the advisory exception registry.

## Selected stack and exclusions

- **Direct dependencies:** `mkdocs==1.6.1` (BSD-2-Clause) and
  `mkdocs-material==9.8.3` (MIT), plus their pinned transitive closure in
  [`requirements-site.txt`](requirements-site.txt).
- **Install/verification command:** `python3 -m pip install --require-hashes
  --no-deps -r docs/documentation/requirements-site.txt`.
- **Resolution target:** CPython 3.12 on Ubuntu 24.04 amd64 (the pinned CI
  runner), resolved from PyPI with `pip --dry-run --report` on 2026-12-19.
  The lock lists the exact wheel hash selected for that target plus the
  published source-distribution hash where available.
- **Versioning companion:** not included. DOCS.1 does not enable versioned
  deployment; `mike` (latest evaluated 2.2.0, BSD-3-Clause) is intentionally
  absent. If a later issue enables versioned publication, pin its exact
  version/hash and add its license/notice review before use.
- **Mermaid:** not enabled. Diagrams remain repository SVG assets, so no
  Mermaid runtime is vendored or requested from a CDN. MkDocs Material's
  bundled JavaScript may contain dormant Mermaid CDN fallback strings, but they
  are not activated because Mermaid configuration is absent; the built-site
  checker scans emitted HTML/CSS for remote resource-loading references. A
  future issue enabling Mermaid must vendor/pin the runtime offline and extend
  that check before enabling it.
- **Excluded:** paid/private MkDocs Material Insiders, analytics, comments,
  feedback services, remote font/CDN loading (`font: false`), and SaaS search.
  Built-in local search assets are emitted inside the static site.

Dependencies are installed only to build the static artifact; Python package
archives are not redistributed inside the built site. The built static output
does include unmodified MkDocs Material theme assets (CSS/JS) and this notice
inventory page. The build does not perform runtime network fetches; generated
HTML/CSS is checked by `scripts/docs/check-site.py` for remote
resource-loading references.

## Pinned dependency license inventory

All entries below are the exact locked versions in `requirements-site.txt`.
License identifiers are from installed package metadata (`License-Expression`
or license classifiers) and were reviewed on 2026-12-19.

| Package | Version | License | Upstream source |
|---|---:|---|---|
| babel | 2.19.0 | BSD-3-Clause | <https://github.com/python-babel/babel> |
| backrefs | 8.3.3 | MIT | <https://github.com/facelessuser/backrefs> |
| certifi | 2026.11.20 | MPL-2.0 | <https://github.com/certifi/python-certifi> |
| charset-normalizer | 3.5.3 | MIT | <https://github.com/jawah/charset_normalizer> |
| click | 8.5.1 | BSD-3-Clause | <https://github.com/pallets/click> |
| colorama | 0.4.6 | BSD-3-Clause | <https://github.com/tartley/colorama> |
| ghp-import | 2.1.0 | Apache-2.0 | <https://github.com/c-w/ghp-import> |
| idna | 3.22 | BSD-3-Clause | <https://github.com/kjd/idna> |
| Jinja2 | 3.1.6 | BSD-3-Clause | <https://github.com/pallets/jinja> |
| Markdown | 3.11.4 | BSD-3-Clause | <https://github.com/Python-Markdown/markdown> |
| MarkupSafe | 3.0.4 | BSD-3-Clause | <https://github.com/pallets/markupsafe> |
| mergedeep | 1.3.4 | MIT | <https://github.com/clarketm/mergedeep> |
| mkdocs | 1.6.1 | BSD-2-Clause | <https://github.com/mkdocs/mkdocs> |
| mkdocs-get-deps | 0.2.2 | MIT | <https://github.com/mkdocs/get-deps> |
| mkdocs-material | 9.8.3 | MIT | <https://github.com/squidfunk/mkdocs-material> |
| mkdocs-material-extensions | 1.3.1 | MIT | <https://github.com/facelessuser/mkdocs-material-extensions> |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause | <https://github.com/pypa/packaging> |
| paginate | 0.5.7 | MIT | <https://github.com/Signum/paginate> |
| pathspec | 1.1.1 | MPL-2.0 | <https://github.com/cpburnz/python-pathspec> |
| platformdirs | 4.16.0 | MIT | <https://github.com/tox-dev/platformdirs> |
| Pygments | 2.21.0 | BSD-2-Clause | <https://github.com/pygments/pygments> |
| pymdown-extensions | 14.0.1 | MIT | <https://github.com/facelessuser/pymdown-extensions> |
| python-dateutil | 4.0.0 | BSD-3-Clause | <https://github.com/dateutil/dateutil> |
| PyYAML | 6.0.5 | MIT | <https://github.com/yaml/pyyaml> |
| pyyaml_env_tag | 1.1 | MIT | <https://github.com/waylan/pyyaml-env-tag> |
| requests | 2.34.2 | Apache-2.0 | <https://github.com/psf/requests> |
| tzdata | 2026.6 | Apache-2.0 | <https://github.com/python/tzdata> |
| urllib3 | 2.8.1 | MIT | <https://github.com/urllib3/urllib3> |
| watchdog | 7.1.1 | Apache-2.0 | <https://github.com/gorakhargosh/watchdog> |

## Notice and license obligations

- All locked dependencies use Apache-2.0-compatible licenses (MIT,
  BSD-2/3-Clause, Apache-2.0, or MPL-2.0 used as an unmodified separate
  dependency). No GPL/AGPL dependency is in the closure.
- MIT/BSD packages require copyright and license notice retention if their
  code is redistributed; Apache-2.0 packages require license/NOTICE retention
  and marking modifications if redistributed; MPL-2.0 (`certifi`, `pathspec`)
  is used as an unmodified separate dependency. DOCS.1 does not vendor or
  modify these packages. The built static site includes unmodified MkDocs
  Material theme assets and this notice inventory page; publishing/deployment
  is out of scope and must preserve applicable notices.
- If a future issue vendors wheels/source or enables another companion
  plugin/runtime, add its exact version/hash and update this notice inventory
  before merging.

## Supply-chain review inputs and boundaries

- Exact closed-world version and SHA-256 hash pinning is in
  `docs/documentation/requirements-site.txt`; `--require-hashes --no-deps`
  installs only those pinned artifacts and rejects unlisted/unhashed
  artifacts.
- The CI job runs on the pinned `ubuntu-24.04` runner with CPython 3.12;
  package provisioning for `python3-venv`/`python3-pip` uses the hardened
  `scripts/ci/apt-provision.sh` wrapper, and no workflow contains direct
  `apt-get update`/`apt-get install` commands.
- Build-time dependency installation is the only network step. Site build,
  local search assets, and browsing require no network access, analytics, or
  third-party SaaS.
- Residual review boundary: this DOCS.1 review records licenses, upstream
  provenance, hashes, and offline/runtime behavior. It did not add Python
  packages to the Rust `cargo-deny`/`cargo-audit` policy or claim a
  vulnerability-database audit; a future dependency change or policy gate
  should re-run license/hash review and applicable vulnerability scanning.
