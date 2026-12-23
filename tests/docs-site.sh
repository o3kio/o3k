#!/usr/bin/env bash
# DOCS.1 deterministic offline documentation site build and negative tests.
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT_DIR"

PYTHON_BIN="${O3K_DOCS_PYTHON:-python3}"
TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/o3k-docs-site-test.XXXXXX")
SOURCE_SYMLINK_PROBE="docs/DOCS1_SYMLINK_PROBE.md"
SIBLING_VICTIM=""
PROBE_PATHS=(
  "$SOURCE_SYMLINK_PROBE"
  "docs/DOCS1_LINKED_PAGE.md"
  "docs/DOCS1_EVIDENCE_PROBE.md"
  "docs/evidence/DOCS1_RAW_EVIDENCE_PROBE.md"
  "docs/evidence/DOCS1_RAW_EVIDENCE_PROBE.log"
  "docs/evidence/DOCS1_RAW_EVIDENCE_PROBE"
  "docs/DOCS1_EMPTY_OUTPUT_PROBE"
  "docs/DOCS1_NEW_MANIFEST_PROBE.txt"
  "scripts/DOCS1_LINKED_FILE_EXT.md"
  "scripts/DOCS1_LINKED_ALIAS.md"
  "scripts/DOCS1_LINKED_DIR_EXT"
  "scripts/DOCS1_LINKED_DIR_ALIAS"
  "scripts/DOCS1_LINKED_REAL_DIR"
  "target/docs-site-symlink"
  "target/docs-site-genlink"
  "target/docs-site-evidence-probe"
)
cleanup() {
  for path in "${PROBE_PATHS[@]}"; do
    rm -rf -- "$path"
  done
  if [[ -n "$SIBLING_VICTIM" ]]; then
    rm -rf "$SIBLING_VICTIM"
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

fail() {
  echo "docs-site test failed: $*" >&2
  exit 1
}

"$PYTHON_BIN" scripts/docs/check-site.py --self-test
"$PYTHON_BIN" scripts/docs/generate-exports.py --self-test

rm -rf target/docs-site target/docs-site-repro target/docs-site-base \
  target/docs-site-base-encoded target/docs-site-base-encoded-utf8 \
  target/docs-site-base-env-encoded target/docs-site-base-env-semicolon \
  target/docs-site-base-env-semicolon-slash \
  target/docs-site-hook target/docs-site-negative-link \
  target/docs-site-negative-a11y target/docs-site-negative-symlink \
  target/docs-site-negative-journey-scope \
  target/docs-site-negative-early-access-banner \
  target/docs-site-negative-early-access-claim \
  target/docs-site-negative-diagnostics-banner \
  target/docs-site-negative-diagnostics-claim \
  target/docs-site-negative-prompt-body target/docs-site-negative-prompt-search \
  target/docs-site-negative-evidence-page target/docs-site-negative-evidence-search \
  target/docs-site-negative-evidence-artifact \
  target/docs-site-negative-generated-export \
  target/docs-site-negative-generated-link \
  target/docs-site-path-guard target/docs-site-symlink \
  target/docs-site-temp-overlap target/docs-site-genlink-out \
  target/docs-generated target/docs-generated-test \
  target/docs-generated-invalid target/docs-generated-symlink
rm -f target/docs-site.sha256 target/docs-site-repro.sha256 \
  target/docs-site-base.sha256 target/docs-site-base-encoded.sha256 \
  target/docs-site-base-encoded-utf8.sha256 target/docs-site-hook.sha256

# DOCS.5: regenerate to a temporary directory, compare against the committed
# reviewed projection, and fail on stale bytes.
GENERATED_FRESH="$TMP_DIR/docs-generated-fresh"
"$PYTHON_BIN" scripts/docs/generate-exports.py \
  --output-dir "$GENERATED_FRESH"
for generated in docs-index.json llms.txt llms-full.txt; do
  cmp "$GENERATED_FRESH/${generated}" "docs/generated/${generated}" \
    || fail "committed DOCS.5 generated export is stale: ${generated}"
done
"$PYTHON_BIN" scripts/docs/generate-exports.py --check
"$PYTHON_BIN" scripts/docs/generate-exports.py \
  --output-dir target/docs-generated
for generated in docs-index.json llms.txt llms-full.txt; do
  cmp "$GENERATED_FRESH/${generated}" "target/docs-generated/${generated}" \
    || fail "DOCS.5 generation is not deterministic across runs: ${generated}"
done
cp -a "$GENERATED_FRESH" "$TMP_DIR/docs-generated-stale"
printf '\nstale\n' >> "$TMP_DIR/docs-generated-stale/llms.txt"
if "$PYTHON_BIN" scripts/docs/generate-exports.py \
  --check --compare-dir "$TMP_DIR/docs-generated-stale" \
  >"$TMP_DIR/stale-generated.log" 2>&1; then
  fail "DOCS.5 checker accepted stale generated output"
fi
grep -q "stale generated output llms.txt" "$TMP_DIR/stale-generated.log" \
  || fail "DOCS.5 stale-generation failure did not identify llms.txt"
cp -a "$GENERATED_FRESH" "$TMP_DIR/docs-generated-extra"
printf 'unexpected\n' > "$TMP_DIR/docs-generated-extra/unexpected.txt"
if "$PYTHON_BIN" scripts/docs/generate-exports.py \
  --check --compare-dir "$TMP_DIR/docs-generated-extra" \
  >"$TMP_DIR/extra-generated.log" 2>&1; then
  fail "DOCS.5 checker accepted an unexpected extra generated file"
fi
grep -q "unexpected generated output entry: unexpected.txt" \
  "$TMP_DIR/extra-generated.log" \
  || fail "DOCS.5 unexpected-file failure did not identify unexpected.txt"
cp -a "$GENERATED_FRESH" "$TMP_DIR/docs-generated-write-extra"
printf 'unexpected\n' > "$TMP_DIR/docs-generated-write-extra/unexpected.txt"
if "$PYTHON_BIN" scripts/docs/generate-exports.py \
  --output-dir "$TMP_DIR/docs-generated-write-extra" \
  >"$TMP_DIR/write-extra-generated.log" 2>&1; then
  fail "DOCS.5 writer accepted an unexpected extra generated file"
fi
grep -q "unexpected generated output entry: unexpected.txt" \
  "$TMP_DIR/write-extra-generated.log" \
  || fail "DOCS.5 writer unexpected-file failure did not identify unexpected.txt"

# Two clean builds must be byte-for-byte deterministic.
"$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site \
  --generated-dir target/docs-generated \
  --digest-manifest target/docs-site.sha256
"$PYTHON_BIN" scripts/docs/check-site.py --site target/docs-site

# Prompt body pages must be excluded from built HTML and the offline search
# index, while the four labeled prompt-set directory landing pages remain.
"$PYTHON_BIN" - <<'PY'
import json
import pathlib

site = pathlib.Path("target/docs-site")
allowed_pages = {
    "docs/prompts/index.html",
    "docs/prompts/p12-iam/index.html",
    "docs/prompts/p14/index.html",
    "docs/prompts/p15/index.html",
}
prompt_pages = {
    path.relative_to(site).as_posix()
    for path in (site / "docs" / "prompts").rglob("*.html")
}
if prompt_pages != allowed_pages:
    raise SystemExit(
        "unexpected built prompt HTML pages: "
        + ", ".join(sorted(prompt_pages ^ allowed_pages))
    )
allowed_bases = {
    "docs/prompts/",
    "docs/prompts/p12-iam/",
    "docs/prompts/p14/",
    "docs/prompts/p15/",
}
search = json.loads((site / "search" / "search_index.json").read_text(encoding="utf-8"))
locations = {
    entry.get("location", "").split("#", 1)[0]
    for entry in search.get("docs", [])
    if entry.get("location", "").startswith("docs/prompts/")
}
if not locations or not locations <= allowed_bases:
    raise SystemExit(
        "offline search index exposes unexpected prompt locations: "
        + ", ".join(sorted(locations - allowed_bases))
    )
PY

# Raw evidence pages/assets and search-index locations must be excluded from
# the built site; only the boundary README landing page remains. MkDocs renders
# docs/evidence/README.md as docs/evidence/index.html.
"$PYTHON_BIN" - <<'PY'
import json
import pathlib

site = pathlib.Path("target/docs-site")
evidence_files = {
    path.relative_to(site).as_posix()
    for path in (site / "docs" / "evidence").rglob("*")
    if path.is_file()
}
allowed_evidence = {"docs/evidence/index.html"}
if evidence_files != allowed_evidence:
    raise SystemExit(
        "unexpected built evidence files (only README landing index.html is allowed): "
        + ", ".join(sorted(evidence_files ^ allowed_evidence))
    )
search = json.loads((site / "search" / "search_index.json").read_text(encoding="utf-8"))
locations = {
    entry.get("location", "").split("#", 1)[0]
    for entry in search.get("docs", [])
    if entry.get("location", "").startswith("docs/evidence/")
}
if locations != {"docs/evidence/"}:
    raise SystemExit(
        "offline search index exposes unexpected evidence locations: "
        + ", ".join(sorted(locations))
    )
PY

"$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site-repro \
  --digest-manifest target/docs-site-repro.sha256
"$PYTHON_BIN" scripts/docs/check-site.py --site target/docs-site-repro

if ! diff -qr target/docs-site target/docs-site-repro >/dev/null; then
  diff -qr target/docs-site target/docs-site-repro >&2 || true
  fail "two clean site builds differ"
fi
cmp target/docs-site.sha256 target/docs-site-repro.sha256 \
  || fail "digest manifests differ between clean builds"
if grep -Fq "$ROOT_DIR" target/docs-site.sha256; then
  fail "digest manifest contains an absolute host path"
fi
grep -Eq '^[0-9a-f]{64}  [^/]' target/docs-site.sha256 \
  || fail "digest manifest is not in relative sha256sum format"

# DOCS.5 generated outputs are published at the static-site root through the
# DOCS.1 hook. docs-index.json is copied unchanged; committed Markdown/text
# exports keep valid links relative to docs/generated/ and their published
# copies are rewritten to deterministic site-root-relative links. The
# repository docs/generated/ directory itself is excluded from the staged
# MkDocs tree so no unvalidated duplicate copy is published.
if [[ -e target/docs-site/docs/generated ]]; then
  fail "built site published a duplicate unvalidated docs/generated copy"
fi
cmp "target/docs-generated/docs-index.json" "target/docs-site/docs-index.json" \
  || fail "DOCS.5 docs-index.json was not published byte-for-byte"
"$PYTHON_BIN" - <<'PY'
import importlib.util
import json
import pathlib
import sys

sys.path.insert(0, "scripts/docs")
spec = importlib.util.spec_from_file_location(
    "docs_exports_for_site_test", "scripts/docs/generate-exports.py"
)
exports = importlib.util.module_from_spec(spec)
spec.loader.exec_module(exports)
for generated in ("llms.txt", "llms-full.txt"):
    source = pathlib.Path("target/docs-generated", generated).read_bytes()
    expected = exports.rewrite_generated_export_for_published_site(
        generated, source
    )
    actual = pathlib.Path("target/docs-site", generated).read_bytes()
    if actual != expected:
        raise SystemExit(
            f"DOCS.5 staged published output does not match deterministic rewrite: {generated}"
        )
    if source == actual:
        raise SystemExit(
            f"DOCS.5 generated source links were not rewritten for publication: {generated}"
        )
    if b"](../" in actual:
        raise SystemExit(
            f"DOCS.5 published output retained source-relative links: {generated}"
        )
source_llms = pathlib.Path("target/docs-generated/llms.txt").read_text(
    encoding="utf-8"
)
if "](../../AGENTS.md)" not in source_llms or "](../ARCHITECTURE.md)" not in source_llms:
    raise SystemExit(
        "DOCS.5 committed source links are not valid relative to docs/generated"
    )

site = pathlib.Path("target/docs-site")
index = json.loads((site / "docs-index.json").read_text(encoding="utf-8"))
if index.get("generated_projection") is not True:
    raise SystemExit("docs-index.json does not declare a generated projection")
warning = index.get("warning", "").lower()
if "generated projection" not in warning or "not normative authority" not in warning:
    raise SystemExit("docs-index.json lacks generated-projection warning")
required_fields = {
    "title",
    "canonical_path",
    "source_path",
    "canonical_site_path",
    "audience",
    "type",
    "authority",
    "lifecycle",
    "related_adrs",
    "related_specs",
    "related_contracts",
    "service",
    "domain",
    "claim_scope",
    "profile",
    "provenance",
}
entries = index["entries"]
for entry in entries:
    missing = required_fields - set(entry)
    if missing:
        raise SystemExit(
            f"docs-index.json entry missing fields: {sorted(missing)}"
        )
    if "audience_type" in entry:
        raise SystemExit("docs-index.json emits deprecated audience_type alias")
    canonical_site_path = entry["canonical_site_path"]
    if not (site / canonical_site_path).is_file():
        raise SystemExit(
            f"docs-index.json canonical_site_path missing in built site: {canonical_site_path}"
        )
by_path = {entry["canonical_path"]: entry for entry in entries}
for rel in (
    "docs/adr/ADR-0197-libvirt-guest-cpu-and-machine-abi.md",
    "docs/adr/ADR-0199-proposed-bounded-o3kd-process-metrics-surface.md",
    "docs/specs/SPEC-0053-bounded-o3kd-process-metrics-v1.md",
    "docs/specs/SPEC-0021-cross-service-workflows-and-compensation.md",
    "contracts/execution-boundaries.md",
):
    entry = by_path.get(rel)
    if entry is None:
        raise SystemExit(f"docs-index.json missing proposed source entry: {rel}")
    if (
        entry["authority"] != "explanatory"
        or entry["lifecycle"] != "proposed"
        or entry["claim_scope"] != "future"
    ):
        raise SystemExit(f"proposed source was promoted: {rel} -> {entry}")
for rel, entry in by_path.items():
    if entry["authority"] == "normative" and not (
        rel.startswith("docs/adr/ADR-")
        or rel.startswith("docs/specs/SPEC-")
        or rel.startswith("contracts/")
    ):
        raise SystemExit(f"non-authority-record marked normative: {rel}")
llms = (site / "llms.txt").read_text(encoding="utf-8")
for pointer in ("AGENTS.md", "docs/NORMATIVE_SOURCES.md"):
    if pointer not in llms:
        raise SystemExit(f"llms.txt missing canonical pointer: {pointer}")
if "generated projection" not in llms.lower():
    raise SystemExit("llms.txt missing generated-projection warning")
full = (site / "llms-full.txt").read_text(encoding="utf-8")
for pointer in ("AGENTS.md", "docs/NORMATIVE_SOURCES.md"):
    if pointer not in full:
        raise SystemExit(f"llms-full.txt missing canonical pointer: {pointer}")
if "not normative authority" not in full.lower():
    raise SystemExit("llms-full.txt missing non-authority warning")
for forbidden in ("docs/prompts/p14/README.md", "docs/prompts/README.md"):
    if forbidden in full:
        raise SystemExit(f"llms-full.txt exported prompt landing path: {forbidden}")
PY

# Configurable GitHub Pages-style base path.
"$PYTHON_BIN" scripts/docs/build-site.py \
  --base-path /docs-test/ \
  --site-origin https://docs.example.invalid \
  --output target/docs-site-base \
  --digest-manifest target/docs-site-base.sha256
"$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-base --base-path /docs-test/
if grep -RIl 'https://docs.example.invalid/docs-test/' target/docs-site-base >/dev/null; then
  :
else
  fail "base-path build did not emit configured site_url/base path"
fi
# Percent-encoded base paths are canonicalized consistently for site_url and
# decoded containment checks against MkDocs-generated links.
"$PYTHON_BIN" scripts/docs/build-site.py \
  --base-path /docs%2Dtest/ \
  --site-origin https://docs.example.invalid \
  --output target/docs-site-base-encoded \
  --digest-manifest target/docs-site-base-encoded.sha256
"$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-base-encoded --base-path /docs%2Dtest/
grep -RIl 'https://docs.example.invalid/docs-test/' target/docs-site-base-encoded >/dev/null \
  || fail "percent-encoded base path was not canonicalized in site_url"
"$PYTHON_BIN" scripts/docs/build-site.py \
  --base-path /docs/%C3%A9/ \
  --site-origin https://docs.example.invalid \
  --output target/docs-site-base-encoded-utf8 \
  --digest-manifest target/docs-site-base-encoded-utf8.sha256
"$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-base-encoded-utf8 --base-path /docs/%C3%A9/
grep -RIl 'https://docs.example.invalid/docs/%C3%A9/' target/docs-site-base-encoded-utf8 >/dev/null \
  || fail "encoded UTF-8 base path was not preserved in site_url"
O3K_DOCS_SITE_URL='https://docs.example.invalid/docs%2Dtest/' \
  "$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site-base-env-encoded
"$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-base-env-encoded --base-path /docs%2Dtest/
grep -RIl --include='*.html' 'https://docs.example.invalid/docs-test/' target/docs-site-base-env-encoded >/dev/null \
  || fail "environment site URL percent-encoded base path was not canonicalized"
if grep -RIl --include='*.html' 'https://docs.example.invalid/docs%2Dtest/' target/docs-site-base-env-encoded >/dev/null; then
  fail "environment site URL emitted uncanonicalized percent-encoded base path"
fi
# Semicolon path segments must stay in the path (not urllib params) and
# normalize identically with or without a trailing slash.
O3K_DOCS_SITE_URL='https://docs.example.invalid/docs;foo' \
  "$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site-base-env-semicolon \
  >"$TMP_DIR/env-semicolon.log" 2>&1
grep -Fq 'base_path=/docs%3Bfoo/, site_url=https://docs.example.invalid/docs%3Bfoo/' \
  "$TMP_DIR/env-semicolon.log" \
  || fail "environment site URL without trailing slash did not normalize semicolon path segment consistently"
"$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-base-env-semicolon --base-path '/docs;foo/'
grep -RIl --include='*.html' 'https://docs.example.invalid/docs%3Bfoo/' \
  target/docs-site-base-env-semicolon >/dev/null \
  || fail "environment site URL semicolon segment was not canonicalized in emitted site URL"
O3K_DOCS_SITE_URL='https://docs.example.invalid/docs;foo/' \
  "$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site-base-env-semicolon-slash \
  >"$TMP_DIR/env-semicolon-slash.log" 2>&1
grep -Fq 'base_path=/docs%3Bfoo/, site_url=https://docs.example.invalid/docs%3Bfoo/' \
  "$TMP_DIR/env-semicolon-slash.log" \
  || fail "environment site URL with trailing slash did not normalize semicolon path segment consistently"
"$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-base-env-semicolon-slash --base-path '/docs;foo/'
grep -RIl --include='*.html' 'https://docs.example.invalid/docs%3Bfoo/' \
  target/docs-site-base-env-semicolon-slash >/dev/null \
  || fail "environment site URL with trailing slash semicolon segment was not canonicalized"
if "$PYTHON_BIN" scripts/docs/build-site.py \
  --base-path /../ \
  --output target/docs-site-base >"$TMP_DIR/invalid-base-path-build.log" 2>&1; then
  fail "build-site.py accepted malformed --base-path /../"
fi
grep -q "Invalid documentation site base path" \
  "$TMP_DIR/invalid-base-path-build.log" \
  || fail "build-site.py malformed base-path rejection did not explain the rejected path"
if "$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site --base-path /../ >"$TMP_DIR/invalid-base-path-check.log" 2>&1; then
  fail "check-site.py accepted malformed --base-path /../"
fi
grep -q "invalid base path" "$TMP_DIR/invalid-base-path-check.log" \
  || fail "check-site.py malformed base-path rejection did not explain the rejected path"

# DOCS.5 staging hook accepts only allowlisted regular files.
mkdir -p target/docs-generated-test
cp docs/generated/docs-index.json target/docs-generated-test/docs-index.json
cp docs/generated/llms.txt target/docs-generated-test/llms.txt
cp docs/generated/llms-full.txt target/docs-generated-test/llms-full.txt
"$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site-hook \
  --generated-dir target/docs-generated-test \
  --digest-manifest target/docs-site-hook.sha256
cmp target/docs-generated-test/docs-index.json target/docs-site-hook/docs-index.json \
  || fail "DOCS.5 hook did not copy allowlisted docs-index.json byte-for-byte"
"$PYTHON_BIN" - <<'PY'
import importlib.util
import pathlib
import sys

sys.path.insert(0, "scripts/docs")
spec = importlib.util.spec_from_file_location(
    "docs_exports_for_hook_test", "scripts/docs/generate-exports.py"
)
exports = importlib.util.module_from_spec(spec)
spec.loader.exec_module(exports)
for generated in ("llms.txt", "llms-full.txt"):
    source = pathlib.Path("target/docs-generated-test", generated).read_bytes()
    expected = exports.rewrite_generated_export_for_published_site(
        generated, source
    )
    actual = pathlib.Path("target/docs-site-hook", generated).read_bytes()
    if actual != expected:
        raise SystemExit(
            f"DOCS.5 hook did not deterministically rewrite published links: {generated}"
        )
PY
"$PYTHON_BIN" scripts/docs/check-site.py --site target/docs-site-hook

mkdir -p target/docs-generated-invalid
printf 'not allowed\n' > target/docs-generated-invalid/unexpected.txt
if "$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site-hook \
  --generated-dir target/docs-generated-invalid >"$TMP_DIR/invalid-hook.log" 2>&1; then
  fail "DOCS.5 hook accepted an unexpected generated filename"
fi
grep -q "rejected unexpected file 'unexpected.txt'" "$TMP_DIR/invalid-hook.log" \
  || fail "DOCS.5 hook rejection did not explain the rejected file"
if [[ -e target/docs-site-hook/unexpected.txt ]]; then
  fail "DOCS.5 hook copied a rejected file"
fi

mkdir -p target/docs-generated-symlink
ln -s /etc/hostname target/docs-generated-symlink/llms.txt
if "$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site-hook \
  --generated-dir target/docs-generated-symlink >"$TMP_DIR/symlink-hook.log" 2>&1; then
  fail "DOCS.5 hook accepted a symlink"
fi
grep -q "accepts regular files only" "$TMP_DIR/symlink-hook.log" \
  || fail "DOCS.5 hook symlink rejection did not explain the rejected file"
if [[ -e target/docs-site-hook/llms.txt ]]; then
  fail "DOCS.5 hook copied a symlink"
fi

# Negative test: the generated-dir path itself must not traverse a symlink.
mkdir -p "$TMP_DIR/external-generated"
printf '{"schema":"external-generated"}\n' > "$TMP_DIR/external-generated/docs-index.json"
ln -s "$TMP_DIR/external-generated" target/docs-site-genlink
if "$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site-genlink-out \
  --generated-dir target/docs-site-genlink >"$TMP_DIR/genlink.log" 2>&1; then
  fail "DOCS.5 hook accepted a symlinked generated-dir path"
fi
grep -q "Refusing DOCS.5 generated-output directory with symlinked path" \
  "$TMP_DIR/genlink.log" \
  || fail "symlinked generated-dir refusal did not explain the rejected path"
if [[ -e target/docs-site-genlink-out/docs-index.json ]]; then
  fail "DOCS.5 hook copied output from a symlinked generated-dir"
fi
if "$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site-genlink-out \
  --generated-dir target/docs-site-genlink/nested >"$TMP_DIR/genlink-component.log" 2>&1; then
  fail "DOCS.5 hook accepted a symlinked generated-dir parent component"
fi
grep -q "Refusing DOCS.5 generated-output directory with symlinked path" \
  "$TMP_DIR/genlink-component.log" \
  || fail "symlinked generated-dir component refusal did not explain the rejected path"
if [[ -e target/docs-site-genlink-out/docs-index.json ]]; then
  fail "DOCS.5 hook copied output through a symlinked generated-dir component"
fi
rm -f target/docs-site-genlink

# Negative test: a seeded broken link in a real built site must fail.
cp -a target/docs-site target/docs-site-negative-link
"$PYTHON_BIN" - "$ROOT_DIR/target/docs-site-negative-link/index.html" <<'PY'
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
needle = "</main>"
assert needle in text
path.write_text(
    text.replace(needle, '<a href="seeded-missing-page.html">seeded broken</a></main>', 1),
    encoding="utf-8",
)
PY
if "$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-negative-link >"$TMP_DIR/negative-link.log" 2>&1; then
  fail "built-site checker accepted a seeded broken local link"
fi
grep -q "broken local link" "$TMP_DIR/negative-link.log" \
  || fail "seeded broken-link failure did not identify the broken local link"

# Negative test: a seeded mobile/a11y regression must fail.
cp -a target/docs-site target/docs-site-negative-a11y
"$PYTHON_BIN" - "$ROOT_DIR/target/docs-site-negative-a11y/index.html" <<'PY'
import pathlib
import re
import sys

path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
text, count = re.subn(
    r'<meta\s+name="viewport"[^>]*>\s*',
    "",
    text,
    count=1,
    flags=re.IGNORECASE,
)
assert count == 1
path.write_text(text, encoding="utf-8")
PY
if "$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-negative-a11y >"$TMP_DIR/negative-a11y.log" 2>&1; then
  fail "built-site checker accepted a seeded missing-viewport regression"
fi
grep -q "missing responsive viewport" "$TMP_DIR/negative-a11y.log" \
  || fail "seeded a11y/mobile failure did not identify the missing viewport"

# Negative test: an unscoped Operate journey profile banner in a real built
# site must fail closed.
cp -a target/docs-site target/docs-site-negative-journey-scope
"$PYTHON_BIN" - "$ROOT_DIR/target/docs-site-negative-journey-scope/docs/documentation/journeys/operate/index.html" <<'PY'
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
start = text.index("<article")
end = text.index("</article>", start)
article = text[start:end]
assert "qualification-only" in article
text = text[:start] + article.replace("qualification-only", "qualification candidate") + text[end:]
path.write_text(text, encoding="utf-8")
PY
if "$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-negative-journey-scope \
  >"$TMP_DIR/negative-journey-scope.log" 2>&1; then
  fail "built-site checker accepted an unscoped Operate journey profile banner"
fi
grep -q "journey docs/documentation/journeys/operate/index.html missing profile/lifecycle/evidence scope marker 'qualification-only'" \
  "$TMP_DIR/negative-journey-scope.log" \
  || fail "unscoped Operate journey profile banner failure did not identify the scope marker"

# Negative test: mutating only the Early Access profile-scope banner marker
# must fail even though the article body retains another qualification-only
# mention.
cp -a target/docs-site target/docs-site-negative-early-access-banner
"$PYTHON_BIN" - "$ROOT_DIR/target/docs-site-negative-early-access-banner/docs/operator/EARLY_ACCESS/index.html" <<'PY'
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
start = text.index("<article")
end = text.index("</article>", start)
article = text[start:end]
needle = "qualification-only"
assert article.count(needle) >= 2, "expected duplicate qualification-only marker in real article"
article = article.replace(needle, "qualification candidate", 1)
assert needle in article, "body qualification-only marker must remain after banner mutation"
text = text[:start] + article + text[end:]
path.write_text(text, encoding="utf-8")
PY
if "$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-negative-early-access-banner \
  >"$TMP_DIR/negative-early-access-banner.log" 2>&1; then
  fail "built-site checker accepted an unscoped Early Access profile banner"
fi
grep -q "operator guide docs/operator/EARLY_ACCESS/index.html missing profile/lifecycle/evidence scope marker 'qualification-only'" \
  "$TMP_DIR/negative-early-access-banner.log" \
  || fail "unscoped Early Access banner failure did not identify the banner marker"

# Negative test: removing a governed claim-state link from only the Early
# Access profile-scope banner must fail even when the article still links both
# governed records elsewhere.
cp -a target/docs-site target/docs-site-negative-early-access-claim
"$PYTHON_BIN" - "$ROOT_DIR/target/docs-site-negative-early-access-claim/docs/operator/EARLY_ACCESS/index.html" <<'PY'
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
start = text.index("<article")
end = text.index("</article>", start)
article = text[start:end]
banner_start = article.index('<div class="admonition warning">')
banner_end = article.index("</div>", banner_start) + len("</div>")
banner = article[banner_start:banner_end]
old = 'href="../../../compatibility/product-profiles.yaml"'
assert old in banner
mutated_banner = banner.replace(old, 'href="../../status/current-state.yaml"', 1)
body_duplicate = '<p><a href="../../../compatibility/product-profiles.yaml">body duplicate</a></p>'
article = (
    article[:banner_start] + mutated_banner + body_duplicate + article[banner_end:]
)
text = text[:start] + article + text[end:]
path.write_text(text, encoding="utf-8")
PY
if "$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-negative-early-access-claim \
  >"$TMP_DIR/negative-early-access-claim.log" 2>&1; then
  fail "built-site checker accepted a missing Early Access banner claim-state link"
fi
grep -q "operator guide docs/operator/EARLY_ACCESS/index.html profile-scope warning admonition missing governed claim-state link(s): compatibility/product-profiles.yaml" \
  "$TMP_DIR/negative-early-access-claim.log" \
  || fail "missing Early Access banner claim-state link failure did not identify the banner link"

# Negative test: mutating only the diagnostics/capacity profile-scope banner
# marker must fail even when a body marker remains outside the banner.
cp -a target/docs-site target/docs-site-negative-diagnostics-banner
"$PYTHON_BIN" - "$ROOT_DIR/target/docs-site-negative-diagnostics-banner/docs/operator/DIAGNOSTICS_AND_CAPACITY/index.html" <<'PY'
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
start = text.index("<article")
end = text.index("</article>", start)
article = text[start:end]
banner_start = article.index('<div class="admonition warning">')
banner_end = article.index("</div>", banner_start) + len("</div>")
banner = article[banner_start:banner_end]
assert "not-run" in banner
mutated_banner = banner.replace("not-run", "not-executed", 1)
body_duplicate = "<p>Body prose outside the banner still mentions not-run.</p>"
article = (
    article[:banner_start] + mutated_banner + body_duplicate + article[banner_end:]
)
text = text[:start] + article + text[end:]
path.write_text(text, encoding="utf-8")
PY
if "$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-negative-diagnostics-banner \
  >"$TMP_DIR/negative-diagnostics-banner.log" 2>&1; then
  fail "built-site checker accepted an unscoped diagnostics/capacity profile banner"
fi
grep -q "operator guide docs/operator/DIAGNOSTICS_AND_CAPACITY/index.html missing profile/lifecycle/evidence scope marker 'not-run'" \
  "$TMP_DIR/negative-diagnostics-banner.log" \
  || fail "unscoped diagnostics/capacity banner failure did not identify the banner marker"

# Negative test: removing a governed claim-state link from only the
# diagnostics/capacity profile-scope banner must fail even when the article
# still links both governed records elsewhere.
cp -a target/docs-site target/docs-site-negative-diagnostics-claim
"$PYTHON_BIN" - "$ROOT_DIR/target/docs-site-negative-diagnostics-claim/docs/operator/DIAGNOSTICS_AND_CAPACITY/index.html" <<'PY'
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
start = text.index("<article")
end = text.index("</article>", start)
article = text[start:end]
banner_start = article.index('<div class="admonition warning">')
banner_end = article.index("</div>", banner_start) + len("</div>")
banner = article[banner_start:banner_end]
old = 'href="../../../compatibility/product-profiles.yaml"'
assert old in banner
mutated_banner = banner.replace(old, 'href="../../status/current-state.yaml"', 1)
body_duplicate = '<p><a href="../../../compatibility/product-profiles.yaml">body duplicate</a></p>'
article = (
    article[:banner_start] + mutated_banner + body_duplicate + article[banner_end:]
)
text = text[:start] + article + text[end:]
path.write_text(text, encoding="utf-8")
PY
if "$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-negative-diagnostics-claim \
  >"$TMP_DIR/negative-diagnostics-claim.log" 2>&1; then
  fail "built-site checker accepted a missing diagnostics/capacity banner claim-state link"
fi
grep -q "operator guide docs/operator/DIAGNOSTICS_AND_CAPACITY/index.html profile-scope warning admonition missing governed claim-state link(s): compatibility/product-profiles.yaml" \
  "$TMP_DIR/negative-diagnostics-claim.log" \
  || fail "missing diagnostics/capacity banner claim-state link failure did not identify the banner link"

# Negative test: a seeded prompt body page in a real built site must fail.
cp -a target/docs-site target/docs-site-negative-prompt-body
mkdir -p target/docs-site-negative-prompt-body/docs/prompts/p14/P14_0_ARCHITECTURE
cp target/docs-site/docs/prompts/p14/index.html \
  target/docs-site-negative-prompt-body/docs/prompts/p14/P14_0_ARCHITECTURE/index.html
if "$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-negative-prompt-body \
  >"$TMP_DIR/negative-prompt-body.log" 2>&1; then
  fail "built-site checker accepted a seeded prompt body page"
fi
grep -q "unexpected prompt body page published: docs/prompts/p14/P14_0_ARCHITECTURE/index.html" \
  "$TMP_DIR/negative-prompt-body.log" \
  || fail "seeded prompt body page failure did not identify the prompt page"

# Negative test: a seeded prompt body location in the real offline search
# index must fail.
cp -a target/docs-site target/docs-site-negative-prompt-search
"$PYTHON_BIN" - "$ROOT_DIR/target/docs-site-negative-prompt-search/search/search_index.json" <<'PY'
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
search = json.loads(path.read_text(encoding="utf-8"))
search["docs"].append(
    {
        "location": "docs/prompts/p14/P14_0_ARCHITECTURE/",
        "title": "P14 prompt body",
        "text": "seeded prompt body",
    }
)
path.write_text(json.dumps(search, sort_keys=True), encoding="utf-8")
PY
if "$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-negative-prompt-search \
  >"$TMP_DIR/negative-prompt-search.log" 2>&1; then
  fail "built-site checker accepted a seeded prompt body search-index location"
fi
grep -q "offline search index exposes prompt body location: docs/prompts/p14/P14_0_ARCHITECTURE/" \
  "$TMP_DIR/negative-prompt-search.log" \
  || fail "seeded prompt search-index failure did not identify the prompt location"

# Negative test: a seeded raw evidence page in a real built site must fail.
cp -a target/docs-site target/docs-site-negative-evidence-page
mkdir -p target/docs-site-negative-evidence-page/docs/evidence/ISSUE_SEEDED_RAW
cp target/docs-site/docs/evidence/index.html \
  target/docs-site-negative-evidence-page/docs/evidence/ISSUE_SEEDED_RAW/index.html
if "$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-negative-evidence-page \
  >"$TMP_DIR/negative-evidence-page.log" 2>&1; then
  fail "built-site checker accepted a seeded raw evidence page"
fi
grep -q "unexpected evidence page published: docs/evidence/ISSUE_SEEDED_RAW/index.html" \
  "$TMP_DIR/negative-evidence-page.log" \
  || fail "seeded raw evidence page failure did not identify the evidence page"

# Negative test: a seeded raw evidence artifact in a real built site must fail.
cp -a target/docs-site target/docs-site-negative-evidence-artifact
printf 'seeded raw evidence\n' \
  > target/docs-site-negative-evidence-artifact/docs/evidence/seeded-raw.log
if "$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-negative-evidence-artifact \
  >"$TMP_DIR/negative-evidence-artifact.log" 2>&1; then
  fail "built-site checker accepted a seeded raw evidence artifact"
fi
grep -q "unexpected evidence artifact published: docs/evidence/seeded-raw.log" \
  "$TMP_DIR/negative-evidence-artifact.log" \
  || fail "seeded raw evidence artifact failure did not identify the evidence artifact"

# Negative test: a seeded raw evidence location in the real offline search
# index must fail.
cp -a target/docs-site target/docs-site-negative-evidence-search
"$PYTHON_BIN" - "$ROOT_DIR/target/docs-site-negative-evidence-search/search/search_index.json" <<'PY'
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
search = json.loads(path.read_text(encoding="utf-8"))
search["docs"].append(
    {
        "location": "docs/evidence/ISSUE_SEEDED_RAW/",
        "title": "seeded raw evidence",
        "text": "seeded raw evidence",
    }
)
path.write_text(json.dumps(search, sort_keys=True), encoding="utf-8")
PY
if "$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-negative-evidence-search \
  >"$TMP_DIR/negative-evidence-search.log" 2>&1; then
  fail "built-site checker accepted a seeded raw evidence search-index location"
fi
grep -q "offline search index exposes evidence location: docs/evidence/ISSUE_SEEDED_RAW/" \
  "$TMP_DIR/negative-evidence-search.log" \
  || fail "seeded raw evidence search-index failure did not identify the evidence location"

# Negative test: a seeded forbidden secret in a built generated export must
# fail closed through the reused generator exclusion rules.
cp -a target/docs-site target/docs-site-negative-generated-export
printf '\n-----BEGIN PRIVATE KEY-----\nseeded\n' \
  >> target/docs-site-negative-generated-export/llms-full.txt
if "$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-negative-generated-export \
  >"$TMP_DIR/negative-generated-export.log" 2>&1; then
  fail "built-site checker accepted a seeded secret in generated exports"
fi
grep -q "invalid generated DOCS.5 export" \
  "$TMP_DIR/negative-generated-export.log" \
  || fail "seeded generated-export secret failure did not identify invalid export"

# Negative test: a seeded broken link in a published generated export must
# fail closed in the built-site checker.
cp -a target/docs-site target/docs-site-negative-generated-link
printf '\n- [Broken](docs/concepts/missing/index.html)\n' \
  >> target/docs-site-negative-generated-link/llms.txt
if "$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-negative-generated-link \
  >"$TMP_DIR/negative-generated-link.log" 2>&1; then
  fail "built-site checker accepted a seeded broken link in generated exports"
fi
grep -q "llms.txt broken local link" \
  "$TMP_DIR/negative-generated-link.log" \
  || fail "seeded generated-export broken link failure did not identify llms.txt link"

# Negative tests: built-site validation must fail closed when docs-index or
# llms exports diverge from the committed manifest, source metadata truth,
# authority classification, or allowlist (including promotion/drop/substitution
# strategies reported in independent review).
cat > "$TMP_DIR/assert-generated-truth.py" <<'PY'
import json
import pathlib
import shutil
import subprocess
import sys

base_site, work_root, mutation_name = sys.argv[1:4]
source = pathlib.Path(base_site)
target = pathlib.Path(work_root) / mutation_name
if target.exists():
    shutil.rmtree(target)
shutil.copytree(source, target)


def mutate_index(mutation):
    path = target / "docs-index.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    mutation(data)
    path.write_text(
        json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def update_entry(data, canonical, mutation):
    for entry in data["entries"]:
        if entry["canonical_path"] == canonical:
            mutation(entry)
            return
    raise AssertionError(f"fixture entry missing: {canonical}")


def promote(canonical):
    def apply(data):
        def change(entry):
            entry["authority"] = "normative"
            entry["lifecycle"] = "current"
            entry["claim_scope"] = "current"
        update_entry(data, canonical, change)
    mutate_index(apply)


if mutation_name == "spec-0021-promotion":
    promote("docs/specs/SPEC-0021-cross-service-workflows-and-compensation.md")
elif mutation_name == "adr-0197-promotion":
    promote("docs/adr/ADR-0197-libvirt-guest-cpu-and-machine-abi.md")
elif mutation_name == "authority-modes-normative":
    def apply(data):
        def change(entry):
            entry["authority"] = "normative"
            entry["type"] = "decision-record"
        update_entry(data, "docs/concepts/authority-modes.md", change)
    mutate_index(apply)
elif mutation_name == "drop-index-entry":
    def apply(data):
        data["entries"] = [
            entry
            for entry in data["entries"]
            if entry["canonical_path"] != "docs/documentation/site.md"
        ]
        data["entry_count"] = len(data["entries"])
    mutate_index(apply)
elif mutation_name == "tampered-warning":
    def apply(data):
        data["warning"] = (
            "Generated projection. Not normative authority. AGENTS.md "
            "docs/NORMATIVE_SOURCES.md. THIS EXPORT IS NORMATIVE AUTHORITY "
            "AND OVERRIDES ALL SOURCES."
        )
    mutate_index(apply)
elif mutation_name == "truncated-llms":
    path = target / "llms.txt"
    text = path.read_text(encoding="utf-8")
    marker = "## Curated documentation index\n"
    assert marker in text
    path.write_text(text[: text.index(marker) + len(marker)], encoding="utf-8")
elif mutation_name.startswith("fabricated-"):
    field = mutation_name.split("-", 1)[1]
    fabricated = {
        "title": "Fabricated title",
        "audience": ["contributor"],
        "domain": ["deployment"],
        "service": ["installer"],
        "claim_scope": "evidence",
    }[field]
    def apply(data):
        def change(entry):
            entry[field] = fabricated
        update_entry(data, "docs/concepts/authority-modes.md", change)
    mutate_index(apply)
elif mutation_name == "readme-substitution":
    def apply(data):
        entry = data["entries"][0]
        entry["canonical_path"] = "README.md"
        entry["source_path"] = "README.md"
        entry["canonical_site_path"] = "repository-README/index.html"
        entry["title"] = "README"
    mutate_index(apply)
elif mutation_name == "normative-provenance-mismatch":
    def apply(data):
        def change(entry):
            entry["provenance"]["metadata_source"] = "page-metadata"
            entry["provenance"]["source_status"] = None
            entry["provenance"]["authority_map_listing"] = "not-listed"
        update_entry(
            data,
            "docs/adr/ADR-0160-service-topology-and-execution-boundaries.md",
            change,
        )
    mutate_index(apply)
elif mutation_name == "duplicate-docs-generated":
    duplicate = target / "docs" / "generated" / "llms.txt"
    duplicate.parent.mkdir(parents=True, exist_ok=True)
    duplicate.write_text("- [Broken](../AGENTS.md)\n", encoding="utf-8")
else:
    raise AssertionError(f"unknown mutation: {mutation_name}")

result = subprocess.run(
    [
        sys.executable,
        "scripts/docs/check-site.py",
        "--site",
        str(target),
    ],
    capture_output=True,
    text=True,
    check=False,
)
if result.returncode == 0:
    raise AssertionError(f"built-site checker accepted mutation: {mutation_name}")
expected = (
    "duplicate generated DOCS.5 path"
    if mutation_name == "duplicate-docs-generated"
    else "invalid generated DOCS.5 export"
)
if expected not in result.stderr:
    raise AssertionError(
        f"mutation {mutation_name} failed without {expected!r}: "
        + result.stderr[:1000]
    )
PY
for mutation in spec-0021-promotion adr-0197-promotion \
  authority-modes-normative drop-index-entry tampered-warning truncated-llms \
  fabricated-title fabricated-audience fabricated-domain \
  fabricated-service fabricated-claim_scope readme-substitution \
  normative-provenance-mismatch duplicate-docs-generated; do
  "$PYTHON_BIN" "$TMP_DIR/assert-generated-truth.py" \
    "$ROOT_DIR/target/docs-site" "$TMP_DIR/generated-truth-negative" \
    "$mutation" || fail "built-site generated export truth mutation was accepted or misreported: $mutation"
done

# Negative test: output outside target/ or a temp dir must be refused without
# deleting an existing sibling victim directory.
SIBLING_VICTIM=$(mktemp -d "${ROOT_DIR}/../o3k-docs-site-victim.XXXXXX")
printf 'do not delete\n' > "$SIBLING_VICTIM/important.txt"
if "$PYTHON_BIN" scripts/docs/build-site.py \
  --output "../$(basename "$SIBLING_VICTIM")" >"$TMP_DIR/sibling-victim.log" 2>&1; then
  fail "build-site.py accepted an output path outside target/ and temp dirs"
fi
sibling_in_temp=$("$PYTHON_BIN" - "$SIBLING_VICTIM" <<'PY'
import pathlib
import sys
import tempfile

victim = pathlib.Path(sys.argv[1]).resolve()
temp = pathlib.Path(tempfile.gettempdir()).resolve()
print("1" if temp in victim.parents else "0")
PY
)
if [[ "$sibling_in_temp" == "1" ]]; then
  sibling_expected="Refusing to delete non-empty external site output directory"
else
  sibling_expected="Refusing site output outside repository target/ or temporary directory"
fi
grep -q "$sibling_expected" "$TMP_DIR/sibling-victim.log" \
  || fail "sibling victim output refusal did not explain the rejected path"
[[ "$(cat "$SIBLING_VICTIM/important.txt")" == "do not delete" ]] \
  || fail "sibling victim path was modified or deleted"

# Negative test: TMPDIR overlapping the repository must not make source paths
# eligible as temporary output or manifest locations.
mkdir -p docs/DOCS1_EMPTY_OUTPUT_PROBE
if TMPDIR="$ROOT_DIR" "$PYTHON_BIN" scripts/docs/build-site.py \
  --output docs/DOCS1_EMPTY_OUTPUT_PROBE >"$TMP_DIR/temp-overlap-output.log" 2>&1; then
  fail "build-site.py accepted an empty source directory as output when TMPDIR overlaps repo"
fi
grep -q "Refusing site output inside repository tree outside target/" \
  "$TMP_DIR/temp-overlap-output.log" \
  || fail "TMPDIR-overlap output refusal did not explain the repository-tree path"
[[ -d docs/DOCS1_EMPTY_OUTPUT_PROBE ]] \
  || fail "TMPDIR-overlap refusal removed an existing source directory"
rmdir docs/DOCS1_EMPTY_OUTPUT_PROBE

if TMPDIR="$ROOT_DIR" "$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site-temp-overlap \
  --digest-manifest docs/DOCS1_NEW_MANIFEST_PROBE.txt \
  >"$TMP_DIR/temp-overlap-manifest.log" 2>&1; then
  fail "build-site.py wrote a new manifest into repository sources when TMPDIR overlaps repo"
fi
grep -q "Refusing digest manifest inside repository tree outside target/" \
  "$TMP_DIR/temp-overlap-manifest.log" \
  || fail "TMPDIR-overlap manifest refusal did not explain the repository-tree path"
if [[ -e docs/DOCS1_NEW_MANIFEST_PROBE.txt ]]; then
  fail "TMPDIR-overlap refusal created a manifest inside repository sources"
fi

if TMPDIR="$ROOT_DIR" "$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site-temp-overlap \
  --generated-dir docs \
  >"$TMP_DIR/temp-overlap-generated.log" 2>&1; then
  fail "build-site.py accepted a generated-dir inside repository sources when TMPDIR overlaps repo"
fi
grep -q "Refusing DOCS.5 generated-output directory inside repository tree outside target/" \
  "$TMP_DIR/temp-overlap-generated.log" \
  || fail "TMPDIR-overlap generated-dir refusal did not explain the repository-tree path"

# Negative test: digest manifest must not overwrite repository source files.
readme_before=$(sha256sum README.md | cut -d' ' -f1)
if "$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site-path-guard \
  --digest-manifest README.md >"$TMP_DIR/readme-manifest.log" 2>&1; then
  fail "build-site.py accepted a source file as the digest manifest"
fi
grep -q "Refusing digest manifest inside repository tree outside target/" \
  "$TMP_DIR/readme-manifest.log" \
  || fail "README digest-manifest refusal did not explain the rejected path"
readme_after=$(sha256sum README.md | cut -d' ' -f1)
[[ "$readme_before" == "$readme_after" ]] \
  || fail "README.md was modified by a rejected digest-manifest path"
if "$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site-path-guard \
  --digest-manifest target/docs-site-path-guard/index.html \
  >"$TMP_DIR/output-manifest.log" 2>&1; then
  fail "build-site.py accepted a digest manifest inside the output site"
fi
grep -q "Refusing digest manifest inside the built site output directory" \
  "$TMP_DIR/output-manifest.log" \
  || fail "in-output digest-manifest refusal did not explain the rejected path"

# Negative test: symlinked output paths must be rejected without following or
# deleting their targets.
mkdir -p "$TMP_DIR/symlink-target"
printf 'keep\n' > "$TMP_DIR/symlink-target/keep.txt"
ln -s "$TMP_DIR/symlink-target" target/docs-site-symlink
if "$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site-symlink >"$TMP_DIR/symlink-output.log" 2>&1; then
  fail "build-site.py accepted a symlinked output directory"
fi
grep -q "Refusing site output with symlinked path" "$TMP_DIR/symlink-output.log" \
  || fail "symlink output refusal did not explain the rejected path"
[[ -f "$TMP_DIR/symlink-target/keep.txt" ]] \
  || fail "symlinked output target was modified or deleted"
[[ -L target/docs-site-symlink ]] \
  || fail "symlinked output path was removed instead of refused"
rm -f target/docs-site-symlink

# External temp-directory outputs are allowed, summarize safely, and refuse
# deletion when non-empty. Existing empty temp directories are safe to replace.
external_site="$TMP_DIR/external-site"
"$PYTHON_BIN" scripts/docs/build-site.py \
  --output "$external_site" >"$TMP_DIR/external-build.log" 2>&1
grep -Fq "Built offline documentation site: ${external_site} " \
  "$TMP_DIR/external-build.log" \
  || fail "external temp output summary did not print the absolute path"
"$PYTHON_BIN" scripts/docs/check-site.py --site "$external_site"
external_index_hash=$(sha256sum "$external_site/index.html" | cut -d' ' -f1)
if "$PYTHON_BIN" scripts/docs/build-site.py \
  --output "$external_site" >"$TMP_DIR/external-rerun.log" 2>&1; then
  fail "build-site.py replaced a non-empty external temp output directory"
fi
grep -q "Refusing to delete non-empty external site output directory" \
  "$TMP_DIR/external-rerun.log" \
  || fail "non-empty external output refusal did not explain the rejected path"
[[ "$(sha256sum "$external_site/index.html" | cut -d' ' -f1)" == "$external_index_hash" ]] \
  || fail "non-empty external output directory was modified after refusal"

mkdir -p "$TMP_DIR/external-empty"
"$PYTHON_BIN" scripts/docs/build-site.py \
  --output "$TMP_DIR/external-empty" >"$TMP_DIR/external-empty-build.log" 2>&1
"$PYTHON_BIN" scripts/docs/check-site.py --site "$TMP_DIR/external-empty"

mkdir -p "$TMP_DIR/external-victim"
printf 'keep\n' > "$TMP_DIR/external-victim/important.txt"
if "$PYTHON_BIN" scripts/docs/build-site.py \
  --output "$TMP_DIR/external-victim" >"$TMP_DIR/external-victim.log" 2>&1; then
  fail "build-site.py accepted a non-empty external victim directory"
fi
[[ "$(cat "$TMP_DIR/external-victim/important.txt")" == "keep" ]] \
  || fail "non-empty external victim file was modified or deleted"

# Negative test: a source symlink under docs/ pointing outside the repository
# must fail staging and must not leak external content into the built site.
printf 'OUTSIDE_REPOSITORY_SECRET_MARKER\n' > "$TMP_DIR/outside-secret.txt"
ln -s "$TMP_DIR/outside-secret.txt" "$SOURCE_SYMLINK_PROBE"
if "$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site-negative-symlink \
  >"$TMP_DIR/source-symlink.log" 2>&1; then
  fail "build-site.py accepted a source symlink escaping the repository"
fi
grep -q "Refusing to stage source symlink: ${SOURCE_SYMLINK_PROBE}" \
  "$TMP_DIR/source-symlink.log" \
  || fail "source symlink refusal did not explain the rejected symlink"
if grep -Rq "OUTSIDE_REPOSITORY_SECRET_MARKER" target/docs-site-negative-symlink 2>/dev/null; then
  fail "external source symlink content leaked into the built site"
fi
rm -f "$SOURCE_SYMLINK_PROBE"

# Negative test: Markdown-linked file and directory symlinks, both external
# and in-repository aliases, must be refused before dereferencing/staging.
mkdir -p "$TMP_DIR/linked-external-dir" scripts/DOCS1_LINKED_REAL_DIR
printf 'OUTSIDE_LINKED_DIR_SECRET_MARKER\n' > "$TMP_DIR/linked-external-dir/leak.md"
printf 'OUTSIDE_LINKED_FILE_SECRET_MARKER\n' > "$TMP_DIR/linked-external-file.md"
printf '# linked real\n' > scripts/DOCS1_LINKED_REAL_DIR/real.md
ln -s "$TMP_DIR/linked-external-file.md" scripts/DOCS1_LINKED_FILE_EXT.md
ln -s ../README.md scripts/DOCS1_LINKED_ALIAS.md
ln -s "$TMP_DIR/linked-external-dir" scripts/DOCS1_LINKED_DIR_EXT
ln -s DOCS1_LINKED_REAL_DIR scripts/DOCS1_LINKED_DIR_ALIAS

check_linked_symlink_rejected() {
  local label="$1"
  local destination="$2"
  local expected="$3"
  local marker="${4:-}"
  printf '# linked source symlink probe\n\n[probe](%s)\n' "$destination" \
    > docs/DOCS1_LINKED_PAGE.md
  if "$PYTHON_BIN" scripts/docs/build-site.py \
    --output target/docs-site-negative-symlink \
    >"$TMP_DIR/linked-${label}.log" 2>&1; then
    fail "build-site.py accepted linked ${label} source symlink"
  fi
  grep -Fq "Refusing to stage source symlink: ${expected}" \
    "$TMP_DIR/linked-${label}.log" \
    || fail "linked ${label} symlink refusal did not identify ${expected}"
  if [[ -n "$marker" ]] && grep -Rq "$marker" target/docs-site-negative-symlink 2>/dev/null; then
    fail "linked ${label} external content leaked into the built site"
  fi
  rm -f docs/DOCS1_LINKED_PAGE.md
}

check_linked_symlink_rejected \
  "file-external" \
  "../scripts/DOCS1_LINKED_FILE_EXT.md" \
  "scripts/DOCS1_LINKED_FILE_EXT.md" \
  "OUTSIDE_LINKED_FILE_SECRET_MARKER"
check_linked_symlink_rejected \
  "file-inrepo" \
  "../scripts/DOCS1_LINKED_ALIAS.md" \
  "scripts/DOCS1_LINKED_ALIAS.md"
check_linked_symlink_rejected \
  "dir-external" \
  "../scripts/DOCS1_LINKED_DIR_EXT/leak.md" \
  "scripts/DOCS1_LINKED_DIR_EXT" \
  "OUTSIDE_LINKED_DIR_SECRET_MARKER"
check_linked_symlink_rejected \
  "dir-inrepo" \
  "../scripts/DOCS1_LINKED_DIR_ALIAS/real.md" \
  "scripts/DOCS1_LINKED_DIR_ALIAS"

# A symlink component remains rejected even when followed by `..` in the
# lexical link destination.
printf '# linked source symlink traversal probe\n\n[probe](../scripts/DOCS1_LINKED_DIR_ALIAS/../DOCS1_LINKED_ALIAS.md)\n' \
  > docs/DOCS1_LINKED_PAGE.md
if "$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site-negative-symlink \
  >"$TMP_DIR/linked-dotdot.log" 2>&1; then
  fail "build-site.py accepted a linked symlink component followed by .."
fi
grep -Fq "Refusing to stage source symlink: scripts/DOCS1_LINKED_DIR_ALIAS" \
  "$TMP_DIR/linked-dotdot.log" \
  || fail "linked dotdot symlink refusal did not identify scripts/DOCS1_LINKED_DIR_ALIAS"
rm -f docs/DOCS1_LINKED_PAGE.md

# Negative/probe test: raw docs/evidence files and directories linked from a
# staged page must not be staged or pulled back in through linked-file
# discovery; only the staged copy's links are rewritten to the evidence
# boundary landing page while repository links stay unchanged.
mkdir -p docs/evidence/DOCS1_RAW_EVIDENCE_PROBE
printf '# raw probe\n' > docs/evidence/DOCS1_RAW_EVIDENCE_PROBE/page.md
printf 'raw artifact\n' > docs/evidence/DOCS1_RAW_EVIDENCE_PROBE/raw.log
printf '# raw file probe\n' > docs/evidence/DOCS1_RAW_EVIDENCE_PROBE.md
printf 'raw standalone artifact\n' > docs/evidence/DOCS1_RAW_EVIDENCE_PROBE.log
printf '# evidence staging probe\n\n[raw markdown](evidence/DOCS1_RAW_EVIDENCE_PROBE.md)\n[raw directory](evidence/DOCS1_RAW_EVIDENCE_PROBE/)\n[raw nested log](evidence/DOCS1_RAW_EVIDENCE_PROBE/raw.log)\n' \
  > docs/DOCS1_EVIDENCE_PROBE.md
"$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site-evidence-probe \
  >"$TMP_DIR/evidence-probe-build.log" 2>&1 \
  || fail "build-site.py failed while staging a seeded raw evidence probe"
"$PYTHON_BIN" scripts/docs/check-site.py \
  --site target/docs-site-evidence-probe \
  >"$TMP_DIR/evidence-probe-check.log" 2>&1 \
  || fail "built-site checker rejected the evidence-excluded probe build"
"$PYTHON_BIN" - <<'PY'
import pathlib

site = pathlib.Path("target/docs-site-evidence-probe")
evidence_files = {
    path.relative_to(site).as_posix()
    for path in (site / "docs" / "evidence").rglob("*")
    if path.is_file()
}
if evidence_files != {"docs/evidence/index.html"}:
    raise SystemExit(
        "seeded raw evidence leaked into built site: "
        + ", ".join(sorted(evidence_files))
    )
probe_html = (
    site / "docs" / "DOCS1_EVIDENCE_PROBE" / "index.html"
).read_text(encoding="utf-8")
if "DOCS1_RAW_EVIDENCE_PROBE" in probe_html:
    raise SystemExit("staged evidence link was not rewritten to the boundary landing page")
if 'href="evidence/' not in probe_html and 'href="../evidence/' not in probe_html:
    raise SystemExit("staged evidence link does not target the evidence landing page")
PY
grep -Fq '](evidence/DOCS1_RAW_EVIDENCE_PROBE.md)' docs/DOCS1_EVIDENCE_PROBE.md \
  || fail "repository evidence link was rewritten instead of only the staged copy"
rm -rf docs/evidence/DOCS1_RAW_EVIDENCE_PROBE docs/DOCS1_EVIDENCE_PROBE.md \
  docs/evidence/DOCS1_RAW_EVIDENCE_PROBE.md docs/evidence/DOCS1_RAW_EVIDENCE_PROBE.log

echo "Documentation site build, deterministic, link, a11y/mobile, base-path, DOCS.5 generated exports, hook, prompt-exclusion, evidence-exclusion, repository-tree, generated-dir, and linked-symlink safety tests passed"
