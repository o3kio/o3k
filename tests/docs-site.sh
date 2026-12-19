#!/usr/bin/env bash
# DOCS.1 deterministic offline documentation site build and negative tests.
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT_DIR"

PYTHON_BIN="${O3K_DOCS_PYTHON:-python3}"
TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/o3k-docs-site-test.XXXXXX")
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "docs-site test failed: $*" >&2
  exit 1
}

"$PYTHON_BIN" scripts/docs/check-site.py --self-test

rm -rf target/docs-site target/docs-site-repro target/docs-site-base \
  target/docs-site-hook target/docs-site-negative-link \
  target/docs-site-negative-a11y target/docs-generated-test \
  target/docs-generated-invalid target/docs-generated-symlink
rm -f target/docs-site.sha256 target/docs-site-repro.sha256 \
  target/docs-site-base.sha256 target/docs-site-hook.sha256

# Two clean builds must be byte-for-byte deterministic.
"$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site \
  --digest-manifest target/docs-site.sha256
"$PYTHON_BIN" scripts/docs/check-site.py --site target/docs-site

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

# No DOCS.5 generated outputs exist until DOCS.5 provides them.
for generated in docs-index.json llms.txt llms-full.txt; do
  if [[ -e "target/docs-site/${generated}" ]]; then
    fail "unexpected DOCS.5 output present in baseline site: ${generated}"
  fi
done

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

# DOCS.5 staging hook accepts only allowlisted regular files.
mkdir -p target/docs-generated-test
printf '{"schema":"test-fixture"}\n' > target/docs-generated-test/docs-index.json
printf 'fixture llms pointer\n' > target/docs-generated-test/llms.txt
printf 'fixture bounded full export\n' > target/docs-generated-test/llms-full.txt
"$PYTHON_BIN" scripts/docs/build-site.py \
  --output target/docs-site-hook \
  --generated-dir target/docs-generated-test \
  --digest-manifest target/docs-site-hook.sha256
for generated in docs-index.json llms.txt llms-full.txt; do
  cmp "target/docs-generated-test/${generated}" \
    "target/docs-site-hook/${generated}" \
    || fail "DOCS.5 hook did not copy allowlisted output byte-for-byte: ${generated}"
done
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

echo "Documentation site build, deterministic, link, a11y/mobile, base-path, and hook tests passed"
