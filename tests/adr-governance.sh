#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "Running core architecture boundary ratchet..."
bash "${repo_root}/tests/architecture-boundaries.sh"

echo "Running primary ADR governance and normative drift validator..."
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${repo_root}"

echo "Running current release maturity claim regression check..."
bash "${repo_root}/tests/release-claims.sh"

echo "Testing negative scenarios for ADR governance validator..."

temp_dir="$(mktemp -d "${TMPDIR:-/tmp}/o3k-adr-test.XXXXXX")"
trap 'rm -rf "${temp_dir}"' EXIT

# Create minimal valid repo mock
mkdir -p "${temp_dir}/docs/adr" "${temp_dir}/docs/specs"
cat <<'EOF' > "${temp_dir}/docs/adr/ADR-0001-test-one.md"
# ADR-0001 — Test One

Status: Accepted
Date: 2026-08-01
Supersedes: none
Superseded-by: none
Affected-services: compute
EOF

cat <<'EOF' > "${temp_dir}/docs/adr/ADR-0002-test-two.md"
# ADR-0002 — Test Two

Status: Accepted
Date: 2026-08-01
Supersedes: none
Superseded-by: none
Affected-services: network
EOF

cat <<'EOF' > "${temp_dir}/docs/adr/README.md"
# ADR Index

## ADR index

| ADR | Subject | Status | Affected Services |
| --- | --- | --- | --- |
| [ADR-0001](ADR-0001-test-one.md) | Test One | Accepted | compute |
| [ADR-0002](ADR-0002-test-two.md) | Test Two | Accepted | network |
EOF

cat <<'EOF' > "${temp_dir}/docs/NORMATIVE_SOURCES.md"
# Normative source ownership

## Authority map

| Subject | Normative source | Summary-only documents |
|---|---|---|
| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |

## Proposed sources — non-normative until human approval

| Subject | Proposed source | Related summary-only documents |
|---|---|---|
| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |
EOF

cat <<'EOF' > "${temp_dir}/docs/specs/SPEC-0001-test.md"
# SPEC-0001 — Test

Status: Proposed
EOF

cat <<'EOF' > "${temp_dir}/README.md"
# Summary doc
EOF

cat <<'EOF' > "${temp_dir}/AGENTS.md"
# Agent contract summary
EOF

cat <<'EOF' > "${temp_dir}/docs/TEST_STRATEGY.md"
# Test strategy summary
EOF

cat <<'EOF' > "${temp_dir}/docs/PROJECT_CHARTER.md"
# Project charter summary
EOF

# 1. Verify valid mock passes
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null

# 1a. The exact ADR index heading is required. A renamed heading must fail
# closed even though all ADR filenames remain elsewhere in the document, and
# --update-index must not append a duplicate table in that state.
readme_file="${temp_dir}/docs/adr/README.md"
cp "${readme_file}" "${readme_file}.valid"
sed -i 's/^## ADR index$/## ADR Index/' "${readme_file}"
cp "${readme_file}" "${readme_file}.renamed"
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
    echo "ERROR: Validator accepted a missing/renamed ## ADR index heading" >&2
    exit 1
fi
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" --update-index >/dev/null 2>&1; then
    echo "ERROR: --update-index accepted a missing/renamed ## ADR index heading" >&2
    exit 1
fi
cmp -s "${readme_file}" "${readme_file}.renamed" || {
    echo "ERROR: --update-index modified the document after rejecting its heading" >&2
    exit 1
}
rm "${readme_file}.renamed"
mv "${readme_file}.valid" "${readme_file}"

# A filename mentioned only in index prose does not satisfy the canonical
# per-ADR entry requirement.
cp "${readme_file}" "${readme_file}.valid"
python3 - "${readme_file}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
row = "| [ADR-0001](ADR-0001-test-one.md) | Test One | Accepted | compute |\n"
assert row in s
s = s.replace(row, "ADR-0001-test-one.md is referenced in prose only.\n")
p.write_text(s)
PY
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
    echo "ERROR: Validator accepted an ADR filename in prose instead of an index entry" >&2
    exit 1
fi
mv "${readme_file}.valid" "${readme_file}"

# Valid update mode rewrites the existing section rather than duplicating it.
cp "${readme_file}" "${readme_file}.valid"
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" --update-index >/dev/null
[[ "$(grep -c '^## ADR index$' "${readme_file}")" -eq 1 ]]
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null
mv "${readme_file}.valid" "${readme_file}"

# 1b. Summary documents related to proposed (non-normative) sources must keep
# contradictory-claim validation coverage even after leaving the authority map.
for summary_doc in AGENTS.md docs/TEST_STRATEGY.md docs/PROJECT_CHARTER.md; do
    cp "${temp_dir}/${summary_doc}" "${temp_dir}/${summary_doc}.valid"
    printf '\nPostgreSQL is supported broadly.\n' >> "${temp_dir}/${summary_doc}"
    if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
        echo "ERROR: Validator accepted contradictory claim in related summary document ${summary_doc}" >&2
        exit 1
    fi
    mv "${temp_dir}/${summary_doc}.valid" "${temp_dir}/${summary_doc}"
done

# 1b. Proposed-source heading/table shape is fail-closed: a missing heading,
# missing table, or row whose cell count differs from the header must never
# silently drop related-summary coverage. A contradictory summary claim is
# included to prove the old silent-skip behavior is gone.
norm_sources="${temp_dir}/docs/NORMATIVE_SOURCES.md"
cp "${norm_sources}" "${norm_sources}.valid"
cp "${temp_dir}/AGENTS.md" "${temp_dir}/AGENTS.md.valid"
printf '\nPostgreSQL is supported broadly.\n' >> "${temp_dir}/AGENTS.md"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert "## Proposed sources" in s
p.write_text(s.replace("## Proposed sources — non-normative until human approval", "## Proposed things"))
PY
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
    echo "ERROR: Validator skipped missing ## Proposed sources section" >&2
    exit 1
fi
mv "${norm_sources}.valid" "${norm_sources}"
mv "${temp_dir}/AGENTS.md.valid" "${temp_dir}/AGENTS.md"

cp "${norm_sources}" "${norm_sources}.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) |"
assert old in s
p.write_text(s.replace(old, new))
PY
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
    echo "ERROR: Validator accepted proposed-sources row with missing columns" >&2
    exit 1
fi
mv "${norm_sources}.valid" "${norm_sources}"

cp "${norm_sources}" "${norm_sources}.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | — | `docs/TEST_STRATEGY.md` |"
assert old in s
p.write_text(s.replace(old, new))
PY
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
    echo "ERROR: Validator accepted proposed-sources row with extra column" >&2
    exit 1
fi
mv "${norm_sources}.valid" "${norm_sources}"

cp "${norm_sources}" "${norm_sources}.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
start = s.index("## Proposed sources")
p.write_text(s[:start] + "## Proposed sources — non-normative until human approval\n\nNo table here.\n")
PY
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
    echo "ERROR: Validator skipped missing proposed-sources table" >&2
    exit 1
fi
mv "${norm_sources}.valid" "${norm_sources}"

# Every proposed-sources table is parsed. A later table's related summary
# documents must not escape contradictory-claim validation.
cat <<'EOF' > "${temp_dir}/docs/LATER_SUMMARY.md"
# Later proposed-source summary
EOF
cp "${norm_sources}" "${norm_sources}.valid"
cat <<'EOF' >> "${norm_sources}"

| Subject | Proposed source | Related summary-only documents |
|---|---|---|
| Later proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `docs/LATER_SUMMARY.md` |
EOF
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null
printf '\nPostgreSQL is supported broadly.\n' >> "${temp_dir}/docs/LATER_SUMMARY.md"
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
    echo "ERROR: Validator ignored a later proposed-sources table" >&2
    exit 1
fi
mv "${norm_sources}.valid" "${norm_sources}"
rm "${temp_dir}/docs/LATER_SUMMARY.md"

# Header/separator/row column counts must agree. A separator narrower or
# wider than the three-column header must fail closed.
for separator in '|---|---|' '|---|---|---|---|'; do
    cp "${norm_sources}" "${norm_sources}.valid"
    python3 - "${norm_sources}" "${separator}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
start = s.index("## Proposed sources")
prefix, proposed = s[:start], s[start:]
old = "|---|---|---|"
assert old in proposed
p.write_text(prefix + proposed.replace(old, sys.argv[2], 1))
PY
    if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
        echo "ERROR: Validator accepted a proposed-sources separator with wrong width: ${separator}" >&2
        exit 1
    fi
    mv "${norm_sources}.valid" "${norm_sources}"
done

# Exact header semantics prevent swapping the source and summary columns,
# which would otherwise move real summary documents out of claim coverage.
cp "${norm_sources}" "${norm_sources}.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Subject | Proposed source | Related summary-only documents |"
new = "| Subject | Source | Summary |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
    echo "ERROR: Validator accepted renamed proposed-sources header labels" >&2
    exit 1
fi
mv "${norm_sources}.valid" "${norm_sources}"

cp "${norm_sources}" "${norm_sources}.valid"
cp "${temp_dir}/AGENTS.md" "${temp_dir}/AGENTS.md.valid"
python3 - "${norm_sources}" "${temp_dir}/AGENTS.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old_header = "| Subject | Proposed source | Related summary-only documents |"
new_header = "| Subject | Related summary-only documents | Proposed source |"
old_row = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new_row = "| Proposed test | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` | `docs/specs/SPEC-0001-test.md` (Proposed) |"
assert old_header in s and old_row in s
p.write_text(s.replace(old_header, new_header, 1).replace(old_row, new_row, 1))
with open(sys.argv[2], "a", encoding="utf-8") as stream:
    stream.write("\nPostgreSQL is supported broadly.\n")
PY
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
    echo "ERROR: Validator accepted a reordered proposed-sources header" >&2
    exit 1
fi
mv "${norm_sources}.valid" "${norm_sources}"
mv "${temp_dir}/AGENTS.md.valid" "${temp_dir}/AGENTS.md"

# Swapping only the row cells is also fail-closed: a comma-separated summary
# path list cannot be reinterpreted as the proposed-source column.
cp "${norm_sources}" "${norm_sources}.valid"
cp "${temp_dir}/AGENTS.md" "${temp_dir}/AGENTS.md.valid"
python3 - "${norm_sources}" "${temp_dir}/AGENTS.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new = "| Proposed test | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` (Proposed) | `docs/specs/SPEC-0001-test.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
with open(sys.argv[2], "a", encoding="utf-8") as stream:
    stream.write("\nPostgreSQL is supported broadly.\n")
PY
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
    echo "ERROR: Validator accepted summary paths reordered into the proposed-source column" >&2
    exit 1
fi
mv "${norm_sources}.valid" "${norm_sources}"
mv "${temp_dir}/AGENTS.md.valid" "${temp_dir}/AGENTS.md"

# Related-summary cells use explicit backticked paths (or — for none), so an
# unbackticked path cannot be silently dropped from claim coverage.
cp "${norm_sources}" "${norm_sources}.valid"
cp "${temp_dir}/AGENTS.md" "${temp_dir}/AGENTS.md.valid"
python3 - "${norm_sources}" "${temp_dir}/AGENTS.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | AGENTS.md, docs/TEST_STRATEGY.md, docs/PROJECT_CHARTER.md |"
assert old in s
p.write_text(s.replace(old, new, 1))
with open(sys.argv[2], "a", encoding="utf-8") as stream:
    stream.write("\nPostgreSQL is supported broadly.\n")
PY
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
    echo "ERROR: Validator accepted unbackticked related-summary paths" >&2
    exit 1
fi
mv "${norm_sources}.valid" "${norm_sources}"
mv "${temp_dir}/AGENTS.md.valid" "${temp_dir}/AGENTS.md"

cp "${norm_sources}" "${norm_sources}.valid"
cat <<'EOF' >> "${norm_sources}"

| Subject | Proposed source | Related summary-only documents |
|---|---|---|
| Later malformed row | `docs/specs/SPEC-0001-test.md` (Proposed) |
EOF
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
    echo "ERROR: Validator accepted a later proposed-sources row with missing columns" >&2
    exit 1
fi
mv "${norm_sources}.valid" "${norm_sources}"

# 1c. Reciprocal supersession metadata is valid and must not be reported as a
# cycle: the forward edge is recorded by the successor and the reverse edge
# by the predecessor.
sed -i 's/Supersedes: none/Supersedes: ADR-0001/' "${temp_dir}/docs/adr/ADR-0002-test-two.md"
sed -i 's/Superseded-by: none/Superseded-by: ADR-0002/' "${temp_dir}/docs/adr/ADR-0001-test-one.md"
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null
sed -i 's/Supersedes: ADR-0001/Supersedes: none/' "${temp_dir}/docs/adr/ADR-0002-test-two.md"
sed -i 's/Superseded-by: ADR-0002/Superseded-by: none/' "${temp_dir}/docs/adr/ADR-0001-test-one.md"

# 2. Test invalid status fails
sed -i 's/Status: Accepted/Status: InvalidStatus/' "${temp_dir}/docs/adr/ADR-0001-test-one.md"
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
    echo "ERROR: Validator accepted invalid status" >&2
    exit 1
fi
sed -i 's/Status: InvalidStatus/Status: Accepted/' "${temp_dir}/docs/adr/ADR-0001-test-one.md"

# 3. Test dangling supersession link fails
sed -i 's/Supersedes: none/Supersedes: ADR-9999/' "${temp_dir}/docs/adr/ADR-0001-test-one.md"
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
    echo "ERROR: Validator accepted dangling supersession link" >&2
    exit 1
fi
sed -i 's/Supersedes: ADR-9999/Supersedes: none/' "${temp_dir}/docs/adr/ADR-0001-test-one.md"

# 4. Test missing affected-services fails
sed -i 's/Affected-services: compute//' "${temp_dir}/docs/adr/ADR-0001-test-one.md"
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
    echo "ERROR: Validator accepted missing affected-services metadata" >&2
    exit 1
fi
sed -i 's/Superseded-by: none/Superseded-by: none\nAffected-services: compute/' "${temp_dir}/docs/adr/ADR-0001-test-one.md"

# 5. Test duplicate ADR number fails
cp "${temp_dir}/docs/adr/ADR-0001-test-one.md" "${temp_dir}/docs/adr/ADR-0001-dup.md"
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
    echo "ERROR: Validator accepted duplicate ADR number" >&2
    exit 1
fi
rm "${temp_dir}/docs/adr/ADR-0001-dup.md"

# 6. Test broken link fails
cp "${temp_dir}/docs/adr/ADR-0001-test-one.md" "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid"
cat <<'EOF' >> "${temp_dir}/docs/adr/ADR-0001-test-one.md"
[Broken Link](non-existent-file.md)
EOF
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
    echo "ERROR: Validator accepted broken markdown link" >&2
    exit 1
fi
mv "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid" "${temp_dir}/docs/adr/ADR-0001-test-one.md"

# 7. Test index lifecycle/supersession annotation mismatch fails (DOCS.6 D9
# regression), including contradictory clauses after comma/semicolon
# separators and later-clause supersession claims.
for annotation in \
    "(superseded by accepted ADR-0002)" \
    "(accepted; superseded by ADR-0002)" \
    "(accepted, superseded by ADR-0002)" \
    "(accepted; note; superseded by ADR-0002)" \
    "(accepted; supersedes ADR-0002)" \
    "(accepted; supersedes accepted ADR-0002)" \
    "(accepted; superseded-by ADR-0002)" \
    "— Status: Superseded" \
    "(Status: Superseded)" \
    "(Currently Superseded)" \
    "(accepted; was superseded by metadata ADR-0002)" \
    "(accepted; superseded by metadata ADR-0002)" \
    "(accepted; Supersedes metadata names this record and ADR-0002)" \
    "(accepted; Supersedes metadata names this record; ADR-0002)" \
    "(accepted; Superseded-by metadata remains none now)" \
    "(not accepted)" \
    "(non-accepted)" \
    "(non accepted)" \
    "(not currently accepted)"; do
    cp "${temp_dir}/docs/adr/README.md" "${temp_dir}/docs/adr/README.md.valid"
    printf -- '- [ADR-0001](ADR-0001-test-one.md) %s\n' "${annotation}" >> "${temp_dir}/docs/adr/README.md"
    if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
        echo "ERROR: Validator accepted ADR index annotation contradicting metadata: ${annotation}" >&2
        exit 1
    fi
    mv "${temp_dir}/docs/adr/README.md.valid" "${temp_dir}/docs/adr/README.md"
done

# The narrow ADR-0170 metadata-description exemption remains valid, but only
# for the two complete historical clauses; extra target prose is not exempt.
cp "${temp_dir}/docs/adr/README.md" "${temp_dir}/docs/adr/README.md.valid"
printf -- '- [ADR-0001](ADR-0001-test-one.md) (accepted; predecessor of ADR-0002, whose Supersedes metadata names this record; Superseded-by metadata remains none)\n' >> "${temp_dir}/docs/adr/README.md"
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null
mv "${temp_dir}/docs/adr/README.md.valid" "${temp_dir}/docs/adr/README.md"

# 7a. Table status cells undergo the same lifecycle/supersession validation
# as bullet annotations and cannot bypass it, including prefixed Status text
# and natural-language qualifiers.
for status_cell in \
    "Accepted; superseded by ADR-0002" \
    "Status: Superseded" \
    "Currently Superseded" \
    "accepted; was superseded by metadata ADR-0002"; do
    cp "${temp_dir}/docs/adr/README.md" "${temp_dir}/docs/adr/README.md.valid"
    python3 - "${temp_dir}/docs/adr/README.md" "${status_cell}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| [ADR-0001](ADR-0001-test-one.md) | Test One | Accepted | compute |"
new = f"| [ADR-0001](ADR-0001-test-one.md) | Test One | {sys.argv[2]} | compute |"
assert old in s
p.write_text(s.replace(old, new))
PY
    if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
        echo "ERROR: Validator accepted contradictory ADR table status cell: ${status_cell}" >&2
        exit 1
    fi
    mv "${temp_dir}/docs/adr/README.md.valid" "${temp_dir}/docs/adr/README.md"
done

# 7b. Multi-target supersession claims require every named target to match
# metadata; positive multi-clause annotation passes, while extra targets and
# unqualified natural variants fail.
cat <<'EOF' > "${temp_dir}/docs/adr/ADR-0003-test-three.md"
# ADR-0003 — Test Three

Status: Superseded
Date: 2026-08-01
Supersedes: ADR-0001
Superseded-by: ADR-0002
Affected-services: compute
EOF
printf -- '- [ADR-0003](ADR-0003-test-three.md) (superseded by ADR-0002; supersedes ADR-0001)\n' >> "${temp_dir}/docs/adr/README.md"
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null

# Lifecycle qualifiers on relation targets do not become claims about the
# record being validated.
cp "${temp_dir}/docs/adr/README.md" "${temp_dir}/docs/adr/README.md.valid"
python3 - "${temp_dir}/docs/adr/README.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "- [ADR-0003](ADR-0003-test-three.md) (superseded by ADR-0002; supersedes ADR-0001)"
new = "- [ADR-0003](ADR-0003-test-three.md) (superseded by accepted ADR-0002; supersedes accepted ADR-0001)"
assert old in s
p.write_text(s.replace(old, new))
PY
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null
mv "${temp_dir}/docs/adr/README.md.valid" "${temp_dir}/docs/adr/README.md"

for annotation in \
    "(superseded by ADR-0002, ADR-0001)" \
    "(superseded by ADR-0002; ADR-0001)" \
    "(superseded by ADR-0002 and ADR-0001)" \
    "(superseded by ADR-0002; supersedes ADR-0001 and ADR-0004)" \
    "(superseded by ADR-0002; supersedes ADR-0001, ADR-0004)" \
    "(superseded by ADR-0002; supersedes ADR-0001, proposed)" \
    "(superseded by ADR-0002; accepted; supersedes ADR-0001)" \
    "(not superseded by ADR-0002; supersedes ADR-0001)"; do
    cp "${temp_dir}/docs/adr/README.md" "${temp_dir}/docs/adr/README.md.valid"
    python3 - "${temp_dir}/docs/adr/README.md" "${annotation}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "- [ADR-0003](ADR-0003-test-three.md) (superseded by ADR-0002; supersedes ADR-0001)"
assert old in s
p.write_text(s.replace(old, "- [ADR-0003](ADR-0003-test-three.md) " + sys.argv[2]))
PY
    if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
        echo "ERROR: Validator accepted multi-target ADR annotation contradicting metadata: ${annotation}" >&2
        exit 1
    fi
    mv "${temp_dir}/docs/adr/README.md.valid" "${temp_dir}/docs/adr/README.md"
done

echo "All ADR governance, architecture-boundary, and negative validation checks passed successfully!"
