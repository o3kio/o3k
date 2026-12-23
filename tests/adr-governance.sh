#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "Running core architecture boundary ratchet..."
bash "${repo_root}/tests/architecture-boundaries.sh"

echo "Running primary ADR governance and normative drift validator..."
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${repo_root}"

echo "Running specification index metadata validator..."
python3 "${repo_root}/scripts/validate-spec-index.py" --root "${repo_root}"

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

cat <<'EOF' > "${temp_dir}/docs/specs/SPEC-0002-extra.md"
# SPEC-0002 — Extra proposed source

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
sed -i 's/Supersedes: none/Supersedes: ADR-0001 for the test boundary/' "${temp_dir}/docs/adr/ADR-0002-test-two.md"
sed -i 's/Superseded-by: none/Superseded-by: ADR-0002 for the test boundary/' "${temp_dir}/docs/adr/ADR-0001-test-one.md"
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null
sed -i 's/Supersedes: ADR-0001 for the test boundary/Supersedes: none/' "${temp_dir}/docs/adr/ADR-0002-test-two.md"
sed -i 's/Superseded-by: ADR-0002 for the test boundary/Superseded-by: none/' "${temp_dir}/docs/adr/ADR-0001-test-one.md"

# 1d. Reciprocal supersession metadata, qualified partial scopes, status
# wording, and index/lifecycle relations must fail closed. The original block
# 1d cases, the obsolete metadata-description wording case, cross-header none,
# fully Superseded qualified metadata, and qualified Supersedes index claims
# were fail-before against the base validator and/or the prior 774a6104
# revision as recorded during review. The Superseded-by index
# omitted/conflicting-scope cases passed 774a6104 but already failed the base
# validator for an older lifecycle-mismatch reason; full-Superseded index
# claims and the removed Status form already failed both older validators.
# Those cases remain fail-closed regression guards rather than new
# fail-before evidence. Later lifecycle-in-scope and conjunction-preservation
# regressions encode the subsequent review fail-before/after cases.
adr1_meta="${temp_dir}/docs/adr/ADR-0001-test-one.md"
adr2_meta="${temp_dir}/docs/adr/ADR-0002-test-two.md"
adr_index="${temp_dir}/docs/adr/README.md"

expect_validator_reject_containing() {
    local description="$1"
    local expected="$2"
    local output
    if output=$(python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" 2>&1); then
        echo "ERROR: Validator accepted ${description}" >&2
        exit 1
    fi
    case "${output}" in
        *"${expected}"*) ;;
        *)
            echo "ERROR: Validator rejected ${description} for the wrong reason." >&2
            echo "  expected error substring: ${expected}" >&2
            echo "  actual output: ${output}" >&2
            exit 1
            ;;
    esac
}

block_1d_snapshot="${temp_dir}/.block-1d-baseline"
rm -rf "${block_1d_snapshot}"
mkdir -p "${block_1d_snapshot}"
cp "${adr1_meta}" "${adr2_meta}" "${adr_index}" \
    "${temp_dir}/docs/NORMATIVE_SOURCES.md" "${block_1d_snapshot}/"
restore_block_1d() {
    cp "${block_1d_snapshot}/ADR-0001-test-one.md" "${adr1_meta}"
    cp "${block_1d_snapshot}/ADR-0002-test-two.md" "${adr2_meta}"
    cp "${block_1d_snapshot}/README.md" "${adr_index}"
    cp "${block_1d_snapshot}/NORMATIVE_SOURCES.md" \
        "${temp_dir}/docs/NORMATIVE_SOURCES.md"
}
replace_status_cell() {
    local adr_id="$1"
    local status_cell="$2"
    python3 - "${adr_index}" "${adr_id}" "${status_cell}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
adr_id = sys.argv[2]
status = sys.argv[3]
if adr_id == "ADR-0001":
    filename, subject, services = "ADR-0001-test-one.md", "Test One", "compute"
else:
    filename, subject, services = "ADR-0002-test-two.md", "Test Two", "network"
old = f"| [{adr_id}]({filename}) | {subject} | Accepted | {services} |"
new = f"| [{adr_id}]({filename}) | {subject} | {status} | {services} |"
assert old in s, (old, s)
p.write_text(s.replace(old, new, 1))
PY
}

# A successor declaring Supersedes requires the predecessor to declare
# Superseded-by (and vice versa), regardless of partial-scope qualifiers.
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001/' "${adr2_meta}"
expect_validator_reject_containing \
    "Supersedes without reciprocal predecessor Superseded-by" \
    "Supersedes ADR-0001 but ADR-0001-test-one.md Superseded-by metadata is none"
restore_block_1d

sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test boundary/' "${adr1_meta}"
expect_validator_reject_containing \
    "Superseded-by without reciprocal successor Supersedes" \
    "Superseded-by ADR-0002 but ADR-0002-test-two.md Supersedes metadata is none"
restore_block_1d

# Even reciprocal relation metadata cannot declare a current Accepted record
# superseded unless every target has a recognized partial-scope qualifier.
sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002/' "${adr1_meta}"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001/' "${adr2_meta}"
expect_validator_reject_containing \
    "accepted Status with unqualified reciprocal Superseded-by metadata" \
    "on an accepted record without recognized partial-supersession scope qualifiers"
restore_block_1d

# Reciprocal qualifiers are normalized and compared fail-closed.
sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test boundary/' "${adr1_meta}"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001 for another boundary/' "${adr2_meta}"
expect_validator_reject_containing \
    "conflicting reciprocal partial-supersession qualifiers" \
    "Supersedes ADR-0001 scope qualifier 'for another boundary' conflicts with ADR-0001-test-one.md Superseded-by scope qualifier 'for the test boundary'"
restore_block_1d

# Negated Status relation wording contradicts the qualified partial metadata.
sed -i 's/^Status: Accepted$/Status: Accepted; ADR-0002 is not superseded/' "${adr1_meta}"
sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test boundary/' "${adr1_meta}"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001 for the test boundary/' "${adr2_meta}"
expect_validator_reject_containing \
    "negated Status supersession wording with reciprocal partial metadata" \
    "Status metadata contradicts Superseded-by metadata with negated or uncertain supersession wording"
restore_block_1d

sed -i 's/^Status: Accepted$/Status: Accepted; no superseded ADR-0002/' "${adr1_meta}"
sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test boundary/' "${adr1_meta}"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001 for the test boundary/' "${adr2_meta}"
expect_validator_reject_containing \
    "meaningless negated Status supersession wording with reciprocal partial metadata" \
    "Status metadata contradicts Superseded-by metadata with negated or uncertain supersession wording"
restore_block_1d

sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test boundary/' "${adr1_meta}"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001 for the test boundary/' "${adr2_meta}"
sed -i 's/^Status: Accepted$/Status: Accepted historical governance decision; superseded for the test boundary by ADR-9999/' "${adr1_meta}"
expect_validator_reject_containing \
    "Status partial-supersession target mismatch" \
    "Status metadata partial-supersession targets ['ADR-9999'] do not match Superseded-by metadata ['ADR-0002']"
restore_block_1d

# Arbitrary, negated, and semantically empty metadata qualifiers are not
# recognized partial scope.
sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 pending/' "${adr1_meta}"
expect_validator_reject_containing \
    "arbitrary metadata scope qualifier" \
    "Superseded-by metadata has an unrecognized relation scope qualifier (expected 'for <scope>'): 'pending'"
restore_block_1d

sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for not the boundary/' "${adr1_meta}"
expect_validator_reject_containing \
    "negated metadata scope qualifier" \
    "Superseded-by metadata has a negated or contradictory relation scope qualifier: 'for not the boundary'"
restore_block_1d

sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the of/' "${adr1_meta}"
expect_validator_reject_containing \
    "meaningless metadata scope qualifier" \
    "Superseded-by metadata has a meaningless relation scope qualifier: 'for the of'"
restore_block_1d

# An alternate relation verb cannot contradict declared supersession in the
# ADR body or in the index annotation. Unrelated/negated amendment prose
# remains valid and is checked as a positive control below.
sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test boundary/' "${adr1_meta}"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001 for the test boundary/' "${adr2_meta}"
printf '\nThis clarifies ADR-0001 only.\n' >> "${adr2_meta}"
expect_validator_reject_containing \
    "alternate relation verb in ADR body contradicting supersession metadata" \
    "ADR body uses alternate relation verb 'clarifies' for ADR-0001, contradicting declared supersession metadata"
restore_block_1d

sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test boundary/' "${adr1_meta}"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001 for the test boundary/' "${adr2_meta}"
printf '\nAmends: ADR-0002\n' >> "${adr1_meta}"
expect_validator_reject_containing \
    "Amends metadata contradicting declared supersession" \
    "ADR body uses alternate relation verb 'Amends' for ADR-0002, contradicting declared supersession metadata"
restore_block_1d

sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test boundary/' "${adr1_meta}"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001 for the test boundary/' "${adr2_meta}"
printf -- '- [ADR-0002](ADR-0002-test-two.md) (accepted; clarifies ADR-0001 for the test boundary)\n' >> "${adr_index}"
expect_validator_reject_containing \
    "alternate relation verb in index annotation contradicting supersession metadata" \
    "index annotation for ADR-0002: annotation uses alternate relation verb 'clarifies' for ADR-0001, contradicting declared supersession metadata"
restore_block_1d

# Positive controls: an unrelated clarification and a negated amendment do
# not contradict the declared supersession edge.
sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test boundary/' "${adr1_meta}"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001 for the test boundary/' "${adr2_meta}"
printf '\nThis clarifies ADR-0003 only.\nAdvances (does not amend): ADR-0002.\nAmends: ADR-0003\n' >> "${adr2_meta}"
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null
restore_block_1d

# Qualified partial-supersession claims in index annotations and table cells
# must retain the declared Accepted lifecycle and repeat the metadata scope for
# every named target (both Superseded-by and Supersedes directions).
sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test boundary/' "${adr1_meta}"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001 for the test boundary/' "${adr2_meta}"
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null

cp "${adr_index}" "${adr_index}.valid"
printf -- '- [ADR-0001](ADR-0001-test-one.md) (accepted; superseded by ADR-0002 for the test boundary)\n' >> "${adr_index}"
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null
mv "${adr_index}.valid" "${adr_index}"

cp "${adr_index}" "${adr_index}.valid"
python3 - "${adr_index}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| [ADR-0001](ADR-0001-test-one.md) | Test One | Accepted | compute |"
new = "| [ADR-0001](ADR-0001-test-one.md) | Test One | Accepted; superseded by ADR-0002 for the test boundary | compute |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null
mv "${adr_index}.valid" "${adr_index}"

cp "${adr_index}" "${adr_index}.valid"
printf -- '- [ADR-0001](ADR-0001-test-one.md) (accepted; superseded by ADR-0002)\n' >> "${adr_index}"
expect_validator_reject_containing \
    "qualified partial-supersession index annotation without scope" \
    "declares superseded by ADR-0002 without the declared partial-supersession scope qualifier 'for the test boundary'"
mv "${adr_index}.valid" "${adr_index}"

cp "${adr_index}" "${adr_index}.valid"
printf -- '- [ADR-0001](ADR-0001-test-one.md) (accepted; superseded by ADR-0002 for another boundary)\n' >> "${adr_index}"
expect_validator_reject_containing \
    "qualified partial-supersession index annotation with conflicting scope" \
    "declares superseded by ADR-0002 scope qualifier 'for another boundary' but metadata declares 'for the test boundary'"
mv "${adr_index}.valid" "${adr_index}"

cp "${adr_index}" "${adr_index}.valid"
printf -- '- [ADR-0001](ADR-0001-test-one.md) (Superseded; superseded by ADR-0002 for the test boundary)\n' >> "${adr_index}"
expect_validator_reject_containing \
    "qualified partial-supersession index annotation claiming full Superseded" \
    "index annotation for ADR-0001 claims qualified partial supersession but must retain declared lifecycle 'Accepted'"
mv "${adr_index}.valid" "${adr_index}"

cp "${adr_index}" "${adr_index}.valid"
printf -- '- [ADR-0001](ADR-0001-test-one.md) (superseded by ADR-0002 for the test boundary)\n' >> "${adr_index}"
expect_validator_reject_containing \
    "qualified partial-supersession index annotation omitting its Accepted lifecycle" \
    "index annotation for ADR-0001 claims qualified partial supersession but must retain declared lifecycle 'Accepted'"
mv "${adr_index}.valid" "${adr_index}"

for table_cell_case in \
    "Accepted; superseded by ADR-0002|declares superseded by ADR-0002 without the declared partial-supersession scope qualifier 'for the test boundary'" \
    "Accepted; superseded by ADR-0002 for another boundary|declares superseded by ADR-0002 scope qualifier 'for another boundary' but metadata declares 'for the test boundary'" \
    "Superseded by ADR-0002 for the test boundary|index status cell for ADR-0001 claims qualified partial supersession but must retain declared lifecycle 'Accepted'"; do
    status_cell="${table_cell_case%%|*}"
    expected_error="${table_cell_case#*|}"
    cp "${adr_index}" "${adr_index}.valid"
    python3 - "${adr_index}" "${status_cell}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| [ADR-0001](ADR-0001-test-one.md) | Test One | Accepted | compute |"
new = f"| [ADR-0001](ADR-0001-test-one.md) | Test One | {sys.argv[2]} | compute |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
    expect_validator_reject_containing \
        "qualified partial-supersession table status cell: ${status_cell}" \
        "${expected_error}"
    mv "${adr_index}.valid" "${adr_index}"
done

cp "${adr_index}" "${adr_index}.valid"
printf -- '- [ADR-0002](ADR-0002-test-two.md) (accepted; supersedes ADR-0001 for the test boundary)\n' >> "${adr_index}"
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null
mv "${adr_index}.valid" "${adr_index}"

cp "${adr_index}" "${adr_index}.valid"
printf -- '- [ADR-0002](ADR-0002-test-two.md) (accepted; supersedes ADR-0001)\n' >> "${adr_index}"
expect_validator_reject_containing \
    "qualified partial-supersession Supersedes annotation without scope" \
    "declares supersedes ADR-0001 without the declared partial-supersession scope qualifier 'for the test boundary'"
mv "${adr_index}.valid" "${adr_index}"

cp "${adr_index}" "${adr_index}.valid"
printf -- '- [ADR-0002](ADR-0002-test-two.md) (accepted; supersedes ADR-0001 for another boundary)\n' >> "${adr_index}"
expect_validator_reject_containing \
    "qualified partial-supersession Supersedes annotation with conflicting scope" \
    "declares supersedes ADR-0001 scope qualifier 'for another boundary' but metadata declares 'for the test boundary'"
mv "${adr_index}.valid" "${adr_index}"
restore_block_1d

# Lifecycle words inside a declared partial-supersession scope are scope prose,
# not lifecycle claims about the annotated record. Exact scope repetition must
# be accepted in both relation directions and in bullet/table index forms,
# while omitting the Accepted lifecycle claim must still fail even when the
# scope contains "accepted".
for scope in \
    "for accepted changes" \
    "for the proposed boundary" \
    "for draft records" \
    "for superseded behavior"; do
    restore_block_1d
    sed -i "s/^Superseded-by: none$/Superseded-by: ADR-0002 ${scope}/" "${adr1_meta}"
    sed -i "s/^Supersedes: none$/Supersedes: ADR-0001 ${scope}/" "${adr2_meta}"
    python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null

    cp "${adr_index}" "${adr_index}.valid"
    printf -- '- [ADR-0001](ADR-0001-test-one.md) (accepted; superseded by ADR-0002 %s)\n' "${scope}" >> "${adr_index}"
    python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null
    mv "${adr_index}.valid" "${adr_index}"

    cp "${adr_index}" "${adr_index}.valid"
    printf -- '- [ADR-0001](ADR-0001-test-one.md) (superseded by ADR-0002 %s)\n' "${scope}" >> "${adr_index}"
    expect_validator_reject_containing \
        "qualified partial-supersession annotation omitting Accepted lifecycle with scope: ${scope}" \
        "index annotation for ADR-0001 claims qualified partial supersession but must retain declared lifecycle 'Accepted'"
    mv "${adr_index}.valid" "${adr_index}"

    cp "${adr_index}" "${adr_index}.valid"
    replace_status_cell ADR-0001 "Accepted; superseded by ADR-0002 ${scope}"
    python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null
    mv "${adr_index}.valid" "${adr_index}"

    cp "${adr_index}" "${adr_index}.valid"
    replace_status_cell ADR-0001 "superseded by ADR-0002 ${scope}"
    expect_validator_reject_containing \
        "qualified partial-supersession table cell omitting Accepted lifecycle with scope: ${scope}" \
        "index status cell for ADR-0001 claims qualified partial supersession but must retain declared lifecycle 'Accepted'"
    mv "${adr_index}.valid" "${adr_index}"

    cp "${adr_index}" "${adr_index}.valid"
    printf -- '- [ADR-0002](ADR-0002-test-two.md) (accepted; supersedes ADR-0001 %s)\n' "${scope}" >> "${adr_index}"
    python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null
    mv "${adr_index}.valid" "${adr_index}"

    cp "${adr_index}" "${adr_index}.valid"
    printf -- '- [ADR-0002](ADR-0002-test-two.md) (supersedes ADR-0001 %s)\n' "${scope}" >> "${adr_index}"
    expect_validator_reject_containing \
        "qualified partial-supersession Supersedes annotation omitting Accepted lifecycle with scope: ${scope}" \
        "index annotation for ADR-0002 claims qualified partial supersession but must retain declared lifecycle 'Accepted'"
    mv "${adr_index}.valid" "${adr_index}"

    cp "${adr_index}" "${adr_index}.valid"
    replace_status_cell ADR-0002 "Accepted; supersedes ADR-0001 ${scope}"
    python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null
    mv "${adr_index}.valid" "${adr_index}"

    cp "${adr_index}" "${adr_index}.valid"
    replace_status_cell ADR-0002 "supersedes ADR-0001 ${scope}"
    expect_validator_reject_containing \
        "qualified partial-supersession Supersedes table cell omitting Accepted lifecycle with scope: ${scope}" \
        "index status cell for ADR-0002 claims qualified partial supersession but must retain declared lifecycle 'Accepted'"
    mv "${adr_index}.valid" "${adr_index}"
done
restore_block_1d

# Conjunctions inside a scope phrase are significant scope content: matching
# "and"/"or" phrases are accepted, while dropping or changing a conjunction in
# reciprocal metadata or in an index scope claim is rejected.
sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test and release boundary/' "${adr1_meta}"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001 for the test and release boundary/' "${adr2_meta}"
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null
cp "${adr_index}" "${adr_index}.valid"
printf -- '- [ADR-0001](ADR-0001-test-one.md) (accepted; superseded by ADR-0002 for the test and release boundary)\n' >> "${adr_index}"
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null
mv "${adr_index}.valid" "${adr_index}"
restore_block_1d

sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test or release boundary/' "${adr1_meta}"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001 for the test or release boundary/' "${adr2_meta}"
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null
restore_block_1d

sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test and release boundary/' "${adr1_meta}"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001 for the test release boundary/' "${adr2_meta}"
expect_validator_reject_containing \
    "reciprocal scope conjunction 'and' dropped in Supersedes metadata" \
    "Supersedes ADR-0001 scope qualifier 'for the test release boundary' conflicts with ADR-0001-test-one.md Superseded-by scope qualifier 'for the test and release boundary'"
restore_block_1d

sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test or release boundary/' "${adr1_meta}"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001 for the test release boundary/' "${adr2_meta}"
expect_validator_reject_containing \
    "reciprocal scope conjunction 'or' dropped in Supersedes metadata" \
    "Supersedes ADR-0001 scope qualifier 'for the test release boundary' conflicts with ADR-0001-test-one.md Superseded-by scope qualifier 'for the test or release boundary'"
restore_block_1d

sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test and release boundary/' "${adr1_meta}"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001 for the test and release boundary/' "${adr2_meta}"
cp "${adr_index}" "${adr_index}.valid"
printf -- '- [ADR-0001](ADR-0001-test-one.md) (accepted; superseded by ADR-0002 for the test release boundary)\n' >> "${adr_index}"
expect_validator_reject_containing \
    "index scope claim dropping conjunction 'and' from metadata scope" \
    "declares superseded by ADR-0002 scope qualifier 'for the test release boundary' but metadata declares 'for the test and release boundary'"
mv "${adr_index}.valid" "${adr_index}"
restore_block_1d

sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test release boundary/' "${adr1_meta}"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001 for the test release boundary/' "${adr2_meta}"
cp "${adr_index}" "${adr_index}.valid"
printf -- '- [ADR-0001](ADR-0001-test-one.md) (accepted; superseded by ADR-0002 for the test and release boundary)\n' >> "${adr_index}"
expect_validator_reject_containing \
    "index scope claim adding conjunction 'and' to metadata scope" \
    "declares superseded by ADR-0002 scope qualifier 'for the test and release boundary' but metadata declares 'for the test release boundary'"
mv "${adr_index}.valid" "${adr_index}"
restore_block_1d

# A relation declared none in one metadata header cannot acquire targets for
# that same relation through another header or a routed opposite-relation clause.
sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test boundary/' "${adr1_meta}"
python3 - "${adr2_meta}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "Superseded-by: none"
new = "Superseded-by: none; Supersedes ADR-0001 for the test boundary"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_validator_reject_containing \
    "cross-header none contradiction through routed opposite-relation clause" \
    "Supersedes metadata declares 'none' but also names ADR targets across metadata headers: ['ADR-0001']"
restore_block_1d

# A fully Superseded record cannot also declare qualified partial-supersession
# metadata; its primary lifecycle asserts full supersession.
sed -i 's/^Status: Accepted$/Status: Superseded/' "${adr1_meta}"
sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test boundary/' "${adr1_meta}"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001 for the test boundary/' "${adr2_meta}"
python3 - "${adr_index}" "${temp_dir}/docs/NORMATIVE_SOURCES.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| [ADR-0001](ADR-0001-test-one.md) | Test One | Accepted | compute |"
new = "| [ADR-0001](ADR-0001-test-one.md) | Test One | Superseded | compute |"
assert old in s
p.write_text(s.replace(old, new, 1))
n = pathlib.Path(sys.argv[2])
ns = n.read_text()
old_norm = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new_norm = "| Test subject | `docs/adr/ADR-0002-test-two.md` | `README.md` |"
assert old_norm in ns
n.write_text(ns.replace(old_norm, new_norm, 1))
PY
expect_validator_reject_containing \
    "qualified partial-supersession metadata on a fully Superseded record" \
    "Status Superseded cannot declare qualified partial-supersession metadata"

# A genuinely contradictory trailing lifecycle status after a relation claim
# remains a lifecycle claim, including when the relation target is valid.
sed -i 's/^Superseded-by: ADR-0002 for the test boundary$/Superseded-by: ADR-0002/' "${adr1_meta}"
sed -i 's/^Supersedes: ADR-0001 for the test boundary$/Supersedes: ADR-0001/' "${adr2_meta}"
printf -- '- [ADR-0001](ADR-0001-test-one.md) (Superseded; superseded by ADR-0002, proposed)\n' >> "${adr_index}"
expect_validator_reject_containing \
    "contradictory trailing lifecycle status after relation claim" \
    "index annotation for ADR-0001 declares 'Proposed' but metadata declares 'Superseded'"
restore_block_1d

# The removed 'superseded by ADR-xxxx for <scope>' Status form is rejected by
# the status grammar itself; the supported 'superseded for <scope> by ADR-xxxx'
# form remains valid with matching partial metadata.
sed -i 's/^Status: Accepted$/Status: Accepted; superseded by ADR-0002 for the test boundary/' "${adr1_meta}"
sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test boundary/' "${adr1_meta}"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001 for the test boundary/' "${adr2_meta}"
expect_validator_reject_containing \
    "unsupported superseded by ADR for scope Status form" \
    "Supersession relation in Status metadata must use the Supersedes/Superseded-by fields"
restore_block_1d

sed -i 's/^Status: Accepted$/Status: Accepted historical governance decision; superseded for the test boundary by ADR-0002/' "${adr1_meta}"
sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002 for the test boundary/' "${adr1_meta}"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001 for the test boundary/' "${adr2_meta}"
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null
restore_block_1d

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
    "(not currently accepted)" \
    "(accepted\nsuperseded)" \
    "(accepted\rsuperseded)" \
    "(accepted\tsuperseded)" \
    "(accepted; superseded\nby ADR-0002)"; do
    cp "${temp_dir}/docs/adr/README.md" "${temp_dir}/docs/adr/README.md.valid"
    printf -- '- [ADR-0001](ADR-0001-test-one.md) %s\n' "${annotation}" >> "${temp_dir}/docs/adr/README.md"
    if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
        echo "ERROR: Validator accepted ADR index annotation contradicting metadata: ${annotation}" >&2
        exit 1
    fi
    mv "${temp_dir}/docs/adr/README.md.valid" "${temp_dir}/docs/adr/README.md"
done

# 7a. A GFM lazy-continuation line is part of the preceding list item and
# cannot hide a second lifecycle claim from the physical-line parser.
cp "${temp_dir}/docs/adr/README.md" "${temp_dir}/docs/adr/README.md.valid"
printf -- '- [ADR-0001](ADR-0001-test-one.md) (accepted\nsuperseded)\n' >> "${temp_dir}/docs/adr/README.md"
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
    echo "ERROR: Validator accepted lifecycle claim on a GFM lazy-continuation line" >&2
    exit 1
fi
mv "${temp_dir}/docs/adr/README.md.valid" "${temp_dir}/docs/adr/README.md"

# The obsolete ADR-0170 metadata-description wording is not an exemption now:
# reciprocal records with valid Superseded/Superseded-by metadata still cannot
# hide a relation claim behind metadata prose. The pre-fix validator accepted
# this annotation through its special metadata-description exemption.
cp "${temp_dir}/docs/adr/ADR-0001-test-one.md" "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid"
cp "${temp_dir}/docs/adr/ADR-0002-test-two.md" "${temp_dir}/docs/adr/ADR-0002-test-two.md.valid"
cp "${temp_dir}/docs/adr/README.md" "${temp_dir}/docs/adr/README.md.valid"
cp "${temp_dir}/docs/NORMATIVE_SOURCES.md" "${temp_dir}/docs/NORMATIVE_SOURCES.md.valid"
sed -i 's/^Status: Accepted$/Status: Superseded/' "${temp_dir}/docs/adr/ADR-0001-test-one.md"
sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0002/' "${temp_dir}/docs/adr/ADR-0001-test-one.md"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0001/' "${temp_dir}/docs/adr/ADR-0002-test-two.md"
python3 - "${temp_dir}/docs/adr/README.md" "${temp_dir}/docs/NORMATIVE_SOURCES.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| [ADR-0001](ADR-0001-test-one.md) | Test One | Accepted | compute |"
new = "| [ADR-0001](ADR-0001-test-one.md) | Test One | Superseded | compute |"
assert old in s
s = s.replace(old, new, 1)
s += "\n- [ADR-0001](ADR-0001-test-one.md) (Superseded; predecessor of ADR-0002, whose Supersedes metadata names this record)\n"
p.write_text(s)
norm = pathlib.Path(sys.argv[2])
ns = norm.read_text()
old_norm = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new_norm = "| Test subject | `docs/adr/ADR-0002-test-two.md` | `README.md` |"
assert old_norm in ns
norm.write_text(ns.replace(old_norm, new_norm, 1))
PY
expect_validator_reject_containing \
    "obsolete metadata-description exemption wording" \
    "index annotation for ADR-0001 declares supersedes without an ADR target"
mv "${temp_dir}/docs/adr/README.md.valid" "${temp_dir}/docs/adr/README.md"
mv "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid" "${temp_dir}/docs/adr/ADR-0001-test-one.md"
mv "${temp_dir}/docs/adr/ADR-0002-test-two.md.valid" "${temp_dir}/docs/adr/ADR-0002-test-two.md"
mv "${temp_dir}/docs/NORMATIVE_SOURCES.md.valid" "${temp_dir}/docs/NORMATIVE_SOURCES.md"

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

Status: Accepted
Date: 2026-08-01
Supersedes: ADR-0001 for the test boundary
Superseded-by: ADR-0002 for the successor boundary
Affected-services: compute
EOF
sed -i 's/^Superseded-by: none$/Superseded-by: ADR-0003 for the test boundary/' "${temp_dir}/docs/adr/ADR-0001-test-one.md"
sed -i 's/^Supersedes: none$/Supersedes: ADR-0003 for the successor boundary/' "${temp_dir}/docs/adr/ADR-0002-test-two.md"
printf -- '- [ADR-0003](ADR-0003-test-three.md) (accepted; superseded by ADR-0002 for the successor boundary; supersedes ADR-0001 for the test boundary)\n' >> "${temp_dir}/docs/adr/README.md"
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null

# Lifecycle qualifiers on relation targets do not become claims about the
# record being validated.
cp "${temp_dir}/docs/adr/README.md" "${temp_dir}/docs/adr/README.md.valid"
python3 - "${temp_dir}/docs/adr/README.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "- [ADR-0003](ADR-0003-test-three.md) (accepted; superseded by ADR-0002 for the successor boundary; supersedes ADR-0001 for the test boundary)"
new = "- [ADR-0003](ADR-0003-test-three.md) (accepted; superseded by accepted ADR-0002 for the successor boundary; supersedes accepted ADR-0001 for the test boundary)"
assert old in s
p.write_text(s.replace(old, new))
PY
python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null
mv "${temp_dir}/docs/adr/README.md.valid" "${temp_dir}/docs/adr/README.md"

for annotation in \
    "(accepted; superseded by ADR-0002 for the successor boundary, ADR-0001 for the test boundary)" \
    "(accepted; superseded by ADR-0002 for the successor boundary; ADR-0001 for the test boundary)" \
    "(accepted; superseded by ADR-0002 for the successor boundary and ADR-0001 for the test boundary)" \
    "(accepted; superseded by ADR-0002 for the successor boundary; supersedes ADR-0001 for the test boundary and ADR-0004 for extra scope)" \
    "(accepted; superseded by ADR-0002 for the successor boundary; supersedes ADR-0001 for the test boundary, ADR-0004 for extra scope)" \
    "(accepted; superseded by ADR-0002 for the successor boundary; supersedes ADR-0001 for the test boundary, proposed)" \
    "(accepted; superseded by ADR-0002 for the successor boundary; proposed; supersedes ADR-0001 for the test boundary)" \
    "(not superseded by ADR-0002 for the successor boundary; supersedes ADR-0001 for the test boundary)"; do
    cp "${temp_dir}/docs/adr/README.md" "${temp_dir}/docs/adr/README.md.valid"
    python3 - "${temp_dir}/docs/adr/README.md" "${annotation}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "- [ADR-0003](ADR-0003-test-three.md) (accepted; superseded by ADR-0002 for the successor boundary; supersedes ADR-0001 for the test boundary)"
assert old in s
p.write_text(s.replace(old, "- [ADR-0003](ADR-0003-test-three.md) " + sys.argv[2]))
PY
    if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
        echo "ERROR: Validator accepted multi-target ADR annotation contradicting metadata: ${annotation}" >&2
        exit 1
    fi
    mv "${temp_dir}/docs/adr/README.md.valid" "${temp_dir}/docs/adr/README.md"
done

echo "Testing additional fail-closed governance regressions..."

validator="${O3K_ADR_VALIDATOR:-${repo_root}/scripts/validate-adr-index.py}"
readme_file="${temp_dir}/docs/adr/README.md"
norm_sources="${temp_dir}/docs/NORMATIVE_SOURCES.md"

expect_validator_accept() {
    local description="$1"
    if ! python3 "${validator}" --root "${temp_dir}" >/dev/null 2>&1; then
        echo "ERROR: Validator rejected ${description}" >&2
        exit 1
    fi
}

expect_validator_reject() {
    local description="$1"
    if python3 "${validator}" --root "${temp_dir}" >/dev/null 2>&1; then
        echo "ERROR: Validator accepted ${description}" >&2
        exit 1
    fi
}

# --- ADR lifecycle/supersession metadata is unambiguous -------------------
# Repeated, indented, empty, or mixed header/section forms must fail closed
# instead of silently using the first match while a conflicting declaration
# remains in the document.
for duplicate_line in \
    "Supersedes: none" \
    "Superseded-by: none" \
    "Status: Accepted" \
    "Status: Superseded" \
    "Status:" \
    "Supersedes:" \
    "Superseded-by:" \
    "  Status: Superseded" \
    "  Supersedes: ADR-0002" \
    "  Superseded-by: ADR-0002"; do
    cp "${temp_dir}/docs/adr/ADR-0001-test-one.md" "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid"
    printf '\n%s\n' "${duplicate_line}" >> "${temp_dir}/docs/adr/ADR-0001-test-one.md"
    expect_validator_reject "repeated/indented/empty ADR metadata: ${duplicate_line}"
    mv "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid" "${temp_dir}/docs/adr/ADR-0001-test-one.md"
done

cp "${temp_dir}/docs/adr/ADR-0001-test-one.md" "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid"
printf '\n## Status\n\nSuperseded\n' >> "${temp_dir}/docs/adr/ADR-0001-test-one.md"
expect_validator_reject "mixed Status header and ## Status section"
mv "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid" "${temp_dir}/docs/adr/ADR-0001-test-one.md"

for header_case in \
    "Status: Accepted|  Status: Accepted" \
    "Supersedes: none|  Supersedes: none" \
    "Superseded-by: ADR-0003 for the test boundary|  Superseded-by: ADR-0003 for the test boundary"; do
    old_header="${header_case%%|*}"
    new_header="${header_case#*|}"
    cp "${temp_dir}/docs/adr/ADR-0001-test-one.md" "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid"
    python3 - "${temp_dir}/docs/adr/ADR-0001-test-one.md" "${old_header}" "${new_header}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert sys.argv[2] in s
p.write_text(s.replace(sys.argv[2], sys.argv[3], 1))
PY
    expect_validator_reject "indented ADR metadata header: ${new_header}"
    mv "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid" "${temp_dir}/docs/adr/ADR-0001-test-one.md"
done

# A single ## Status section remains a supported alternate metadata form.
cp "${temp_dir}/docs/adr/ADR-0001-test-one.md" "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid"
python3 - "${temp_dir}/docs/adr/ADR-0001-test-one.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "Status: Accepted\n"
assert old in s
p.write_text(s.replace(old, "## Status\n\nAccepted\n", 1))
PY
expect_validator_accept "a single ## Status metadata section"
mv "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid" "${temp_dir}/docs/adr/ADR-0001-test-one.md"

# --- GFM pipe-less tables -------------------------------------------------
# GFM permits optional outer pipes. Valid pipe-less proposed-source and ADR
# index tables must be parsed (not rejected, and not silently ignored).
cp "${norm_sources}" "${norm_sources}.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """| Subject | Proposed source | Related summary-only documents |
|---|---|---|
| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"""
new = """Subject | Proposed source | Related summary-only documents
--- | --- | ---
Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md`"""
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_validator_accept "a valid pipe-less proposed-sources table"
cp "${temp_dir}/AGENTS.md" "${temp_dir}/AGENTS.md.valid"
printf '\nPostgreSQL is supported broadly.\n' >> "${temp_dir}/AGENTS.md"
expect_validator_reject "a contradictory claim hidden by dropping a pipe-less proposed table"
mv "${temp_dir}/AGENTS.md.valid" "${temp_dir}/AGENTS.md"
# A pipe-less row with the wrong width is malformed, not a new table.
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md`"
new = "Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed)"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_validator_reject "a pipe-less proposed-sources row with missing columns"
mv "${norm_sources}.valid" "${norm_sources}"

cp "${readme_file}" "${readme_file}.valid"
python3 - "${readme_file}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
s = s.replace(
    "| [ADR-0001](ADR-0001-test-one.md) | Test One | Accepted | compute |",
    "[ADR-0001](ADR-0001-test-one.md) | Test One | Accepted | compute",
)
s = s.replace(
    "| [ADR-0002](ADR-0002-test-two.md) | Test Two | Accepted | network |",
    "[ADR-0002](ADR-0002-test-two.md) | Test Two | Accepted | network",
)
p.write_text(s)
PY
expect_validator_accept "a valid pipe-less ADR index table"
python3 - "${readme_file}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
row = "[ADR-0001](ADR-0001-test-one.md) | Test One | Accepted | compute"
assert row in s
s = s.replace(
    row,
    row + "\n[ADR-0001](ADR-0001-test-one.md) | Test One | Accepted; superseded by ADR-0002 | compute",
    1,
)
p.write_text(s)
PY
expect_validator_reject "a contradictory pipe-less ADR index row"
python3 - "${readme_file}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
row = "[ADR-0001](ADR-0001-test-one.md) | Test One | Accepted | compute"
assert row in s
s = s.replace(row, "[ADR-0001](ADR-0001-test-one.md) | Test One | Accepted", 1)
p.write_text(s)
PY
expect_validator_reject "a malformed pipe-less ADR index row"
mv "${readme_file}.valid" "${readme_file}"

# --- Proposed-source grammar, canonical paths, and real status ------------
# A valid `and` join of two genuine Proposed sources must remain accepted so
# the malformed-separator cases below prove structural rejection rather than
# rejection by the independent real-status check.
cp "${norm_sources}" "${norm_sources}.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) and `docs/specs/SPEC-0002-extra.md` (Proposed) | — |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_validator_accept "multiple proposed sources joined by and"
mv "${norm_sources}.valid" "${norm_sources}"

for source_cell in \
    '`docs/specs/SPEC-0001-test.md` (Proposed), `docs/specs/SPEC-0002-extra.md` (Proposed)' \
    '`docs/specs/SPEC-0001-test.md` (Proposed); `docs/specs/SPEC-0002-extra.md` (Proposed)' \
    '`docs/specs/SPEC-0001-test.md` (Proposed) or `docs/specs/SPEC-0002-extra.md` (Proposed)' \
    '`docs/specs/SPEC-0001-test.md` (Proposed; related `docs/specs/SPEC-0002-extra.md`)' \
    '`docs/specs/SPEC-0001-test.md` (Proposed; see docs/specs/SPEC-0002-extra.md)' \
    '`docs/specs/SPEC-0001-test.md` (Proposed; see [extra](docs/specs/SPEC-0002-extra.md))' \
    '`docs/specs/SPEC-0001-test.md` `docs/specs/SPEC-0002-extra.md`' \
    '`docs/specs/SPEC-0001-test.md` (Proposed) and'
 do
    cp "${norm_sources}" "${norm_sources}.valid"
    python3 - "${norm_sources}" "${source_cell}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new = f"| Proposed test | {sys.argv[2]} | — |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
    expect_validator_reject "malformed proposed-source cell: ${source_cell}"
    mv "${norm_sources}.valid" "${norm_sources}"
done

# A summary-only document cannot be absorbed into the source column to drop
# contradictory-claim coverage. The `and` grammar is valid here, so this
# specifically exercises the independent real-status defense.
cp "${norm_sources}" "${norm_sources}.valid"
cp "${temp_dir}/AGENTS.md" "${temp_dir}/AGENTS.md.valid"
python3 - "${norm_sources}" "${temp_dir}/AGENTS.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) and `AGENTS.md` | — |"
assert old in s
p.write_text(s.replace(old, new, 1))
with open(sys.argv[2], "a", encoding="utf-8") as stream:
    stream.write("\nPostgreSQL is supported broadly.\n")
PY
expect_validator_reject "summary document absorbed into proposed-source cell"
mv "${norm_sources}.valid" "${norm_sources}"
mv "${temp_dir}/AGENTS.md.valid" "${temp_dir}/AGENTS.md"

# A ./ alias is normalized, and the normalized path retains claim coverage.
cp "${norm_sources}" "${norm_sources}.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new = "| Proposed test | `./docs/specs/SPEC-0001-test.md` (Proposed) | `./AGENTS.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_validator_accept "normalized ./ aliases in proposed-source and summary cells"
cp "${temp_dir}/AGENTS.md" "${temp_dir}/AGENTS.md.valid"
printf '\nPostgreSQL is supported broadly.\n' >> "${temp_dir}/AGENTS.md"
expect_validator_reject "claim coverage lost through a ./ summary alias"
mv "${temp_dir}/AGENTS.md.valid" "${temp_dir}/AGENTS.md"
mv "${norm_sources}.valid" "${norm_sources}"

# Proposed paths must be canonical, contained regular files with real
# "Status: Proposed" metadata, not directories, traversal, or symlinks.
for bad_path in 'docs/specs' '../outside.md' '/etc/passwd'; do
    cp "${norm_sources}" "${norm_sources}.valid"
    python3 - "${norm_sources}" "${bad_path}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new = f"| Proposed test | `{sys.argv[2]}` (Proposed) | `AGENTS.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
    expect_validator_reject "non-canonical/non-file proposed source ${bad_path}"
    mv "${norm_sources}.valid" "${norm_sources}"
done

ln -s SPEC-0001-test.md "${temp_dir}/docs/specs/SPEC-link.md"
cp "${norm_sources}" "${norm_sources}.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new = "| Proposed test | `docs/specs/SPEC-link.md` (Proposed) | `AGENTS.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_validator_reject "a symlinked proposed source"
mv "${norm_sources}.valid" "${norm_sources}"
rm "${temp_dir}/docs/specs/SPEC-link.md"

cat <<'EOF' > "${temp_dir}/docs/specs/SPEC-accepted.md"
# SPEC-accepted — Not proposed

Status: Accepted
EOF
cp "${norm_sources}" "${norm_sources}.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new = "| Proposed test | `docs/specs/SPEC-accepted.md` (Proposed) | `AGENTS.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_validator_reject "a proposed source whose real status is not Proposed"
mv "${norm_sources}.valid" "${norm_sources}"
rm "${temp_dir}/docs/specs/SPEC-accepted.md"

# Proposed sources must be disjoint from normative and summary documents
# across the whole file, not only within one row.
cp "${norm_sources}" "${norm_sources}.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new = "| Proposed test | `docs/adr/ADR-0001-test-one.md` (Proposed) | `AGENTS.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_validator_reject "a normative document listed as proposed"
mv "${norm_sources}.valid" "${norm_sources}"

cat <<'EOF' > "${temp_dir}/docs/specs/SPEC-shared.md"
# SPEC-shared — Shared

Status: Proposed
EOF
cp "${norm_sources}" "${norm_sources}.valid"
cat <<'EOF' >> "${norm_sources}"

| Subject | Proposed source | Related summary-only documents |
|---|---|---|
| Shared proposed | `docs/specs/SPEC-shared.md` (Proposed) | — |
| Shared summary | `docs/specs/SPEC-0001-test.md` (Proposed) | `docs/specs/SPEC-shared.md` |
EOF
expect_validator_reject "a proposed source also listed as a related summary in another row"
mv "${norm_sources}.valid" "${norm_sources}"
rm "${temp_dir}/docs/specs/SPEC-shared.md"

# --- Authority-map rows and summary cells ---------------------------------
cp "${norm_sources}" "${norm_sources}.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md`"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_validator_accept "a valid pipe-less authority-map table"
# Unbackticked paths in summary cells must not silently drop claim coverage.
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md`"
new = "Test subject | `docs/adr/ADR-0001-test-one.md` | README.md"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
cp "${temp_dir}/README.md" "${temp_dir}/README.md.valid"
printf '\nPostgreSQL is supported broadly.\n' >> "${temp_dir}/README.md"
expect_validator_reject "an unbackticked authority-map summary path"
mv "${temp_dir}/README.md.valid" "${temp_dir}/README.md"
# A row with too few cells is malformed, not a reason to skip coverage.
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "Test subject | `docs/adr/ADR-0001-test-one.md` | README.md"
new = "Test subject | `docs/adr/ADR-0001-test-one.md`"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_validator_reject "a malformed two-column authority-map row"
# Unbackticked normative paths and unmatched backticks fail closed.
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "Test subject | `docs/adr/ADR-0001-test-one.md`"
new = "Test subject | docs/adr/ADR-0001-test-one.md"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_validator_reject "an unbackticked authority-map normative path"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "Test subject | docs/adr/ADR-0001-test-one.md"
new = "Test subject | `docs/adr/ADR-0001-test-one.md | `README.md`"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_validator_reject "an unmatched backtick in the authority map"
mv "${norm_sources}.valid" "${norm_sources}"

# --- Lifecycle wording, relation normalization, and all GFM list forms ----
for annotation in \
    "(no longer accepted)" \
    "(never accepted)" \
    "(isn't accepted)" \
    "(formerly accepted)" \
    "(previously accepted)" \
    "(Accepted; superseded_by ADR-0002)"
 do
    cp "${readme_file}" "${readme_file}.valid"
    printf -- '- [ADR-0001](ADR-0001-test-one.md) %s\n' "${annotation}" >> "${readme_file}"
    expect_validator_reject "ADR index annotation with ${annotation}"
    mv "${readme_file}.valid" "${readme_file}"
done

# The underscore relation form is normalized and then checked against the
# same metadata as the canonical hyphenated form.
cp "${readme_file}" "${readme_file}.valid"
python3 - "${readme_file}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "- [ADR-0003](ADR-0003-test-three.md) (accepted; superseded by ADR-0002 for the successor boundary; supersedes ADR-0001 for the test boundary)"
new = "- [ADR-0003](ADR-0003-test-three.md) (accepted; superseded_by ADR-0002 for the successor boundary; supersedes ADR-0001 for the test boundary)"
assert old in s
p.write_text(s.replace(old, new))
PY
expect_validator_accept "normalized superseded_by relation matching metadata"
mv "${readme_file}.valid" "${readme_file}"

for bullet in '*' '+' '1.'; do
    cp "${readme_file}" "${readme_file}.valid"
    printf -- '%s [ADR-0001](ADR-0001-test-one.md) (accepted; superseded by ADR-0002)\n' "${bullet}" >> "${readme_file}"
    expect_validator_reject "contradictory ${bullet} list-form ADR index entry"
    mv "${readme_file}.valid" "${readme_file}"
done
# A marker without the required following space is not a valid GFM list item
# and must fail closed as an ADR-like non-canonical entry.
cp "${readme_file}" "${readme_file}.valid"
printf -- '*[ADR-0001](ADR-0001-test-one.md) (accepted; superseded by ADR-0002)\n' >> "${readme_file}"
expect_validator_reject "an ADR-like entry outside canonical list/table forms"
mv "${readme_file}.valid" "${readme_file}"
# Valid non-dash GFM list forms are accepted and validated.
cp "${readme_file}" "${readme_file}.valid"
printf -- '* [ADR-0001](ADR-0001-test-one.md) (accepted)\n+ [ADR-0002](ADR-0002-test-two.md) (accepted)\n1. [ADR-0001](ADR-0001-test-one.md) (accepted)\n' >> "${readme_file}"
expect_validator_accept "valid star, plus, and ordered GFM list entries"
mv "${readme_file}.valid" "${readme_file}"

# Subject and Affected Services cells are claims too, not unvalidated text.
cp "${readme_file}" "${readme_file}.valid"
python3 - "${readme_file}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| [ADR-0001](ADR-0001-test-one.md) | Test One | Accepted | compute |"
new = "| [ADR-0001](ADR-0001-test-one.md) | Test One; superseded by ADR-0002 | Accepted | compute |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_validator_reject "a contradictory Subject cell"
mv "${readme_file}.valid" "${readme_file}"
cp "${readme_file}" "${readme_file}.valid"
python3 - "${readme_file}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| [ADR-0001](ADR-0001-test-one.md) | Test One | Accepted | compute |"
new = "| [ADR-0001](ADR-0001-test-one.md) | Test One | Accepted | compute; superseded by ADR-0002 |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_validator_reject "a contradictory Affected Services cell"
mv "${readme_file}.valid" "${readme_file}"

# Governed entry documents themselves must be canonical regular files.
mv "${readme_file}" "${readme_file}.real"
ln -s README.md.real "${readme_file}"
expect_validator_reject "a symlinked ADR index document"
rm "${readme_file}"
mv "${readme_file}.real" "${readme_file}"
mv "${norm_sources}" "${norm_sources}.real"
ln -s NORMATIVE_SOURCES.md.real "${norm_sources}"
expect_validator_reject "a symlinked normative-sources document"
rm "${norm_sources}"
mv "${norm_sources}.real" "${norm_sources}"

# --- Independent review regressions (supplementary + primary) ------------
# These tests are intentionally accumulated so a fail-before run reports every
# reproduced bypass instead of stopping at the first one.
review_failures=0
review_reject() {
    local description="$1"
    if python3 "${validator}" --root "${temp_dir}" >/dev/null 2>&1; then
        echo "REVIEW FAIL (accepted): ${description}" >&2
        review_failures=$((review_failures + 1))
    fi
}
review_accept() {
    local description="$1"
    if ! python3 "${validator}" --root "${temp_dir}" >/dev/null 2>&1; then
        echo "REVIEW FAIL (rejected): ${description}" >&2
        review_failures=$((review_failures + 1))
    fi
}

# Complete Markdown list-item blocks, noncanonical table rows, and prose must
# not hide lifecycle/supersession claims in the ADR index section.
index_payloads=(
    $'- [ADR-0001](ADR-0001-test-one.md) (accepted\nfoo | superseded)\n'
    $'- [ADR-0001](ADR-0001-test-one.md) (accepted\n| superseded)\n'
    $'- [ADR-0001](ADR-0001-test-one.md) (accepted)\n\n  (superseded)\n'
    $'- [ADR-0001](ADR-0001-test-one.md) (accepted\n# superseded by ADR-0002)\n'
    $'- [ADR-0001](ADR-0001-test-one.md) (accepted\n| Note | superseded by ADR-0002 |\n'
    $'\n| Note | Claim |\n| --- | --- |\n| Background | ADR-0001 is superseded by ADR-0002 |\n'
    $'\nADR-0001 is superseded by ADR-0002.\n'
    $'\n# Superseded\n'
    $'\nNote: accepted\n'
    $'\nThis decision is now superseded.\n'
)
for payload in "${index_payloads[@]}"; do
    cp "${readme_file}" "${readme_file}.valid"
    printf '%s' "${payload}" >> "${readme_file}"
    review_reject "noncanonical ADR index lifecycle content: ${payload}"
    mv "${readme_file}.valid" "${readme_file}"
done
cp "${readme_file}" "${readme_file}.valid"
printf '%s' $'- [ADR-0001](ADR-0001-test-one.md) (accepted\n  for the test scope)\n' >> "${readme_file}"
review_accept "a wrapped qualified ADR index annotation"
mv "${readme_file}.valid" "${readme_file}"

cp "${readme_file}" "${readme_file}.valid"
printf '\nThe index preserves accepted decision history.\n' >> "${readme_file}"
review_accept "ordinary index prose using accepted adjectivally"
mv "${readme_file}.valid" "${readme_file}"

# Status metadata must have exactly one declaration. Empty/duplicate Status
# headings, additional bare status lines, and repeated Status labels fail
# closed, while qualified lifecycle prose remains valid.
cp "${temp_dir}/docs/adr/ADR-0001-test-one.md" "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid"
python3 - "${temp_dir}/docs/adr/ADR-0001-test-one.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert "Status: Accepted\n" in s
p.write_text(s.replace("Status: Accepted\n", "## Status\n\nAccepted\nSuperseded\n", 1))
PY
review_reject "a ## Status section with a second bare lifecycle line"
mv "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid" "${temp_dir}/docs/adr/ADR-0001-test-one.md"

cp "${temp_dir}/docs/adr/ADR-0001-test-one.md" "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid"
printf '\n## Status\n\n' >> "${temp_dir}/docs/adr/ADR-0001-test-one.md"
review_reject "an empty duplicate ## Status section"
mv "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid" "${temp_dir}/docs/adr/ADR-0001-test-one.md"

cp "${temp_dir}/docs/adr/ADR-0001-test-one.md" "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid"
python3 - "${temp_dir}/docs/adr/ADR-0001-test-one.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert "Status: Accepted\n" in s
p.write_text(s.replace("Status: Accepted\n", "Status: Accepted\nSuperseded\n", 1))
PY
review_reject "a Status header followed by a second bare lifecycle line"
mv "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid" "${temp_dir}/docs/adr/ADR-0001-test-one.md"

for status_value in \
    "Status: Accepted; Status: Superseded" \
    "Status: Accepted Superseded" \
    "Status: Accepted; Superseded"; do
    cp "${temp_dir}/docs/adr/ADR-0001-test-one.md" "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid"
    python3 - "${temp_dir}/docs/adr/ADR-0001-test-one.md" "${status_value}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert "Status: Accepted" in s
p.write_text(s.replace("Status: Accepted", sys.argv[2], 1))
PY
    review_reject "multiple lifecycle declarations on one Status line: ${status_value}"
    mv "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid" "${temp_dir}/docs/adr/ADR-0001-test-one.md"
done

cp "${temp_dir}/docs/specs/SPEC-0001-test.md" "${temp_dir}/docs/specs/SPEC-0001-test.md.valid"
printf 'Accepted\n' >> "${temp_dir}/docs/specs/SPEC-0001-test.md"
review_reject "a Proposed source document with a second bare lifecycle line"
mv "${temp_dir}/docs/specs/SPEC-0001-test.md.valid" "${temp_dir}/docs/specs/SPEC-0001-test.md"

cp "${temp_dir}/docs/adr/ADR-0001-test-one.md" "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid"
python3 - "${temp_dir}/docs/adr/ADR-0001-test-one.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "Status: Accepted\n"
new = "## Status\n\nAccepted for the portable lifecycle foundation; provider-agent\ndispatch and dependent-resource cleanup remain separate issue work.\n"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_accept "qualified multi-line ## Status prose"
mv "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid" "${temp_dir}/docs/adr/ADR-0001-test-one.md"

cp "${temp_dir}/docs/adr/ADR-0001-test-one.md" "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid"
python3 - "${temp_dir}/docs/adr/ADR-0001-test-one.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "Status: Accepted\n"
new = "Status: Accepted for the durable fake/provider lifecycle foundation; provider-agent\ndispatch and dependent-resource cleanup remain separate issue work.\n"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_accept "qualified Status header continuation prose"
mv "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid" "${temp_dir}/docs/adr/ADR-0001-test-one.md"

cp "${temp_dir}/docs/adr/ADR-0001-test-one.md" "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid"
python3 - "${temp_dir}/docs/adr/ADR-0001-test-one.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "Status: Accepted"
new = "Status: Accepted historical governance decision; superseded for the test boundary by ADR-0003"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_accept "qualified superseded lifecycle prose on the Status line"
mv "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid" "${temp_dir}/docs/adr/ADR-0001-test-one.md"

# Authority/proposed-source cells must not hide local paths in Markdown link
# destinations, trailing punctuation, or emphasis.
cp "${norm_sources}" "${norm_sources}.valid"
cp "${temp_dir}/README.md" "${temp_dir}/README.md.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md` | [README](README.md) |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
printf '\nPostgreSQL is supported broadly.\n' >> "${temp_dir}/README.md"
review_reject "a local Markdown-link summary document"
mv "${temp_dir}/README.md.valid" "${temp_dir}/README.md"
mv "${norm_sources}.valid" "${norm_sources}"

for summary_cell in 'README.md.' '**README.md**'; do
    cp "${norm_sources}" "${norm_sources}.valid"
    cp "${temp_dir}/README.md" "${temp_dir}/README.md.valid"
    python3 - "${norm_sources}" "${summary_cell}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = f"| Test subject | `docs/adr/ADR-0001-test-one.md` | {sys.argv[2]} |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
    printf '\nPostgreSQL is supported broadly.\n' >> "${temp_dir}/README.md"
    review_reject "a decorated unbackticked summary path: ${summary_cell}"
    mv "${temp_dir}/README.md.valid" "${temp_dir}/README.md"
    mv "${norm_sources}.valid" "${norm_sources}"
done

cp "${norm_sources}" "${norm_sources}.valid"
cp "${temp_dir}/AGENTS.md" "${temp_dir}/AGENTS.md.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` (see [other](AGENTS.md)) |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
printf '\nPostgreSQL is supported broadly.\n' >> "${temp_dir}/AGENTS.md"
review_reject "a local Markdown link hidden in a summary-cell annotation"
mv "${temp_dir}/AGENTS.md.valid" "${temp_dir}/AGENTS.md"
mv "${norm_sources}.valid" "${norm_sources}"

for annotation in \
    '(Proposed; see AGENTS.md.)' \
    '(Proposed; see **AGENTS.md**)' \
    '(Proposed; see [AGENTS](AGENTS.md))'; do
    cp "${norm_sources}" "${norm_sources}.valid"
    cp "${temp_dir}/AGENTS.md" "${temp_dir}/AGENTS.md.valid"
    python3 - "${norm_sources}" "${annotation}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new = f"| Proposed test | `docs/specs/SPEC-0001-test.md` {sys.argv[2]} | — |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
    printf '\nPostgreSQL is supported broadly.\n' >> "${temp_dir}/AGENTS.md"
    review_reject "a local path hidden in a proposed-source annotation: ${annotation}"
    mv "${temp_dir}/AGENTS.md.valid" "${temp_dir}/AGENTS.md"
    mv "${norm_sources}.valid" "${norm_sources}"
done

cp "${norm_sources}" "${norm_sources}.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` (see [upstream](https://example.com/README.md)) |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_accept "an external Markdown link in a summary-cell annotation"
mv "${norm_sources}.valid" "${norm_sources}"

# Summary documents cannot become proposed sources merely by gaining a
# mutable Status: Proposed header. Proposed sources are restricted to the
# architecture/contract domains; summary authorities remain governed.
cp "${norm_sources}" "${norm_sources}.valid"
cp "${temp_dir}/AGENTS.md" "${temp_dir}/AGENTS.md.valid"
python3 - "${norm_sources}" "${temp_dir}/AGENTS.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) and `AGENTS.md` | — |"
assert old in s
p.write_text(s.replace(old, new, 1))
with open(sys.argv[2], "a", encoding="utf-8") as stream:
    stream.write("\nStatus: Proposed\nPostgreSQL is supported broadly.\n")
PY
review_reject "a summary authority moved into proposed sources with Status: Proposed"
mv "${temp_dir}/AGENTS.md.valid" "${temp_dir}/AGENTS.md"
mv "${norm_sources}.valid" "${norm_sources}"

cp "${norm_sources}" "${norm_sources}.valid"
cp "${temp_dir}/docs/TEST_STRATEGY.md" "${temp_dir}/docs/TEST_STRATEGY.md.valid"
python3 - "${norm_sources}" "${temp_dir}/docs/TEST_STRATEGY.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) and `docs/TEST_STRATEGY.md` | `AGENTS.md`, `docs/PROJECT_CHARTER.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
with open(sys.argv[2], "a", encoding="utf-8") as stream:
    stream.write("\nStatus: Proposed\nPostgreSQL is supported broadly.\n")
PY
review_reject "a docs/ summary authority moved into proposed sources"
mv "${temp_dir}/docs/TEST_STRATEGY.md.valid" "${temp_dir}/docs/TEST_STRATEGY.md"
mv "${norm_sources}.valid" "${norm_sources}"

mkdir -p "${temp_dir}/contracts"
cat <<'EOF' > "${temp_dir}/contracts/test-proposed.md"
# Proposed contract

Status: Proposed
EOF
cp "${norm_sources}" "${norm_sources}.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) and `contracts/test-proposed.md` (Proposed) | — |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_accept "a proposed contract source in the contracts domain"
mv "${norm_sources}.valid" "${norm_sources}"
rm -rf "${temp_dir}/contracts"

# Relation claims cannot combine `none` with real ADR targets, in index
# annotations or metadata. Explicit opposite-relation clauses remain valid.
for annotation in \
    '(Superseded; superseded by none and ADR-0002)' \
    '(Superseded; superseded by ADR-0002; supersedes none and ADR-0001)' \
    '(Superseded; superseded_by none then ADR-0002)'; do
    cp "${readme_file}" "${readme_file}.valid"
    printf -- '- [ADR-0003](ADR-0003-test-three.md) %s\n' "${annotation}" >> "${readme_file}"
    review_reject "a relation claim combining none with ADR targets: ${annotation}"
    mv "${readme_file}.valid" "${readme_file}"
done

for metadata_line in \
    'Supersedes: none and ADR-0002' \
    'Superseded-by: none and ADR-0002' \
    'Supersedes: none; superseded-by none and ADR-0002'; do
    metadata_target="${temp_dir}/docs/adr/ADR-0001-test-one.md"
    if [[ "${metadata_line}" == Superseded-by:* ]]; then
        metadata_target="${temp_dir}/docs/adr/ADR-0002-test-two.md"
    fi
    cp "${metadata_target}" "${metadata_target}.valid"
    python3 - "${metadata_target}" "${metadata_line}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
key = sys.argv[2].split(":", 1)[0]
old = f"{key}: none"
assert old in s
p.write_text(s.replace(old, sys.argv[2], 1))
PY
    review_reject "metadata combining none with ADR targets: ${metadata_line}"
    mv "${metadata_target}.valid" "${metadata_target}"
done

cp "${temp_dir}/docs/adr/ADR-0003-test-three.md" "${temp_dir}/docs/adr/ADR-0003-test-three.md.valid"
python3 - "${temp_dir}/docs/adr/ADR-0003-test-three.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "Supersedes: ADR-0001 for the test boundary\nSuperseded-by: ADR-0002 for the successor boundary"
new = "Supersedes: ADR-0001 for the test boundary; superseded-by ADR-0002 for the successor boundary"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_accept "an explicit opposite-relation metadata clause"
mv "${temp_dir}/docs/adr/ADR-0003-test-three.md.valid" "${temp_dir}/docs/adr/ADR-0003-test-three.md"

# Hyphenated negation and additional literal escape forms cannot hide a
# contradictory lifecycle word.
cp "${readme_file}" "${readme_file}.valid"
printf -- '- [ADR-0001](ADR-0001-test-one.md) (no-longer accepted)\n' >> "${readme_file}"
review_reject "hyphenated no-longer lifecycle negation"
mv "${readme_file}.valid" "${readme_file}"

cp "${readme_file}" "${readme_file}.valid"
python3 - "${readme_file}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
s += '\n- [ADR-0001](ADR-0001-test-one.md) (accepted\\012superseded)\n'
s += '- [ADR-0001](ADR-0001-test-one.md) (accepted\\U0000000Asuperseded)\n'
p.write_text(s)
PY
review_reject "octal and 8-digit literal escape lifecycle separators"
mv "${readme_file}.valid" "${readme_file}"

# Superseded_by / Superseded by aliases are the same metadata key, so they
# cannot hide a duplicate declaration. A single alias remains valid.
for alias_line in \
    'Superseded_by: ADR-0002' \
    'Superseded by: ADR-0002' \
    'Superseded - by: ADR-0002'; do
    cp "${temp_dir}/docs/adr/ADR-0001-test-one.md" "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid"
    printf '\n%s\n' "${alias_line}" >> "${temp_dir}/docs/adr/ADR-0001-test-one.md"
    review_reject "duplicate relation metadata through alias: ${alias_line}"
    mv "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid" "${temp_dir}/docs/adr/ADR-0001-test-one.md"
done

cp "${temp_dir}/docs/adr/ADR-0001-test-one.md" "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid"
sed -i 's/^Superseded-by: ADR-0003 for the test boundary$/Superseded_by: ADR-0003 for the test boundary/' "${temp_dir}/docs/adr/ADR-0001-test-one.md"
review_accept "a single underscore Superseded_by metadata alias"
mv "${temp_dir}/docs/adr/ADR-0001-test-one.md.valid" "${temp_dir}/docs/adr/ADR-0001-test-one.md"

cp "${temp_dir}/docs/adr/ADR-0003-test-three.md" "${temp_dir}/docs/adr/ADR-0003-test-three.md.valid"
sed -i 's/^Superseded-by: ADR-0002 for the successor boundary$/Superseded by: ADR-0002 for the successor boundary/' "${temp_dir}/docs/adr/ADR-0003-test-three.md"
review_accept "a single space-separated Superseded by metadata alias"
mv "${temp_dir}/docs/adr/ADR-0003-test-three.md.valid" "${temp_dir}/docs/adr/ADR-0003-test-three.md"

cp "${temp_dir}/docs/adr/ADR-0002-test-two.md" "${temp_dir}/docs/adr/ADR-0002-test-two.md.valid"
python3 - "${temp_dir}/docs/adr/ADR-0002-test-two.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "Superseded-by: none"
new = "Superseded_by: none\nSuperseded by: ADR-0001"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_reject "two alias forms of the same Superseded-by key"
mv "${temp_dir}/docs/adr/ADR-0002-test-two.md.valid" "${temp_dir}/docs/adr/ADR-0002-test-two.md"

# Fenced examples, blockquotes, and indented code are not lifecycle
# declarations. The same structures must not hide live conflicting metadata
# when the declaration itself is outside the example.
adr1_file="${temp_dir}/docs/adr/ADR-0001-test-one.md"
for fenced_example in \
    '```yaml
Status: Superseded
Superseded-by: ADR-0002
### Status
Superseded
```' \
    '~~~markdown
Status: Superseded
Superseded-by: ADR-0002
Status
------
Superseded
~~~' \
    '````markdown
```
Status: Superseded
```
Superseded-by: ADR-0002
````' \
    '> ```yaml
> Status: Superseded
> Superseded-by: ADR-0002
> ```' \
    '> > ~~~yaml
> > Status: Superseded
> > Superseded-by: ADR-0002
> > ~~~' \
    '- item
  ```yaml
  Status: Superseded
  Superseded-by: ADR-0002
  ```'; do
    cp "${adr1_file}" "${adr1_file}.valid"
    printf '\n%s\n' "${fenced_example}" >> "${adr1_file}"
    review_accept "a non-live Markdown example instead of ADR metadata: ${fenced_example%%$'\n'*}"
    mv "${adr1_file}.valid" "${adr1_file}"
done

for live_after_example in \
    '```
Status: Superseded
```
Status: Superseded' \
    '```
Status: Superseded
```
Superseded-by: ADR-0002' \
    '```
Status: Superseded
```
### Status
Superseded' \
    '> ```
> example
Status: Superseded' \
    '> ```
> example
> ```
Status: Superseded' \
    '    ```
Status: Superseded' \
    '    ~~~
    code
Superseded-by: ADR-0002' \
    '	```
Status: Superseded'; do
    cp "${adr1_file}" "${adr1_file}.valid"
    printf '\n%s\n' "${live_after_example}" >> "${adr1_file}"
    review_reject "a live ADR metadata declaration outside an example: ${live_after_example%%$'\n'*}"
    mv "${adr1_file}.valid" "${adr1_file}"
done

# Fence-opening/closing details follow CommonMark: a backtick in backtick-fence
# info is not an opening, and a closing marker may not carry trailing text.
cp "${adr1_file}" "${adr1_file}.valid"
printf '\n``` foo`bar\nStatus: Superseded\n' >> "${adr1_file}"
review_reject "a backtick fence with a backtick in its info string"
mv "${adr1_file}.valid" "${adr1_file}"

cp "${adr1_file}" "${adr1_file}.valid"
printf '\n```yaml\nStatus: Superseded\n``` trailing\nStatus: Superseded\n```\n' >> "${adr1_file}"
review_accept "fenced status text before a real closing marker"
mv "${adr1_file}.valid" "${adr1_file}"

cp "${adr1_file}" "${adr1_file}.valid"
printf '\n````yaml\nStatus: Superseded\n```\nStatus: Superseded\n````\n' >> "${adr1_file}"
review_accept "status text inside a longer fence with a shorter inner marker"
mv "${adr1_file}.valid" "${adr1_file}"

# ADR index headings use the same structural mask. Quoted/fenced examples are
# not competing index sections; real duplicate forms and setext declarations
# remain fatal in both validation and update modes.
for duplicate_heading in \
    '## ADR index' \
    '## adr index' \
    '##   ADR index   ' \
    '##	ADR index	' \
    '## ADR index ##' \
    '## ADR index ###   ' \
    '   ## ADR index' \
    'ADR index
---------'; do
    cp "${readme_file}" "${readme_file}.valid"
    # Reset any preceding list context so an indented heading is top-level
    # rather than a child block of the fixture's final canonical list entry.
    printf '\n## Notes\n\n%s\n\n- [ADR-0001](ADR-0001-test-one.md) (accepted; superseded by ADR-0002)\n' \
        "${duplicate_heading}" >> "${readme_file}"
    review_reject "a duplicate ADR index heading: ${duplicate_heading%%$'\n'*}"
    cp "${readme_file}" "${readme_file}.before-update"
    if python3 "${validator}" --root "${temp_dir}" --update-index >/dev/null 2>&1; then
        echo "REVIEW FAIL (update accepted): duplicate ADR index heading: ${duplicate_heading%%$'\n'*}" >&2
        review_failures=$((review_failures + 1))
    fi
    if ! cmp -s "${readme_file}" "${readme_file}.before-update"; then
        echo "REVIEW FAIL (update mutated): duplicate ADR index heading: ${duplicate_heading%%$'\n'*}" >&2
        review_failures=$((review_failures + 1))
    fi
    rm -f "${readme_file}.before-update"
    mv "${readme_file}.valid" "${readme_file}"
done

for non_live_index in \
    '```markdown
## ADR index
- [ADR-0001](ADR-0001-test-one.md) (accepted; superseded by ADR-0002)
```' \
    '~~~markdown
## ADR index
- [ADR-0001](ADR-0001-test-one.md) (accepted; superseded by ADR-0002)
~~~' \
    '> ## ADR index
>
> - [ADR-0001](ADR-0001-test-one.md) (accepted; superseded by ADR-0002)'; do
    cp "${readme_file}" "${readme_file}.valid"
    printf '\n%s\n' "${non_live_index}" >> "${readme_file}"
    review_accept "a fenced/quoted ADR index example: ${non_live_index%%$'\n'*}"
    mv "${readme_file}.valid" "${readme_file}"
done

# A fenced index example inside the canonical section is ignored, while the
# first live row after the closing fence is still validated.
cp "${readme_file}" "${readme_file}.valid"
printf '\n```markdown\n| [ADR-0001](ADR-0001-test-one.md) | T | Accepted; superseded by ADR-0002 | x |\n```\n' >> "${readme_file}"
review_accept "a fenced contradictory index row inside the canonical section"
mv "${readme_file}.valid" "${readme_file}"

cp "${readme_file}" "${readme_file}.valid"
printf '\n```markdown\n| [ADR-0001](ADR-0001-test-one.md) | T | Accepted | x |\n```\n| [ADR-0001](ADR-0001-test-one.md) | T | Accepted; superseded by ADR-0002 | x |\n' >> "${readme_file}"
review_reject "a live contradictory index row after a fenced example"
mv "${readme_file}.valid" "${readme_file}"

# Real lifecycle claims cannot be moved outside the canonical index as a
# second list/table entry. Ordinary prose links and non-live examples remain
# valid outside the governed section.
for outside_entry in \
    '- [ADR-0001](ADR-0001-test-one.md) (accepted; superseded by ADR-0002)' \
    '| [ADR-0001](ADR-0001-test-one.md) | Test One | Accepted; superseded by ADR-0002 | compute |'; do
    cp "${readme_file}" "${readme_file}.valid"
    printf '\n## Notes\n\n%s\n' "${outside_entry}" >> "${readme_file}"
    review_reject "an ADR lifecycle entry outside the canonical index: ${outside_entry%%|*}"
    mv "${readme_file}.valid" "${readme_file}"
done

cp "${readme_file}" "${readme_file}.valid"
printf '\n## Notes\n\nSee [ADR-0001](ADR-0001-test-one.md) for the accepted decision history.\n' >> "${readme_file}"
review_accept "an ordinary ADR prose link outside the canonical index"
mv "${readme_file}.valid" "${readme_file}"

cp "${readme_file}" "${readme_file}.valid"
printf '\n## Notes\n\n```markdown\n- [ADR-0001](ADR-0001-test-one.md) (accepted; superseded by ADR-0002)\n```\n' >> "${readme_file}"
review_accept "a fenced ADR lifecycle example outside the canonical index"
mv "${readme_file}.valid" "${readme_file}"

# Non-canonical Status heading forms are still declarations and cannot be
# hidden after a valid Status header. The canonical ## Status form accepts
# closing hashes, as GFM does; prose headings are not metadata.
for status_heading in \
    '# Status' \
    '### Status' \
    '#### Status' \
    '##### Status' \
    '###### Status' \
    '### Status ###' \
    ' ## Status' \
    'Status
------' \
    'Status: Superseded
------' \
    '## Status: Superseded' \
    '## Status: **Superseded**' \
    '## Status — Superseded' \
    '## Status - Accepted' \
    '## Status Accepted' \
    '## Status Superseded' \
    '## **Status**' \
    '## **Status: Superseded**'; do
    cp "${adr1_file}" "${adr1_file}.valid"
    printf '\n%s\n\nSuperseded\n' "${status_heading}" >> "${adr1_file}"
    review_reject "a conflicting Status heading variant: ${status_heading%%$'\n'*}"
    mv "${adr1_file}.valid" "${adr1_file}"
done

cp "${adr1_file}" "${adr1_file}.valid"
python3 - "${adr1_file}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert "Status: Accepted\n" in s
p.write_text(s.replace("Status: Accepted\n", "## Status ###\n\nAccepted\n", 1))
PY
review_accept "a canonical ## Status heading with GFM closing hashes"
mv "${adr1_file}.valid" "${adr1_file}"

for prose_heading in \
    '## Status note — historical' \
    '## Status: historical' \
    '### Status note — historical'; do
    cp "${adr1_file}" "${adr1_file}.valid"
    printf '\n%s\n\nSuperseded prose example.\n' "${prose_heading}" >> "${adr1_file}"
    review_accept "a prose Status heading with no lifecycle declaration: ${prose_heading}"
    mv "${adr1_file}.valid" "${adr1_file}"
done

# Underscores are lifecycle-token separators, including in relation metadata,
# but are not part of ordinary words such as "unaccepted".
for underscored_annotation in \
    '(accepted_superseded)' \
    '(accepted; superseded_by ADR-0002)' \
    '(accepted; superseded_by_ADR-0002)' \
    '(accepted_superseded_by ADR-0002)' \
    '(accepted__superseded_by__ADR-0002)' \
    '(superseded_by_ADR-0002)'; do
    cp "${readme_file}" "${readme_file}.valid"
    printf -- '- [ADR-0001](ADR-0001-test-one.md) %s\n' "${underscored_annotation}" >> "${readme_file}"
    review_reject "an underscore-joined lifecycle/relation annotation: ${underscored_annotation}"
    mv "${readme_file}.valid" "${readme_file}"
done

for underscored_cell in \
    'Accepted_superseded' \
    'Accepted; superseded_by_ADR-0002' \
    'Accepted_superseded_by ADR-0002' \
    'Accepted__superseded'; do
    cp "${readme_file}" "${readme_file}.valid"
    python3 - "${readme_file}" "${underscored_cell}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| [ADR-0001](ADR-0001-test-one.md) | Test One | Accepted | compute |"
assert old in s
p.write_text(s.replace(old, f"| [ADR-0001](ADR-0001-test-one.md) | Test One | {sys.argv[2]} | compute |", 1))
PY
    review_reject "an underscore-joined lifecycle table cell: ${underscored_cell}"
    mv "${readme_file}.valid" "${readme_file}"
done

cp "${readme_file}" "${readme_file}.valid"
printf -- '- [ADR-0001](ADR-0001-test-one.md) (accepted; unaccepted and acceptedness are ordinary words)\n' >> "${readme_file}"
review_accept "lifecycle words embedded in ordinary alphanumeric words"
mv "${readme_file}.valid" "${readme_file}"

for underscored_status in \
    'Accepted_Superseded' \
    'Accepted; superseded_by_ADR-0002'; do
    cp "${adr1_file}" "${adr1_file}.valid"
    python3 - "${adr1_file}" "${underscored_status}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert "Status: Accepted" in s
p.write_text(s.replace("Status: Accepted", "Status: " + sys.argv[2], 1))
PY
    review_reject "an underscore-joined Status declaration: ${underscored_status}"
    mv "${adr1_file}.valid" "${adr1_file}"
done

# Normative-source structure also ignores fenced examples while requiring the
# real authority/proposed tables to remain present and parseable.
cp "${norm_sources}" "${norm_sources}.valid"
cat <<'EOF' >> "${norm_sources}"

```markdown
## Authority map

| Subject | Normative source | Summary-only documents |
|---|---|---|
| Fake | `README.md` | `AGENTS.md` |
```
EOF
review_accept "a fenced Authority map example"
mv "${norm_sources}.valid" "${norm_sources}"

cp "${norm_sources}" "${norm_sources}.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
start = s.index("## Authority map")
p.write_text(s[:start] + "```markdown\n## Authority map\n\n| Subject | Normative source | Summary-only documents |\n|---|---|---|\n| Fake | `README.md` | `AGENTS.md` |\n```\n")
PY
review_reject "a fenced replacement for the real Authority map"
mv "${norm_sources}.valid" "${norm_sources}"

for duplicate_authority_heading in \
    '## authority map' \
    '## Authority map — duplicate' \
    '## Authority map ##' \
    'Authority map
---'; do
    cp "${norm_sources}" "${norm_sources}.valid"
    printf '\n%s\n\n| Subject | Normative source | Summary-only documents |\n|---|---|---|\n| Duplicate | `docs/adr/ADR-0001-test-one.md` | `AGENTS.md` |\n' \
        "${duplicate_authority_heading}" >> "${norm_sources}"
    review_reject "a duplicate Authority map heading: ${duplicate_authority_heading%%$'\n'*}"
    mv "${norm_sources}.valid" "${norm_sources}"
done

cp "${norm_sources}" "${norm_sources}.valid"
printf '\n> ## Authority map\n>\n> | Subject | Normative source | Summary-only documents |\n> |---|---|---|\n> | Quoted | `README.md` | `AGENTS.md` |\n' >> "${norm_sources}"
review_accept "a blockquoted Authority map example"
mv "${norm_sources}.valid" "${norm_sources}"

cp "${norm_sources}" "${norm_sources}.valid"
printf '\n## proposed sources — duplicate spelling\n' >> "${norm_sources}"
review_reject "a case-variant duplicate Proposed sources heading"
mv "${norm_sources}.valid" "${norm_sources}"

# --- Final hardening regressions: one strict safe subset -------------------
# Rejection cases are fail-first against the pre-final-hardening validator;
# acceptance cases guard against over-rejection. They cover Status-section
# ambiguity, Unicode/format variants, decorated lifecycle claims,
# outside-index claims, document-wide references, and role retention.
adr1_file="${temp_dir}/docs/adr/ADR-0001-test-one.md"

for status_value in \
    $'Status: Accepted\n\nSuperseded' \
    $'Status: Accepted\n\n\nSuperseded' \
    'Status: Accepted and Superseded' \
    'Status: Accepted or Superseded' \
    'Status: Accepted & Superseded' \
    'Status: Accepted then Superseded' \
    'Status: Accepted (Superseded)' \
    'Status: Accepted — Superseded' \
    'Status: Accepted_Superseded' \
    'Ｓｔａｔｕｓ： Ａｃｃｅｐｔｅｄ ａｎｄ Ｓｕｐｅｒｓｅｄｅｄ'; do
    cp "${adr1_file}" "${adr1_file}.valid"
    python3 - "${adr1_file}" "${status_value}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert "Status: Accepted" in s
p.write_text(s.replace("Status: Accepted", sys.argv[2], 1))
PY
    review_reject "ambiguous Status declaration: ${status_value%%$'\n'*}"
    mv "${adr1_file}.valid" "${adr1_file}"
done

for metadata_line in \
    $'Superseded\u00a0by: ADR-0002' \
    $'\u00a0Status: Superseded' \
    $'\u200bStatus: Superseded'; do
    cp "${adr1_file}" "${adr1_file}.valid"
    printf '\n%s\n' "${metadata_line}" >>"${adr1_file}"
    review_reject "Unicode-obfuscated duplicate ADR metadata: ${metadata_line}"
    mv "${adr1_file}.valid" "${adr1_file}"
done

cp "${adr1_file}" "${adr1_file}.valid"
python3 - "${adr1_file}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert "Status: Accepted\n" in s
p.write_text(s.replace("Status: Accepted\n", "## Status\n\nAccepted\n\nSuperseded\n", 1))
PY
review_reject "a blank-line-separated second lifecycle in ## Status"
mv "${adr1_file}.valid" "${adr1_file}"

# Decorated/noncanonical index claims are still lifecycle assertions.
index_claims=(
    $'\n| Note | Claim |\n| --- | --- |\n| Background | **superseded** |\n'
    $'\n| Note | Claim |\n| --- | --- |\n| Background | _superseded_ |\n'
    $'\n| Note | Claim |\n| --- | --- |\n| Background | `superseded` |\n'
    $'\n| Note | Claim |\n| --- | --- |\n| Background | **Accepted** |\n'
    $'\n| Note | Claim |\n| --- | --- |\n| Background | formerly superseded |\n'
    $'\n| Note | Claim |\n| --- | --- |\n| Background | Status — superseded |\n'
    $'\n| Note | Claim |\n| --- | --- |\n| Background | ([superseded]) |\n'
    $'\n**superseded**\n'
    $'\nformerly superseded\n'
    $'\nStatus — superseded\n'
)
for payload in "${index_claims[@]}"; do
    cp "${readme_file}" "${readme_file}.valid"
    printf '%s' "${payload}" >>"${readme_file}"
    review_reject "decorated/noncanonical index lifecycle claim: ${payload}"
    mv "${readme_file}.valid" "${readme_file}"
done

cp "${readme_file}" "${readme_file}.valid"
printf '%s' '- [ADR-0001](ADR-0001-test-one.md) (accepted; **superseded** by ADR-0002)
' >>"${readme_file}"
review_reject "emphasis between a relation keyword and its target"
mv "${readme_file}.valid" "${readme_file}"

# Outside-index assertions must not depend on the link being the first cell or
# on the claim being unformatted.
outside_claims=(
    $'| Note | [ADR-0001](ADR-0001-test-one.md) |\n| --- | --- |\n| Claim | Accepted |\n'
    $'| Note | Status |\n| --- | --- |\n| [ADR-0001](ADR-0001-test-one.md) | Accepted |\n'
    $'See [ADR-0001](ADR-0001-test-one.md). It is superseded.\n'
    $'- See [ADR-0001](ADR-0001-test-one.md) — **Accepted**\n'
)
for payload in "${outside_claims[@]}"; do
    cp "${readme_file}" "${readme_file}.valid"
    printf '\n## Notes\n\n%s' "${payload}" >>"${readme_file}"
    review_reject "outside-index lifecycle claim attached to an ADR link: ${payload}"
    mv "${readme_file}.valid" "${readme_file}"
done

# Reference definitions are document-wide for link resolution, including
# blockquote/list containers. Valid external references remain usable.
cp "${norm_sources}" "${norm_sources}.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
s = s.replace(
    "# Normative source ownership\n",
    "# Normative source ownership\n\n[upstream]: https://example.com/spec\n",
    1,
)
s = s.replace(
    "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |",
    "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` (see [upstream][upstream]) |",
    1,
)
p.write_text(s)
PY
review_accept "a document-wide external reference in a summary annotation"
mv "${norm_sources}.valid" "${norm_sources}"

for container in quote list; do
    cp "${norm_sources}" "${norm_sources}.valid"
    python3 - "${norm_sources}" "${container}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
definition = (
    "> [upstream]: https://example.com/spec\n"
    if sys.argv[2] == "quote"
    else "- [upstream]: https://example.com/spec\n"
)
s = s.rstrip("\n") + "\n\n" + definition
s = s.replace(
    "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |",
    "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` (see [upstream]) |",
    1,
)
p.write_text(s)
PY
    review_accept "a ${container}-container reference definition resolves document-wide"
    mv "${norm_sources}.valid" "${norm_sources}"
done

cp "${norm_sources}" "${norm_sources}.valid"
cp "${temp_dir}/README.md" "${temp_dir}/README.md.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
s = s.replace(
    "# Normative source ownership\n",
    "# Normative source ownership\n\n[notes-ref]: docs/NOTES.md\n",
    1,
)
s = s.replace(
    "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |",
    "| Test subject | `docs/adr/ADR-0001-test-one.md` | [Notes][notes-ref] |",
    1,
)
p.write_text(s)
(pathlib.Path(sys.argv[1]).parent.parent / "docs" / "NOTES.md").write_text(
    "# Notes\n\nPostgreSQL is supported broadly.\n", encoding="utf-8"
)
PY
review_reject "a reference-style local summary link cannot drop claim coverage"
rm -f "${temp_dir}/docs/NOTES.md"
mv "${temp_dir}/README.md.valid" "${temp_dir}/README.md"
mv "${norm_sources}.valid" "${norm_sources}"

# Summary authorities keep their role even when moved into another cell or
# removed from the map; claim coverage does not depend on column placement.
cp "${norm_sources}" "${norm_sources}.valid"
cp "${temp_dir}/README.md" "${temp_dir}/README.md.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
s = s.replace(
    "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |",
    "| Test subject | `docs/adr/ADR-0001-test-one.md`, `README.md` | — |",
    1,
)
p.write_text(s)
PY
printf '\nPostgreSQL is supported broadly.\n' >>"${temp_dir}/README.md"
review_reject "a summary authority moved into the normative-source cell"
mv "${temp_dir}/README.md.valid" "${temp_dir}/README.md"
mv "${norm_sources}.valid" "${norm_sources}"

cp "${norm_sources}" "${norm_sources}.valid"
cp "${temp_dir}/README.md" "${temp_dir}/README.md.valid"
python3 - "${norm_sources}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
s = s.replace(
    "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |",
    "| Test subject | `docs/adr/ADR-0001-test-one.md` | — |",
    1,
)
p.write_text(s)
PY
printf '\nPostgreSQL is supported broadly.\n' >>"${temp_dir}/README.md"
review_reject "a summary authority removed from every authority-map cell"
mv "${temp_dir}/README.md.valid" "${temp_dir}/README.md"
mv "${norm_sources}.valid" "${norm_sources}"

# --- Independent final-review regressions ---------------------------------
# These cases pin fail-closed behavior for claims outside the canonical index,
# multiline reference definitions, strict Status grammar, unsafe Unicode and
# control characters, balanced inline destinations, URI schemes, and
# normative-source role/authority validation. Acceptance controls protect the
# repository's existing qualified-prose and external-link forms.
final_adr1="${temp_dir}/docs/adr/ADR-0001-test-one.md"
final_adr2="${temp_dir}/docs/adr/ADR-0002-test-two.md"
final_spec1="${temp_dir}/docs/specs/SPEC-0001-test.md"
final_readme="${temp_dir}/docs/adr/README.md"
final_norm="${temp_dir}/docs/NORMATIVE_SOURCES.md"

# Lifecycle assertions outside the ADR index are claims regardless of whether
# the ADR is a link, a bare identifier, or appears before/after the relation.
outside_final_claims=(
    'ADR-0001 is superseded by ADR-0002.'
    'Status: Accepted for ADR-0001.'
    'Superseded by ADR-0002: [ADR-0001](ADR-0001-test-one.md)'
    '- Superseded by ADR-0002: [ADR-0001](ADR-0001-test-one.md)'
    'This supersedes ADR-0002 for [ADR-0001](ADR-0001-test-one.md).'
)
for payload in "${outside_final_claims[@]}"; do
    cp "${final_readme}" "${final_readme}.valid"
    printf '\n## Notes\n\n%s\n' "${payload}" >>"${final_readme}"
    review_reject "final outside-index lifecycle claim: ${payload}"
    mv "${final_readme}.valid" "${final_readme}"
done

for payload in \
    'The lifecycle rules are proposed by ADR-0001.' \
    'The lifecycle rules are proposed by [ADR-0001](ADR-0001-test-one.md).' \
    'See ADR-0001 for the accepted decision history.' \
    'See [ADR-0001](ADR-0001-test-one.md) for the accepted decision history.'; do
    cp "${final_readme}" "${final_readme}.valid"
    printf '\n## Notes\n\n%s\n' "${payload}" >>"${final_readme}"
    review_accept "final ordinary outside-index prose: ${payload}"
    mv "${final_readme}.valid" "${final_readme}"
done

# Multiline reference definitions resolve document-wide. The definition's
# destination is not index content; the resolved lifecycle claim is.
cp "${final_readme}" "${final_readme}.valid"
cat <<'EOF' >>"${final_readme}"

[note-adr]:
  ADR-0001-test-one.md

## Notes

See [ADR-0001][note-adr], which is superseded by ADR-0002.
EOF
review_reject "a multiline reference-definition destination resolving a lifecycle claim"
mv "${final_readme}.valid" "${final_readme}"

cp "${final_readme}" "${final_readme}.valid"
cat <<'EOF' >>"${final_readme}"

[ADR-0001]:
  ADR-0001-test-one.md

## Notes

See [ADR-0001][] which is superseded by ADR-0002.
EOF
review_reject "a collapsed multiline reference resolving a lifecycle claim"
mv "${final_readme}.valid" "${final_readme}"

cp "${final_readme}" "${final_readme}.valid"
cat <<'EOF' >>"${final_readme}"

[note-adr]:
  ADR-0001-test-one.md

## Notes

See [ADR-0001][note-adr] for the accepted decision history.
EOF
review_accept "a multiline reference definition used only by ordinary prose"
mv "${final_readme}.valid" "${final_readme}"

# Strict Status grammar: qualified prose remains valid, but a second asserted
# lifecycle state or noncanonical Status label fails closed.
for status_value in \
    'Status: Accepted; Status - Superseded' \
    'Status: Accepted; Status Superseded' \
    'Status: Accepted and/or Superseded' \
    'Status: Accepted and then Superseded' \
    'Status: Accepted but Superseded' \
    'Status: Accepted yet Superseded' \
    'Status: Accepted → Superseded' \
    'Status: Accepted => Superseded' \
    'Status: Accepted (historical) and Superseded'; do
    cp "${final_adr1}" "${final_adr1}.valid"
    python3 - "${final_adr1}" "${status_value}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert "Status: Accepted" in s
p.write_text(s.replace("Status: Accepted", sys.argv[2], 1))
PY
    review_reject "final strict Status value: ${status_value}"
    mv "${final_adr1}.valid" "${final_adr1}"
done

for status_line in \
    'Status - Superseded' \
    'Status Superseded' \
    $'## Notes\n\nStatus - Superseded' \
    $'## Notes\n\nStatus Superseded' \
    $'## Notes\n\nSuperseded'; do
    cp "${final_adr1}" "${final_adr1}.valid"
    printf '\n%s\n' "${status_line}" >>"${final_adr1}"
    review_reject "final additional Status declaration: ${status_line%%$'\n'*}"
    mv "${final_adr1}.valid" "${final_adr1}"
done

cp "${final_adr1}" "${final_adr1}.valid"
python3 - "${final_adr1}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert "Supersedes: none" in s
p.write_text(s.replace("Supersedes: none", "Supersedes: none; Status - Superseded", 1))
PY
review_reject "a Status declaration hidden on a relation metadata line"
mv "${final_adr1}.valid" "${final_adr1}"

cp "${final_adr1}" "${final_adr1}.valid"
python3 - "${final_adr1}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert "Status: Accepted" in s
p.write_text(s.replace("Status: Accepted", "## Status\n\nAccepted\nStatus - Superseded", 1))
PY
review_reject "a noncanonical Status label after the ## Status value"
mv "${final_adr1}.valid" "${final_adr1}"

for status_value in \
    'Status: Accepted historical PP.6 governance decision; superseded for the test boundary by ADR-0003' \
    'Status: Accepted; profile and release-maturity claims amended by owner-directed ADR-0002' \
    'Status: Proposed - local baseline recorded in #1361; not accepted or normative until human approval'; do
    cp "${final_adr1}" "${final_adr1}.valid"
    cp "${final_readme}" "${final_readme}.valid"
    cp "${final_norm}" "${final_norm}.valid"
    python3 - "${final_adr1}" "${status_value}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert "Status: Accepted" in s
p.write_text(s.replace("Status: Accepted", sys.argv[2], 1))
PY
    # A Proposed ADR cannot simultaneously be the fixture's normative
    # authority, and its index row must reflect the lifecycle under test.
    # Keep this acceptance control focused on the qualified Status grammar.
    if [[ "${status_value}" == Status:\ Proposed* ]]; then
        python3 - "${final_readme}" "${final_norm}" <<'PY'
import pathlib, sys
index_path, norm_path = map(pathlib.Path, sys.argv[1:])
index = index_path.read_text()
old_index = "| [ADR-0001](ADR-0001-test-one.md) | Test One | Accepted | compute |"
new_index = "| [ADR-0001](ADR-0001-test-one.md) | Test One | Proposed | compute |"
assert old_index in index
index_path.write_text(index.replace(old_index, new_index, 1))
norm = norm_path.read_text()
old_norm = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new_norm = "| Test subject | `docs/adr/ADR-0002-test-two.md` | `README.md` |"
assert old_norm in norm
norm_path.write_text(norm.replace(old_norm, new_norm, 1))
PY
    fi
    review_accept "qualified lifecycle prose remains valid: ${status_value}"
    mv "${final_adr1}.valid" "${final_adr1}"
    mv "${final_readme}.valid" "${final_readme}"
    mv "${final_norm}.valid" "${final_norm}"
done

cp "${final_adr1}" "${final_adr1}.valid"
python3 - "${final_adr1}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert "Status: Accepted\n" in s
p.write_text(s.replace("Status: Accepted\n", "Status: Accepted\nAccepted-by: project-requester on 2026-08-27; bounded evidence remains gated\n", 1))
PY
review_accept "an Accepted-by metadata line alongside Status"
mv "${final_adr1}.valid" "${final_adr1}"

# Combining marks, variation selectors, and raw controls cannot hide metadata,
# relations, or lifecycle claims in governed Markdown.
for metadata_line in \
    $'Status\ufe0f: Superseded' \
    $'Status \ufe0f: Superseded' \
    $'Superseded\ufe0f by: ADR-0002' \
    $'Superseded\u034f by: ADR-0002' \
    $'Status: Accepted\u0307 and Superseded'; do
    cp "${final_adr1}" "${final_adr1}.valid"
    printf '\n%s\n' "${metadata_line}" >>"${final_adr1}"
    review_reject "unsafe Unicode in governed metadata: ${metadata_line}"
    mv "${final_adr1}.valid" "${final_adr1}"
done

cp "${final_adr1}" "${final_adr1}.valid"
printf '\nStatus: Accepted; Status - Superseded\u0307\n' >>"${final_adr1}"
review_reject "a combining mark hidden in a Status declaration"
mv "${final_adr1}.valid" "${final_adr1}"

cp "${final_readme}" "${final_readme}.valid"
printf '\n- [ADR-0001](ADR-0001-test-one.md) (accepted; superseded\ufe0f by ADR-0002)\n' >>"${final_readme}"
review_reject "a variation selector inside a canonical index relation"
mv "${final_readme}.valid" "${final_readme}"

cp "${final_readme}" "${final_readme}.valid"
printf '\n| Note | Claim |\n| --- | --- |\n| Background | superseded\ufe0f |\n' >>"${final_readme}"
review_reject "a variation selector in a noncanonical index status"
mv "${final_readme}.valid" "${final_readme}"

# Unsafe raw C0 controls are rejected before they can collide with the
# validator's internal link markers.
cp "${final_norm}" "${final_norm}.valid"
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md` | \x03README.md\x04 |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_reject "raw control markers in an authority summary cell"
mv "${final_norm}.valid" "${final_norm}"

cp "${final_norm}" "${final_norm}.valid"
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed; see \x03AGENTS.md\x04) | — |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_reject "raw control markers in a proposed-source annotation"
mv "${final_norm}.valid" "${final_norm}"

# Inline destinations use balanced parentheses rather than stopping at the
# first ')'. Local paths remain governed; external links remain valid.
cp "${final_norm}" "${final_norm}.valid"
cat <<'EOF' >"${temp_dir}/NOTES(1).md"
# Summary

PostgreSQL is supported broadly.
EOF
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md`, `NOTES(1).md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_reject "the balanced-parentheses local summary claim fixture"
mv "${final_norm}.valid" "${final_norm}"
rm -f "${temp_dir}/NOTES(1).md"

cp "${final_norm}" "${final_norm}.valid"
cat <<'EOF' >"${temp_dir}/NOTES(1).md"
# Summary

PostgreSQL is supported broadly.
EOF
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md` | [NOTES](NOTES(1).md) |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_reject "a balanced-parentheses local summary link cannot drop coverage"
mv "${final_norm}.valid" "${final_norm}"
rm -f "${temp_dir}/NOTES(1).md"

cp "${final_norm}" "${final_norm}.valid"
cat <<'EOF' >"${temp_dir}/NOTES(1).md"
# Summary

PostgreSQL is supported broadly.
EOF
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md`, [NOTES](NOTES(1).md) |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_reject "a never-backticked balanced-parentheses summary link"
mv "${final_norm}.valid" "${final_norm}"
rm -f "${temp_dir}/NOTES(1).md"

cp "${final_norm}" "${final_norm}.valid"
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` (see [upstream](https://example.com/NOTES(1).md) and [mail](mailto:docs@example.com) and [ftp](ftp://example.com/NOTES(1).md)) |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_accept "balanced-parentheses and allowlisted external destinations"
mv "${final_norm}.valid" "${final_norm}"

# Only explicitly safe external schemes are external. file:, editor, and
# unknown schemes fail closed instead of dropping local governed coverage.
for destination in \
    'file:NOTES.md' \
    'file:///repo/NOTES.md' \
    'vscode:NOTES.md' \
    'unknown+scheme:NOTES.md'; do
    cp "${final_norm}" "${final_norm}.valid"
    cat <<'EOF' >"${temp_dir}/NOTES.md"
# Summary

PostgreSQL is supported broadly.
EOF
    python3 - "${final_norm}" "${destination}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md` | [Notes](" + sys.argv[2] + ") |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
    review_reject "non-allowlisted URI scheme in a summary cell: ${destination}"
    mv "${final_norm}.valid" "${final_norm}"
    rm -f "${temp_dir}/NOTES.md"
done

cp "${final_norm}" "${final_norm}.valid"
cat <<'EOF' >"${temp_dir}/NOTES.md"
# Summary

PostgreSQL is supported broadly.
EOF
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed; see [Notes](file:NOTES.md)) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_reject "a file: URI in a proposed-source annotation"
mv "${final_norm}.valid" "${final_norm}"
rm -f "${temp_dir}/NOTES.md"

# Normative-source role and authority checks. Approved non-ADR authority
# families remain valid, while arbitrary docs and non-Accepted lifecycle
# sources fail closed. Effective summary roles stay claim-covered.
for authority_path in \
    'contracts/final-contract.md' \
    'proto/final-authority.proto' \
    'workflows/final-authority.yaml' \
    '.github/workflows/final-authority.yml' \
    'docs/CLEAN_IMPLEMENTATION.md'; do
    cp "${final_norm}" "${final_norm}.valid"
    mkdir -p "${temp_dir}/$(dirname "${authority_path}")"
    case "${authority_path}" in
        *.md)
            printf '# Authority\n\nStatus: Accepted\n' >"${temp_dir}/${authority_path}"
            ;;
        *.yaml|*.yml)
            printf 'status: accepted\n' >"${temp_dir}/${authority_path}"
            ;;
        *)
            printf '// authority fixture\n' >"${temp_dir}/${authority_path}"
            ;;
    esac
    python3 - "${final_norm}" "${authority_path}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
row = old + "\n| Additional authority | `" + sys.argv[2] + "` | — |"
assert old in s
p.write_text(s.replace(old, row, 1))
PY
    review_accept "an approved non-ADR normative authority family: ${authority_path}"
    mv "${final_norm}.valid" "${final_norm}"
    rm -f "${temp_dir}/${authority_path}"
done

cp "${final_norm}" "${final_norm}.valid"
cat <<'EOF' >"${temp_dir}/docs/SUMMARY.md"
# Summary

PostgreSQL is supported broadly.
EOF
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md`, `docs/SUMMARY.md` | `README.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_reject "an arbitrary docs/SUMMARY.md as normative authority"
mv "${final_norm}.valid" "${final_norm}"
rm -f "${temp_dir}/docs/SUMMARY.md"

cp "${final_norm}" "${final_norm}.valid"
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md`, `docs/specs/SPEC-0001-test.md` | `README.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_reject "a Proposed document in a normative-source cell"
mv "${final_norm}.valid" "${final_norm}"

cp "${final_norm}" "${final_norm}.valid"
cat <<'EOF' >"${temp_dir}/docs/specs/SPEC-0003-ambiguous.md"
# SPEC-0003 — Ambiguous

Status: Accepted

## Later

Status - Superseded
EOF
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md`, `docs/specs/SPEC-0003-ambiguous.md` | `README.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_reject "an ambiguous lifecycle declaration in a normative document"
mv "${final_norm}.valid" "${final_norm}"
rm -f "${temp_dir}/docs/specs/SPEC-0003-ambiguous.md"

cp "${final_norm}" "${final_norm}.valid"
cat <<'EOF' >"${temp_dir}/docs/specs/SPEC-0052-early-access-profile-and-acceptance.md"
# SPEC-0052 — Early Access

Status: Proposed
EOF
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Proposed test | `docs/specs/SPEC-0001-test.md` (Proposed) | `AGENTS.md`, `docs/TEST_STRATEGY.md`, `docs/PROJECT_CHARTER.md` |"
new = old + "\n| EA source | `docs/specs/SPEC-0052-early-access-profile-and-acceptance.md` (Proposed) | — |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_reject "inherent summary authority SPEC-0052 cannot become proposed"
mv "${final_norm}.valid" "${final_norm}"
rm -f "${temp_dir}/docs/specs/SPEC-0052-early-access-profile-and-acceptance.md"

cp "${final_norm}" "${final_norm}.valid"
cat <<'EOF' >"${temp_dir}/docs/specs/SPEC-0003-cross-role.md"
# SPEC-0003 — Cross role

Status: Accepted

PostgreSQL is supported broadly.
EOF
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md`, `docs/specs/SPEC-0003-cross-role.md` | `README.md` |\n| Cross-role summary | `docs/adr/ADR-0002-test-two.md` | `docs/specs/SPEC-0003-cross-role.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_reject "a summary document remains claim-checked when also normative"
mv "${final_norm}.valid" "${final_norm}"
rm -f "${temp_dir}/docs/specs/SPEC-0003-cross-role.md"

cp "${final_norm}" "${final_norm}.valid"
cat <<'EOF' >"${temp_dir}/docs/specs/SPEC-0003-cross-role.md"
# SPEC-0003 — Cross role

Status: Accepted
EOF
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md`, `docs/specs/SPEC-0003-cross-role.md` | `README.md` |\n| Cross-role summary | `docs/adr/ADR-0002-test-two.md` | `docs/specs/SPEC-0003-cross-role.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_accept "a valid Accepted document may be cited as normative and summary"
mv "${final_norm}.valid" "${final_norm}"
rm -f "${temp_dir}/docs/specs/SPEC-0003-cross-role.md"

# Focused URI/summary reviewer probes: non-network schemes are invalid in
# every governed cell, not only summary cells.
for destination in \
    'file:///tmp/ADR-0001-test-one.md' \
    'vscode://file/tmp/test'; do
    cp "${final_norm}" "${final_norm}.valid"
    python3 - "${final_norm}" "${destination}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md`, [local](" + sys.argv[2] + ") | `README.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
    review_reject "non-allowlisted URI scheme in a normative cell: ${destination}"
    mv "${final_norm}.valid" "${final_norm}"
done

cp "${final_norm}" "${final_norm}.valid"
cat <<'EOF' >"${temp_dir}/docs/specs/SPEC-0003-proposed.md"
# SPEC-0003 — Proposed

Status: Proposed
EOF
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md`, `docs/specs/SPEC-0003-proposed.md` | `README.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_reject "a Proposed SPEC outside the proposed table is not normative authority"
mv "${final_norm}.valid" "${final_norm}"
rm -f "${temp_dir}/docs/specs/SPEC-0003-proposed.md"

cp "${final_norm}" "${final_norm}.valid"
cp "${temp_dir}/docs/adr/ADR-0003-test-three.md" "${temp_dir}/docs/adr/ADR-0003-test-three.md.valid"
cat <<'EOF' >"${temp_dir}/docs/adr/ADR-0003-test-three.md"
# ADR-0003 — Test Three

Status: Superseded
Date: 2026-08-01
Supersedes: ADR-0001
Superseded-by: ADR-0002
Affected-services: storage
EOF
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md`, `docs/adr/ADR-0003-test-three.md` | `README.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_reject "a Superseded ADR is not normative authority"
mv "${final_norm}.valid" "${final_norm}"
mv "${temp_dir}/docs/adr/ADR-0003-test-three.md.valid" "${temp_dir}/docs/adr/ADR-0003-test-three.md"

cp "${final_norm}" "${final_norm}.valid"
cat <<'EOF' >"${temp_dir}/docs/specs/SPEC-0052-early-access-profile-and-acceptance.md"
# SPEC-0052 — Early Access

Status: Accepted
EOF
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |\n| EA authority | `docs/specs/SPEC-0052-early-access-profile-and-acceptance.md` | `AGENTS.md` |\n| EA summary | `docs/adr/ADR-0002-test-two.md` | `docs/specs/SPEC-0052-early-access-profile-and-acceptance.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_accept "inherent SPEC-0052 remains valid as cross-row normative and summary authority"
mv "${final_norm}.valid" "${final_norm}"
rm -f "${temp_dir}/docs/specs/SPEC-0052-early-access-profile-and-acceptance.md"

cp "${final_norm}" "${final_norm}.valid"
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md`, `README.md` | `README.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_reject "a same-row normative and summary role conflict"
mv "${final_norm}.valid" "${final_norm}"

# Compound lifecycle lines are additional declarations even when no second
# ``Status`` label is present. The same strict grammar applies inside and
# outside the primary Status section.
for status_line in \
    'Accepted and Superseded' \
    'Accepted, Superseded' \
    'Accepted / Superseded' \
    'Accepted -> Superseded' \
    'Accepted; superseded; proposed' \
    'Superseded and Proposed' \
    'Normative'; do
    cp "${final_adr1}" "${final_adr1}.valid"
    printf '\n%s\n' "${status_line}" >>"${final_adr1}"
    review_reject "a compound additional Status declaration: ${status_line}"
    mv "${final_adr1}.valid" "${final_adr1}"

    cp "${final_adr1}" "${final_adr1}.valid"
    printf '\n## Later lifecycle notes\n\n%s\n' "${status_line}" >>"${final_adr1}"
    review_reject "a compound Status declaration after the primary section: ${status_line}"
    mv "${final_adr1}.valid" "${final_adr1}"
done

# A normative SPEC cannot hide a conflicting lifecycle behind its authority
# value. Nested ADR/SPEC paths are not approved authority classes.
for status_value in \
    'Normative; superseded' \
    'Normative and Proposed'; do
    cp "${final_norm}" "${final_norm}.valid"
    cat <<EOF >"${temp_dir}/docs/specs/SPEC-0003-conflicted.md"
# SPEC-0003 — Conflicted

Status: ${status_value}
EOF
    python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md`, `docs/specs/SPEC-0003-conflicted.md` | `README.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
    review_reject "a normative SPEC with conflicting status: ${status_value}"
    mv "${final_norm}.valid" "${final_norm}"
    rm -f "${temp_dir}/docs/specs/SPEC-0003-conflicted.md"
done

cp "${final_norm}" "${final_norm}.valid"
cat <<'EOF' >"${temp_dir}/docs/specs/SPEC-0003-qualified.md"
# SPEC-0003 — Qualified normative authority

Status: Normative; accepted baseline
EOF
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md`, `docs/specs/SPEC-0003-qualified.md` | `README.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_accept "a qualified Normative SPEC authority with compatible lifecycle prose"
mv "${final_norm}.valid" "${final_norm}"
rm -f "${temp_dir}/docs/specs/SPEC-0003-qualified.md"

for authority_path in \
    'docs/adr/ADR-9999-fake/nested.md' \
    'docs/specs/SPEC-9999-fake/nested.md'; do
    cp "${final_norm}" "${final_norm}.valid"
    mkdir -p "${temp_dir}/$(dirname "${authority_path}")"
    printf '# Nested authority\n\nStatus: Accepted\n' >"${temp_dir}/${authority_path}"
    python3 - "${final_norm}" "${authority_path}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md`, `" + sys.argv[2] + "` | `README.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
    review_reject "a nested authority path outside the approved classes: ${authority_path}"
    mv "${final_norm}.valid" "${final_norm}"
    rm -rf "${temp_dir}/docs/adr/ADR-9999-fake" "${temp_dir}/docs/specs/SPEC-9999-fake"
done

# Data authorities may not present a denied lifecycle as normative, including
# after an accepted value. JSON lifecycle keys and duplicate keys are parsed
# structurally; YAML/TOML use their top-level key grammar.
for data_case in \
    'json|contracts/final-status.json|{"status":"superseded"}' \
    'json-duplicate|contracts/final-status.json|{"status":"accepted","status":"superseded"}' \
    'yaml|contracts/final-status.yaml|status: accepted and superseded' \
    'toml|contracts/final-status.toml|status = "accepted; superseded"'; do
    IFS='|' read -r data_kind data_path data_content <<<"${data_case}"
    cp "${final_norm}" "${final_norm}.valid"
    mkdir -p "${temp_dir}/$(dirname "${data_path}")"
    printf '%s\n' "${data_content}" >"${temp_dir}/${data_path}"
    python3 - "${final_norm}" "${data_path}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md`, `" + sys.argv[2] + "` | `README.md` |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
    review_reject "a denied or ambiguous ${data_kind} data-authority status"
    mv "${final_norm}.valid" "${final_norm}"
    rm -f "${temp_dir}/${data_path}"
done

# Protocol-relative destinations are not members of the safe external-scheme
# allowlist. File/editor autolinks and malformed reference-looking lines are
# likewise not allowed to hide governed paths or lifecycle claims.
for destination in \
    '//example.com/NOTES.md' \
    '<file:NOTES.md>' \
    '<vscode:NOTES.md>'; do
    cp "${final_norm}" "${final_norm}.valid"
    python3 - "${final_norm}" "${destination}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md`, [Notes](" + sys.argv[2] + ") |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
    review_reject "a non-allowlisted destination form: ${destination}"
    mv "${final_norm}.valid" "${final_norm}"
done

cp "${final_norm}" "${final_norm}.valid"
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md`, <https://example.com/NOTES.md> |"
assert old in s
p.write_text(s.replace(old, new, 1))
PY
review_accept "an allowlisted HTTPS autolink in a governed cell"
mv "${final_norm}.valid" "${final_norm}"

# Duplicate reference definitions must all be external before their label is
# hidden from local-path coverage. A local path-like label cannot ride along
# with an external target.
cp "${final_norm}" "${final_norm}.valid"
python3 - "${final_norm}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |"
new = "| Test subject | `docs/adr/ADR-0001-test-one.md` | [README.md][duplicate-target] |"
assert old in s
s = s.replace(old, new, 1)
s = s.replace(
    "# Normative source ownership\n",
    "# Normative source ownership\n\n"
    "[duplicate-target]: https://example.com/spec\n"
    "[duplicate-target]: local-target\n",
    1,
)
p.write_text(s)
PY
review_reject "a local path-like label with mixed duplicate reference targets"
mv "${final_norm}.valid" "${final_norm}"

cp "${final_readme}" "${final_readme}.valid"
printf '\n[note]: ADR-0001 is superseded\n' >>"${final_readme}"
review_reject "a malformed reference-looking line hiding an ADR lifecycle claim"
mv "${final_readme}.valid" "${final_readme}"

# --- Consolidated Reviewer A/B regressions (candidate 4f0cac8a) ----------
# The pre-fix candidate accepted every ``review_reject`` mutation below (or
# rejected its positive control); the repaired validator must reject the
# mutation and preserve the control.  Entity and raw default-ignorable
# obfuscation are crossed with Status, list, prose, relation, and index forms.
ab_snapshot="${temp_dir}/.review-ab-baseline"
rm -rf "${ab_snapshot}"
mkdir -p "${ab_snapshot}/docs/adr" "${ab_snapshot}/docs/specs"
for ab_rel in \
    docs/adr/ADR-0001-test-one.md \
    docs/adr/ADR-0002-test-two.md \
    docs/adr/ADR-0003-test-three.md \
    docs/adr/README.md \
    docs/NORMATIVE_SOURCES.md \
    docs/specs/SPEC-0001-test.md \
    docs/specs/SPEC-0002-extra.md \
    README.md AGENTS.md docs/TEST_STRATEGY.md docs/PROJECT_CHARTER.md; do
    cp "${temp_dir}/${ab_rel}" "${ab_snapshot}/${ab_rel}"
done

ab_restore() {
    local ab_rel
    for ab_rel in \
        docs/adr/ADR-0001-test-one.md \
        docs/adr/ADR-0002-test-two.md \
        docs/adr/ADR-0003-test-three.md \
        docs/adr/README.md \
        docs/NORMATIVE_SOURCES.md \
        docs/specs/SPEC-0001-test.md \
        docs/specs/SPEC-0002-extra.md \
        README.md AGENTS.md docs/TEST_STRATEGY.md docs/PROJECT_CHARTER.md; do
        cp "${ab_snapshot}/${ab_rel}" "${temp_dir}/${ab_rel}"
    done
    rm -f \
        "${temp_dir}/NOTES(1).md" "${temp_dir}/NOTES" "${temp_dir}/NOTES.foo" \
        "${temp_dir}/docs/NOTES(1).md" "${temp_dir}/docs/NOTES" \
        "${temp_dir}/docs/NOTES.foo" "${temp_dir}/docs/NOTES,1" \
        "${temp_dir}/contracts/test.yaml" \
        "${temp_dir}/contracts/test.yml" \
        "${temp_dir}/contracts/test.toml" \
        "${temp_dir}/contracts/test.json" \
        "${temp_dir}/docs/specs/SPEC-0002-proposed.md"
}
ab_write() {
    local ab_path="${temp_dir}/$1"
    mkdir -p "$(dirname "${ab_path}")"
    printf '%s' "$2" >"${ab_path}"
}
ab_append() {
    printf '\n%s\n' "$2" >>"${temp_dir}/$1"
}
ab_edit() {
    python3 - "${temp_dir}/$1" "$2" "$3" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
old, new = sys.argv[2], sys.argv[3]
assert old in text, (path, old)
path.write_text(text.replace(old, new, 1))
PY
}
ab_reject() {
    review_reject "$1"
    ab_restore
}
ab_accept() {
    review_accept "$1"
    ab_restore
}
ab_chr() {
    python3 -c 'import sys; print(chr(int(sys.argv[1], 16)), end="")' "$1"
}
ab_normative_spec() {
    local ab_status="$1" ab_body="$2"
    ab_write docs/specs/SPEC-0001-test.md \
        "# SPEC-0001 — Test

Status: ${ab_status}

${ab_body}"
    ab_edit docs/NORMATIVE_SOURCES.md \
        '`docs/adr/ADR-0001-test-one.md`' \
        '`docs/specs/SPEC-0001-test.md`'
    ab_edit docs/NORMATIVE_SOURCES.md \
        '`docs/specs/SPEC-0001-test.md` (Proposed)' \
        '`docs/specs/SPEC-0002-extra.md` (Proposed)'
}

ab_accept "Reviewer A/B consolidated fixture baseline"

# Reviewer A: escaped/multiline reference destinations must not hide a
# lifecycle claim attached to the resolved local ADR target.
ab_append docs/adr/README.md '## Notes

See [decision][esc] (Accepted).

[esc]: ADR\-0001\-test\-one.md'
ab_reject "Reviewer A escaped reference destination lifecycle claim"
ab_append docs/adr/README.md '## Notes

See [decision][esc] (Accepted).

[esc]: <ADR\-0001\-test\-one.md>'
ab_reject "Reviewer A escaped angle reference destination lifecycle claim"
ab_append docs/adr/README.md '## Notes

See [decision][esc] (Accepted).

[esc]:
  ADR\-0001\-test\-one.md'
ab_reject "Reviewer A escaped multiline reference destination lifecycle claim"
ab_append docs/adr/README.md '## Notes

See [decision][esc].

[esc]: ADR\-0001\-test\-one.md'
ab_accept "Reviewer A escaped reference destination without lifecycle claim"

# Reviewer A/B: function-word connectors and filler between lifecycle values
# are ambiguous declarations, not qualified single-state prose.
for ab_value in \
    'Accepted and currently Superseded' \
    'Accepted but is also Superseded' \
    'Accepted while Superseded' \
    'Accepted; it is superseded' \
    'Accepted, however, Superseded' \
    'Accepted and subsequently Superseded' \
    'Accepted with Superseded'; do
    ab_edit docs/adr/ADR-0001-test-one.md \
        'Status: Accepted' "Status: ${ab_value}"
    ab_reject "ambiguous multi-state Status: ${ab_value}"
done
for ab_value in \
    'Accepted as the project baseline' \
    'Accepted historical governance decision; superseded for the test boundary by ADR-0003'; do
    ab_edit docs/adr/ADR-0001-test-one.md \
        'Status: Accepted' "Status: ${ab_value}"
    ab_accept "qualified single-state Status control: ${ab_value}"
done

# Reviewer A/B: live list-item, ordered-list, Status-section, and
# self-referential prose declarations remain declarations.
ab_append docs/adr/ADR-0001-test-one.md '- Status: Superseded'
ab_reject "Reviewer A/B list-item Status declaration"
ab_append docs/adr/ADR-0001-test-one.md '- Superseded'
ab_reject "Reviewer A list-item bare lifecycle declaration"
ab_append docs/adr/ADR-0001-test-one.md '1. Status: Superseded'
ab_reject "Reviewer A ordered-list Status declaration"
ab_append docs/adr/ADR-0001-test-one.md '- Superseded-by: ADR-0002'
ab_reject "Reviewer B live list-item relation declaration"
ab_append docs/adr/ADR-0001-test-one.md '## Context

Status - **Superseded**'
ab_reject "Reviewer B decorated outside-primary Status declaration"
python3 - "${temp_dir}/docs/adr/ADR-0001-test-one.md" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text().replace('Status: Accepted\n', '', 1)
path.write_text(text + '\n## Status\n\nAccepted\n\n- Superseded\n')
PY
ab_reject "Reviewer A/B Status-section list-item lifecycle declaration"
ab_append docs/adr/ADR-0001-test-one.md \
    'This decision is now superseded by ADR-0002.'
ab_reject "Reviewer A self-referential prose lifecycle declaration"

# Reviewer A: HTML character references in relation metadata must resolve
# before graph construction, while the literal cycle remains a control.
ab_edit docs/adr/ADR-0001-test-one.md 'Supersedes: none' 'Supersedes: ADR-0002'
ab_edit docs/adr/ADR-0002-test-two.md 'Superseded-by: none' 'Superseded-by: ADR-0001 for the test boundary'
ab_reject "Reviewer A literal reciprocal supersession cycle control"
ab_restore
ab_edit docs/adr/ADR-0001-test-one.md 'Supersedes: none' 'Supersedes: ADR&#45;0002'
ab_edit docs/adr/ADR-0002-test-two.md 'Superseded-by: none' 'Superseded-by: ADR&#45;0001 for the test boundary'
ab_reject "Reviewer A entity-encoded reciprocal supersession cycle"

# Reviewer A: extended negation forms cannot turn an index annotation into a
# contradictory lifecycle assertion.
for ab_annotation in \
    'without being accepted' \
    'cannot be accepted' \
    "can't be accepted" \
    'fails to be accepted'; do
    ab_append docs/adr/README.md \
        "- [ADR-0001](ADR-0001-test-one.md) (${ab_annotation})"
    ab_reject "Reviewer A negated index annotation: ${ab_annotation}"
done

# Reviewer A: qualified lifecycle assertions before linked or bare ADR
# references outside the index are claims, unlike adjectival prose.
ab_append docs/adr/README.md \
    '## Notes

Accepted for production [ADR-0001](ADR-0001-test-one.md)'
ab_reject "Reviewer A qualified status before ADR link outside index"
ab_append docs/adr/README.md \
    '## Notes

Accepted for production ADR-0001'
ab_reject "Reviewer A qualified status before plain ADR id outside index"
ab_append docs/adr/README.md \
    '## Notes

The accepted design is recorded in [ADR-0001](ADR-0001-test-one.md).'
ab_accept "Reviewer A ordinary adjectival accepted prose control"
ab_append docs/adr/README.md \
    '## Notes

This is accepted practice for the project.'
ab_accept "Reviewer A ordinary prose without an ADR reference control"
ab_append docs/adr/README.md \
    '## Notes

Accepted practices are documented in [ADR-0001](ADR-0001-test-one.md).'
ab_accept "Reviewer A sentence-initial adjectival accepted prose control"
ab_append docs/adr/README.md \
    '## Notes

Accepted design decisions are recorded in ADR-0001.'
ab_accept "Reviewer A sentence-initial adjectival accepted bare-id control"

# Reviewer B: HTML character references are decoded before safe-subset
# checks in ADR, SPEC, and index surfaces.
ab_append docs/adr/ADR-0001-test-one.md 'Status&#xfe0f;: Superseded'
ab_reject "Reviewer B entity variation selector duplicate Status"
ab_edit docs/adr/ADR-0001-test-one.md \
    'Status: Accepted' 'Status: Accepted&#xfe0f; and Superseded'
ab_reject "Reviewer B entity variation selector compound Status"
ab_append docs/adr/README.md '| Background | super&zwj;seded |'
ab_reject "Reviewer B entity ZWJ noncanonical index lifecycle"
ab_normative_spec 'Accepted' 'Status&#xfe0f;: Superseded'
ab_reject "Reviewer B normative SPEC entity-hidden duplicate Status"
ab_normative_spec 'Accepted' 'Ordinary implementation notes.'
ab_accept "Reviewer B valid normative SPEC control"
ab_normative_spec 'Normative; accepted baseline' 'Ordinary implementation notes.'
ab_accept "Reviewer B qualified normative SPEC Status control"

# Reviewer B: raw Default_Ignorable_Code_Point characters outside Cf/M/Cc
# cannot hide metadata keys, index lifecycle values, or relation targets.
for ab_hex in 3164 115F 1160 FFA0; do
    ab_char="$(ab_chr "${ab_hex}")"
    ab_append docs/adr/ADR-0001-test-one.md "Status${ab_char}: Superseded"
    ab_reject "Reviewer B U+${ab_hex} hides duplicate Status"
    ab_append docs/adr/ADR-0001-test-one.md "Superseded${ab_char} by: ADR-0002"
    ab_reject "Reviewer B U+${ab_hex} hides relation metadata"
    ab_append docs/adr/README.md "| Background | superseded${ab_char} |"
    ab_reject "Reviewer B U+${ab_hex} hides index lifecycle"
    ab_append docs/adr/README.md \
        "- [ADR-0003](ADR-0003-test-three.md) (Superseded; superseded${ab_char} by ADR-0001)"
    ab_reject "Reviewer B U+${ab_hex} hides annotation relation target"
done

# Reviewer B: fenced/quoted examples stay non-declarations, while nested
# images and extensionless/unknown-extension local destinations remain
# governed. Balanced-parentheses local links remain valid.
ab_append docs/adr/ADR-0001-test-one.md '> Status: Superseded'
ab_accept "Reviewer B blockquoted Status example control"
for ab_filename in 'NOTES(1).md' 'NOTES' 'NOTES.foo'; do
    ab_claim='# Notes

PostgreSQL is supported broadly.'
    ab_write "${ab_filename}" "${ab_claim}"
    ab_write "docs/${ab_filename}" "${ab_claim}"
    ab_edit docs/NORMATIVE_SOURCES.md \
        '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |' \
        "| Test subject | \`docs/adr/ADR-0001-test-one.md\` | [![x](${ab_filename})](https://example.com) |"
    ab_reject "Reviewer B nested image local destination: ${ab_filename}"
    ab_write "${ab_filename}" "${ab_claim}"
    ab_write "docs/${ab_filename}" "${ab_claim}"
    ab_edit docs/NORMATIVE_SOURCES.md \
        '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |' \
        "| Test subject | \`docs/adr/ADR-0001-test-one.md\` | [Notes](${ab_filename}) |"
    ab_reject "Reviewer B extensionless/unknown local destination: ${ab_filename}"
done
ab_edit docs/NORMATIVE_SOURCES.md \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |' \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | [external](https://example.com) |'
ab_accept "Reviewer B external HTTPS link with ordinary label control"
ab_write 'NOTES(1).md' '# Notes'
ab_append docs/specs/SPEC-0001-test.md 'See [notes](../../NOTES(1).md).'
ab_accept "Reviewer B balanced-parentheses spec link control"

# Cross-product: entity and raw default-ignorable obfuscation in every
# declaration surface repaired for Reviewers A and B.
for ab_hex in 3164 115F 1160 FFA0; do
    ab_char="$(ab_chr "${ab_hex}")"
    for ab_kind in raw entity; do
        if [[ "${ab_kind}" == raw ]]; then
            ab_obf="${ab_char}"
        else
            ab_obf="&#x${ab_hex};"
        fi
        ab_label="${ab_kind}-U+${ab_hex}"

        ab_edit docs/adr/ADR-0001-test-one.md \
            'Status: Accepted' "Status: Accepted and Super${ab_obf}seded"
        ab_reject "cross-product Status value: ${ab_label}"

        ab_append docs/adr/ADR-0001-test-one.md "- Status${ab_obf}: Superseded"
        ab_reject "cross-product list-item Status declaration: ${ab_label}"

        ab_append docs/adr/ADR-0001-test-one.md \
            "This decision is now super${ab_obf}seded by ADR-0002."
        ab_reject "cross-product self-referential prose: ${ab_label}"

        ab_append docs/adr/ADR-0001-test-one.md \
            "- This decision is now super${ab_obf}seded by ADR-0002."
        ab_reject "cross-product list-item prose: ${ab_label}"

        ab_append docs/adr/README.md "| Background | super${ab_obf}seded |"
        ab_reject "cross-product index lifecycle: ${ab_label}"

        ab_append docs/adr/ADR-0001-test-one.md \
            "Superseded${ab_obf} by: ADR-0002"
        ab_reject "cross-product relation metadata: ${ab_label}"

        ab_append docs/adr/README.md \
            "- [ADR-0003](ADR-0003-test-three.md) (Superseded; superseded${ab_obf} by ADR-0001)"
        ab_reject "cross-product annotation relation target: ${ab_label}"
    done
done

# Positive structural controls for the shared declaration view.
ab_append docs/adr/ADR-0001-test-one.md '- item
  continued lazily'
ab_accept "GFM lazy list continuation remains valid"
ab_append docs/adr/ADR-0001-test-one.md '- ```markdown
  Status: Superseded
  ```'
ab_accept "list-item fenced Status example remains non-declaration"
ab_append docs/adr/ADR-0001-test-one.md '- > Status: Superseded'
ab_accept "list-item blockquoted Status example remains non-declaration"
ab_append docs/adr/ADR-0001-test-one.md '\`Status: Superseded\`'
ab_reject "escaped single backticks do not hide a live Status declaration"
ab_append docs/adr/ADR-0001-test-one.md '\``Status: Superseded\``'
ab_accept "matching escaped backtick runs form a code-span example"

# --- Consolidated Reviewer A2/B2 regressions (candidate ba53a6c9) ----------
# These cases exercise the final parser-differential surfaces from the second
# review round. They intentionally include positive controls: the safe
# subset is fail-closed for ambiguous declarations and complex reference
# definitions, but ordinary prose and real annotated sections stay valid.

# Decorated, heading, task-list, HTML, and prefixed forms are declarations,
# not alternative metadata syntax.
for ab_line in \
    '**Status**: Superseded' \
    '**Status: Superseded**' \
    '**Status:** Superseded' \
    '`Status`: Superseded' \
    '[Status](https://example.com): Superseded' \
    '### **Status**: Superseded' \
    'Status -> Superseded' \
    '- [ ] Status: Superseded' \
    '- [ ] Superseded' \
    '- [ ] Superseded-by: ADR-0002' \
    '<b>Status: Superseded</b>' \
    'Note: Status: Superseded' \
    'Status: Pending' \
    'Note: Status: pending review' \
    '**Status: Pending**' \
    '`Status`: pending' \
    '`Superseded-by`: none'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Context

${ab_line}"
    ab_reject "Reviewer A2/B2 decorated or prefixed extra declaration: ${ab_line}"
done

# Real qualified bold amendment annotations and whole code-span examples are
# not standalone lifecycle declarations.
for ab_line in \
    '`Status: Superseded`' \
    '**Status: Accepted contract amendment (2026-12-18).** This subsection is the accepted bounded amendment.' \
    '**Status: Accepted contract amendment (2026-12-18).** This subsection is the
accepted bounded amendment for the selected profile.' \
    '**Normative status:** this ADR and SPEC-0050 are accepted at the recorded revision.' \
    'Implementation status: green.'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Context

${ab_line}"
    ab_accept "Reviewer A2/B2 qualified annotation or code example control: ${ab_line}"
done
ab_append docs/adr/ADR-0001-test-one.md '## Status: historical'
ab_accept "Reviewer A2/B2 non-lifecycle Status heading remains prose"

# A terminal second lifecycle value remains ambiguous when arbitrary content
# words introduce it, not only when a literal connector is present.
for ab_value in \
    'Accepted eventually Superseded' \
    'Accepted later Superseded' \
    'Accepted despite being Superseded' \
    'Accepted, and following review, Superseded' \
    'Accepted after review Superseded' \
    'Accepted under review Superseded' \
    'Accepted, per policy, Superseded' \
    'Accepted pending approval Superseded' \
    'Accepted pending approval Superseded (formerly).' \
    'Accepted after review Superseded (old)'; do
    ab_edit docs/adr/ADR-0001-test-one.md \
        'Status: Accepted' "Status: ${ab_value}"
    ab_reject "Reviewer A2/B2 arbitrary-qualifier multi-state Status: ${ab_value}"
done
for ab_value in \
    'Accepted historical governance decision; superseded for the test boundary by ADR-0003' \
    'Accepted as the project baseline'; do
    ab_edit docs/adr/ADR-0001-test-one.md \
        'Status: Accepted' "Status: ${ab_value}"
    ab_accept "Reviewer A2/B2 qualified single-state Status control: ${ab_value}"
done

# Decorated relation metadata must not create a second, parser-dependent
# supersession graph.
ab_append docs/adr/ADR-0001-test-one.md '## Notes

**Supersedes: ADR-0002**'
ab_append docs/adr/ADR-0002-test-two.md '## Notes

**Supersedes: ADR-0001**'
ab_reject "Reviewer A2/B2 bold reciprocal supersession metadata"
ab_append docs/adr/ADR-0001-test-one.md '## Notes

<b>Supersedes: ADR-0002</b>'
ab_append docs/adr/ADR-0002-test-two.md '## Notes

<b>Supersedes: ADR-0001</b>'
ab_reject "Reviewer A2/B2 HTML reciprocal supersession metadata"
ab_append docs/adr/ADR-0001-test-one.md '## Notes

- **Superseded-by: ADR-0002**'
ab_reject "Reviewer A2/B2 decorated list relation metadata"

# Reference definitions are governed only in the explicit safe subset.
# Complex containers, labels, and indentation fail closed rather than
# disappearing from lifecycle/path coverage.
ab_append docs/adr/README.md '## Notes

- See [decision][esc] (Accepted).

  [esc]:
    ADR\-0001\-test\-one.md'
ab_reject "Reviewer A2/B2 list multiline reference definition"
ab_append docs/adr/README.md '## Notes

- - See [decision][esc] (Accepted).
    [esc]: ADR-0001-test-one.md'
ab_reject "Reviewer A2/B2 nested-list reference definition"
ab_append docs/adr/README.md '## Notes

> quoted example

[esc]: ADR-0001-test-one.md

See [decision][esc] (Accepted).'
ab_reject "Reviewer A2/B2 reference definition after a closed blockquote"
ab_append docs/adr/README.md '## Notes

See [decision][esc\-label] (Accepted).

[esc\-label]: ADR-0001-test-one.md'
ab_reject "Reviewer A2/B2 escaped-label reference definition"
ab_append docs/adr/README.md '## Notes

See [decision][foo\]bar] (Accepted).

[foo\]bar]: ADR-0001-test-one.md'
ab_reject "Reviewer A2/B2 escaped-bracket reference label"
ab_append docs/adr/README.md '## Notes

See [decision][foo bar] (Accepted).

[foo
bar]: ADR-0001-test-one.md'
ab_reject "Reviewer A2/B2 multiline-label reference definition"
ab_append docs/adr/README.md '## Notes

-   Example list
    [esc]: ADR-0001-test-one.md

See [decision][esc] (Accepted).'
ab_reject "Reviewer A2/B2 indent-four list-continuation reference definition"
ab_write NOTES '# Notes

PostgreSQL is supported broadly.
'
ab_edit docs/NORMATIVE_SOURCES.md \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |' \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | [Notes] |'
ab_append docs/NORMATIVE_SOURCES.md '- - [Notes]: NOTES'
ab_reject "Reviewer A2/B2 nested summary-container reference definition"

# Predicate lifecycle claims outside the index are claims; ordinary state and
# implementation prose without an ADR lifecycle assertion remains valid.
for ab_line in \
    'ADR-0001 remains in draft state.' \
    'ADR-0001 has draft lifecycle status.' \
    'ADR-0001 is currently in proposed state.' \
    'ADR-0001 remains in draft today.'; do
    ab_append docs/adr/README.md "## Notes

${ab_line}"
    ab_reject "Reviewer A2/B2 predicate lifecycle claim: ${ab_line}"
done
for ab_line in \
    'ADR-0001 remains in production use.' \
    'ADR-0001 has implementation guidance.' \
    'The accepted design is recorded in ADR-0001.'; do
    ab_append docs/adr/README.md "## Notes

${ab_line}"
    ab_accept "Reviewer A2/B2 predicate prose control: ${ab_line}"
done

# Extended negation forms cannot turn an index annotation into a conflicting
# lifecycle assertion.
for ab_annotation in \
    'failed to be accepted' \
    'refuses to be accepted' \
    'declined to be accepted' \
    'has yet to be accepted' \
    'no accepted state'; do
    ab_append docs/adr/README.md \
        "- [ADR-0001](ADR-0001-test-one.md) (${ab_annotation})"
    ab_reject "Reviewer A2/B2 negated index annotation: ${ab_annotation}"
done

# Summary cells split on commas only outside links and code spans.
ab_write 'docs/NOTES,1' '# Notes

PostgreSQL is supported broadly.
'
ab_edit docs/NORMATIVE_SOURCES.md \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |' \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | [Notes](NOTES,1) |'
ab_reject "Reviewer A2/B2 local comma-containing summary destination"
ab_edit docs/NORMATIVE_SOURCES.md \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |' \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` (see [ext](https://example.com/a,b)) |'
ab_accept "Reviewer A2/B2 external comma-containing URL control"

# A lazy blockquote continuation belongs to the quoted example. Once a blank
# line ends the quote, the same lifecycle claim is live again.
ab_append docs/adr/README.md '## Notes

> Quoted example:
[ADR-0001](ADR-0001-test-one.md) is superseded by ADR-0002.'
ab_accept "Reviewer A2/B2 lazy blockquote continuation control"
ab_append docs/adr/README.md '## Notes

> Quoted example:

[ADR-0001](ADR-0001-test-one.md) is superseded by ADR-0002.'
ab_reject "Reviewer A2/B2 lifecycle claim after a closed blockquote"

# Inline code spans are paragraph-bounded: an unmatched backtick cannot mask
# a declaration in a later block, while a real multiline span in one
# paragraph remains an example.
ab_append docs/adr/ADR-0001-test-one.md '## Context

A literal ` backtick.

Status: Superseded

Another ` backtick.'
ab_reject "Reviewer A2/B2 cross-paragraph code-span Status declaration"
ab_append docs/adr/ADR-0001-test-one.md '## Context

A literal ` backtick.

Superseded-by: ADR-0002

Another ` backtick.'
ab_reject "Reviewer A2/B2 cross-paragraph code-span relation declaration"
ab_append docs/adr/ADR-0001-test-one.md '## Context

A literal `code
span` example.'
ab_accept "Reviewer A2/B2 within-paragraph multiline code-span control"
ab_append docs/adr/ADR-0001-test-one.md '## Context

`Status: Superseded` is an inline example.'
ab_accept "Reviewer A2/B2 whole code-span Status example control"

# Data-authority status values receive the same Unicode safety checks as
# lifecycle metadata in Markdown.
ab_hangul_filler="$(ab_chr 3164)"
ab_combining_acute="$(ab_chr 0301)"
ab_data_status() {
    local ab_description="$1" ab_content="$2"
    ab_write contracts/test.yaml "${ab_content}"
    ab_edit docs/NORMATIVE_SOURCES.md \
        '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |' \
        '| Test subject | `contracts/test.yaml` | `README.md` |'
    ab_reject "${ab_description}"
}
ab_data_status_accept() {
    local ab_description="$1" ab_content="$2"
    ab_write contracts/test.yaml "${ab_content}"
    ab_edit docs/NORMATIVE_SOURCES.md \
        '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |' \
        '| Test subject | `contracts/test.yaml` | `README.md` |'
    ab_accept "${ab_description}"
}
ab_data_status "Reviewer A2/B2 YAML Hangul-filler status" \
    "status: accepted and super${ab_hangul_filler}seded"$'\n'
ab_data_status "Reviewer A2/B2 JSON combining-mark status" \
    '{"status":"accepted and super'"${ab_combining_acute}"'seded"}'$'\n'
ab_data_status "Reviewer A2/B2 YAML combining-mark proposed status" \
    'status: "pro'"${ab_combining_acute}"'posed"'$'\n'
ab_data_status_accept "Reviewer A2/B2 plain YAML status control" \
    'status: accepted'$'\n'
ab_data_status_accept "Reviewer A2/B2 plain JSON status control" \
    '{"status":"Accepted"}'$'\n'

# Qualified lifecycle assertions before an ADR reference are claims, unlike
# sentence-initial adjectival prose.
for ab_line in \
    'Accepted following review [ADR-0001](ADR-0001-test-one.md)' \
    'Accepted following review ADR-0001' \
    'Accepted by the board [ADR-0001](ADR-0001-test-one.md)' \
    'Accepted pending approval ADR-0001' \
    'Accepted subject to review ADR-0001'; do
    ab_append docs/adr/README.md "## Notes

${ab_line}"
    ab_reject "Reviewer A2/B2 qualified lifecycle claim before ADR: ${ab_line}"
done
for ab_line in \
    'Accepted practices are documented in [ADR-0001](ADR-0001-test-one.md).' \
    'Accepted practices documented in ADR-0001.' \
    'Accepted architecture documented in [ADR-0001](ADR-0001-test-one.md).' \
    'Accepted design decisions are recorded in ADR-0001.' \
    'The accepted design is recorded in [ADR-0001](ADR-0001-test-one.md).'; do
    ab_append docs/adr/README.md "## Notes

${ab_line}"
    ab_accept "Reviewer A2/B2 adjectival lifecycle prose control: ${ab_line}"
done

# Indented code cannot interrupt a paragraph in CommonMark: the indented
# line is a lazy paragraph continuation and remains governed. Once a blank
# line separates it, the same text is a real code example and stays masked.
for ab_line in \
    'Status: Superseded' \
    'Superseded' \
    'Superseded-by: ADR-0002'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Context

Paragraph text.
    ${ab_line}"
    ab_reject "Reviewer A2/B2 top-level indented lazy declaration: ${ab_line}"
    ab_append docs/adr/ADR-0001-test-one.md "## Context

- ordinary item
      ${ab_line}"
    ab_reject "Reviewer A2/B2 list indented lazy declaration: ${ab_line}"
done
for ab_line in \
    'Status: Superseded' \
    'Superseded' \
    'Superseded-by: ADR-0002'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Context

Paragraph text.

    ${ab_line}"
    ab_accept "Reviewer A2/B2 top-level indented code control: ${ab_line}"
    ab_append docs/adr/ADR-0001-test-one.md "## Context

- ordinary item

      ${ab_line}"
    ab_accept "Reviewer A2/B2 list indented code control: ${ab_line}"
done

# Setext underlines close the paragraph they convert into a heading. A
# standalone underline does not, so its indented continuation is still live.
ab_append docs/adr/ADR-0001-test-one.md '## Context

Heading
===
    Status: Superseded'
ab_accept "Reviewer A2/B2 Setext heading indented code control"
ab_append docs/adr/ADR-0001-test-one.md '## Context

- Heading
  ===
      Status: Superseded'
ab_accept "Reviewer A2/B2 list Setext heading indented code control"
ab_append docs/adr/ADR-0001-test-one.md '## Context

===
    Status: Superseded'
ab_reject "Reviewer A2/B2 standalone Setext-looking lazy declaration"
ab_append docs/adr/ADR-0001-test-one.md '## Context

===

    Status: Superseded'
ab_accept "Reviewer A2/B2 standalone underline followed by code control"

# The same lazy/code distinction applies to ADR lifecycle claims in the
# index document.
ab_append docs/adr/README.md '## Notes

- ordinary item
      [ADR-0001](ADR-0001-test-one.md) is superseded.'
ab_reject "Reviewer A2/B2 list lazy ADR lifecycle claim"
ab_append docs/adr/README.md '## Notes

- ordinary item

      [ADR-0001](ADR-0001-test-one.md) is superseded.'
ab_accept "Reviewer A2/B2 list indented ADR lifecycle example control"
ab_append docs/adr/README.md '## Notes

ordinary paragraph
    [ADR-0001](ADR-0001-test-one.md) is superseded.'
ab_reject "Reviewer A2/B2 top-level lazy ADR lifecycle claim"
ab_append docs/adr/README.md '## Notes

ordinary paragraph

    [ADR-0001](ADR-0001-test-one.md) is superseded.'
ab_accept "Reviewer A2/B2 top-level indented ADR lifecycle example control"

# A definition-looking line cannot interrupt a paragraph and become a
# document-wide reference definition. Treat it as ambiguous rather than
# letting its title hide a lifecycle claim or resolve a local target.
ab_append docs/adr/README.md '## Notes

Ordinary paragraph.
[x]: https://example.com "ADR-0001 is superseded"'
ab_reject "Reviewer A2/B2 paragraph-continuation reference definition title claim"
ab_append docs/adr/README.md '## Notes

- ordinary item
[x]: https://example.com "ADR-0001 is superseded"'
ab_reject "Reviewer A2/B2 list-continuation reference definition title claim"
ab_append docs/adr/README.md '## Notes

See [example][x].

[x]: https://example.com "Example title"'
ab_accept "Reviewer A2/B2 simple reference definition control"

# Blockquote paragraph state is independent of the top-level paragraph. A
# definition-looking line after quoted prose (or after list content in a
# quote) is lazy paragraph text, not a document-wide definition.
ab_append docs/adr/README.md '## Notes

> ordinary quoted prose
> [x]: https://example.com "ADR-0001 is superseded"'
ab_reject "Reviewer A2/B2 blockquote paragraph-continuation definition title claim"
ab_append docs/adr/README.md '## Notes

> - [y]: https://example.com/spec
>     code
> [x]: https://example.com "ADR-0001 is superseded"'
ab_reject "Reviewer A2/B2 blockquote list-content definition title claim"
for ab_text in \
    '> ordinary quoted prose' \
    '> ## Heading' \
    '> [x]: https://example.com "Example title"'; do
    ab_append docs/adr/README.md "## Notes

${ab_text}"
    ab_accept "Reviewer A2/B2 genuine blockquote definition control: ${ab_text}"
done
ab_append docs/adr/README.md '## Notes

> ordinary quoted prose
>
> [x]: https://example.com "Example title"'
ab_accept "Reviewer A2/B2 blockquote definition after blank control"

# A definition cannot open a lazy continuation for an unquoted paragraph.
# Claims after a quoted definition or Setext heading stay visible.
ab_append docs/adr/README.md '## Notes

> [x]: https://example.com
ADR-0001 is superseded'
ab_reject "Reviewer A2/B2 unquoted claim after blockquote definition"
ab_append docs/adr/README.md '## Notes

> Heading
> ===
ADR-0001 is superseded'
ab_reject "Reviewer A2/B2 unquoted claim after blockquote Setext heading"
ab_append docs/adr/README.md '## Notes

> ADR-0001 is superseded'
ab_accept "Reviewer A2/B2 quoted lifecycle example control"

# HTML blocks do not parse link reference definitions. Blank-terminated
# block HTML and terminator-delimited HTML must not leak a definition title
# into lifecycle/path coverage, while real examples and following genuine
# definitions remain valid.
for ab_text in \
    '<div>
[x]: https://example.com "ADR-0001 is superseded"' \
    '> <div>
> [x]: https://example.com "ADR-0001 is superseded"' \
    '<!-- open

> [x]: https://example.com "ADR-0001 is superseded"' \
    '<![CDATA[

[x]: https://example.com "ADR-0001 is superseded"' \
    '<source> inline block
[x]: https://example.com "ADR-0001 is superseded"' \
    '<span> inline paragraph
[x]: https://example.com "ADR-0001 is superseded"' \
    '<script/> text
[x]: https://example.com "ADR-0001 is superseded"' \
    '</div>
```

```
[x]: https://example.com "ADR-0001 is superseded"'; do
    ab_append docs/adr/README.md "## Notes

${ab_text}"
    ab_reject "Reviewer A2/B2 HTML-block reference definition: ${ab_text}"
done
for ab_text in \
    '<div>

[x]: https://example.com "Example title"' \
    '> <div>
>
> [x]: https://example.com "Example title"' \
    '```
<div>
```
[x]: https://example.com "Example title"' \
    '    <div>
[x]: https://example.com "Example title"' \
    '<!-- comment -->
[x]: https://example.com "Example title"' \
    '<!-->
[x]: https://example.com "Example title"' \
    '<?>
[x]: https://example.com "Example title"'; do
    ab_append docs/adr/README.md "## Notes

${ab_text}"
    ab_accept "Reviewer A2/B2 HTML/block-boundary definition control: ${ab_text}"
done

# Type-7/custom HTML blocks and lazy paragraph state must not expose a
# definition-looking line to the document-wide reference map.  Complete type-7
# tags own their nonblank contents; type-7/inline tags cannot interrupt an open
# paragraph or blockquote paragraph; and an empty list item cannot create a
# lazy continuation.  A blank line ends the HTML block and restores a real
# definition.
for ab_text in \
    '[y]: https://example.com/spec
<span>
> [x]: https://example.com "Example title"' \
    '[y]: https://example.com/spec
<span>
- [x]: https://example.com "Example title"' \
    '[y]: https://example.com/spec
</script>
> [x]: https://example.com "Example title"' \
    '-
<span>
[x]: https://example.com "Example title"' \
    '> quote
<search> text
> [x]: https://example.com "Example title"' \
    '-
    <div>
<manpage> text
<manpage> text
[x]: https://example.com "Example title"'; do
    ab_append docs/adr/README.md "## Notes

${ab_text}"
    ab_reject "Reviewer A3/B3 type-7/lazy definition boundary: ${ab_text}"
done
ab_append docs/adr/README.md '## Notes

<span>

[x]: https://example.com "Example title"'
ab_accept "Reviewer A3/B3 type-7 block blank-terminated definition control"

# Fuzzed container boundaries: quoted fences/code/list items must not leak
# their state into a following top-level HTML block, and a type-7/inline tag
# may lazily continue only a real paragraph.
ab_append docs/adr/README.md '## Notes

> ```
> ```
<source> text
> > [y]: https://example.com/spec
   [x]: https://example.com "Example title"'
ab_reject "Reviewer A3/B3 quoted fence type-6 definition boundary"
ab_append docs/adr/README.md '## Notes

> ```
> ```
<script>
>   [x]: https://example.com "Example title"'
ab_reject "Reviewer A3/B3 quoted fence type-1 definition boundary"
ab_append docs/adr/README.md '## Notes

>     code
</script>
    code
> > [x]: https://example.com "Example title"'
ab_reject "Reviewer A3/B3 quoted indented code is not lazy"
ab_append docs/adr/README.md '## Notes

> - item
> - [y]: https://example.com/spec
<span>
- [x]: https://example.com "Example title"'
ab_reject "Reviewer A3/B3 quoted list definition starts fresh item"
ab_append docs/adr/README.md '## Notes

> quote
<span>
<script>

[x]: https://example.com "Example title"'
ab_reject "Reviewer A3/B3 lazy inline tag before raw-text HTML"
ab_append docs/adr/README.md '## Notes

<xmp> text
    <div>
===
</script>
- [x]: https://example.com "Example title"'
ab_reject "Reviewer A3/B3 pseudo paragraph Setext then type-7"
ab_append docs/adr/README.md '## Notes

>     code
</script >
> > [x]: https://example.com "Example title"'
ab_reject "Reviewer A3/B3 quoted code then type-7 closing tag"
ab_append docs/adr/README.md '## Notes

> ```
> ```

[x]: https://example.com "Example title"'
ab_accept "Reviewer A3/B3 quoted fence blank-terminated definition control"
ab_append docs/adr/README.md '## Notes

>     code

[x]: https://example.com "Example title"'
ab_accept "Reviewer A3/B3 quoted code blank-terminated definition control"
ab_append docs/adr/README.md '## Notes

> - item
> - [y]: https://example.com/spec

[x]: https://example.com "Example title"'
ab_accept "Reviewer A3/B3 quoted list blank-terminated definition control"
ab_append docs/adr/README.md '## Notes

- - nested
    <div>
  continuation
[x]: https://example.com "Example title"'
ab_reject "Reviewer A3/B3 nested list HTML lazy definition boundary"
ab_append docs/adr/README.md '## Notes

- - nested
    <div>
  continuation

[x]: https://example.com "Example title"'
ab_accept "Reviewer A3/B3 nested list HTML blank-terminated definition control"

# List items that contain only definitions do not create lazy paragraph
# continuations for following top-level or quoted definitions.
ab_append docs/adr/README.md '## Notes

- [y]: https://example.com/spec
[x]: https://example.com "Example title"'
ab_accept "Reviewer A2/B2 top-level definition after list definition control"
ab_append docs/adr/README.md '## Notes

> - [y]: https://example.com/spec
> [x]: https://example.com "Example title"'
ab_accept "Reviewer A2/B2 quote-root definition after list definition control"

# Negated lifecycle prose remains valid on a record without partial
# supersession metadata, but it contradicts ADR-0001's qualified
# Superseded-by metadata and must fail closed there.
for ab_value in \
    'Accepted; not superseded' \
    'Accepted — not superseded and not normative until the next review'; do
    ab_edit docs/adr/ADR-0001-test-one.md \
        'Status: Accepted' "Status: ${ab_value}"
    ab_reject "negated Status wording contradicts qualified partial supersession metadata: ${ab_value}"
    ab_edit docs/adr/ADR-0002-test-two.md \
        'Status: Accepted' "Status: ${ab_value}"
    ab_accept "Reviewer A2/B2 negated lifecycle prose control: ${ab_value}"
    ab_restore
done

# --- Consolidated Reviewer A3/B3 regressions (candidate ce78973b) ----------
# These cases exercise decorated lifecycle annotations, block-bounded inline
# code spans, arbitrary-length reference labels, decoded data-authority
# statuses, multi-state Status values, qualified lifecycle claims, negation,
# noncanonical declaration separators, and escaped-bracket link labels.

ab_data_file() {
    local ab_description="$1" ab_path="$2" ab_content="$3"
    ab_write "${ab_path}" "${ab_content}"
    ab_edit docs/NORMATIVE_SOURCES.md \
        '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |' \
        "| Test subject | \`${ab_path}\` | \`README.md\` |"
    ab_reject "${ab_description}"
}
ab_data_file_accept() {
    local ab_description="$1" ab_path="$2" ab_content="$3"
    ab_write "${ab_path}" "${ab_content}"
    ab_edit docs/NORMATIVE_SOURCES.md \
        '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |' \
        "| Test subject | \`${ab_path}\` | \`README.md\` |"
    ab_accept "${ab_description}"
}

# A qualified bold annotation cannot smuggle a lifecycle state that conflicts
# with the primary declaration. Same-state annotations and explicitly scoped
# proposed-amendment annotations remain valid.
for ab_value in \
    'Superseded for production' \
    'Proposed for production' \
    'Accepted historical governance decision; superseded for Early Access governance by ADR-0191' \
    'Superseded for production and accepted for legacy'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Context

**Status: ${ab_value}.** This subsection is old."
    ab_reject "Reviewer A3/B3 conflicting bold annotation: ${ab_value}"
done
ab_append docs/adr/ADR-0001-test-one.md '## Context

**Status: Accepted for production.** This subsection remains accepted.'
ab_accept "Reviewer A3/B3 same-state bold annotation control"
ab_append docs/adr/ADR-0001-test-one.md '### Proposed amendment A1

**Status: Proposed for owner acceptance (2026-12-16).** This subsection is a proposal.'
ab_accept "Reviewer A3/B3 proposed-amendment annotation control"

# Inline code spans are bounded by Markdown block structure, not merely by
# blank lines. Heading and list-item boundaries cannot hide declarations.
for ab_text in \
    '## Notes `foo
Status: Superseded`' \
    '## Notes `foo
Superseded-by: ADR-0002`' \
    '- item `foo
- Status: Superseded`' \
    '- item `foo
- Superseded-by: ADR-0002`' \
    'Heading `foo
===
Status: Superseded'; do
    ab_append docs/adr/ADR-0001-test-one.md "${ab_text}"
    ab_reject "Reviewer A3/B3 block-bounded code span: ${ab_text}"
done
for ab_text in \
    'A literal `code
span` example.' \
    '- item `code
  span` example.' \
    '- item `code
lazy span` example.'; do
    ab_append docs/adr/ADR-0001-test-one.md "${ab_text}"
    ab_accept "Reviewer A3/B3 within-block code-span control: ${ab_text}"
done

# Fenced code and exact HTML blocks are leaf-block boundaries too.  A closing
# fence or an HTML terminator cannot lend its backticks to a following live
# declaration.  Type 1-5/closed HTML blocks end without a blank line, and
# type-4 content that looks like a blockquote must not capture the next line.
for ab_text in \
    '## Notes

```
code
```
Status: Superseded
Another ``` backtick.' \
    '## Notes

<script>
example
</script> `x
Status: Superseded`' \
    '## Notes

<!-- example
--> `x
Status: Superseded`' \
    '## Notes

<? example
?> `x
Status: Superseded`' \
    '## Notes

<!A
> `x
Status: Superseded`' \
    '## Notes

<pre>
</script>
Status: Superseded`' \
    '## Notes

<pre>
</script> `x
Status: Superseded`' \
    '## Notes

<![CDATA[
]]> `x
Status: Superseded`' \
    '## Notes

<!-- `x -->
Status: Superseded`'; do
    ab_append docs/adr/ADR-0001-test-one.md "${ab_text}"
    ab_reject "Reviewer A3/B3 leaf-block code-span boundary: ${ab_text}"
done

# Preserve exact HTML examples: a type-6 block consumes lines until its
# blank-line terminator, and inline HTML in a paragraph does not create a
# block boundary.  A declaration after the block is still live.  Custom/type-7
# HTML remains an ambiguous safe-subset construct and fails closed rather than
# silently swallowing a lifecycle declaration.
for ab_text in \
    '## Notes

<div>
Status: Superseded
</div>' \
    '## Notes

<script>

Status: Superseded
</script>' \
    '## Notes

<!--

Status: Superseded
-->' \
    '## Notes

<!a
> `x
Status: Superseded`' \
    '## Notes

<span> `code
Status: Superseded` example'; do
    ab_append docs/adr/ADR-0001-test-one.md "${ab_text}"
    ab_accept "Reviewer A3/B3 HTML example control: ${ab_text}"
done
# A blank line terminates a type-6 block, so the declaration after it is live
# even without a closing tag.
ab_append docs/adr/ADR-0001-test-one.md '## Notes

<div>

Status: Superseded'
ab_reject "Reviewer A3/B3 declaration after type-6 blank terminator"
ab_append docs/adr/ADR-0001-test-one.md '## Notes

<span>
Status: Superseded'
ab_reject "Reviewer A3/B3 ambiguous custom/type-7 HTML lifecycle text"
# CommonMark declarations are uppercase-only.  A lowercase lookalike stays
# paragraph text, so its following lifecycle line remains live.
ab_append docs/adr/ADR-0001-test-one.md '## Notes

<!a
Status: Superseded'
ab_reject "Reviewer A3/B3 lowercase declaration lookalike lifecycle text"
ab_append docs/adr/ADR-0001-test-one.md '## Notes

<div>
</div>

Status: Superseded'
ab_reject "Reviewer A3/B3 live declaration after an HTML block"

# An HTML block that starts in a list item must not discard the list
# container.  The following indented paragraph is still a live item
# declaration, not top-level indented code.
ab_append docs/adr/ADR-0001-test-one.md '-   <div>
    `example

    Status: Superseded'
ab_reject "Reviewer A3/B3 list-container HTML block boundary"

# Long reference labels cannot be silently ignored. The safe subset rejects
# them whether they are full/shortcut references or point at extensionless
# summary documents; ordinary simple definitions remain covered above.
ab_long_label='foo
bar
baz
qux
quux'
ab_append docs/adr/README.md "## Notes

See [decision][${ab_long_label}] (Accepted).

[${ab_long_label}]: ADR-0001-test-one.md"
ab_reject "Reviewer A3/B3 long full-reference definition"
ab_write NOTES '# Notes

PostgreSQL is supported broadly.
'
ab_edit docs/NORMATIVE_SOURCES.md \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |' \
    "| Test subject | \`docs/adr/ADR-0001-test-one.md\` | [${ab_long_label}] |"
ab_append docs/NORMATIVE_SOURCES.md "[${ab_long_label}]: NOTES"
ab_reject "Reviewer A3/B3 long shortcut definition hides summary path"
ab_append docs/adr/README.md "## Notes

See [example][${ab_long_label}].

[${ab_long_label}]: https://example.com"
ab_reject "Reviewer A3/B3 long external definition fails closed"

# Data authorities are parsed with their real formats, including escapes,
# block/flow/multiline scalars, and duplicate-key rejection.
ab_data_file "Reviewer A3/B3 TOML multiline status" \
    contracts/test.toml 'title = "test"
status = """
superseded
"""
'
ab_data_file "Reviewer A3/B3 TOML escaped superseded status" \
    contracts/test.toml 'status = "super\u0073eded"
'
ab_data_file "Reviewer A3/B3 TOML escaped proposed status" \
    contracts/test.toml 'status = "\u0070roposed"
'
ab_data_file "Reviewer A3/B3 YAML block status" \
    contracts/test.yaml 'status: >-
  superseded
'
ab_data_file "Reviewer A3/B3 YAML literal status" \
    contracts/test.yaml 'status: |
  superseded
'
ab_data_file "Reviewer A3/B3 YAML multiline quoted status" \
    contracts/test.yaml 'status: "accepted and
  superseded"
'
ab_data_file "Reviewer A3/B3 YAML multiline plain status" \
    contracts/test.yaml 'status: accepted and
  superseded
'
ab_data_file "Reviewer A3/B3 YAML escaped-newline status" \
    contracts/test.yaml 'status: "super\
  seded"
'
ab_data_file "Reviewer A3/B3 YAML escaped superseded status" \
    contracts/test.yaml 'status: "\u0073uperseded"
'
ab_data_file "Reviewer A3/B3 YAML escaped proposed status" \
    contracts/test.yaml 'status: "\u0070roposed"
'
ab_data_file "Reviewer A3/B3 YAML flow-map status" \
    contracts/test.yaml '{status: superseded}
'
ab_data_file "Reviewer A3/B3 YAML merged status" \
    contracts/test.yaml 'common: &common
  status: superseded
<<: *common
'
ab_data_file "Reviewer A3/B3 YAML duplicate status" \
    contracts/test.yaml 'status: accepted
status: accepted
'
ab_data_file "Reviewer A3/B3 YAML duplicate key" \
    contracts/test.yaml 'duplicate: one
duplicate: two
status: accepted
'
ab_data_file "Reviewer A3/B3 JSON duplicate status" \
    contracts/test.json '{"status":"accepted","status":"accepted"}
'
ab_data_file "Reviewer A3/B3 JSON nested duplicate key" \
    contracts/test.json '{"schema":{"status":"accepted","status":"proposed"}}
'
ab_data_file "Reviewer A3/B3 TOML duplicate status" \
    contracts/test.toml 'status = "accepted"
status = "accepted"
'
ab_data_file "Reviewer A3/B3 YAML sequence status" \
    contracts/test.yaml 'status: [accepted]
'
ab_data_file "Reviewer A3/B3 YAML mapping status" \
    contracts/test.yaml 'status:
  state: accepted
'
ab_data_file "Reviewer A3/B3 malformed YAML status" \
    contracts/test.yaml 'status: [accepted
'
ab_data_file "Reviewer A3/B3 malformed TOML status" \
    contracts/test.toml 'status = "accepted
'
ab_data_file "Reviewer A3/B3 malformed JSON status" \
    contracts/test.json '{"status":"accepted"
'
ab_data_file_accept "Reviewer A3/B3 YAML accepted control" \
    contracts/test.yaml 'status: accepted
'
ab_data_file_accept "Reviewer A3/B3 YAML quoted accepted control" \
    contracts/test.yaml 'status: "Accepted"
'
ab_data_file_accept "Reviewer A3/B3 TOML accepted control" \
    contracts/test.toml 'status = "accepted"
'
ab_data_file_accept "Reviewer A3/B3 JSON accepted control" \
    contracts/test.json '{"status":"Accepted"}
'
ab_data_file_accept "Reviewer A3/B3 nested status control" \
    contracts/test.yaml 'schema:
  status: superseded
'
ab_data_file_accept "Reviewer A3/B3 non-lifecycle data status control" \
    contracts/test.yaml 'status: frozen-contract
'

# Multiple distinct asserted lifecycle states are invalid regardless of
# intervening or trailing prose. Explicit authority/historical combinations
# and negated lifecycle prose remain valid.
for ab_value in \
    'Accepted eventually Superseded for production' \
    'Accepted since then Superseded in production' \
    'Accepted, and following review, Superseded for release' \
    'Accepted for legacy deployments and Superseded for new deployments' \
    'Accepted after review Superseded for implementation'; do
    ab_edit docs/adr/ADR-0001-test-one.md \
        'Status: Accepted' "Status: ${ab_value}"
    ab_reject "Reviewer A3/B3 multi-state Status with trailing prose: ${ab_value}"
done
for ab_value in \
    'Accepted historical governance decision; superseded for the test boundary by ADR-0003' \
    'Accepted as the project baseline'; do
    ab_edit docs/adr/ADR-0001-test-one.md \
        'Status: Accepted' "Status: ${ab_value}"
    ab_accept "Reviewer A3/B3 qualified Status control: ${ab_value}"
done
ab_edit docs/adr/ADR-0001-test-one.md \
    'Status: Accepted' 'Status: Accepted; not superseded'
ab_reject "Reviewer A3/B3 negated Status wording contradicts qualified partial supersession metadata"

# Lifecycle claim + qualifier + ADR reference is a claim even when a
# participle or a mid-sentence subject hides the status-led form.
for ab_line in \
    'Accepted based on review ADR-0001' \
    'Accepted approved by board ADR-0001' \
    'Accepted unanimously approved [ADR-0001](ADR-0001-test-one.md)' \
    'The board accepted after review [ADR-0001](ADR-0001-test-one.md)'; do
    ab_append docs/adr/README.md "## Notes

${ab_line}"
    ab_reject "Reviewer A3/B3 qualified lifecycle claim: ${ab_line}"
done
for ab_line in \
    'The accepted design is recorded in ADR-0001.' \
    'ADR-0001 remains in active development.' \
    'Accepted practices documented in ADR-0001.' \
    'Accepted design decisions are recorded in ADR-0001.' \
    'Accepted practices are documented in [ADR-0001](ADR-0001-test-one.md).'; do
    ab_append docs/adr/README.md "## Notes

${ab_line}"
    ab_accept "Reviewer A3/B3 adjectival lifecycle control: ${ab_line}"
done

# Negation and uncertainty forms cannot become positive lifecycle matches.
for ab_annotation in \
    "hasn't been accepted" \
    "hadn't been accepted" \
    'unable to be accepted' \
    'unlikely to be accepted' \
    'incapable of being accepted' \
    'not any one of these is ever accepted' \
    'no chance that it will ever be accepted' \
    'failed repeatedly to be accepted' \
    'cannot under any circumstances ever be accepted'; do
    ab_append docs/adr/README.md \
        "- [ADR-0001](ADR-0001-test-one.md) (${ab_annotation})"
    ab_reject "Reviewer A3/B3 negated or uncertain annotation: ${ab_annotation}"
done

# Noncanonical declaration separators are declarations, while prefixed prose,
# code spans, and quoted examples stay valid.
for ab_line in \
    'Status => Superseded' \
    'Status = Superseded' \
    'Status/Superseded'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_line}"
    ab_reject "Reviewer A3/B3 noncanonical Status separator: ${ab_line}"
done
for ab_line in \
    'The status/accepted split is documented in this note.' \
    'The status = accepted notation is discussed as prose.' \
    '`Status = Superseded`' \
    '> Status = Superseded'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_line}"
    ab_accept "Reviewer A3/B3 declaration-separator control: ${ab_line}"
done

# Escaped brackets belong to link labels, not to the label/destination
# delimiter. Scan links before unescaping labels and preserve valid controls.
ab_write docs/NOTES '# Notes

PostgreSQL is supported broadly.
'
ab_edit docs/NORMATIVE_SOURCES.md \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |' \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | [a\]b](NOTES) |'
ab_reject "Reviewer A3/B3 escaped-bracket summary path"
ab_append docs/adr/ADR-0001-test-one.md 'See [see\]](missing.md).'
ab_reject "Reviewer A3/B3 escaped-bracket broken link"
ab_append docs/adr/ADR-0001-test-one.md 'See [see\]](ADR-0002-test-two.md).'
ab_accept "Reviewer A3/B3 escaped-bracket existing-link control"
ab_edit docs/NORMATIVE_SOURCES.md \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |' \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | [a\]b](https://example.com) |'
ab_accept "Reviewer A3/B3 escaped-bracket external-summary control"

# --- Consolidated Reviewer round-4 regressions (candidate f7b1579d) ---------
# Negation scope ends at a contrastive ``but``: ``not X but Y`` asserts Y,
# while ``not X or Y`` remains a safe negated form.
for ab_value in \
    'Accepted; not rejected but superseded' \
    'Accepted; not rejected or superseded' \
    'Accepted; not rejected'; do
    case "${ab_value}" in
        *' but '*)
            ab_edit docs/adr/ADR-0001-test-one.md \
                'Status: Accepted' "Status: ${ab_value}"
            ab_reject "round-4 contrastive Status assertion: ${ab_value}" ;;
        *)
            ab_edit docs/adr/ADR-0002-test-two.md \
                'Status: Accepted' "Status: ${ab_value}"
            ab_accept "round-4 negated Status control: ${ab_value}" ;;
    esac
done
ab_write docs/specs/SPEC-0003-norm.md '# SPEC-0003 — Norm

Status: Normative; not accepted but superseded
'
ab_edit docs/NORMATIVE_SOURCES.md \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |' \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |
| Spec subject | `docs/specs/SPEC-0003-norm.md` | `README.md` |'
ab_reject "round-4 contrastive assertion in a cited normative SPEC"
rm -f "${temp_dir}/docs/specs/SPEC-0003-norm.md"
ab_write docs/specs/SPEC-0003-norm.md '# SPEC-0003 — Norm

Status: Normative
'
ab_edit docs/NORMATIVE_SOURCES.md \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |' \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |
| Spec subject | `docs/specs/SPEC-0003-norm.md` | `README.md` |'
ab_accept "round-4 cited normative SPEC control"
rm -f "${temp_dir}/docs/specs/SPEC-0003-norm.md"
ab_append docs/adr/README.md '## Notes

**Status: Accepted; not rejected but superseded for release.**'
ab_reject "round-4 contrastive assertion in a decorated annotation"

# GFM table cells are inline-parsing boundaries. A code span cannot cross a
# cell or row, while escaped pipes and non-table prose remain valid controls.
for ab_text in \
    '## Notes

| a | b |
|---|---|
| `x | Status: Superseded` |' \
    '## Notes

| a | b |
|---|---|
| `x | Superseded-by: ADR-0002` |' \
    '## Notes

| `a | b |
| --- | --- |
| Status: Superseded` | c |' \
    '## Notes

| a \\| b | c |
| --- | --- | --- |
| `x | Status: Superseded` | d | e |' \
    '## Notes

| a \\| b | c |
| --- | --- | --- |
| `x | Superseded-by: ADR-0002` | d | e |' \
    '## Notes

a \\| b
--- | ---
`x | Status: Superseded`' \
    '## Notes

a \\| b
--- | ---
`x | Superseded-by: ADR-0002`'; do
    ab_append docs/adr/ADR-0001-test-one.md "${ab_text}"
    ab_reject "round-4 table-cell code-span declaration: ${ab_text}"
done
ab_append docs/adr/ADR-0001-test-one.md '## Notes

| a \\| b | c |
| --- | --- | --- |
| `x \| Status: Superseded` | d | e |'
ab_accept "round-4 even-backslash table header escaped-pipe control"
ab_append docs/adr/README.md '## Notes

| `a | b |
| --- | --- |
| [ADR-0001](ADR-0001-test-one.md) Status: Superseded` | c |'
ab_reject "round-4 outside-index table-cell lifecycle claim"
ab_append docs/adr/README.md '## Notes

| `a | b |
| --- | --- |
| [ADR-0001](ADR-0001-test-one.md) superseded by ADR-0002` | c |'
ab_reject "round-4 outside-index table-cell relation claim"
ab_append docs/adr/ADR-0001-test-one.md '## Notes

| a | b |
|---|---|
| `x \| Status: Superseded` | ok |'
ab_accept "round-4 escaped-pipe table code-span control"
ab_append docs/adr/ADR-0001-test-one.md '## Notes

A `code | Status: Superseded` example in ordinary prose.'
ab_accept "round-4 non-table pipe code-span control"

# Mid-sentence predicate/qualifier lifecycle claims before ADR references are
# claims; adjectival and passive-agent prose remain valid.
for ab_line in \
    'The board accepted, despite review objections, [ADR-0001](ADR-0001-test-one.md).' \
    'The board accepted despite review objections ADR-0001.' \
    'The board accepted notwithstanding further discussion [ADR-0001](ADR-0001-test-one.md).' \
    'The board accepted, citing unresolved risks, [ADR-0001](ADR-0001-test-one.md).' \
    'The board accepted irrespective of objections ADR-0001.' \
    'The board accepted regardless of objections [ADR-0001](ADR-0001-test-one.md).' \
    'The board accepted, based on the review, [ADR-0001](ADR-0001-test-one.md).' \
    'The board accepted conditionally ADR-0001.'; do
    ab_append docs/adr/README.md "## Notes

${ab_line}"
    ab_reject "round-4 mid-sentence predicate lifecycle claim: ${ab_line}"
done
for ab_line in \
    'The accepted design is recorded in ADR-0001.' \
    'Accepted practices documented in ADR-0001.' \
    'rules are proposed by [ADR-0154]' \
    'The board accepted the design recorded in ADR-0001.' \
    'The board accepted the design proposed by ADR-0001.' \
    'The board accepted proposed changes in ADR-0001.' \
    'The board accepted building designs in ADR-0001.' \
    'The board accepted documented procedures in ADR-0001.'; do
    ab_append docs/adr/README.md "## Notes

${ab_line}"
    ab_accept "round-4 adjectival/passive lifecycle control: ${ab_line}"
done

# Bare relation declarations are live in headings, task items, decorated
# prose, and ordinary prose. Quoted/fenced examples and explicitly historical
# prose remain valid, as does a declaration consistent with canonical metadata.
for ab_line in \
    '## Superseded by ADR-0002' \
    '- [ ] Superseded by ADR-0002' \
    '**Superseded by ADR-0002**' \
    'The decision is superseded by ADR-0002.' \
    'The decision supersedes ADR-0002.' \
    'This ADR hereby supersedes ADR-0002.' \
    'The decision does supersede ADR-0002.' \
    'This ADR does hereby supersede ADR-0002.' \
    'The decision is superseding ADR-0002.'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_line}"
    ab_reject "round-4 bare relation declaration: ${ab_line}"
done
for ab_line in \
    'This decision has superseded ADR-0002.' \
    'This decision is superseding ADR-0002.'; do
    ab_append docs/adr/ADR-0003-test-three.md "## Notes

${ab_line}"
    ab_reject "round-4 active relation target mismatch: ${ab_line}"
done
for ab_line in \
    'This decision has superseded ADR-0001.' \
    'This decision is superseding ADR-0001.'; do
    ab_append docs/adr/ADR-0003-test-three.md "## Notes

${ab_line}"
    ab_accept "round-4 active relation consistent with metadata: ${ab_line}"
done
# Active ``has superseded`` is a relation predicate, not an assertion that
# this record itself entered the Superseded lifecycle state.
ab_append docs/adr/ADR-0002-test-two.md '## Notes

This decision has superseded ADR-0003.'
ab_accept "round-4 active relation does not assert the Superseded state"
ab_append docs/adr/ADR-0002-test-two.md '## Notes

This decision does supersede ADR-0003.'
ab_accept "round-4 emphatic active relation consistent with metadata"
for ab_text in \
    '> Superseded by ADR-0002' \
    '```
Superseded by ADR-0002
```' \
    'The decision was superseded by ADR-0002 in 2026.' \
    'The decision was superseding ADR-0002 in 2026.' \
    'The decision does not supersede ADR-0002.' \
    'The decision does not hereby supersede ADR-0002.' \
    'The decision did supersede ADR-0002 in 2026.' \
    'The decision never supersedes ADR-0002.' \
    'The decision has not superseded ADR-0002.' \
    'The decision has never superseded ADR-0002.' \
    'The decision is not superseding ADR-0002.' \
    'This decision is not superseded by ADR-0002.' \
    'This decision is accepted, not superseded by ADR-0002.'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_text}"
    ab_accept "round-4 quoted/historical/negated relation control: ${ab_text}"
done
ab_append docs/adr/ADR-0003-test-three.md '## Notes

**Superseded by ADR-0002**'
ab_accept "round-4 bare relation consistent with canonical metadata"

# Self/subject lifecycle prose covers every asserted state and the documented
# subject/predicate variants, without rejecting historical or adjectival prose.
for ab_line in \
    'This decision is accepted and superseded by ADR-0002.' \
    'The decision remains in draft state.' \
    'This specification has draft lifecycle status.'; do
    ab_append docs/adr/ADR-0001-test-one.md "${ab_line}"
    ab_reject "round-4 self/subject lifecycle assertion: ${ab_line}"
done
for ab_line in \
    'The decision was accepted in 2025 and superseded in 2026.' \
    'This decision is accepted and documented in superseded ADR-0002.' \
    'The decision is accepted and proposed changes are documented.' \
    'The decision remains in production use.' \
    'This decision is not superseded.' \
    'This decision is not rejected or superseded.' \
    'This decision is accepted, not superseded.'; do
    ab_append docs/adr/ADR-0001-test-one.md "${ab_line}"
    ab_accept "round-4 self/subject lifecycle control: ${ab_line}"
done

# Inline-link labels may contain brackets in code spans and quoted HTML
# attributes; those brackets do not close the label early.
for ab_link in \
    'See [see `]`](missing.md).' \
    'See [a <b title="x]y">b](missing.md).'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_link}"
    ab_reject "round-4 bracket-aware inline-link label: ${ab_link}"
done
for ab_link in \
    'See [see `]`](ADR-0002-test-two.md).' \
    'See [a <b title="x]y">b](ADR-0002-test-two.md).'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_link}"
    ab_accept "round-4 bracket-aware existing-link control: ${ab_link}"
done

# Quoted '>' characters in HTML attributes must not truncate tag/link
# discovery for local summary paths.
ab_write docs/SUMMARY 'PostgreSQL is supported broadly.
'
for ab_tag in \
    '<a title="x > y" href="docs/SUMMARY">link</a>' \
    '<img alt="x > y" src="docs/SUMMARY">'; do
    ab_edit docs/NORMATIVE_SOURCES.md \
        '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |' \
        "| Test subject | \`docs/adr/ADR-0001-test-one.md\` | ${ab_tag} |"
    ab_reject "round-4 quoted-> HTML summary path: ${ab_tag}"
done
ab_edit docs/NORMATIVE_SOURCES.md \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |' \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | <a title="x > y" href="https://example.com">link</a> |'
ab_accept "round-4 quoted-> external HTML control"
rm -f "${temp_dir}/docs/SUMMARY"

# --- Consolidated Reviewer round-5 regressions (candidate ffc186a2) ---------
# Negation scope ends at contrast/subordinator boundaries, not only at ``but``.
# ``yet`` is unambiguously asserted; the remaining forms are ambiguous
# multi-state values and must fail closed.  ``not X or Y`` remains a safe
# negated control, and a fresh negator after a boundary governs its own clause.
for ab_marker in \
    'yet' 'however' 'instead' 'whereas' 'while' 'although' 'though' \
    'despite being' 'notwithstanding'; do
    ab_edit docs/adr/ADR-0001-test-one.md \
        'Status: Accepted' "Status: Accepted; not rejected ${ab_marker} superseded"
    ab_reject "round-5 contrast/subordinator Status assertion: ${ab_marker}"
done
for ab_value in \
    'Accepted; not rejected or superseded' \
    'Accepted; not rejected' \
    'Accepted; not rejected yet not superseded' \
    'Accepted; not rejected however not superseded'; do
    ab_edit docs/adr/ADR-0002-test-two.md \
        'Status: Accepted' "Status: ${ab_value}"
    ab_accept "round-5 negated Status control: ${ab_value}"
done

# The same scope rule applies to a cited normative SPEC's Status declaration.
for ab_marker in \
    'yet' 'however' 'instead' 'whereas' 'while' 'although' 'though' \
    'despite being' 'notwithstanding'; do
    ab_write docs/specs/SPEC-0003-norm.md "# SPEC-0003 — Norm

Status: Normative; not accepted ${ab_marker} superseded
"
    ab_edit docs/NORMATIVE_SOURCES.md \
        '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |' \
        '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |
| Spec subject | `docs/specs/SPEC-0003-norm.md` | `README.md` |'
    ab_reject "round-5 contrast/subordinator cited-SPEC assertion: ${ab_marker}"
    rm -f "${temp_dir}/docs/specs/SPEC-0003-norm.md"
done
ab_write docs/specs/SPEC-0003-norm.md '# SPEC-0003 — Norm

Status: Normative; not accepted or superseded
'
ab_edit docs/NORMATIVE_SOURCES.md \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |' \
    '| Test subject | `docs/adr/ADR-0001-test-one.md` | `README.md` |
| Spec subject | `docs/specs/SPEC-0003-norm.md` | `README.md` |'
ab_accept "round-5 cited-SPEC negated control"
rm -f "${temp_dir}/docs/specs/SPEC-0003-norm.md"

# Decorated self/subject annotations use the same boundary rule; ordinary
# negated and freshly negated controls remain valid.
for ab_marker in \
    'yet' 'however' 'instead' 'whereas' 'while' 'although' 'though' \
    'despite being' 'notwithstanding'; do
    for ab_tail in 'superseded' 'superseded now'; do
        ab_append docs/adr/ADR-0001-test-one.md "## Notes

**This decision is not rejected ${ab_marker} ${ab_tail}.**"
        ab_reject "round-5 decorated contrast/subordinator assertion: ${ab_marker} ${ab_tail}"
    done
done
for ab_line in \
    '**This decision is not rejected or superseded.**' \
    '**This decision is not rejected yet not superseded.**'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_line}"
    ab_accept "round-5 decorated negated control: ${ab_line}"
done

# Productive adjective + of/to qualifier phrases in predicate position are
# lifecycle claims, not just the previously enumerated qualifier words.
for ab_line in \
    'The board accepted mindful of objections ADR-0001.' \
    'The board accepted conscious of objections ADR-0001.' \
    'The board accepted cognizant of objections ADR-0001.' \
    'The board accepted aware of objections ADR-0001.' \
    'The board accepted heedless of objections ADR-0001.' \
    'The board accepted attentive to objections ADR-0001.' \
    'The board accepted sensitive to feedback ADR-0001.'; do
    ab_append docs/adr/README.md "## Notes

${ab_line}"
    ab_reject "round-5 productive qualifier predicate claim: ${ab_line}"
done
for ab_line in \
    'The board rejected the design in ADR-0001.' \
    'The board accepted building designs in ADR-0001.' \
    'The accepted design is recorded in ADR-0001.'; do
    ab_append docs/adr/README.md "## Notes

${ab_line}"
    ab_accept "round-5 ordinary/adjectival predicate control: ${ab_line}"
done

# Escaped backticks are literal text, not code-span delimiters.  The scanner
# must preserve the escape through normalization and still find the real
# label close; image and existing local-link forms remain valid controls.
for ab_link in \
    'See [a \` b](missing.md) c ` d.' \
    'See ![a \` b](missing.md) c ` d.'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_link}"
    ab_reject "round-5 escaped-backtick broken link: ${ab_link}"
done
for ab_link in \
    'See [a \` b](ADR-0002-test-two.md) c ` d.' \
    'See ![a \` b](ADR-0002-test-two.md) c ` d.' \
    'See [a \\` b](ADR-0002-test-two.md) c ` d.'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_link}"
    ab_accept "round-5 escaped-backtick existing-link control: ${ab_link}"
done

# Odd/even backslash runs before a backtick follow CommonMark: an even run
# leaves the backtick live, while an odd run escapes it.  An unmatched
# multi-backtick run is literal as a whole and must not be re-read as shorter
# delimiter runs.
for ab_link in \
    'See [a \\\` b](missing.md) c ` d.' \
    'See [a `` b](missing.md) c ` d.' \
    'See [a `` b] c `` d](missing.md).'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_link}"
    ab_reject "round-5 backslash-run/multi-backtick broken link: ${ab_link}"
done
for ab_link in \
    'See [a \\\` b](ADR-0002-test-two.md) c ` d.' \
    'See [a `` b](ADR-0002-test-two.md) c ` d.' \
    'See [a `` b] c `` d](ADR-0002-test-two.md).'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_link}"
    ab_accept "round-5 backslash-run/multi-backtick existing-link control: ${ab_link}"
done

# Invalid HTML-looking spans are label text, not raw HTML.  Real raw-HTML tag
# syntax (including quoted brackets and quoted '>') still suppresses bracket
# and destination scanning inside the tag.
for ab_link in \
    'See [a <b invalid ](missing.md) x > y.' \
    'See [a <not a tag ](missing.md) later > text.'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_link}"
    ab_reject "round-5 invalid HTML-looking label broken link: ${ab_link}"
done
for ab_link in \
    'See [a <b invalid ](ADR-0002-test-two.md) x > y.' \
    'See [a <not a tag ](ADR-0002-test-two.md) later > text.'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_link}"
    ab_accept "round-5 invalid HTML-looking existing-link control: ${ab_link}"
done
for ab_link in \
    'See [a <b title="x]y">b](missing.md).' \
    'See [a <b title="x>y">b](missing.md).'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_link}"
    ab_reject "round-5 valid HTML attribute label broken link: ${ab_link}"
done
for ab_link in \
    'See [a <b title="x]y">b](ADR-0002-test-two.md).' \
    'See [a <b title="x>y">b](ADR-0002-test-two.md).'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_link}"
    ab_accept "round-5 valid HTML attribute existing-link control: ${ab_link}"
done

# --- Consolidated Reviewer round-6 regressions (candidate a717d821) --------
# Once a code span opens, backslash escapes are literal content.  A closing
# delimiter is the complete adjacent run of real backticks and private
# escaped-backtick markers, matched by exact effective length.  Markers never
# open a span from outside it.
for ab_link in \
    'See [a `x\` b](missing.md) c ` d.' \
    'See [a `x\\` b](missing.md) c ` d.' \
    'See [a `x]\` b](missing.md) c ` d.' \
    'See [a ``x\`` b](missing.md) c ` d.' \
    'See [a `x\` b](missing.md).' \
    'See [a `x` b](missing.md) c ` d.' \
    'See [a \`` b](missing.md).' \
    'See [a `x\`` b](missing.md).' \
    'See ![a `x\` b](missing.md) c ` d.' \
    'See [a `x\\\` b](missing.md) c ` d.' \
    'See [a `x\\\\` b](missing.md) c ` d.' \
    'See [a ```x\``` b](missing.md) c ` d.' \
    'See [a `x\``` b](missing.md).'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_link}"
    ab_reject "round-6 code-span closing-run broken link: ${ab_link}"
done
for ab_link in \
    'See [a `x\` b](ADR-0002-test-two.md) c ` d.' \
    'See [a `x\`` b](missing.md) c ` d.' \
    'See [a \`` b](missing.md) c ` d.' \
    'See ![a `x\` b](ADR-0002-test-two.md) c ` d.' \
    'See [a `x\\\` b](ADR-0002-test-two.md) c ` d.' \
    'See [a ```x\``` b](ADR-0002-test-two.md) c ` d.' \
    'See [a `x\``` b](missing.md) c ` d.' \
    'See [a ``x\``` b](missing.md) c `` d.'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_link}"
    ab_accept "round-6 code-span run-length/local control: ${ab_link}"
done

# Later self/subject lifecycle clauses are analyzed only across explicit
# clause boundaries and only when a coreferential pronoun (or the ``it's``
# clitic) reintroduces the same subject.  Explicit subjects keep their existing
# handling; arbitrary noun phrases do not become coreferential by proximity.
for ab_line in \
    'This decision is accepted; it remains in draft state.' \
    'This decision is accepted; it is now rejected.' \
    'This decision is accepted; it has draft lifecycle status.' \
    'This decision is accepted; it remains draft.' \
    'This decision is accepted. It remains in draft state.' \
    'This decision is accepted. It is now rejected.' \
    'This decision is accepted; however, it remains in draft state.' \
    'This decision is accepted. However, it remains in draft state.' \
    "This decision is accepted; it's rejected." \
    "This decision is accepted; it's in draft state." \
    'This decision is accepted; the record remains in draft state.' \
    'This decision is accepted and it remains draft.' \
    'This decision is accepted
It is now rejected.' \
    'This decision is accepted
However, it remains in draft state.' \
    'This decision is accepted; therefore, it remains in draft state.' \
    'This decision is accepted; but it is rejected.' \
    'This decision is accepted; yet it remains draft.' \
    'This decision is accepted; that is rejected.' \
    'This decision is accepted; this remains in draft state.' \
    'This decision is accepted; which is rejected.' \
    'This decision is accepted; it’s rejected.' \
    "This decision is accepted; it's now rejected." \
    'This decision is accepted; it has been rejected.' \
    "This decision is accepted; it's been rejected." \
    "This decision is accepted; however, it's rejected."; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_line}"
    ab_reject "round-6 coreferential lifecycle clause: ${ab_line}"
done
for ab_line in \
    'This decision is accepted; it is not rejected.' \
    'This decision is accepted; it was reviewed yesterday.' \
    'This decision is accepted. It is implemented in the next release.' \
    'This decision is accepted; the proposed state is documented.' \
    'This decision is accepted; the proposed changes are documented.' \
    "This decision is accepted; it's not rejected." \
    "This decision is accepted; it isn't rejected." \
    'This decision is accepted; it was rejected.' \
    'This decision is accepted; it had been rejected.' \
    'This decision is accepted; it has been reviewed.' \
    'This decision is accepted; this is documented in the next release.' \
    'This decision is accepted; the status is rejected.' \
    'This decision is accepted; however, the proposed changes are documented.' \
    'This decision is accepted. However, it is not rejected.' \
    'This decision is accepted; it is not superseded by ADR-0002.' \
    'This decision is accepted; it is not yet rejected.' \
    "This decision is accepted; it's implemented."; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_line}"
    ab_accept "round-6 coreferential/non-coreferential control: ${ab_line}"
done

# --- Consolidated Reviewer round-7 regressions (candidate a776a618) --------
# Escaped backticks are source-boundary markers.  Once a code span opens, a
# marker contributes its backtick only to the immediately following real
# backtick run; a marker after a real run is separated by its literal
# backslash and starts a new run.  Separately escaped backticks therefore do
# not merge into one closing delimiter.
for ab_link in \
    'See [a `x\`\` b](missing.md) c ` d.' \
    'See [a `x\`\` b](missing.md).' \
    'See [a `x`\` b](missing.md) c ` d.' \
    'See [a `x`\` b](missing.md).' \
    'See [a ``x\`` b](missing.md) c ` d.' \
    'See [a ``x\``` b](missing.md) c ` d.' \
    'See [a `x\\` b](missing.md) c ` d.' \
    'See [a `x\\\` b](missing.md) c ` d.' \
    'See [a `x\`` b](missing.md) c `` d.' \
    'See [a `x\`` b](missing.md).' \
    'See ![a `x\`\` b](missing.md) c ` d.' \
    'See ![a `x`\` b](missing.md) c ` d.' \
    'See ![a ``x\`` b](missing.md) c ` d.'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_link}"
    ab_reject "round-7 source-boundary closing-run broken link: ${ab_link}"
done
for ab_link in \
    'See [a `x\`\` b](ADR-0002-test-two.md) c ` d.' \
    'See [a `x`\` b](ADR-0002-test-two.md) c ` d.' \
    'See [a ``x\`` b](ADR-0002-test-two.md) c ` d.' \
    'See [a ``x\``` b](ADR-0002-test-two.md) c ` d.' \
    'See [a `x\\` b](ADR-0002-test-two.md) c ` d.' \
    'See [a `x\\\` b](ADR-0002-test-two.md) c ` d.' \
    'See [a `x\`` b](missing.md) c ` d.' \
    'See [a `x\``` b](missing.md) c ` d.' \
    'See [a ``x\``` b](missing.md) c `` d.' \
    'See ![a `x\`\` b](ADR-0002-test-two.md) c ` d.' \
    'See ![a `x`\` b](ADR-0002-test-two.md) c ` d.' \
    'See ![a ``x\`` b](ADR-0002-test-two.md) c ` d.'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_link}"
    ab_accept "round-7 source-boundary run-length/local control: ${ab_link}"
done

# A historical/auxiliary/progressive prefix does not end the coreferential
# subject.  A later coordinated current predicate is still a self/subject
# lifecycle assertion, while a new noun subject or a relative/subordinate
# clause remains outside that subject's predicate region.
for ab_line in \
    'This decision is accepted. It was reviewed and is now rejected.' \
    'This decision is accepted; it was reviewed and remains in draft state.' \
    'This decision is accepted. It has been reviewed and is now rejected.' \
    'This decision is accepted. It has been reviewed and remains draft.' \
    'This decision is accepted. It is under review and remains draft.' \
    'This decision is accepted. It is under review and is now rejected.' \
    'This decision is accepted. It was reviewed and now remains draft.' \
    'This decision is accepted. It has been reviewed but remains draft.' \
    'This decision is accepted; it was reviewed and is now rejected.' \
    'This decision is accepted; it is under review and remains draft.'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_line}"
    ab_reject "round-7 coreferential coordinated lifecycle clause: ${ab_line}"
done
for ab_line in \
    'This decision is accepted. It was reviewed by the board that is rejected.' \
    'This decision is accepted. It was reviewed by the board that remains in draft state.' \
    'This decision is accepted. It was reviewed and the board is rejected.' \
    'This decision is accepted. It was reviewed because the board is rejected.' \
    'This decision is accepted. It was reviewed yesterday.' \
    'This decision is accepted. It has been reviewed.' \
    'This decision is accepted. It is under review.' \
    'This decision is accepted. It was reviewed and is not rejected.' \
    'This decision is accepted. It was reviewed and is implemented.' \
    'This decision is accepted; it was reviewed and is not rejected.' \
    'This decision is accepted. It is under review and proposed changes are documented.'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_line}"
    ab_accept "round-7 coreferential prefix/subordinate control: ${ab_line}"
done

# --- Consolidated Reviewer round-8 regressions (candidate b31cad93) --------
# The first clause after an explicit self subject uses the same coordinated
# predicate-region analysis as later coreferential clauses.  This catches
# current predicates after historical/auxiliary/progressive material and
# avoids attributing relative, subordinate, or newly coordinated subjects to
# the explicit self subject.
for ab_line in \
    'This decision has been reviewed and is now rejected.' \
    'This decision has been reviewed and remains in draft state.' \
    'This decision is under review and remains draft.' \
    'This decision is under review and is now rejected.' \
    'This decision was reviewed and is now rejected.' \
    'This decision was reviewed and remains draft.' \
    'This decision has been reviewed but remains draft.' \
    'This decision was reviewed and now remains draft.' \
    'The decision is under review and remains draft.' \
    'This specification has been reviewed and is now rejected.' \
    'This ADR is under review and remains draft.' \
    'This decision is accepted and superseded.' \
    'This decision is accepted and it remains draft.' \
    'This decision is under review, but it is rejected.' \
    'This decision is under review and this is rejected.' \
    'This decision is accepted. It was reviewed and is not rejected yet superseded now.'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_line}"
    ab_reject "round-8 explicit-subject coordinated lifecycle clause: ${ab_line}"
done
for ab_line in \
    'This decision was reviewed by the board that is rejected.' \
    'This decision was reviewed by the board that remains in draft state.' \
    'This decision was reviewed and the board is rejected.' \
    'This decision was reviewed and the board remains draft.' \
    'This decision was reviewed because the board is rejected.' \
    'This decision was reviewed yesterday.' \
    'This decision has been reviewed.' \
    'This decision is under review.' \
    'This decision was reviewed and is not rejected.' \
    'This decision was reviewed and is implemented.' \
    'This decision is under review and proposed changes are documented.' \
    'This decision was accepted and superseded.' \
    'This decision was accepted and proposed changes are documented.' \
    'This decision is accepted and it is not rejected.' \
    'This decision is under review and the board is rejected.' \
    'This decision is under review because the board is rejected.' \
    'This decision is under review and this proposal is rejected.' \
    'This decision is accepted if superseded.' \
    'This decision is accepted unless superseded.' \
    'This decision is accepted because superseded.' \
    'This decision is accepted if the board is rejected.'; do
    ab_append docs/adr/ADR-0001-test-one.md "## Notes

${ab_line}"
    ab_accept "round-8 explicit-subject boundary control: ${ab_line}"
done

ab_restore
if (( review_failures > 0 )); then
    echo "ERROR: ${review_failures} independent-review regression(s) failed" >&2
    exit 1
fi

# Restore the pristine fixture and prove the complete suite leaves it valid.
expect_validator_accept "the restored governance fixture"

# --- Specification index metadata validator positive/negative fixtures -------
spec_temp_dir="${temp_dir}/spec-index-fixture"
spec_index="${spec_temp_dir}/docs/specs/index.md"

spec_write_standard_fixture() {
    rm -rf "${spec_temp_dir}"
    mkdir -p "${spec_temp_dir}/docs/specs"
    cat <<'EOF' > "${spec_temp_dir}/docs/specs/SPEC-0001-alpha.md"
# SPEC-0001 — Alpha

Status: Accepted
EOF
    cat <<'EOF' > "${spec_index}"
# Specification collection index

## Specifications

| Specification | Title | Declared `Status:` in source |
|---|---|---|
| [SPEC-0001-alpha.md](SPEC-0001-alpha.md) | SPEC-0001 — Alpha | Accepted |
EOF
}

spec_write_exception_fixture() {
    rm -rf "${spec_temp_dir}"
    mkdir -p "${spec_temp_dir}/docs/specs"
    cat <<'EOF' > "${spec_temp_dir}/docs/specs/SPEC-0040-native-resource-action-schemas.md"
# SPEC-0040 — Native resource and action schemas

No declared status metadata.
EOF
    cat <<'EOF' > "${spec_temp_dir}/docs/specs/SPEC-0043-native-quota-v1.md"
# SPEC-0043 — Native quota contract v1

No declared status metadata.
EOF
    cat <<'EOF' > "${spec_index}"
# Specification collection index

## Specifications

| Specification | Title | Declared `Status:` in source |
|---|---|---|
| [SPEC-0040-native-resource-action-schemas.md](SPEC-0040-native-resource-action-schemas.md) | SPEC-0040 — Native resource and action schemas | Not declared — bounded metadata follow-up (see note below) |
| [SPEC-0043-native-quota-v1.md](SPEC-0043-native-quota-v1.md) | SPEC-0043 — Native quota contract v1 | Not declared — bounded metadata follow-up (see note below) |

## Known metadata follow-ups

- **Missing declared status (no acceptance inferred):** `SPEC-0040` and
  `SPEC-0043` have no `Status:` field and their status is not declared.
  Tracked by issue [#1404](https://github.com/o3kio/o3k/issues/1404).
EOF
}

expect_spec_validator_accept() {
    local description="$1"
    local output
    if ! output=$(python3 "${repo_root}/scripts/validate-spec-index.py" --root "${spec_temp_dir}" 2>&1); then
        echo "ERROR: Spec index validator rejected ${description}: ${output}" >&2
        exit 1
    fi
}

expect_spec_validator_reject() {
    local description="$1"
    local expected="$2"
    local output
    if output=$(python3 "${repo_root}/scripts/validate-spec-index.py" --root "${spec_temp_dir}" 2>&1); then
        echo "ERROR: Spec index validator accepted ${description}" >&2
        exit 1
    fi
    case "${output}" in
        *"${expected}"*) ;;
        *)
            echo "ERROR: Spec index validator rejected ${description} for the wrong reason." >&2
            echo "  expected error substring: ${expected}" >&2
            echo "  actual output: ${output}" >&2
            exit 1
            ;;
    esac
}

spec_write_exception_with_extra_note() {
    local extra="$1"
    spec_write_exception_fixture
    python3 - "${spec_index}" "${extra}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
extra = sys.argv[2]
old = "Tracked by issue [#1404](https://github.com/o3kio/o3k/issues/1404)."
assert old in s
p.write_text(s.replace(old, old + "\n  " + extra, 1))
PY
}

# Positive fixture passes.
spec_write_standard_fixture
expect_spec_validator_accept "valid specification index fixture"

# Multi-line Status continuation lines flatten with single spaces to match the index.
cat <<'EOF' > "${spec_temp_dir}/docs/specs/SPEC-0001-alpha.md"
# SPEC-0001 — Alpha

Status: Accepted contract;
with a continued declaration
Version: 1
EOF
cat <<'EOF' > "${spec_index}"
# Specification collection index

## Specifications

| Specification | Title | Declared `Status:` in source |
|---|---|---|
| [SPEC-0001-alpha.md](SPEC-0001-alpha.md) | SPEC-0001 — Alpha | Accepted contract; with a continued declaration |
EOF
expect_spec_validator_accept "flattened multi-line Status fixture"

# Bold, indented, prose, and body-heading Status mentions are not metadata.
cat <<'EOF' > "${spec_temp_dir}/docs/specs/SPEC-0001-alpha.md"
# SPEC-0001 — Alpha

Status: Accepted

**Status:** Draft
  Status: Draft
Status is mentioned in prose without declaring metadata.

## Notes

Status: Draft

```text
Status: Draft
```

<!--
Status: Draft
-->
EOF
cat <<'EOF' > "${spec_index}"
# Specification collection index

## Specifications

| Specification | Title | Declared `Status:` in source |
|---|---|---|
| [SPEC-0001-alpha.md](SPEC-0001-alpha.md) | SPEC-0001 — Alpha | Accepted |
EOF
expect_spec_validator_accept "non-canonical Status mentions ignored"

# A fake Status inside a fenced code block is not canonical metadata.
spec_write_standard_fixture
cat <<'EOF' > "${spec_temp_dir}/docs/specs/SPEC-0001-alpha.md"
# SPEC-0001 — Alpha

```text
Status: Accepted
```
EOF
expect_spec_validator_reject \
    "fenced code Status is not metadata" \
    "missing canonical column-0 \`Status:\` metadata header"

# A fake Status inside an HTML comment is not canonical metadata.
spec_write_standard_fixture
cat <<'EOF' > "${spec_temp_dir}/docs/specs/SPEC-0001-alpha.md"
# SPEC-0001 — Alpha

<!--
Status: Accepted
-->
EOF
expect_spec_validator_reject \
    "HTML comment Status is not metadata" \
    "missing canonical column-0 \`Status:\` metadata header"

# A fake Status after column-0 prose before the first heading is not metadata.
spec_write_standard_fixture
cat <<'EOF' > "${spec_temp_dir}/docs/specs/SPEC-0001-alpha.md"
# SPEC-0001 — Alpha

This is column-0 prose before any metadata:
Status: Accepted
EOF
expect_spec_validator_reject \
    "column-0 prose Status is not metadata" \
    "missing canonical column-0 \`Status:\` metadata header"

# Status metadata after a leading HTML comment is outside the bounded header.
spec_write_standard_fixture
cat <<'EOF' > "${spec_temp_dir}/docs/specs/SPEC-0001-alpha.md"
# SPEC-0001 — Alpha

<!-- leading note -->
Status: Accepted
EOF
expect_spec_validator_reject \
    "Status after leading HTML comment" \
    "missing canonical column-0 \`Status:\` metadata header"

# Status metadata after a leading fenced block is outside the bounded header.
spec_write_standard_fixture
cat <<'EOF' > "${spec_temp_dir}/docs/specs/SPEC-0001-alpha.md"
# SPEC-0001 — Alpha

```text
leading
```

Status: Accepted
EOF
expect_spec_validator_reject \
    "Status after leading fence" \
    "missing canonical column-0 \`Status:\` metadata header"

# Fenced-code closing text cannot leak into flattened Status metadata.
spec_write_standard_fixture
cat <<'EOF' > "${spec_temp_dir}/docs/specs/SPEC-0001-alpha.md"
# SPEC-0001 — Alpha

Status: Accepted
```
EOF
expect_spec_validator_reject \
    "fence marker in Status continuation" \
    "ambiguous Status metadata"

# HTML-comment closing text cannot leak into flattened Status metadata.
spec_write_standard_fixture
cat <<'EOF' > "${spec_temp_dir}/docs/specs/SPEC-0001-alpha.md"
# SPEC-0001 — Alpha

Status: Accepted
-->
EOF
expect_spec_validator_reject \
    "comment marker in Status continuation" \
    "ambiguous Status metadata"

# Missing Status on a non-allowlisted spec is rejected.
spec_write_standard_fixture
python3 - "${spec_temp_dir}/docs/specs/SPEC-0001-alpha.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "Status: Accepted\n"
assert old in s
p.write_text(s.replace(old, "", 1))
PY
expect_spec_validator_reject \
    "missing Status on non-allowlisted spec" \
    "missing canonical column-0 \`Status:\` metadata header"

# Empty Status metadata is rejected.
spec_write_standard_fixture
python3 - "${spec_temp_dir}/docs/specs/SPEC-0001-alpha.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert "Status: Accepted" in s
p.write_text(s.replace("Status: Accepted", "Status:   ", 1))
PY
expect_spec_validator_reject "empty Status metadata" "empty Status metadata"

# Malformed Status metadata is rejected.
spec_write_standard_fixture
python3 - "${spec_temp_dir}/docs/specs/SPEC-0001-alpha.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert "Status: Accepted" in s
p.write_text(s.replace("Status: Accepted", "Status : Accepted", 1))
PY
expect_spec_validator_reject "malformed Status metadata" "malformed Status metadata"

# Malformed Status metadata is rejected even alongside a canonical header.
spec_write_standard_fixture
python3 - "${spec_temp_dir}/docs/specs/SPEC-0001-alpha.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert "Status: Accepted" in s
p.write_text(s.replace("Status: Accepted", "Status: Accepted\nstatus: Draft", 1))
PY
expect_spec_validator_reject \
    "malformed Status metadata alongside canonical header" \
    "malformed Status metadata"

# Duplicate canonical Status metadata is rejected.
spec_write_standard_fixture
python3 - "${spec_temp_dir}/docs/specs/SPEC-0001-alpha.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert "Status: Accepted" in s
p.write_text(s.replace("Status: Accepted", "Status: Accepted\nStatus: Draft", 1))
PY
expect_spec_validator_reject \
    "duplicate canonical Status metadata" \
    "multiple canonical column-0 \`Status:\` metadata headers"

# Index/source status mismatch is rejected.
spec_write_standard_fixture
python3 - "${spec_index}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| SPEC-0001 — Alpha | Accepted |"
assert old in s
p.write_text(s.replace(old, "| SPEC-0001 — Alpha | Proposed |", 1))
PY
expect_spec_validator_reject "index/source status mismatch" "source Status is 'Accepted'"

# Stale exception cell for a spec that now declares Status is rejected.
spec_write_exception_fixture
python3 - "${spec_temp_dir}/docs/specs/SPEC-0040-native-resource-action-schemas.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
p.write_text(s.replace("No declared status metadata.", "Status: Accepted\n", 1))
PY
expect_spec_validator_reject \
    "stale Not declared exception cell for spec with Status" \
    "stale exception status cell"

# Alias filenames with an allowlisted numeric prefix are not exception-eligible.
spec_write_exception_fixture
python3 - "${spec_temp_dir}" <<'PY'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
specs = root / "docs/specs"
original = specs / "SPEC-0040-native-resource-action-schemas.md"
alias = specs / "SPEC-0040-alias.md"
original.rename(alias)
index = specs / "index.md"
text = index.read_text()
old_link = "[SPEC-0040-native-resource-action-schemas.md](SPEC-0040-native-resource-action-schemas.md)"
new_link = "[SPEC-0040-alias.md](SPEC-0040-alias.md)"
assert old_link in text
index.write_text(text.replace(old_link, new_link, 1))
PY
expect_spec_validator_reject \
    "allowlisted numeric prefix alias filename" \
    "missing canonical column-0 \`Status:\` metadata header"

# Unindexed spec source file is rejected.
spec_write_standard_fixture
cat <<'EOF' > "${spec_temp_dir}/docs/specs/SPEC-0002-extra.md"
# SPEC-0002 — Extra

Status: Proposed
EOF
expect_spec_validator_reject "unindexed spec source file" "is not indexed"

# Index row referencing a missing spec file is rejected.
spec_write_standard_fixture
cat <<'EOF' >> "${spec_index}"
| [SPEC-0002-missing.md](SPEC-0002-missing.md) | SPEC-0002 — Missing | Proposed |
EOF
expect_spec_validator_reject \
    "index row referencing missing spec file" \
    "references missing or non-regular spec source"

# Duplicate index row/file is rejected.
spec_write_standard_fixture
cat <<'EOF' >> "${spec_index}"
| [SPEC-0001-alpha.md](SPEC-0001-alpha.md) | SPEC-0001 — Alpha | Accepted |
EOF
expect_spec_validator_reject "duplicate index row" "duplicate row for SPEC-0001-alpha.md"

# Duplicate numeric SPEC IDs across different filenames are rejected.
spec_write_standard_fixture
cat <<'EOF' > "${spec_temp_dir}/docs/specs/SPEC-0001-beta.md"
# SPEC-0001 — Beta

Status: Proposed
EOF
cat <<'EOF' >> "${spec_index}"
| [SPEC-0001-beta.md](SPEC-0001-beta.md) | SPEC-0001 — Beta | Proposed |
EOF
expect_spec_validator_reject \
    "duplicate numeric SPEC ID" \
    "duplicate numeric SPEC ID 1"

# Unexpected lowercase Markdown files under docs/specs fail closed.
spec_write_standard_fixture
cat <<'EOF' > "${spec_temp_dir}/docs/specs/spec-0099-hidden.md"
# SPEC-0099 — Hidden

Status: Draft
EOF
expect_spec_validator_reject \
    "lowercase hidden Markdown file" \
    "unexpected Markdown filename"

# Unexpected root-level non-spec Markdown files fail closed.
spec_write_standard_fixture
cat <<'EOF' > "${spec_temp_dir}/docs/specs/README.md"
# Unexpected collection readme
EOF
expect_spec_validator_reject \
    "unexpected root non-spec Markdown file" \
    "unexpected Markdown filename"

# Unexpected nested Markdown files under docs/specs fail closed.
spec_write_standard_fixture
mkdir -p "${spec_temp_dir}/docs/specs/nested"
cat <<'EOF' > "${spec_temp_dir}/docs/specs/nested/README.md"
# Hidden nested notes
EOF
expect_spec_validator_reject \
    "nested Markdown file under docs/specs" \
    "unexpected Markdown file outside docs/specs root"

# A directory named like Markdown fails closed instead of being traversed.
spec_write_standard_fixture
mkdir -p "${spec_temp_dir}/docs/specs/notes.md"
expect_spec_validator_reject \
    "Markdown-named directory under docs/specs" \
    "must be a regular file, not a directory"

# Unexpected non-Markdown symlink directories under docs/specs fail closed.
spec_write_standard_fixture
mkdir -p "${spec_temp_dir}/symlink-target"
ln -s ../../symlink-target "${spec_temp_dir}/docs/specs/linkdir"
expect_spec_validator_reject \
    "non-Markdown symlink directory under docs/specs" \
    "symlink entries are not allowed"

# Unexpected non-Markdown symlink files under docs/specs fail closed.
spec_write_standard_fixture
ln -s missing-target.txt "${spec_temp_dir}/docs/specs/notes.txt"
expect_spec_validator_reject \
    "non-Markdown symlink file under docs/specs" \
    "symlink entries are not allowed"

# Known non-spec Markdown files under docs/specs remain allowed.
spec_write_standard_fixture
cat <<'EOF' > "${spec_temp_dir}/docs/specs/TESTLAB_API_BASELINE.md"
# TestLab API baseline
EOF
expect_spec_validator_accept "allowed non-spec Markdown file"

# Index/source title mismatch is rejected.
spec_write_standard_fixture
python3 - "${spec_index}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| SPEC-0001 — Alpha | Accepted |"
assert old in s
p.write_text(s.replace(old, "| SPEC-0001 — Different | Accepted |", 1))
PY
expect_spec_validator_reject "index/source title mismatch" "source H1 title is"

# Malformed row cell count is rejected.
spec_write_standard_fixture
python3 - "${spec_index}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| [SPEC-0001-alpha.md](SPEC-0001-alpha.md) | SPEC-0001 — Alpha | Accepted |"
assert old in s
p.write_text(s.replace(old, "| [SPEC-0001-alpha.md](SPEC-0001-alpha.md) | SPEC-0001 — Alpha |", 1))
PY
expect_spec_validator_reject "malformed table row cell count" "expected 3 cells"

# Malformed/non-local spec link targets are rejected.
for bad_spec_cell in \
    "[SPEC-0001-alpha.md](https://example.com/SPEC-0001-alpha.md)" \
    "[SPEC-0001-alpha.md](../SPEC-0001-alpha.md)" \
    "[SPEC-0001-alpha.md](SPEC-0001-alpha.md) extra"; do
    spec_write_standard_fixture
    python3 - "${spec_index}" "${bad_spec_cell}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "[SPEC-0001-alpha.md](SPEC-0001-alpha.md)"
assert old in s
p.write_text(s.replace(old, sys.argv[2], 1))
PY
    expect_spec_validator_reject \
        "malformed SPEC link cell: ${bad_spec_cell}" \
        "specification cell must be exactly one SPEC link"
done

# Positive documented exception fixture with SPEC-0040/SPEC-0043 and #1404 passes.
spec_write_exception_fixture
expect_spec_validator_accept "documented SPEC-0040/SPEC-0043 exception fixture"

# A stale exception note fails after both allowlisted specs declare Status.
spec_write_exception_fixture
python3 - "${spec_temp_dir}" <<'PY'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
specs = root / "docs/specs"
for name in (
    "SPEC-0040-native-resource-action-schemas.md",
    "SPEC-0043-native-quota-v1.md",
):
    path = specs / name
    text = path.read_text()
    old = "No declared status metadata."
    assert old in text
    path.write_text(text.replace(old, "Status: Accepted", 1))
index = specs / "index.md"
text = index.read_text()
old_cell = "Not declared — bounded metadata follow-up (see note below)"
assert text.count(old_cell) == 2
index.write_text(text.replace(old_cell, "Accepted"))
PY
expect_spec_validator_reject \
    "stale exception note after both specs declare Status" \
    "stale \`## Known metadata follow-ups\` note claims SPEC-0040 status is not declared"

# A resolved follow-up note passes once both allowlisted specs declare Status
# and the index rows agree with those declarations.
spec_write_exception_fixture
python3 - "${spec_temp_dir}" <<'PY'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
specs = root / "docs/specs"
for name in (
    "SPEC-0040-native-resource-action-schemas.md",
    "SPEC-0043-native-quota-v1.md",
):
    path = specs / name
    text = path.read_text()
    old = "No declared status metadata."
    assert old in text
    path.write_text(text.replace(old, "Status: Accepted", 1))
index = specs / "index.md"
text = index.read_text()
old_cell = "Not declared — bounded metadata follow-up (see note below)"
assert text.count(old_cell) == 2
text = text.replace(old_cell, "Accepted")
old_note = text[text.index("## Known metadata follow-ups"):]
assert "have no `Status:` field" in old_note
new_note = (
    "## Known metadata follow-ups\n\n"
    "- **Resolved exception:** `SPEC-0040` and `SPEC-0043` now declare\n"
    "  `Status:` metadata. Tracked by issue "
    "[#1404](https://github.com/o3kio/o3k/issues/1404).\n"
)
index.write_text(text.replace(old_note, new_note, 1))
PY
expect_spec_validator_accept \
    "resolved exception follow-up note after both specs declare Status"

# Each allowlisted spec ID must have its own tied not-declared claim.
spec_write_exception_fixture
python3 - "${spec_index}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = (
    "`SPEC-0040` and\n"
    "  `SPEC-0043` have no `Status:` field and their status is not declared.\n"
    "  Tracked by issue [#1404](https://github.com/o3kio/o3k/issues/1404)."
)
new = (
    "`SPEC-0040` has no `Status:` field and its status is not declared.\n"
    "  `SPEC-0043` is tracked by issue "
    "[#1404](https://github.com/o3kio/o3k/issues/1404)."
)
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_spec_validator_reject \
    "exception note missing tied SPEC-0043 not-declared claim" \
    "must tie a not-declared status claim to SPEC-0043"

# A not-declared claim for one allowlisted ID cannot satisfy the other ID.
spec_write_exception_fixture
python3 - "${spec_index}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = (
    "`SPEC-0040` and\n"
    "  `SPEC-0043` have no `Status:` field and their status is not declared.\n"
    "  Tracked by issue [#1404](https://github.com/o3kio/o3k/issues/1404)."
)
new = (
    "`SPEC-0040` is listed, and\n"
    "  `SPEC-0043` has no `Status:` field and its status is not declared.\n"
    "  Tracked by issue [#1404](https://github.com/o3kio/o3k/issues/1404)."
)
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_spec_validator_reject \
    "exception note misattaches SPEC-0043 claim to SPEC-0040" \
    "must tie a not-declared status claim to SPEC-0040"

# Cross-line invented acceptance wording for an allowlisted spec is rejected.
spec_write_exception_fixture
python3 - "${spec_index}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "Tracked by issue [#1404](https://github.com/o3kio/o3k/issues/1404)."
new = (
    "`SPEC-0040` is\n"
    "  Accepted.\n"
    "  Tracked by issue [#1404](https://github.com/o3kio/o3k/issues/1404)."
)
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_spec_validator_reject \
    "cross-line invented exception acceptance" \
    "invents an acceptance status for SPEC-0040"

# Verb-based acceptance claims, including case and cross-line variants, are
# rejected as invented acceptance for the allowlisted spec.
spec_write_exception_with_extra_note '`SPEC-0040` has Status: Accepted.'
expect_spec_validator_reject \
    "has Status Accepted invented acceptance" \
    "invents an acceptance status for SPEC-0040"

spec_write_exception_with_extra_note '`SPEC-0040` declares Status: Accepted.'
expect_spec_validator_reject \
    "declares Status Accepted invented acceptance" \
    "invents an acceptance status for SPEC-0040"

spec_write_exception_with_extra_note '`SPEC-0040` contains Status: Accepted.'
expect_spec_validator_reject \
    "contains Status Accepted invented acceptance" \
    "invents an acceptance status for SPEC-0040"

spec_write_exception_with_extra_note '`SPEC-0040` NOW HAS STATUS: NORMATIVE.'
expect_spec_validator_reject \
    "uppercase now has Status normative invented acceptance" \
    "invents an acceptance status for SPEC-0040"

spec_write_exception_with_extra_note '`SPEC-0040` has
  Status: Approved.'
expect_spec_validator_reject \
    "cross-line has Status accepted invented acceptance" \
    "invents an acceptance status for SPEC-0040"

# Adverbial, article, adjective, and contrast acceptance wording is rejected
# when tied to an allowlisted spec ID.
spec_write_exception_with_extra_note '`SPEC-0040` is now accepted.'
expect_spec_validator_reject \
    "is now accepted invented acceptance" \
    "invents an acceptance status for SPEC-0040"

spec_write_exception_with_extra_note '`SPEC-0040` has an accepted status.'
expect_spec_validator_reject \
    "has an accepted status invented acceptance" \
    "invents an acceptance status for SPEC-0040"

spec_write_exception_with_extra_note '`SPEC-0040` is currently accepted.'
expect_spec_validator_reject \
    "is currently accepted invented acceptance" \
    "invents an acceptance status for SPEC-0040"

spec_write_exception_with_extra_note '`SPEC-0040` has no status but is accepted.'
expect_spec_validator_reject \
    "has no status but is accepted invented acceptance" \
    "invents an acceptance status for SPEC-0040"

spec_write_exception_with_extra_note '`SPEC-0040` was recently approved.'
expect_spec_validator_reject \
    "was recently approved invented acceptance" \
    "invents an acceptance status for SPEC-0040"

spec_write_exception_with_extra_note '`SPEC-0040` is marked normative.'
expect_spec_validator_reject \
    "is marked normative invented acceptance" \
    "invents an acceptance status for SPEC-0040"

spec_write_exception_with_extra_note '`SPEC-0040` is
  currently marked as
  normative.'
expect_spec_validator_reject \
    "cross-line adverb/adjective invented acceptance" \
    "invents an acceptance status for SPEC-0040"

# Real not-declared note variants with an unrelated Status: assertion remain
# accepted when the not-declared claims are explicitly tied to each ID.
spec_write_exception_fixture
python3 - "${spec_index}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = (
    "`SPEC-0040` and\n"
    "  `SPEC-0043` have no `Status:` field and their status is not declared.\n"
    "  Tracked by issue [#1404](https://github.com/o3kio/o3k/issues/1404)."
)
new = (
    "`SPEC-0040` has no declared `Status:` metadata and `SPEC-0043` lacks a\n"
    "  `Status:` field, and no `Status: accepted` label is inferred.\n"
    "  Tracked by issue [#1404](https://github.com/o3kio/o3k/issues/1404)."
)
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_spec_validator_accept \
    "real not-declared note variants with unrelated Status assertion"

# A non-ID-scoped Status: mention does not trigger false invented acceptance.
spec_write_exception_fixture
python3 - "${spec_index}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "Tracked by issue [#1404](https://github.com/o3kio/o3k/issues/1404)."
new = (
    "Tracked by issue [#1404](https://github.com/o3kio/o3k/issues/1404).\n"
    "  Discussion of a `Status: accepted` label outside this exception is not a\n"
    "  lifecycle declaration."
)
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_spec_validator_accept \
    "non-ID-scoped Status text does not invent acceptance"

# Even in a sentence naming an allowlisted ID, unrelated Status: text is not
# treated as an acceptance declaration for that ID.
spec_write_exception_fixture
python3 - "${spec_index}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "Tracked by issue [#1404](https://github.com/o3kio/o3k/issues/1404)."
new = (
    "Tracked by issue [#1404](https://github.com/o3kio/o3k/issues/1404).\n"
    "  `SPEC-0040` documentation discusses a `Status: accepted` label\n"
    "  elsewhere as a non-declaration example."
)
assert old in s
p.write_text(s.replace(old, new, 1))
PY
expect_spec_validator_accept \
    "ID-scoped acceptance detection ignores unrelated Status text"

# Exception note missing issue #1404 is rejected.
spec_write_exception_fixture
python3 - "${spec_index}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "Tracked by issue [#1404](https://github.com/o3kio/o3k/issues/1404)."
assert old in s
p.write_text(s.replace(old, "Tracked as a follow-up.", 1))
PY
expect_spec_validator_reject \
    "exception note missing #1404 reference" \
    "must reference issue #1404"

# Missing exception note section is rejected.
spec_write_exception_fixture
python3 - "${spec_index}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
start = s.index("## Known metadata follow-ups")
p.write_text(s[:start])
PY
expect_spec_validator_reject \
    "missing Known metadata follow-ups note section" \
    "expected exactly one \`## Known metadata follow-ups\` section"

# Wrong exception declared-status cell is rejected.
spec_write_exception_fixture
python3 - "${spec_index}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "Not declared — bounded metadata follow-up (see note below)"
assert old in s
p.write_text(s.replace(old, "Accepted", 1))
PY
expect_spec_validator_reject \
    "wrong exception declared-status cell" \
    "documented exception spec requires index declared-status cell exactly"

echo "All ADR governance, architecture-boundary, and negative validation checks passed successfully!"
