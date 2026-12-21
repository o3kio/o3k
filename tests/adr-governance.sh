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

# 1a. Summary documents related to proposed (non-normative) sources must keep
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
    "(accepted; superseded-by ADR-0002)"; do
    cp "${temp_dir}/docs/adr/README.md" "${temp_dir}/docs/adr/README.md.valid"
    printf -- '- [ADR-0001](ADR-0001-test-one.md) %s\n' "${annotation}" >> "${temp_dir}/docs/adr/README.md"
    if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
        echo "ERROR: Validator accepted ADR index annotation contradicting metadata: ${annotation}" >&2
        exit 1
    fi
    mv "${temp_dir}/docs/adr/README.md.valid" "${temp_dir}/docs/adr/README.md"
done

# 7a. Table status cells undergo the same lifecycle/supersession validation
# as bullet annotations and cannot bypass it.
cp "${temp_dir}/docs/adr/README.md" "${temp_dir}/docs/adr/README.md.valid"
python3 - "${temp_dir}/docs/adr/README.md" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "| [ADR-0001](ADR-0001-test-one.md) | Test One | Accepted | compute |"
new = "| [ADR-0001](ADR-0001-test-one.md) | Test One | Accepted; superseded by ADR-0002 | compute |"
assert old in s
p.write_text(s.replace(old, new))
PY
if python3 "${repo_root}/scripts/validate-adr-index.py" --root "${temp_dir}" >/dev/null 2>&1; then
    echo "ERROR: Validator accepted contradictory ADR table status cell" >&2
    exit 1
fi
mv "${temp_dir}/docs/adr/README.md.valid" "${temp_dir}/docs/adr/README.md"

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

for annotation in \
    "(superseded by ADR-0002, ADR-0001)" \
    "(superseded by ADR-0002; ADR-0001)" \
    "(superseded by ADR-0002 and ADR-0001)" \
    "(superseded by ADR-0002; supersedes ADR-0001 and ADR-0004)" \
    "(superseded by ADR-0002; supersedes ADR-0001, ADR-0004)"; do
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
