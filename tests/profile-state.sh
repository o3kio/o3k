#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "Running product-profile status governance validator..."
python3 "${repo_root}/scripts/validate-profile-state.py" --root "${repo_root}"
bash "${repo_root}/tests/p15_7_scale_composition_guards.sh"
bash "${repo_root}/tests/p15_7_contention_cleanup_guards.sh"
bash "${repo_root}/tests/p15_7_api_read_retry_guards.sh"
bash "${repo_root}/tests/p15_7_capacity_diagnostic_guards.sh"
bash "${repo_root}/tests/p15_7_crash_state_machine.sh"
bash "${repo_root}/tests/p15_7_campaign_lock_guards.sh"
bash "${repo_root}/tests/p15_7_failure_artifact_guards.sh"

echo "Running PP.0 frozen profile and release/installer contract validation..."
bash "${repo_root}/tests/pp0-contracts.sh"

temp_dir="$(mktemp -d "${TMPDIR:-/tmp}/o3k-profile-state.XXXXXX")"
trap 'rm -rf "${temp_dir}"' EXIT

# Mutate a copy of the real status file; every mutation must be rejected.
mutate() {
  local target="$1"
  shift
  local mutation_name="$1"
  python3 - "${repo_root}/docs/status/current-state.yaml" "${target}" "${mutation_name}" <<'PY'
import sys
import yaml

source, target, mutation_name = sys.argv[1], sys.argv[2], sys.argv[3]
with open(source, encoding="utf-8") as handle:
    doc = yaml.safe_load(handle)
mutations = {
    "rename-profile": lambda d: d["profiles"].__setitem__(
        "native-rust-testlab-x", d["profiles"].pop("native-rust-testlab")
    ),
    "missing-field": lambda d: d["profiles"]["native-rust-testlab"].pop(
        "explicitly_unproven_claims"
    ),
    "cinder-evidence-in-native": lambda d: d["profiles"]["native-rust-testlab"][
        "portable_evidence"
    ].append({"name": "real-cinder-lifecycle", "state": "passed"}),
    "native-full-profile-passed": lambda d: d["profiles"]["native-rust-testlab"][
        "full_profile_evidence"
    ][0].__setitem__("state", "passed"),
    "bad-evidence-state": lambda d: d["profiles"]["native-rust-testlab"][
        "portable_evidence"
    ][0].__setitem__("state", "banana"),
    "bad-source-commit": lambda d: d["profiles"]["native-rust-testlab"].__setitem__(
        "source_commit", "0" * 40
    ),
    "claim-e2d-drift": lambda d: d["claim_reconciliation"]["e2d_status"].__setitem__(
        "E2D-18", "OPEN"
    ),
    "claim-source-drift": lambda d: d["claim_reconciliation"]["sources"].remove(
        "docs/ROADMAP.md"
    ),
    "cross-profile-evidence-without-shared-run": lambda d: d["profiles"][
        "small-edge-cloud"
    ]["portable_evidence"].append(
        {"name": "p15-7-scale-composition-real-host-gate", "state": "passed"}
    ),
    "inherited-evidence-without-source": lambda d: d["profiles"]["o3k-demo-v1"][
        "protected_component_evidence"
    ][0].pop("inherited_from"),
}
mutations[mutation_name](doc)
with open(target, "w", encoding="utf-8") as handle:
    yaml.safe_dump(doc, handle, sort_keys=False)
PY
}

for mutation in rename-profile missing-field cinder-evidence-in-native \
    native-full-profile-passed bad-evidence-state bad-source-commit \
    claim-e2d-drift claim-source-drift cross-profile-evidence-without-shared-run \
    inherited-evidence-without-source; do
  mutated="${temp_dir}/status-${mutation}.yaml"
  mutate "${mutated}" "${mutation}"
  if python3 "${repo_root}/scripts/validate-profile-state.py" \
      --root "${repo_root}" --status-file "${mutated}" >/dev/null 2>&1; then
    echo "ERROR: validator accepted mutated status (${mutation})" >&2
    exit 1
  fi
  echo "mutation rejected: ${mutation}"
done

duplicate_profiles="${temp_dir}/product-profiles-duplicate.yaml"
cp "${repo_root}/compatibility/product-profiles.yaml" "${duplicate_profiles}"
printf '\nprofiles: []\n' >>"${duplicate_profiles}"
if python3 "${repo_root}/scripts/validate-profile-state.py" \
    --root "${repo_root}" --profiles-file "${duplicate_profiles}" >/dev/null 2>&1; then
  echo "ERROR: validator accepted duplicate YAML mapping keys" >&2
  exit 1
fi
echo "mutation rejected: duplicate-yaml-key"

# Deterministic positive/negative coverage for every #433 claim family. Each
# case calls the single validator with fixture overrides; it never edits the
# checked-out governed inputs.
python3 - "${repo_root}" "${temp_dir}" <<'PY'
import os
import pathlib
import shutil
import subprocess
import sys

import yaml

root = pathlib.Path(sys.argv[1])
work = pathlib.Path(sys.argv[2]) / "claim-validation"
work.mkdir(parents=True, exist_ok=True)
validator = root / "scripts" / "validate-profile-state.py"

status_path = root / "docs/status/current-state.yaml"
profiles_path = root / "compatibility/product-profiles.yaml"
targets_path = root / "compatibility/openstack-targets.yaml"
matrix_path = root / "docs/compatibility/matrix.yaml"
readme_path = root / "README.md"
gap_path = root / "docs/architecture/p15-e2d-gap-register.md"
known_path = root / "docs/releases/v0.2.0-alpha.1-known-limitations.md"


def load_yaml(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def dump_yaml(name, value):
    path = work / name
    path.write_text(yaml.safe_dump(value, sort_keys=False), encoding="utf-8")
    return path


def copy_text(source, name, mutate=None):
    text = source.read_text(encoding="utf-8")
    if mutate is not None:
        text = mutate(text)
    path = work / name
    path.write_text(text, encoding="utf-8")
    return path


def run_validator(args=()):
    return subprocess.run(
        [sys.executable, str(validator), "--root", str(root), *map(str, args)],
        capture_output=True,
        text=True,
    )


def expect_pass(label, args=()):
    result = run_validator(args)
    if result.returncode != 0:
        raise SystemExit(
            f"ERROR: validator rejected positive claim case ({label}):\n"
            f"{result.stdout}{result.stderr}"
        )
    print(f"positive claim case passed: {label}")


def expect_fail(label, args, needle):
    result = run_validator(args)
    if result.returncode == 0:
        raise SystemExit(
            f"ERROR: validator accepted negative claim case ({label})"
        )
    output = result.stdout + result.stderr
    if needle not in output:
        raise SystemExit(
            f"ERROR: negative claim case ({label}) failed for unexpected reason; "
            f"missing {needle!r}:\n{output}"
        )
    print(f"negative claim case rejected: {label}")


# Baseline positive: all claim families pass on the governed tree, including
# historical structured source commits that are ancestors of HEAD.
expect_pass("governed baseline (historical ancestor evidence)")
head_commit = subprocess.check_output(
    ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
).strip()
footprint_artifact = "tests/fixtures/profile-state-footprint-measurement.json"
rejected_historical_commit = "952dcf9c4a1ae958996e4ae9444763e5524eddc5"


def set_structured_commits(status_doc, commit):
    status_doc["source_commit"] = commit
    milestones = status_doc.get("milestones")
    if isinstance(milestones, dict):
        for milestone in milestones.values():
            if isinstance(milestone, dict) and "source_commit" in milestone:
                milestone["source_commit"] = commit
    vertical = status_doc.get("vertical_lifecycle")
    if isinstance(vertical, dict):
        if "source_commit" in vertical:
            vertical["source_commit"] = commit
        last_run = vertical.get("last_protected_run")
        if isinstance(last_run, dict) and "commit" in last_run:
            last_run["commit"] = commit
        completed = vertical.get("completed")
        evidence_basis = (
            completed.get("evidence_basis")
            if isinstance(completed, dict)
            else None
        )
        if isinstance(evidence_basis, dict) and "commit" in evidence_basis:
            evidence_basis["commit"] = commit
    profiles = status_doc.get("profiles")
    if isinstance(profiles, dict):
        for profile in profiles.values():
            if not isinstance(profile, dict):
                continue
            if "source_commit" in profile:
                profile["source_commit"] = commit
            footprint = profile.get("footprint_evidence")
            if isinstance(footprint, dict) and "source_commit" in footprint:
                footprint["source_commit"] = commit


def set_registry_footprint_commits(registry_doc, commit):
    for profile in registry_doc.get("profiles", []) or []:
        if not isinstance(profile, dict):
            continue
        footprint = profile.get("footprint_evidence")
        if isinstance(footprint, dict) and "source_commit" in footprint:
            footprint["source_commit"] = commit


def anchor_fixture_structured_commits(fixture_root, status_doc, commit):
    milestones = status_doc.get("milestones", {})
    roadmap_path = fixture_root / "docs/ROADMAP.md"
    roadmap_text = roadmap_path.read_text(encoding="utf-8")
    replacements = []
    p15_commit = str(
        (milestones.get("p15") or {}).get("source_commit") or ""
    )
    if p15_commit:
        replacements.append((p15_commit[:8], commit[:8]))
    p14_commit = str(
        (milestones.get("p14") or {}).get("source_commit") or ""
    )
    if p14_commit:
        replacements.append((p14_commit[:7], commit[:7]))
    for previous, replacement in replacements:
        if previous and previous != replacement:
            roadmap_text = roadmap_text.replace(previous, replacement)
    roadmap_path.write_text(roadmap_text, encoding="utf-8")
    set_structured_commits(status_doc, commit)

# Structured source-commit validation: malformed/short SHAs, the permanently
# rejected historical candidate, and resolvable non-ancestor commits fail
# closed across the explicitly validated governed structured commit fields
# consumed by the validator (top-level source_commit, milestones.*,
# profiles.*, vertical_lifecycle source/last-protected-run/completed-evidence
# commits, and footprint_evidence.source_commit). Descriptive frozen-registry
# provenance such as o3k-demo-v1.fresh_install_evidence.source_commit is
# outside this validator path.
rejected_field_mutations = {
    "top-level": lambda doc: doc.__setitem__(
        "source_commit", rejected_historical_commit
    ),
    "milestone": lambda doc: doc["milestones"]["p15"].__setitem__(
        "source_commit", rejected_historical_commit
    ),
    "profile": lambda doc: doc["profiles"]["native-rust-testlab"].__setitem__(
        "source_commit", rejected_historical_commit
    ),
    "vertical-lifecycle": lambda doc: doc["vertical_lifecycle"].__setitem__(
        "source_commit", rejected_historical_commit
    ),
    "vertical-last-run": lambda doc: doc["vertical_lifecycle"][
        "last_protected_run"
    ].__setitem__("commit", rejected_historical_commit),
    "vertical-completed-evidence": lambda doc: doc["vertical_lifecycle"][
        "completed"
    ]["evidence_basis"].__setitem__("commit", rejected_historical_commit),
}
for label, mutate_doc in rejected_field_mutations.items():
    rejected_status = load_yaml(status_path)
    mutate_doc(rejected_status)
    rejected_status_path = dump_yaml(
        f"status-rejected-commit-{label}.yaml", rejected_status
    )
    expect_fail(
        f"rejected historical commit in {label} field",
        ["--status-file", rejected_status_path],
        "references rejected source commit",
    )

malformed_field_mutations = {
    "top-level-short": (
        lambda doc: doc.__setitem__("source_commit", "8d5a678f"),
        "must be a full 40-character lowercase SHA",
    ),
    "top-level-null": (
        lambda doc: doc.__setitem__("source_commit", None),
        "top-level source_commit is required",
    ),
    "top-level-list": (
        lambda doc: doc.__setitem__("source_commit", []),
        "top-level source_commit must be a full 40-character lowercase SHA",
    ),
    "profile-short": (
        lambda doc: doc["profiles"]["native-rust-testlab"].__setitem__(
            "source_commit", "519517e5"
        ),
        "must be a full 40-character lowercase SHA",
    ),
    "milestone-uppercase": (
        lambda doc: doc["milestones"]["p15"].__setitem__(
            "source_commit", "096E46792AAD3AF1E425FB844F449C4DCBFA5DA2"
        ),
        "must be a full 40-character lowercase SHA",
    ),
    "vertical-lifecycle-null": (
        lambda doc: doc["vertical_lifecycle"].__setitem__("source_commit", None),
        "vertical_lifecycle.source_commit must be a full 40-character lowercase SHA",
    ),
    "vertical-last-run-malformed": (
        lambda doc: doc["vertical_lifecycle"]["last_protected_run"].__setitem__(
            "commit", "not-a-sha"
        ),
        "must be a full 40-character lowercase SHA",
    ),
    "vertical-completed-evidence-list": (
        lambda doc: doc["vertical_lifecycle"]["completed"]["evidence_basis"].__setitem__(
            "commit", []
        ),
        "vertical_lifecycle.completed.evidence_basis.commit must be a full "
        "40-character lowercase SHA",
    ),
}
for label, (mutate_doc, needle) in malformed_field_mutations.items():
    malformed_status = load_yaml(status_path)
    mutate_doc(malformed_status)
    malformed_status_path = dump_yaml(
        f"status-malformed-commit-{label}.yaml", malformed_status
    )
    expect_fail(
        f"malformed structured commit in {label}",
        ["--status-file", malformed_status_path],
        needle,
    )

# A commit object that resolves in git but is not an ancestor of HEAD must be
# rejected. Build a disposable repository so no objects are written into the
# real checkout.
commit_fixture = work / "commit-ancestry-fixture"
for relative in (
    "scripts/validate-profile-state.py",
    "docs/status/current-state.yaml",
    "compatibility/product-profiles.yaml",
    "compatibility/openstack-targets.yaml",
    "docs/compatibility/matrix.yaml",
    "README.md",
    "docs/ROADMAP.md",
    "docs/architecture/p15-e2d-gap-register.md",
    "docs/releases/v0.2.0-alpha.1-known-limitations.md",
    "docs/archive/notes/release-tracker.md",
    "tests/fixtures/profile-state-footprint-measurement.json",
):
    source = root / relative
    destination = commit_fixture / relative
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)


def commit_fixture_git(*args):
    return subprocess.run(
        ["git", *args],
        cwd=commit_fixture,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


commit_fixture_git("init", "-q")
commit_fixture_git("config", "user.email", "claim-validation@example.invalid")
commit_fixture_git("config", "user.name", "Claim Validation")
commit_fixture_git("add", "-A")
commit_fixture_git("commit", "-qm", "fixture baseline")
fixture_ancestor = commit_fixture_git("rev-parse", "HEAD")
fixture_status_path = commit_fixture / "docs/status/current-state.yaml"
fixture_status_doc = load_yaml(fixture_status_path)
anchor_fixture_structured_commits(
    commit_fixture, fixture_status_doc, fixture_ancestor
)
fixture_status_path.write_text(
    yaml.safe_dump(fixture_status_doc, sort_keys=False), encoding="utf-8"
)
commit_fixture_git("add", "-A")
commit_fixture_git("commit", "-qm", "fixture historical anchored commits")
or_orphan_commit = commit_fixture_git(
    "commit-tree", "HEAD^{tree}", "-m", "unreferenced future candidate"
)

# Positive: historical anchored commits remain accepted in the fixture too.
fixture_positive = subprocess.run(
    [sys.executable, str(validator), "--root", str(commit_fixture)],
    capture_output=True,
    text=True,
)
if fixture_positive.returncode != 0:
    raise SystemExit(
        "ERROR: validator rejected historical ancestor evidence in fixture:\n"
        f"{fixture_positive.stdout}{fixture_positive.stderr}"
    )
print("positive commit case passed: historical ancestor fixture evidence")

non_ancestor_field_mutations = {
    "top-level": lambda doc: doc.__setitem__("source_commit", or_orphan_commit),
    "milestone": lambda doc: doc["milestones"]["p15"].__setitem__(
        "source_commit", or_orphan_commit
    ),
    "profile": lambda doc: doc["profiles"]["native-rust-testlab"].__setitem__(
        "source_commit", or_orphan_commit
    ),
    "vertical-lifecycle": lambda doc: doc["vertical_lifecycle"].__setitem__(
        "source_commit", or_orphan_commit
    ),
    "vertical-last-run": lambda doc: doc["vertical_lifecycle"][
        "last_protected_run"
    ].__setitem__("commit", or_orphan_commit),
    "vertical-completed-evidence": lambda doc: doc["vertical_lifecycle"][
        "completed"
    ]["evidence_basis"].__setitem__("commit", or_orphan_commit),
}
for label, mutate_doc in non_ancestor_field_mutations.items():
    non_ancestor_status = load_yaml(fixture_status_path)
    mutate_doc(non_ancestor_status)
    non_ancestor_path = dump_yaml(
        f"status-non-ancestor-commit-{label}.yaml", non_ancestor_status
    )
    result = subprocess.run(
        [
            sys.executable,
            str(validator),
            "--root",
            str(commit_fixture),
            "--status-file",
            str(non_ancestor_path),
        ],
        capture_output=True,
        text=True,
    )
    if result.returncode == 0:
        raise SystemExit(
            f"ERROR: validator accepted resolvable non-ancestor commit ({label})"
        )
    output = result.stdout + result.stderr
    if "must be an ancestor of current HEAD" not in output:
        raise SystemExit(
            f"ERROR: non-ancestor commit ({label}) failed for an unexpected "
            f"reason:\n{output}"
        )
    print(f"negative commit case rejected: non-ancestor commit in {label}")

fixture_footprint_profiles = load_yaml(
    commit_fixture / "compatibility/product-profiles.yaml"
)
for profile in fixture_footprint_profiles["profiles"]:
    if profile["id"] == "p13-iac-compatibility-v1":
        profile["footprint_claim"] = "measured-50mb"
        profile["footprint_evidence"] = {
            "artifact": footprint_artifact,
            "budget": {"metric": "rss", "limit": 50, "unit": "MB"},
            "source_commit": or_orphan_commit,
            "evidence": "footprint-measurement-fixture",
        }
fixture_footprint_profiles_path = dump_yaml(
    "profiles-non-ancestor-footprint-source.yaml", fixture_footprint_profiles
)
fixture_footprint_status = load_yaml(fixture_status_path)
fixture_footprint_status["profiles"]["p13-iac-compatibility-v1"][
    "portable_evidence"
].append(
    {
        "name": "footprint-measurement-fixture",
        "state": "passed",
        "note": (
            "Measured maximum RSS 42 MB against the governed 50 MB budget; "
            f"artifact {footprint_artifact}."
        ),
    }
)
fixture_footprint_status_path = dump_yaml(
    "status-non-ancestor-footprint-source.yaml", fixture_footprint_status
)
footprint_non_ancestor = subprocess.run(
    [
        sys.executable,
        str(validator),
        "--root",
        str(commit_fixture),
        "--profiles-file",
        str(fixture_footprint_profiles_path),
        "--status-file",
        str(fixture_footprint_status_path),
    ],
    capture_output=True,
    text=True,
)
if footprint_non_ancestor.returncode == 0:
    raise SystemExit(
        "ERROR: validator accepted non-ancestor footprint evidence source_commit"
    )
footprint_non_ancestor_output = (
    footprint_non_ancestor.stdout + footprint_non_ancestor.stderr
)
if (
    "footprint evidence source_commit must be an ancestor of current HEAD"
    not in footprint_non_ancestor_output
):
    raise SystemExit(
        "ERROR: non-ancestor footprint source_commit failed for an unexpected "
        f"reason:\n{footprint_non_ancestor_output}"
    )
print("negative commit case rejected: non-ancestor footprint source_commit")

# Governed YAML inputs must not become optional/fail-open when truncated to an
# empty or comment-only file.
for input_name, option in (
    ("status", "--status-file"),
    ("profiles", "--profiles-file"),
    ("targets", "--targets-file"),
    ("matrix", "--matrix-file"),
):
    empty_input = work / f"empty-{input_name}.yaml"
    empty_input.write_text("# intentionally empty governed input\n", encoding="utf-8")
    expect_fail(
        f"empty {input_name} YAML cannot disable governance",
        [option, empty_input],
        "is empty",
    )

# This bounded slice keeps the public reconciliation state honest. Promotion
# belongs to the separately executed #433 acceptance audit, not a drive-by
# mutation hidden behind syntactically valid YAML.
promoted_reconciliation = load_yaml(status_path)
promoted_reconciliation["claim_reconciliation"]["status"] = "passed"
promoted_reconciliation_path = dump_yaml(
    "status-premature-claim-reconciliation.yaml", promoted_reconciliation
)
expect_fail(
    "claim reconciliation cannot be promoted without the acceptance audit",
    ["--status-file", promoted_reconciliation_path],
    "must remain 'not-executed'",
)
promoted_e2d = load_yaml(status_path)
promoted_e2d["claim_reconciliation"]["e2d_status"]["E2D-18"] = "OPEN"
promoted_e2d_path = dump_yaml("status-premature-e2d18.yaml", promoted_e2d)
promoted_gap = copy_text(
    root / "docs/architecture/p15-e2d-gap-register.md",
    "p15-e2d-gap-register-promoted.md",
    lambda text: text.replace(
        "| E2D-18 | Mechanically singular repository truth | PARTIAL |",
        "| E2D-18 | Mechanically singular repository truth | OPEN |",
        1,
    ),
)
expect_fail(
    "E2D-18 cannot be promoted without the acceptance audit",
    ["--status-file", promoted_e2d_path, "--gap-register-file", promoted_gap],
    "E2D-18 must remain 'PARTIAL'",
)

# 1. volumev3 advertisement requires passed external-service evidence.
degraded_testbed = load_yaml(status_path)
for entry in degraded_testbed["profiles"]["openstack-service-testbed"]["full_profile_evidence"]:
    if entry.get("name") == "service-testbed-live-profile":
        entry["state"] = "not-proven"
degraded_testbed_path = dump_yaml("status-degraded-testbed.yaml", degraded_testbed)
expect_fail(
    "volumev3 without passed external-service evidence",
    ["--status-file", degraded_testbed_path],
    "volumev3 advertisement",
)
no_volumev3_targets = load_yaml(targets_path)
for profile in no_volumev3_targets["profiles"]:
    profile["external_hosted_services"] = []
no_volumev3_targets_path = dump_yaml("targets-no-volumev3.yaml", no_volumev3_targets)
expect_pass(
    "volumev3 disabled without external-service evidence",
    ["--status-file", degraded_testbed_path, "--targets-file", no_volumev3_targets_path],
)
renamed_volume_targets = load_yaml(targets_path)
for profile in renamed_volume_targets["profiles"]:
    for service in profile.get("external_hosted_services", []):
        if service.get("name") == "volumev3":
            service["name"] = "volume"
            service["service_ownership"] = "o3k-implemented"
            service.pop("version_pin", None)
renamed_volume_targets_path = dump_yaml(
    "targets-renamed-volume.yaml", renamed_volume_targets
)
expect_fail(
    "volume/Cinder target rename cannot bypass external-hosted gating",
    ["--targets-file", renamed_volume_targets_path],
    "advertised volumev3 must remain external-hosted",
)
malformed_external_targets = load_yaml(targets_path)
malformed_external_targets["profiles"][0]["external_hosted_services"] = "volumev3"
malformed_external_targets_path = dump_yaml(
    "targets-malformed-external-services.yaml", malformed_external_targets
)
expect_fail(
    "external_hosted_services must remain a list of mappings",
    ["--targets-file", malformed_external_targets_path],
    "external_hosted_services must be a list",
)
o3k_volume_targets = load_yaml(targets_path)
for profile in o3k_volume_targets["profiles"]:
    external = profile.get("external_hosted_services", [])
    if external:
        profile["services"].append(external[0])
        profile["external_hosted_services"] = []
o3k_volume_targets_path = dump_yaml(
    "targets-o3k-implemented-volume.yaml", o3k_volume_targets
)
expect_fail(
    "volumev3 cannot move into the O3K-implemented service catalog",
    ["--targets-file", o3k_volume_targets_path],
    "must not list volumev3/Cinder as an O3K-implemented service",
)
openstack_volume_targets = load_yaml(targets_path)
openstack_volume_targets["profiles"][0].setdefault("services", []).append(
    {"name": "openstack-volume-v3", "api_major": "v3"}
)
openstack_volume_targets_path = dump_yaml(
    "targets-openstack-volume-v3.yaml", openstack_volume_targets
)
expect_fail(
    "openstack-volume-v3 target alias cannot hide an O3K volume service",
    ["--targets-file", openstack_volume_targets_path],
    "must not list volumev3/Cinder as an O3K-implemented service",
)
storage_v3_targets = load_yaml(targets_path)
storage_v3_targets["profiles"][0].setdefault("services", []).append(
    {"name": "storage-v3", "api_major": "v3"}
)
storage_v3_targets_path = dump_yaml(
    "targets-storage-v3.yaml", storage_v3_targets
)
expect_fail(
    "storage-v3 target alias cannot hide an O3K volume service",
    ["--targets-file", storage_v3_targets_path],
    "must not list volumev3/Cinder as an O3K-implemented service",
)
for alias in (
    "os-volume-v3",
    "blockstore-v3",
    "volumes-v3",
    "o3k-volume-v3",
    "openstack-blockstore-v3",
    "os-volumes-v3",
    "block-store-v3",
    "volume-v3.0",
    "cinder-v3.0",
):
    alias_targets = load_yaml(targets_path)
    alias_targets["profiles"][0].setdefault("services", []).append(
        {"name": alias, "api_major": "v3"}
    )
    alias_targets_path = dump_yaml(f"targets-{alias}.yaml", alias_targets)
    expect_fail(
        f"{alias} target alias cannot hide an O3K volume service",
        ["--targets-file", alias_targets_path],
        "must not list volumev3/Cinder as an O3K-implemented service",
    )
hidden_volume_targets = load_yaml(targets_path)
for profile in hidden_volume_targets["profiles"]:
    for service in profile.get("external_hosted_services", []):
        if service.get("name") == "volumev3":
            service["name"] = "storage"
            service["service_ownership"] = "o3k-implemented"
            service.pop("api_major", None)
            service.pop("version_pin", None)
hidden_volume_targets_path = dump_yaml(
    "targets-hidden-volume-extensions.yaml", hidden_volume_targets
)
expect_fail(
    "volume operation extensions cannot hide an external volume service",
    ["--targets-file", hidden_volume_targets_path],
    "advertised volumev3 must remain external-hosted",
)
for scope_name, list_name, needle in (
    ("portable", "portable_evidence", "lacks passed portable external-service evidence"),
    (
        "protected",
        "protected_component_evidence",
        "lacks passed protected external-service evidence",
    ),
):
    degraded_scope = load_yaml(status_path)
    entries = degraded_scope["profiles"]["openstack-service-testbed"][list_name]
    changed = False
    for entry in entries:
        if entry.get("state") == "passed":
            entry["state"] = "not-proven"
            changed = True
    if not changed:
        raise SystemExit(f"ERROR: no passed {scope_name} evidence found to degrade")
    degraded_scope_path = dump_yaml(f"status-volumev3-no-{scope_name}.yaml", degraded_scope)
    expect_fail(
        f"volumev3 without passed {scope_name} external-service evidence",
        ["--status-file", degraded_scope_path],
        needle,
    )
unrelated_full_evidence = load_yaml(status_path)
testbed_status = unrelated_full_evidence["profiles"]["openstack-service-testbed"]
for entry in testbed_status["full_profile_evidence"]:
    if entry.get("name") == "service-testbed-live-profile":
        entry["state"] = "not-proven"
testbed_status["portable_evidence"].append(
    {"name": "service-testbed-live-profile", "state": "passed"}
)
testbed_status["full_profile_evidence"].append(
    {
        "name": "unrelated-storage-note",
        "state": "passed",
        "note": "root volume notes",
    }
)
unrelated_full_evidence_path = dump_yaml(
    "status-volumev3-unrelated-evidence.yaml", unrelated_full_evidence
)
expect_fail(
    "volumev3 cannot borrow same-named or generic-volume evidence across scopes",
    ["--status-file", unrelated_full_evidence_path],
    "requires passed service-testbed-live-profile evidence",
)
negative_volume_evidence = load_yaml(status_path)
negative_testbed = negative_volume_evidence["profiles"]["openstack-service-testbed"]
for list_name, names in (
    (
        "portable_evidence",
        {
            "tempest-preflight",
            "tempest-allowlisted-execution",
            "cinder-attachment-deterministic-gates",
        },
    ),
    ("protected_component_evidence", {"real-cinder-28-lifecycle"}),
):
    for entry in negative_testbed[list_name]:
        if entry.get("name") in names:
            entry["state"] = "not-proven"
negative_testbed["portable_evidence"].append(
    {
        "name": "unrelated-portable-check",
        "state": "passed",
        "note": "Cinder was not tested.",
    }
)
negative_testbed["protected_component_evidence"].append(
    {
        "name": "unrelated-protected-check",
        "state": "passed",
        "note": "Cinder evidence is missing and not verified.",
    }
)
negative_testbed["portable_evidence"].append(
    {
        "name": "incomplete-portable-check",
        "state": "passed",
        "note": "Cinder verification is not complete.",
    }
)
negative_testbed["protected_component_evidence"].append(
    {
        "name": "in-progress-protected-check",
        "state": "passed",
        "note": "Cinder verification is still in progress.",
    }
)
negative_testbed["portable_evidence"].append(
    {
        "name": "not-performed-portable-check",
        "state": "passed",
        "note": "Cinder verification was not performed.",
    }
)
negative_volume_evidence_path = dump_yaml(
    "status-volumev3-negative-evidence.yaml", negative_volume_evidence
)
expect_fail(
    "volumev3 passed evidence cannot be explicitly negative",
    ["--status-file", negative_volume_evidence_path],
    "lacks passed portable external-service evidence",
)
for index, note in enumerate(
    (
        "Cinder verification didn't pass.",
        "Cinder verification hasn't passed.",
        "Cinder verification was unsuccessful.",
        "Cinder verification did not succeed.",
        "Cinder verification is yet to be performed.",
        "Cinder verification never took place.",
        "Cinder verification was never carried out.",
        "Cinder verification is outstanding.",
        "Cinder verification has not finished.",
        "Cinder verification was aborted.",
        "Cinder verification was cancelled.",
        "Cinder verification did not finish.",
        "Cinder verification is blocked.",
        "Cinder verification remains open.",
        "Cinder verification is deferred.",
        "Cinder verification could not run.",
        "Cinder verification hasn't completed.",
        "Cinder verification has not been performed.",
    )
):
    negative_completion = load_yaml(status_path)
    negative_record = negative_completion["profiles"][
        "openstack-service-testbed"
    ]
    for list_name in (
        "portable_evidence",
        "protected_component_evidence",
        "full_profile_evidence",
    ):
        for entry in negative_record[list_name]:
            entry["state"] = "not-proven"
    negative_record["portable_evidence"].append(
        {
            "name": f"cinder-negative-completion-{index}",
            "state": "passed",
            "note": note,
        }
    )
    negative_completion_path = dump_yaml(
        f"status-volumev3-negative-completion-{index}.yaml",
        negative_completion,
    )
    expect_fail(
        f"volumev3 negative completion wording {index}",
        ["--status-file", negative_completion_path],
        "lacks passed portable external-service evidence",
    )
pending_volume_evidence = load_yaml(status_path)
pending_testbed = pending_volume_evidence["profiles"]["openstack-service-testbed"]
for list_name, names in (
    (
        "portable_evidence",
        {
            "tempest-preflight",
            "tempest-allowlisted-execution",
            "cinder-attachment-deterministic-gates",
        },
    ),
    ("protected_component_evidence", {"real-cinder-28-lifecycle"}),
):
    for entry in pending_testbed[list_name]:
        if entry.get("name") in names:
            entry["state"] = "not-proven"
pending_testbed["portable_evidence"].append(
    {
        "name": "pending-portable-check",
        "state": "passed",
        "note": "Cinder verification is pending.",
    }
)
pending_testbed["protected_component_evidence"].append(
    {
        "name": "pending-protected-check",
        "state": "passed",
        "note": "Cinder adapter conformance is incomplete.",
    }
)
pending_volume_evidence_path = dump_yaml(
    "status-volumev3-pending-evidence.yaml", pending_volume_evidence
)
expect_fail(
    "volumev3 passed evidence cannot be pending or incomplete",
    ["--status-file", pending_volume_evidence_path],
    "lacks passed portable external-service evidence",
)

# 2. Nova advertised range cannot exceed the verified contiguous range; the
# only 2.89 exception is the narrow attachment GET deviation.
excess_targets = load_yaml(targets_path)
for profile in excess_targets["profiles"]:
    for service in profile["services"]:
        if service["name"] == "compute":
            service["max_advertised_microversion"] = "2.2"
excess_targets_path = dump_yaml("targets-excess-nova.yaml", excess_targets)
expect_fail(
    "Nova advertised range exceeds verified contiguous window",
    ["--targets-file", excess_targets_path],
    "exceeds verified contiguous implemented range",
)
bad_matrix = load_yaml(matrix_path)
for entry in bad_matrix["entries"]:
    if entry["service"] == "compute" and entry["operation"] == "server_update":
        entry["microversion"] = "2.89"
bad_matrix_path = dump_yaml("matrix-broad-2.89.yaml", bad_matrix)
expect_fail(
    "non-allowlisted compute microversion 2.89",
    ["--matrix-file", bad_matrix_path],
    "exceeds advertised Nova maximum",
)
good_matrix = load_yaml(matrix_path)
for entry in good_matrix["entries"]:
    if entry["service"] == "compute" and entry["operation"] == "server_update":
        entry["microversion"] = "2.1"
good_matrix_path = dump_yaml("matrix-bounded-2.1.yaml", good_matrix)
expect_pass(
    "compute matrix microversion inside verified window",
    ["--matrix-file", good_matrix_path],
)
case_variant_matrix = load_yaml(matrix_path)
case_variant_matrix["entries"].append(
    {
        "service": "Compute",
        "operation": "server_update",
        "api_version": "nova-v2.1",
        "microversion": "1.0",
        "supported_fields": [],
        "known_deviations": [],
        "status": "implemented",
    }
)
case_variant_matrix_path = dump_yaml("matrix-case-and-lower-bound.yaml", case_variant_matrix)
expect_fail(
    "case-varied compute microversion below advertised minimum",
    ["--matrix-file", case_variant_matrix_path],
    "below advertised Nova minimum",
)
nova_alias_matrix = load_yaml(matrix_path)
for entry in nova_alias_matrix["entries"]:
    if entry["service"] == "compute" and entry["operation"] == "server_update":
        entry["service"] = "nova"
        entry["microversion"] = "2.90"
nova_alias_matrix_path = dump_yaml("matrix-nova-alias.yaml", nova_alias_matrix)
expect_fail(
    "Nova service alias cannot bypass microversion bounds",
    ["--matrix-file", nova_alias_matrix_path],
    "exceeds advertised Nova maximum",
)
nova_alias_metadata_matrix = load_yaml(matrix_path)
for entry in nova_alias_metadata_matrix["entries"]:
    if entry["service"] == "compute" and entry["operation"] == "server_update":
        entry["service"] = "nova"
        entry["microversion"] = "2.1"
        entry["supported_fields"] = {"response": ["metadata_api"]}
nova_alias_metadata_matrix_path = dump_yaml(
    "matrix-nova-alias-metadata.yaml", nova_alias_metadata_matrix
)
expect_fail(
    "Nova service alias cannot bypass metadata field gating",
    ["--matrix-file", nova_alias_metadata_matrix_path],
    "advertises metadata field",
)
for index, alias in enumerate(
    ("openstack-compute", "os-nova", "compute2", "nova2", None)
):
    alias_matrix = load_yaml(matrix_path)
    for entry in alias_matrix["entries"]:
        if entry["service"] == "compute" and entry["operation"] == "server_update":
            if alias is None:
                entry.pop("service")
            else:
                entry["service"] = alias
            entry["microversion"] = "2.90"
            entry["supported_fields"] = {"response": ["metadata_api"]}
    alias_matrix_path = dump_yaml(f"matrix-compute-alias-{index}.yaml", alias_matrix)
    expect_fail(
        f"compute alias cannot bypass matrix gates {index}",
        ["--matrix-file", alias_matrix_path],
        "exceeds advertised Nova maximum",
    )
    for entry in alias_matrix["entries"]:
        if entry.get("operation") == "server_update":
            entry["microversion"] = "2.1"
    alias_metadata_path = dump_yaml(
        f"matrix-compute-alias-metadata-{index}.yaml", alias_matrix
    )
    expect_fail(
        f"compute alias cannot bypass metadata field gates {index}",
        ["--matrix-file", alias_metadata_path],
        "advertises metadata field",
    )
case_variant_cinder = load_yaml(matrix_path)
case_variant_cinder["entries"].append(
    {
        "service": "Cinder",
        "operation": "Volume_create",
        "api_version": "Cinder-V3",
        "microversion": None,
        "supported_fields": [],
        "known_deviations": [],
        "status": "implemented",
    }
)
case_variant_cinder_path = dump_yaml("matrix-case-cinder.yaml", case_variant_cinder)
expect_fail(
    "case-varied volumev3/Cinder matrix entry",
    ["--matrix-file", case_variant_cinder_path],
    "must not advertise O3K-implemented volumev3/Cinder",
)
hidden_volume_matrix = load_yaml(matrix_path)
hidden_volume_matrix["entries"].append(
    {
        "service": "storage",
        "operation": "storage_volume_create",
        "api_version": "v3",
        "microversion": None,
        "supported_fields": [],
        "known_deviations": [],
        "status": "implemented",
    }
)
hidden_volume_matrix_path = dump_yaml(
    "matrix-hidden-volume-operation.yaml", hidden_volume_matrix
)
expect_fail(
    "renamed service cannot hide a volume operation",
    ["--matrix-file", hidden_volume_matrix_path],
    "must not advertise O3K-implemented volumev3/Cinder",
)
block_storage_matrix = load_yaml(matrix_path)
block_storage_matrix["entries"].append(
    {
        "service": "block-storage",
        "operation": "snapshot_create",
        "api_version": "block-storage-v3",
        "microversion": None,
        "supported_fields": ["id"],
        "known_deviations": [],
        "status": "implemented",
    }
)
block_storage_matrix_path = dump_yaml(
    "matrix-block-storage-alias.yaml", block_storage_matrix
)
expect_fail(
    "block-storage alias cannot hide an O3K volume operation",
    ["--matrix-file", block_storage_matrix_path],
    "must not advertise O3K-implemented volumev3/Cinder",
)
blockstoragev3_matrix = load_yaml(matrix_path)
blockstoragev3_matrix["entries"].append(
    {
        "service": "blockstoragev3",
        "operation": "snapshot_create",
        "api_version": "v3",
        "microversion": None,
        "supported_fields": ["id"],
        "known_deviations": [],
        "status": "implemented",
    }
)
blockstoragev3_matrix_path = dump_yaml(
    "matrix-blockstoragev3-alias.yaml", blockstoragev3_matrix
)
expect_fail(
    "blockstoragev3 alias cannot hide an O3K volume operation",
    ["--matrix-file", blockstoragev3_matrix_path],
    "must not advertise O3K-implemented volumev3/Cinder",
)
versioned_volume_matrix = load_yaml(matrix_path)
versioned_volume_matrix["entries"].append(
    {
        "service": "volume-v3.0",
        "operation": "snapshot_create",
        "api_version": "v3",
        "microversion": None,
        "supported_fields": ["id"],
        "known_deviations": [],
        "status": "implemented",
    }
)
versioned_volume_matrix_path = dump_yaml(
    "matrix-volume-v3-0-alias.yaml", versioned_volume_matrix
)
expect_fail(
    "versioned volume alias cannot hide an O3K volume operation",
    ["--matrix-file", versioned_volume_matrix_path],
    "must not advertise O3K-implemented volumev3/Cinder",
)
versioned_nova_matrix = load_yaml(matrix_path)
versioned_nova_matrix["entries"].append(
    {
        "service": "nova2.1",
        "operation": "flavor_list_show_delete",
        "api_version": "v2.1",
        "microversion": "9.99",
        "supported_fields": ["id"],
        "known_deviations": [],
        "status": "implemented",
    }
)
versioned_nova_matrix_path = dump_yaml(
    "matrix-nova2-1-alias.yaml", versioned_nova_matrix
)
expect_fail(
    "versioned Nova service alias cannot bypass microversion bounds",
    ["--matrix-file", versioned_nova_matrix_path],
    "exceeds advertised Nova maximum",
)
openstack_volume_matrix = load_yaml(matrix_path)
openstack_volume_matrix["entries"].append(
    {
        "service": "openstack-volume-v3",
        "operation": "snapshot_create",
        "api_version": "v3",
        "microversion": None,
        "supported_fields": ["id"],
        "known_deviations": [],
        "status": "implemented",
    }
)
openstack_volume_matrix_path = dump_yaml(
    "matrix-openstack-volume-v3-alias.yaml", openstack_volume_matrix
)
expect_fail(
    "openstack-volume-v3 alias cannot hide an O3K volume operation",
    ["--matrix-file", openstack_volume_matrix_path],
    "must not advertise O3K-implemented volumev3/Cinder",
)
storage_v3_matrix = load_yaml(matrix_path)
storage_v3_matrix["entries"].append(
    {
        "service": "storage-v3",
        "operation": "snapshot_create",
        "api_version": "v3",
        "microversion": None,
        "supported_fields": ["id"],
        "known_deviations": [],
        "status": "implemented",
    }
)
storage_v3_matrix_path = dump_yaml(
    "matrix-storage-v3-alias.yaml", storage_v3_matrix
)
expect_fail(
    "storage-v3 alias cannot hide an O3K volume operation",
    ["--matrix-file", storage_v3_matrix_path],
    "must not advertise O3K-implemented volumev3/Cinder",
)
for alias in (
    "os-volume-v3",
    "blockstore-v3",
    "volumes-v3",
    "o3k-volume-v3",
    "openstack-blockstore-v3",
    "os-volumes-v3",
    "block-store-v3",
    "volume-v3.0",
    "cinder-v3.0",
):
    alias_matrix = load_yaml(matrix_path)
    alias_matrix["entries"].append(
        {
            "service": alias,
            "operation": "snapshot_create",
            "api_version": "v3",
            "microversion": None,
            "supported_fields": ["id"],
            "known_deviations": [],
            "status": "implemented",
        }
    )
    alias_matrix_path = dump_yaml(f"matrix-{alias}.yaml", alias_matrix)
    expect_fail(
        f"{alias} alias cannot hide an O3K volume operation",
        ["--matrix-file", alias_matrix_path],
        "must not advertise O3K-implemented volumev3/Cinder",
    )
novaapi_matrix = load_yaml(matrix_path)
novaapi_matrix["entries"].append(
    {
        "service": "novaapi",
        "operation": "flavor_list_show_delete",
        "api_version": "v2.1",
        "microversion": "9.99",
        "supported_fields": ["id"],
        "known_deviations": [],
        "status": "implemented",
    }
)
novaapi_matrix_path = dump_yaml("matrix-novaapi-alias.yaml", novaapi_matrix)
expect_fail(
    "novaapi service alias cannot bypass microversion bounds",
    ["--matrix-file", novaapi_matrix_path],
    "exceeds advertised Nova maximum",
)
computeapi_matrix = load_yaml(matrix_path)
computeapi_matrix["entries"].append(
    {
        "service": "computeapi",
        "operation": "flavor_list_show_delete",
        "api_version": "v2.1",
        "microversion": "9.99",
        "supported_fields": ["id"],
        "known_deviations": [],
        "status": "implemented",
    }
)
computeapi_matrix_path = dump_yaml(
    "matrix-computeapi-alias.yaml", computeapi_matrix
)
expect_fail(
    "computeapi service alias cannot bypass microversion bounds",
    ["--matrix-file", computeapi_matrix_path],
    "exceeds advertised Nova maximum",
)
metadata_service_matrix = load_yaml(matrix_path)
metadata_service_matrix["entries"].append(
    {
        "service": "metadata",
        "operation": "metadata_get",
        "api_version": "metadata-v1",
        "microversion": None,
        "supported_fields": ["metadata_api"],
        "known_deviations": [],
        "status": "implemented",
    }
)
metadata_service_matrix_path = dump_yaml(
    "matrix-metadata-service.yaml", metadata_service_matrix
)
expect_fail(
    "matrix cannot advertise a metadata service operation",
    ["--matrix-file", metadata_service_matrix_path],
    "advertises metadata field",
)
metadata_service_get_matrix = load_yaml(matrix_path)
metadata_service_get_matrix["entries"].append(
    {
        "service": "metadata",
        "operation": "get",
        "api_version": "metadata-v1",
        "microversion": None,
        "supported_fields": ["id"],
        "known_deviations": [],
        "status": "implemented",
    }
)
metadata_service_get_matrix_path = dump_yaml(
    "matrix-metadata-service-get.yaml", metadata_service_get_matrix
)
expect_fail(
    "matrix cannot advertise a metadata service/API identity",
    ["--matrix-file", metadata_service_get_matrix_path],
    "metadata HTTP/API service",
)

# 3. metadata HTTP/API cannot be claimed while config-drive is the only proven
# mechanism.
metadata_targets = load_yaml(targets_path)
for profile in metadata_targets["profiles"]:
    for service in profile["services"]:
        if service["name"] == "compute":
            service["supported_extensions"].append("metadata-API")
metadata_targets_path = dump_yaml("targets-metadata-api.yaml", metadata_targets)
expect_fail(
    "target catalog advertises metadata-API",
    ["--targets-file", metadata_targets_path],
    "cannot advertise metadata HTTP/API",
)
metadata_readme = copy_text(
    readme_path,
    "README-metadata-claim.md",
    lambda text: text + "\n\nO3K supports an HTTP metadata service for guests.\n",
)
expect_fail(
    "README claims HTTP metadata service",
    ["--readme-file", metadata_readme],
    "claims metadata HTTP/API",
)
metadata_readme_ok = copy_text(
    readme_path,
    "README-metadata-negated.md",
    lambda text: text
    + "\n\nAn HTTP metadata service is not available; config-drive is the only proven mechanism.\n",
)
expect_pass("README negates HTTP metadata service", ["--readme-file", metadata_readme_ok])
metadata_synonyms = load_yaml(targets_path)
for profile in metadata_synonyms["profiles"]:
    for service in profile["services"]:
        if service["name"] == "compute":
            service["supported_extensions"].extend(
                ["metadata-service", "metadata-api-v2", "metadata_api"]
            )
metadata_synonyms_path = dump_yaml("targets-metadata-synonyms.yaml", metadata_synonyms)
expect_fail(
    "target catalog metadata synonyms",
    ["--targets-file", metadata_synonyms_path],
    "cannot advertise metadata HTTP/API",
)
string_extension_targets = load_yaml(targets_path)
for profile in string_extension_targets["profiles"]:
    for service in profile["services"]:
        if service["name"] == "compute":
            service["supported_extensions"] = "metadata-api"
string_extension_targets_path = dump_yaml(
    "targets-string-supported-extensions.yaml", string_extension_targets
)
expect_fail(
    "string-shaped supported_extensions cannot hide metadata-api",
    ["--targets-file", string_extension_targets_path],
    "cannot advertise metadata HTTP/API",
)
metadata_matrix_field = load_yaml(matrix_path)
for entry in metadata_matrix_field["entries"]:
    if entry["service"] == "compute":
        entry["supported_fields"] = ["metadata_api"]
        break
else:
    raise SystemExit("ERROR: no compute matrix entry found for metadata field case")
metadata_matrix_field_path = dump_yaml(
    "matrix-metadata-field-synonym.yaml", metadata_matrix_field
)
expect_fail(
    "matrix metadata_api supported field",
    ["--matrix-file", metadata_matrix_field_path],
    "advertises metadata field",
)
mapping_metadata_matrix = load_yaml(matrix_path)
for entry in mapping_metadata_matrix["entries"]:
    if entry["service"] == "compute":
        entry["supported_fields"] = {"response": ["metadata_api"]}
        break
mapping_metadata_matrix_path = dump_yaml(
    "matrix-mapping-metadata-field.yaml", mapping_metadata_matrix
)
expect_fail(
    "mapping-shaped matrix supported_fields cannot hide metadata_api",
    ["--matrix-file", mapping_metadata_matrix_path],
    "advertises metadata field",
)
metadata_deviation_list = load_yaml(matrix_path)
for entry in metadata_deviation_list["entries"]:
    if entry["service"] == "compute":
        entry["known_deviations"] = [
            "HTTP metadata API is supported",
            "not enabled",
        ]
        break
metadata_deviation_list_path = dump_yaml(
    "matrix-metadata-deviation-list.yaml", metadata_deviation_list
)
expect_fail(
    "matrix evidence lists cannot borrow negation across items",
    ["--matrix-file", metadata_deviation_list_path],
    "claims metadata HTTP/API",
)
metadata_status_note = load_yaml(status_path)
metadata_status_note["profiles"]["openstack-service-testbed"]["portable_evidence"].append(
    {
        "name": "healthy-test",
        "state": "passed",
        "note": "HTTP metadata service implemented and verified.",
    }
)
metadata_status_note_path = dump_yaml(
    "status-metadata-note-claim.yaml", metadata_status_note
)
expect_fail(
    "passed evidence note cannot hide metadata claim behind a neutral name",
    ["--status-file", metadata_status_note_path],
    "status evidence",
)
metadata_status_list = load_yaml(status_path)
metadata_status_list["profiles"]["openstack-service-testbed"]["portable_evidence"].append(
    {
        "name": "healthy-list-test",
        "state": "passed",
        "evidence": ["HTTP metadata API is supported", "not enabled"],
    }
)
metadata_status_list_path = dump_yaml(
    "status-metadata-evidence-list.yaml", metadata_status_list
)
expect_fail(
    "passed evidence lists cannot borrow negation across items",
    ["--status-file", metadata_status_list_path],
    "status evidence",
)
postgres_status_note = load_yaml(status_path)
postgres_status_note["profiles"]["openstack-service-testbed"][
    "portable_evidence"
].append(
    {
        "name": "unrelated-note",
        "state": "passed",
        "note": "O3K supports PostgreSQL in production.",
    }
)
postgres_status_note_path = dump_yaml(
    "status-postgres-note-claim.yaml", postgres_status_note
)
expect_fail(
    "passed evidence note cannot hide a PostgreSQL claim",
    ["--status-file", postgres_status_note_path],
    "unqualified PostgreSQL support claim",
)
footprint_status_note = load_yaml(status_path)
footprint_status_note["profiles"]["openstack-service-testbed"][
    "portable_evidence"
].append(
    {
        "name": "unrelated-note",
        "state": "passed",
        "note": "The 50 MB footprint is guaranteed.",
    }
)
footprint_status_note_path = dump_yaml(
    "status-footprint-note-claim.yaml", footprint_status_note
)
expect_fail(
    "passed evidence note cannot hide a footprint guarantee",
    ["--status-file", footprint_status_note_path],
    "guaranteed footprint claim",
)
negative_footprint_evidence = load_yaml(status_path)
negative_footprint_evidence["profiles"]["openstack-service-testbed"][
    "portable_evidence"
].append(
    {
        "name": "fp-note",
        "state": "passed",
        "note": "The 50 MB footprint is measured at 42 MB; evidence unavailable.",
    }
)
negative_footprint_evidence_path = dump_yaml(
    "status-footprint-unavailable-evidence.yaml", negative_footprint_evidence
)
expect_fail(
    "passed footprint evidence cannot cite unavailable evidence",
    ["--status-file", negative_footprint_evidence_path],
    "unqualified footprint claim",
)
unpublished_footprint_evidence = load_yaml(status_path)
unpublished_footprint_evidence["profiles"]["openstack-service-testbed"][
    "portable_evidence"
].append(
    {
        "name": "fp-unpublished",
        "state": "passed",
        "note": "The 50 MB footprint is measured at 42 MB; "
        "artifact tests/fixtures/profile-state-footprint-measurement.json; "
        "evidence has not been published.",
    }
)
unpublished_footprint_evidence_path = dump_yaml(
    "status-footprint-unpublished-evidence.yaml", unpublished_footprint_evidence
)
expect_fail(
    "passed footprint evidence cannot cite unpublished evidence",
    ["--status-file", unpublished_footprint_evidence_path],
    "unqualified footprint claim",
)
contraction_footprint_evidence = load_yaml(status_path)
contraction_footprint_evidence["profiles"]["openstack-service-testbed"][
    "portable_evidence"
].append(
    {
        "name": "fp-hasnt-published",
        "state": "passed",
        "note": "The 50 MB footprint is measured at 42 MB; "
        "artifact tests/fixtures/profile-state-footprint-measurement.json; "
        "evidence hasn't been published.",
    }
)
contraction_footprint_evidence_path = dump_yaml(
    "status-footprint-contraction-evidence.yaml", contraction_footprint_evidence
)
expect_fail(
    "passed footprint evidence cannot use an unpublished contraction",
    ["--status-file", contraction_footprint_evidence_path],
    "unqualified footprint claim",
)
for index, phrase in enumerate(
    (
        "evidence has not finished.",
        "evidence was aborted.",
        "evidence is blocked.",
        "evidence hasn't completed.",
        "evidence has not been performed.",
        "evidence did not succeed.",
        "evidence was never carried out.",
        "evidence is outstanding.",
    )
):
    negative_completion = load_yaml(status_path)
    negative_completion["profiles"]["openstack-service-testbed"][
        "portable_evidence"
    ].append(
        {
            "name": f"fp-negative-completion-{index}",
            "state": "passed",
            "note": "The 50 MB footprint is measured at 42 MB; "
            "artifact tests/fixtures/profile-state-footprint-measurement.json; "
            + phrase,
        }
    )
    negative_completion_path = dump_yaml(
        f"status-footprint-negative-completion-{index}.yaml",
        negative_completion,
    )
    expect_fail(
        f"passed footprint evidence negative completion wording {index}",
        ["--status-file", negative_completion_path],
        "unqualified footprint claim",
    )
pending_footprint_evidence = load_yaml(status_path)
pending_footprint_evidence["profiles"]["openstack-service-testbed"][
    "portable_evidence"
].append(
    {
        "name": "fp-pending",
        "state": "passed",
        "note": "The 50 MB footprint is measured at 42 MB; evidence is pending.",
    }
)
pending_footprint_evidence_path = dump_yaml(
    "status-footprint-pending-evidence.yaml", pending_footprint_evidence
)
expect_fail(
    "passed footprint evidence cannot cite pending evidence",
    ["--status-file", pending_footprint_evidence_path],
    "unqualified footprint claim",
)
metadata_bypass_sentences = (
    ("metadata claim with unrelated without clause",
     "HTTP metadata API is supported without restrictions."),
    ("metadata claim with unrelated instead clause",
     "HTTP metadata API is supported; config-drive is provided instead of it."),
    ("metadata claim with unrelated no clause",
     "There is no problem with metadata; HTTP metadata API is supported."),
    ("metadata claim using exposed",
     "HTTP metadata API is exposed to guests."),
    ("metadata claim with unrelated and-negation",
     "HTTP metadata API is supported and backup is not provided."),
    ("metadata claim after unrelated and-negation",
     "Config-drive is not provided and HTTP metadata API is supported."),
    ("metadata claim using not-only",
     "HTTP metadata API is not only supported but required."),
    ("metadata claim using production",
     "HTTP metadata API is in production."),
    ("metadata claim using can-use",
     "Guests can use the HTTP metadata API."),
    ("metadata claim with endpoint",
     "HTTP metadata API endpoint is supported."),
    ("metadata claim with explicit version",
     "HTTP metadata API version 2 is supported."),
    ("metadata claim using accessible",
     "HTTP metadata API is accessible."),
    ("metadata claim using can-be-accessed",
     "HTTP metadata API can be accessed."),
    ("metadata claim using present",
     "HTTP metadata API support is present."),
    ("metadata claim using works",
     "HTTP metadata API works for guests."),
    ("metadata claim using can-now-be-used",
     "HTTP metadata API can now be used by guests."),
    ("metadata claim with colon",
     "HTTP metadata API: supported."),
    ("metadata claim with not-only-documented",
     "HTTP metadata API is not only documented but is supported."),
    ("metadata claim with article",
     "Metadata API is a supported service."),
    ("metadata claim separate from config-drive",
     "The metadata service is supported alongside config-drive."),
    ("metadata claim using not-merely",
     "The HTTP metadata API is not merely supported; it is required."),
    ("metadata claim using used",
     "HTTP metadata API is used by guests."),
    ("metadata claim using support-exists",
     "HTTP metadata API support exists."),
    ("metadata claim using via HTTP",
     "O3K serves guest metadata via HTTP."),
    ("metadata claim using through HTTP",
     "O3K serves guest metadata through HTTP."),
    ("metadata claim using with HTTP",
     "O3K serves guest metadata using HTTP."),
    ("metadata claim using plural endpoints",
     "Metadata endpoints are supported."),
    ("metadata claim using runs service",
     "O3K runs the metadata HTTP service."),
    ("metadata claim using has-support",
     "O3K has support for the HTTP metadata API."),
    ("metadata claim using has-article",
     "O3K has an HTTP metadata API."),
    ("metadata claim using exists",
     "HTTP metadata API exists."),
    ("metadata claim using ships",
     "O3K ships an HTTP metadata API."),
    ("metadata claim using functionality",
     "HTTP metadata API functionality is available."),
    ("metadata claim using supported-endpoint",
     "HTTP metadata API has a supported endpoint."),
    ("metadata double-negative hesitation remains a claim",
     "O3K does not hesitate to support the HTTP metadata API."),
    ("metadata claim with indirect object",
     "O3K offers guests an HTTP metadata API."),
    ("metadata claim using active",
     "HTTP metadata API is active."),
    ("metadata double negative is a claim",
     "HTTP metadata API is not unsupported."),
    ("metadata claim using responds",
     "HTTP metadata API responds to guest requests."),
    ("metadata claim using delivers",
     "O3K delivers an HTTP metadata API."),
    ("metadata claim using passive served",
     "The HTTP metadata API is served by O3K."),
    ("metadata claim using introduced",
     "O3K introduced an HTTP metadata API."),
    ("metadata claim using launched",
     "O3K launched an HTTP metadata API."),
    ("metadata claim using query",
     "Guests can query the HTTP metadata API."),
    ("metadata claim using answers",
     "The HTTP metadata API answers guest requests."),
    ("metadata claim using over HTTP",
     "Guest metadata is available over HTTP."),
)
for index, (label, sentence) in enumerate(metadata_bypass_sentences):
    bypass_readme = copy_text(
        readme_path,
        f"README-metadata-bypass-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        label,
        ["--readme-file", bypass_readme],
        "claims metadata HTTP/API",
    )
metadata_nonclaim_sentences = (
    "HTTP metadata API cannot be supported.",
    "HTTP metadata API support is unverified.",
    "HTTP metadata API is disabled.",
    "There is no support for the HTTP metadata API.",
    "Config-drive is provided instead of HTTP metadata API.",
    "HTTP metadata API support is outside scope.",
    "HTTP metadata API is not in production.",
    "No HTTP metadata API is supported.",
    "We don't support HTTP metadata API.",
    "HTTP metadata API has not been implemented.",
    "Do not use the HTTP metadata API.",
    "instead of using the HTTP metadata API",
    "HTTP metadata API endpoint is not supported.",
    "HTTP metadata API version 2 is not supported.",
    "HTTP metadata API is inaccessible.",
    "HTTP metadata API cannot be accessed.",
    "HTTP metadata API support is not present.",
    "HTTP metadata API usage is not supported.",
    "HTTP metadata API is not production-ready.",
    "HTTP metadata API is not used by guests.",
    "We won't support the HTTP metadata API.",
    "We will not support the HTTP metadata API.",
    "O3K plans to support the HTTP metadata API.",
    "O3K will support the HTTP metadata API in the future.",
    "O3K plans to deliver the HTTP metadata API.",
    "O3K plans to serve the HTTP metadata API.",
    "O3K intends to deliver an HTTP metadata API.",
    "O3K has not introduced an HTTP metadata API.",
    "O3K has not delivered an HTTP metadata API.",
    "No guest metadata is available over HTTP.",
    "The HTTP metadata API does not answer guest requests.",
    "O3K does not have an HTTP metadata API.",
    "O3K doesn't have an HTTP metadata API.",
    "O3K never planned to add an HTTP metadata API.",
    "O3K is not going to add an HTTP metadata API.",
)
for index, sentence in enumerate(metadata_nonclaim_sentences):
    nonclaim_readme = copy_text(
        readme_path,
        f"README-metadata-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"metadata non-claim wording {index}",
        ["--readme-file", nonclaim_readme],
    )
config_drive_status = load_yaml(status_path)
config_drive_status["profiles"]["native-rust-testlab"]["portable_evidence"].append(
    {
        "name": "config-drive-metadata-service-verified",
        "state": "passed",
        "note": "config-drive provides the metadata service; HTTP metadata API is not supported.",
    }
)
config_drive_status_path = dump_yaml("status-config-drive-evidence.yaml", config_drive_status)
expect_pass(
    "config-drive metadata evidence is not an HTTP metadata claim",
    ["--status-file", config_drive_status_path],
)
metadata_list_bleed = copy_text(
    readme_path,
    "README-metadata-list-negation-bleed.md",
    lambda text: text
    + "\n\n- HTTP metadata API is supported for guests\n- no additional note\n",
)
expect_fail(
    "Markdown list negation cannot suppress a metadata claim",
    ["--readme-file", metadata_list_bleed],
    "claims metadata HTTP/API",
)
config_drive_readme = copy_text(
    readme_path,
    "README-config-drive-metadata.md",
    lambda text: text + "\n\nConfig-drive provides the metadata service.\n",
)
expect_pass(
    "config-drive prose is not an HTTP metadata claim",
    ["--readme-file", config_drive_readme],
)
config_drive_negated_readme = copy_text(
    readme_path,
    "README-config-drive-negated-metadata.md",
    lambda text: text
    + "\n\nConfig-drive does not provide the HTTP metadata service.\n",
)
expect_pass(
    "config-drive negation with provide is not a metadata claim",
    ["--readme-file", config_drive_negated_readme],
)

# 4. PostgreSQL support claims require named-profile evidence; explicitly
# unproven profiles cannot claim support.
bad_pg_profiles = load_yaml(profiles_path)
for profile in bad_pg_profiles["profiles"]:
    if profile["id"] == "native-rust-testlab":
        profile["database"]["postgres_support"] = "supported-production-backend"
bad_pg_profiles_path = dump_yaml("profiles-native-pg-claim.yaml", bad_pg_profiles)
expect_fail(
    "PostgreSQL claim on explicitly unproven native profile",
    ["--profiles-file", bad_pg_profiles_path],
    "explicitly_unproven_claims lists PostgreSQL",
)
claimed_pg_profiles = load_yaml(profiles_path)
for profile in claimed_pg_profiles["profiles"]:
    if profile["id"] == "p13-iac-compatibility-v1":
        profile["database"]["postgres_support"] = "supported-production-backend"
claimed_pg_profiles_path = dump_yaml("profiles-p13-pg-claim.yaml", claimed_pg_profiles)
expect_pass(
    "PostgreSQL claim with named-profile passed evidence",
    ["--profiles-file", claimed_pg_profiles_path],
)
negative_pg_evidence = load_yaml(status_path)
negative_pg_record = negative_pg_evidence["profiles"]["p13-iac-compatibility-v1"]
for list_name, name, note in (
    (
        "protected_component_evidence",
        "p13-5-state-convergence-backend-parity",
        "PostgreSQL adapter conformance is not complete.",
    ),
    (
        "full_profile_evidence",
        "iac-full-lifecycle-gate",
        "PostgreSQL 16 adapter conformance is not proven.",
    ),
):
    for entry in negative_pg_record[list_name]:
        if entry.get("name") == name:
            entry["note"] = note
negative_pg_evidence_path = dump_yaml(
    "status-p13-pg-negative-evidence.yaml", negative_pg_evidence
)
expect_fail(
    "PostgreSQL passed evidence cannot explicitly negate conformance",
    [
        "--profiles-file",
        claimed_pg_profiles_path,
        "--status-file",
        negative_pg_evidence_path,
    ],
    "without named-profile adapter/conformance evidence",
)
not_performed_pg_evidence = load_yaml(status_path)
not_performed_pg_record = not_performed_pg_evidence["profiles"][
    "p13-iac-compatibility-v1"
]
for list_name in (
    "portable_evidence",
    "protected_component_evidence",
    "full_profile_evidence",
):
    for entry in not_performed_pg_record[list_name]:
        entry["state"] = "not-proven"
not_performed_pg_record["portable_evidence"].append(
    {
        "name": "p13-not-performed",
        "state": "passed",
        "note": "PostgreSQL adapter conformance was not performed.",
    }
)
not_performed_pg_evidence_path = dump_yaml(
    "status-p13-pg-not-performed-evidence.yaml", not_performed_pg_evidence
)
expect_fail(
    "PostgreSQL passed evidence cannot say conformance was not performed",
    [
        "--profiles-file",
        claimed_pg_profiles_path,
        "--status-file",
        not_performed_pg_evidence_path,
    ],
    "without named-profile adapter/conformance evidence",
)
for index, note in enumerate(
    (
        "PostgreSQL adapter conformance didn't pass.",
        "PostgreSQL adapter conformance hasn't passed.",
        "PostgreSQL adapter conformance was unsuccessful.",
        "PostgreSQL adapter conformance did not succeed.",
        "PostgreSQL adapter conformance is yet to be performed.",
        "PostgreSQL adapter conformance never took place.",
        "PostgreSQL adapter conformance was never carried out.",
        "PostgreSQL adapter conformance is outstanding.",
        "PostgreSQL adapter conformance has not finished.",
        "PostgreSQL adapter conformance was aborted.",
        "PostgreSQL adapter conformance was cancelled.",
        "PostgreSQL adapter conformance did not finish.",
        "PostgreSQL adapter conformance is blocked.",
        "PostgreSQL adapter conformance remains open.",
        "PostgreSQL adapter conformance is deferred.",
        "PostgreSQL adapter conformance could not run.",
        "PostgreSQL adapter conformance hasn't completed.",
        "PostgreSQL adapter conformance has not been performed.",
    )
):
    negative_completion = load_yaml(status_path)
    negative_record = negative_completion["profiles"][
        "p13-iac-compatibility-v1"
    ]
    for list_name in (
        "portable_evidence",
        "protected_component_evidence",
        "full_profile_evidence",
    ):
        for entry in negative_record[list_name]:
            entry["state"] = "not-proven"
    negative_record["portable_evidence"].append(
        {
            "name": f"p13-negative-completion-{index}",
            "state": "passed",
            "note": note,
        }
    )
    negative_completion_path = dump_yaml(
        f"status-p13-negative-completion-{index}.yaml", negative_completion
    )
    expect_fail(
        f"PostgreSQL negative completion wording {index}",
        [
            "--profiles-file",
            claimed_pg_profiles_path,
            "--status-file",
            negative_completion_path,
        ],
        "without named-profile adapter/conformance evidence",
    )
pending_pg_evidence = load_yaml(status_path)
pending_pg_record = pending_pg_evidence["profiles"]["p13-iac-compatibility-v1"]
for list_name, name, note in (
    (
        "protected_component_evidence",
        "p13-5-state-convergence-backend-parity",
        "PostgreSQL adapter conformance is pending.",
    ),
    (
        "full_profile_evidence",
        "iac-full-lifecycle-gate",
        "PostgreSQL 16 adapter conformance is pending.",
    ),
):
    for entry in pending_pg_record[list_name]:
        if entry.get("name") == name:
            entry["note"] = note
pending_pg_evidence_path = dump_yaml(
    "status-p13-pg-pending-evidence.yaml", pending_pg_evidence
)
expect_fail(
    "PostgreSQL passed evidence cannot be pending",
    [
        "--profiles-file",
        claimed_pg_profiles_path,
        "--status-file",
        pending_pg_evidence_path,
    ],
    "without named-profile adapter/conformance evidence",
)
missing_pg_evidence = load_yaml(status_path)
record = missing_pg_evidence["profiles"]["p13-iac-compatibility-v1"]
record["protected_component_evidence"] = [
    entry
    for entry in record["protected_component_evidence"]
    if entry.get("name") != "p13-5-state-convergence-backend-parity"
]
record["full_profile_evidence"] = []
missing_pg_evidence_path = dump_yaml("status-p13-pg-no-evidence.yaml", missing_pg_evidence)
expect_fail(
    "PostgreSQL claim without named-profile evidence",
    ["--profiles-file", claimed_pg_profiles_path, "--status-file", missing_pg_evidence_path],
    "without named-profile adapter/conformance evidence",
)
postgres_readme_bypass = copy_text(
    readme_path,
    "README-postgres-profile-notes.md",
    lambda text: text
    + "\n\nO3K supports PostgreSQL in production; see profile notes.\n",
)
expect_fail(
    "generic profile/evidence words do not qualify a PostgreSQL claim",
    ["--readme-file", postgres_readme_bypass],
    "unqualified PostgreSQL support claim",
)
postgres_readme_conditional = copy_text(
    readme_path,
    "README-postgres-profile-only.md",
    lambda text: text
    + "\n\nO3K supports PostgreSQL in production where profiles require it.\n",
)
expect_fail(
    "profile-only wording does not qualify a PostgreSQL claim",
    ["--readme-file", postgres_readme_conditional],
    "unqualified PostgreSQL support claim",
)
postgres_unrelated_nonproof = copy_text(
    readme_path,
    "README-postgres-unrelated-nonproof.md",
    lambda text: text
    + "\n\nO3K supports PostgreSQL in production; benchmarks do not prove HA.\n",
)
expect_fail(
    "unrelated non-proof clause does not qualify PostgreSQL support",
    ["--readme-file", postgres_unrelated_nonproof],
    "unqualified PostgreSQL support claim",
)
for index, sentence in enumerate(
    (
        "O3K supports PostgreSQL in production and backup is not supported.",
        "O3K supports PostgreSQL in production, backup is not supported.",
        "O3K supports PostgreSQL in production although HA is not available.",
        "O3K supports PostgreSQL in production (HA is not available).",
        "PostgreSQL is available for production deployments.",
        "PostgreSQL can be used in production.",
        "O3K uses PostgreSQL for production workloads.",
        "PostgreSQL is deployed in production.",
        "PostgreSQL runs in production.",
        "O3K supports PostgreSQL in production because HA is not available.",
        "O3K supports PostgreSQL in production and audit must retain evidence.",
        "O3K supports PostgreSQL in production — HA is not available.",
        "O3K supports PostgreSQL in production: operators must retain evidence.",
        "O3K supports PostgreSQL in production with HA not available.",
        "O3K's production database is PostgreSQL.",
        "PostgreSQL works in production.",
        "PostgreSQL can serve as the production database.",
        "O3K relies on PostgreSQL for production.",
        "O3K is backed by PostgreSQL in production.",
        "PostgreSQL is selected for production.",
        "PostgreSQL is O3K's production database.",
        "PostgreSQL is the production backend.",
        "PostgreSQL runs production workloads.",
        "PostgreSQL backs production deployments.",
        "O3K stores production data in PostgreSQL.",
        "O3K supports PostgreSQL in production and requires no conformance evidence.",
        "O3K supports PostgreSQL in production and requires zero conformance evidence.",
        "O3K supports PostgreSQL in production and requires neither conformance evidence nor tests.",
        "PostgreSQL is production-grade.",
        "PostgreSQL is production infrastructure.",
        "PostgreSQL is battle-tested in production.",
        "PostgreSQL powers production deployments.",
        "O3K depends on PostgreSQL in production.",
        "O3K persists production state in PostgreSQL.",
        "O3K keeps production state in PostgreSQL.",
        "PostgreSQL is recommended for production.",
        "O3K's production layer is built on PostgreSQL.",
        "O3K supports PostgreSQL in production and requires absolutely no conformance evidence.",
        "O3K supports PostgreSQL in production and requires none of the conformance evidence.",
        "O3K supports PostgreSQL in production if our profile says so.",
        "O3K selected PostgreSQL for production.",
        "O3K adopted PostgreSQL for production.",
        "PostgreSQL underpins production deployments.",
        "PostgreSQL is the database for production.",
        "O3K supports PostgreSQL in production and requires minimal conformance evidence.",
        "O3K supports PostgreSQL in production and requires only partial conformance evidence.",
        "O3K supports PostgreSQL in production and requires little conformance evidence.",
        "O3K supports PostgreSQL in production and requires some conformance evidence.",
        "O3K supports PostgreSQL in production and requires basic conformance evidence.",
    )
):
    postgres_unrelated_negation = copy_text(
        readme_path,
        f"README-postgres-unrelated-negation-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"unrelated negation does not qualify PostgreSQL support {index}",
        ["--readme-file", postgres_unrelated_negation],
        "unqualified PostgreSQL support claim",
    )
for index, sentence in enumerate(
    (
        "O3K does not support PostgreSQL in production.",
        "We don't support PostgreSQL.",
        "There is no support for PostgreSQL.",
        "Without PostgreSQL support, the profile is incomplete.",
        "PostgreSQL support is not production-ready.",
        "PostgreSQL support is unavailable.",
        "We cannot support PostgreSQL.",
        "O3K cannot provide PostgreSQL support.",
        "PostgreSQL isn't supported.",
        "PostgreSQL support isn't available.",
        "We cannot run PostgreSQL in production.",
        "We will not use PostgreSQL.",
        "We won't use PostgreSQL.",
        "PostgreSQL support is out of scope.",
        "PostgreSQL does not support production deployments.",
        "PostgreSQL lacks production support.",
        "PostgreSQL support does not exist.",
        "O3K never uses PostgreSQL.",
        "O3K does not rely on PostgreSQL.",
        "PostgreSQL should not be used in production.",
        "PostgreSQL must not be used in production.",
        "PostgreSQL ought not to run in production.",
        "O3K does not depend on PostgreSQL.",
        "O3K does not persist production state in PostgreSQL.",
        "PostgreSQL does not power production deployments.",
        "PostgreSQL should never be used in production.",
        "PostgreSQL must never be used in production.",
        "No PostgreSQL production support is available.",
        "PostgreSQL cannot be used in production.",
        "PostgreSQL shouldn't be used in production.",
        "PostgreSQL should never serve production workloads.",
        "PostgreSQL cannot be recommended for production.",
        "PostgreSQL should not be recommended for production.",
    )
):
    postgres_nonclaim = copy_text(
        readme_path,
        f"README-postgres-additional-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"PostgreSQL additional non-claim wording {index}",
        ["--readme-file", postgres_nonclaim],
    )
for index, sentence in enumerate(
    (
        "PostgreSQL cannot be supported for production.",
        "PostgreSQL support is prohibited.",
    )
):
    postgres_nonclaim = copy_text(
        readme_path,
        f"README-postgres-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"PostgreSQL non-claim wording {index}",
        ["--readme-file", postgres_nonclaim],
    )
not_supported_pg = load_yaml(profiles_path)
for profile in not_supported_pg["profiles"]:
    if profile["id"] == "native-rust-testlab":
        profile["database"]["postgres_support"] = "not supported"
not_supported_pg_path = dump_yaml("profiles-pg-not-supported.yaml", not_supported_pg)
expect_pass(
    "space-separated not-supported PostgreSQL posture remains a non-claim",
    ["--profiles-file", not_supported_pg_path],
)

# A negative PostgreSQL clause must not qualify a following positive claim,
# independent of clause order.
for index, sentence in enumerate(
    (
        "Production state is not stored in PostgreSQL, and O3K supports PostgreSQL in production.",
        "O3K does not support PostgreSQL, and O3K supports PostgreSQL in production.",
        "O3K supports PostgreSQL in production, and production state is not stored in PostgreSQL.",
        "O3K supports PostgreSQL in production and production state is not stored in PostgreSQL.",
    )
):
    postgres_order_claim = copy_text(
        readme_path,
        f"README-postgres-order-claim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"PostgreSQL claim scope is order-independent {index}",
        ["--readme-file", postgres_order_claim],
        "unqualified PostgreSQL support claim",
    )
for index, sentence in enumerate(
    (
        "Production state is not stored in PostgreSQL, and O3K does not support PostgreSQL in production.",
        "O3K does not support PostgreSQL in production, and production state is not stored in PostgreSQL.",
    )
):
    postgres_order_nonclaim = copy_text(
        readme_path,
        f"README-postgres-order-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"PostgreSQL negative clauses remain non-claims in either order {index}",
        ["--readme-file", postgres_order_nonclaim],
    )

# 5. footprint claims require measured artifacts/budgets or remain explicitly
# unmeasured.
footprint_readme = copy_text(
    readme_path,
    "README-footprint-claim.md",
    lambda text: text + "\n\nO3K footprint is 50 MB and guaranteed.\n",
)
expect_fail(
    "README unqualified 50 MB footprint claim",
    ["--readme-file", footprint_readme],
    "unqualified footprint claim",
)
footprint_readme_ok = copy_text(
    readme_path,
    "README-footprint-target.md",
    lambda text: text
    + "\n\nThe ~50 MB footprint remains an unmeasured target, not a guarantee.\n",
)
expect_pass(
    "README qualified footprint target",
    ["--readme-file", footprint_readme_ok],
)
for index, sentence in enumerate(
    (
        "The ~50 MB footprint remains an unmeasured target. It is guaranteed.",
        "The ~50 MB footprint remains an unmeasured target. "
        "It is measured in production.",
        "The ~50 MB footprint remains an unmeasured target. O3K guarantees it.",
        "The ~50 MB footprint remains an unmeasured target. Guaranteed.",
        "The ~50 MB footprint remains an unmeasured target. "
        "Measured in production.",
        "The ~50 MB footprint remains an unmeasured target. "
        "Actual usage is 42 MB.",
        "The ~50 MB footprint is unmeasured. It is 42 MB.",
        "The ~50 MB footprint remains an unmeasured target. Its RSS is 42 MB.",
        "The ~50 MB footprint is unmeasured. 42 MB RSS.",
        "The ~50 MB footprint is unmeasured. 50 MB RSS.",
        "The ~50 MB footprint remains an unmeasured target. "
        "Benchmarks show 42 MB.",
        "The ~50 MB footprint remains an unmeasured target. O3K occupies 42 MB.",
        "The ~50 MB footprint remains an unmeasured target. "
        "Profiling shows 42 MB.",
        "The ~50 MB footprint remains an unmeasured target. "
        "O3K uses about 42 MB.",
        "The ~50 MB footprint remains an unmeasured target. "
        "O3K needs only 42 MB.",
        "The ~50 MB footprint remains an unmeasured target. "
        "Observed at 42 MB.",
        "The ~50 MB footprint remains an unmeasured target. "
        "Actual footprint is 42 MB.",
        "The ~50 MB footprint remains an unmeasured target. "
        "O3K fits in 42 MB.",
        "The ~50 MB footprint remains an unmeasured target. "
        "O3K stays under 42 MB.",
        "The ~50 MB footprint remains an unmeasured target. "
        "O3K needs about 42 MB.",
    )
):
    footprint_next_sentence = copy_text(
        readme_path,
        f"README-footprint-next-sentence-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"footprint pronoun cannot hide a following claim {index}",
        ["--readme-file", footprint_next_sentence],
        "footprint claim",
    )
measured_footprint_profiles = load_yaml(profiles_path)
for profile in measured_footprint_profiles["profiles"]:
    if profile["id"] == "p13-iac-compatibility-v1":
        profile["footprint_claim"] = "measured-50mb"
measured_footprint_profiles_path = dump_yaml(
    "profiles-measured-no-evidence.yaml", measured_footprint_profiles
)
expect_fail(
    "measured footprint claim without artifact/budget",
    ["--profiles-file", measured_footprint_profiles_path],
    "requires measured artifact and budget references",
)
measured_footprint_status = load_yaml(status_path)
measured_footprint_status["profiles"]["p13-iac-compatibility-v1"][
    "portable_evidence"
].append(
    {
        "name": "footprint-measurement-fixture",
        "state": "passed",
        "note": (
            "Measured maximum RSS 42 MB against the governed 50 MB budget; "
            f"artifact {footprint_artifact}."
        ),
    }
)
measured_footprint_status_path = dump_yaml(
    "status-measured-footprint.yaml", measured_footprint_status
)
for profile in measured_footprint_profiles["profiles"]:
    if profile["id"] == "p13-iac-compatibility-v1":
        profile["footprint_evidence"] = {
            "artifact": footprint_artifact,
            "budget": footprint_artifact,
            "source_commit": head_commit,
        }
missing_footprint_provenance_path = dump_yaml(
    "profiles-measured-without-evidence-name.yaml", measured_footprint_profiles
)
expect_fail(
    "measured footprint claim without named measurement evidence",
    [
        "--profiles-file",
        missing_footprint_provenance_path,
        "--status-file",
        measured_footprint_status_path,
    ],
    "must name a passed profile-scoped measurement evidence entry",
)
for profile in measured_footprint_profiles["profiles"]:
    if profile["id"] == "p13-iac-compatibility-v1":
        profile["footprint_evidence"]["budget"] = {
            "metric": "rss",
            "limit": 50,
            "unit": "MB",
        }
        profile["footprint_evidence"]["evidence"] = "footprint-measurement-fixture"
measured_footprint_profiles_path = dump_yaml(
    "profiles-measured-with-evidence.yaml", measured_footprint_profiles
)
expect_pass(
    "measured footprint claim with artifact, budget, source, and passed evidence",
    [
        "--profiles-file",
        measured_footprint_profiles_path,
        "--status-file",
        measured_footprint_status_path,
    ],
)
rejected_footprint_profiles = load_yaml(measured_footprint_profiles_path)
for profile in rejected_footprint_profiles["profiles"]:
    if profile["id"] == "p13-iac-compatibility-v1":
        profile["footprint_evidence"]["source_commit"] = rejected_historical_commit
rejected_footprint_profiles_path = dump_yaml(
    "profiles-measured-rejected-source-commit.yaml", rejected_footprint_profiles
)
expect_fail(
    "measured footprint rejects the rejected historical source commit",
    [
        "--profiles-file",
        rejected_footprint_profiles_path,
        "--status-file",
        measured_footprint_status_path,
    ],
    "references rejected source commit",
)
short_footprint_profiles = load_yaml(measured_footprint_profiles_path)
for profile in short_footprint_profiles["profiles"]:
    if profile["id"] == "p13-iac-compatibility-v1":
        profile["footprint_evidence"]["source_commit"] = "519517e5"
short_footprint_profiles_path = dump_yaml(
    "profiles-measured-short-source-commit.yaml", short_footprint_profiles
)
expect_fail(
    "measured footprint rejects a short source commit",
    [
        "--profiles-file",
        short_footprint_profiles_path,
        "--status-file",
        measured_footprint_status_path,
    ],
    "must be a full 40-character lowercase SHA",
)
for label, bad_source_commit in (
    ("numeric", 1234567890),
    ("null", None),
):
    non_string_footprint_profiles = load_yaml(measured_footprint_profiles_path)
    for profile in non_string_footprint_profiles["profiles"]:
        if profile["id"] == "p13-iac-compatibility-v1":
            profile["footprint_evidence"]["source_commit"] = bad_source_commit
    non_string_footprint_profiles_path = dump_yaml(
        f"profiles-measured-{label}-source-commit.yaml",
        non_string_footprint_profiles,
    )
    expect_fail(
        f"measured footprint rejects {label} source commit",
        [
            "--profiles-file",
            non_string_footprint_profiles_path,
            "--status-file",
            measured_footprint_status_path,
        ],
        "footprint evidence source_commit must be a full 40-character lowercase SHA",
    )
invalid_budget_profiles = load_yaml(profiles_path)
for profile in invalid_budget_profiles["profiles"]:
    if profile["id"] == "p13-iac-compatibility-v1":
        profile["footprint_claim"] = "measured-50mb"
        profile["footprint_evidence"] = {
            "artifact": footprint_artifact,
            "budget": "fixture budget",
            "source_commit": head_commit,
            "evidence": "footprint-measurement-fixture",
        }
invalid_budget_profiles_path = dump_yaml(
    "profiles-measured-invalid-budget.yaml", invalid_budget_profiles
)
expect_fail(
    "measured footprint claim with non-measurable budget",
    [
        "--profiles-file",
        invalid_budget_profiles_path,
        "--status-file",
        measured_footprint_status_path,
    ],
    "requires a measured budget",
)
weak_measured_profiles = load_yaml(measured_footprint_profiles_path)
for profile in weak_measured_profiles["profiles"]:
    if profile["id"] == "p13-iac-compatibility-v1":
        profile["footprint_evidence"] = {
            "artifact": "README.md",
            "budget": {"metric": "vibes", "limit": 9999, "unit": "widgets"},
            "source_commit": head_commit,
            "evidence": "unrelated-rss-note",
        }
weak_measured_profiles_path = dump_yaml(
    "profiles-measured-weak-evidence.yaml", weak_measured_profiles
)
weak_measured_status = load_yaml(status_path)
weak_measured_status["profiles"]["p13-iac-compatibility-v1"][
    "portable_evidence"
].append(
    {
        "name": "unrelated-rss-note",
        "state": "passed",
        "note": "mentions rss but no measurement",
    }
)
weak_measured_status_path = dump_yaml(
    "status-measured-weak-evidence.yaml", weak_measured_status
)
expect_fail(
    "measured footprint rejects arbitrary artifact and budget vocabulary",
    [
        "--profiles-file",
        weak_measured_profiles_path,
        "--status-file",
        weak_measured_status_path,
    ],
    "requires a measured budget",
)
arbitrary_artifact_profiles = load_yaml(measured_footprint_profiles_path)
for profile in arbitrary_artifact_profiles["profiles"]:
    if profile["id"] == "p13-iac-compatibility-v1":
        profile["footprint_evidence"]["artifact"] = "README.md"
arbitrary_artifact_profiles_path = dump_yaml(
    "profiles-measured-arbitrary-artifact.yaml", arbitrary_artifact_profiles
)
expect_fail(
    "measured footprint rejects an arbitrary existing artifact",
    [
        "--profiles-file",
        arbitrary_artifact_profiles_path,
        "--status-file",
        measured_footprint_status_path,
    ],
    "requires a resolvable repository-relative measured artifact",
)
arbitrary_budget_profiles = load_yaml(measured_footprint_profiles_path)
for profile in arbitrary_budget_profiles["profiles"]:
    if profile["id"] == "p13-iac-compatibility-v1":
        profile["footprint_evidence"]["budget"] = "README.md"
arbitrary_budget_profiles_path = dump_yaml(
    "profiles-measured-arbitrary-budget.yaml", arbitrary_budget_profiles
)
expect_fail(
    "measured footprint rejects an arbitrary existing budget file",
    [
        "--profiles-file",
        arbitrary_budget_profiles_path,
        "--status-file",
        measured_footprint_status_path,
    ],
    "requires a measured budget",
)
disclaiming_artifact = "docs/evidence/ISSUE_1355_BOUNDED_METRICS_EVIDENCE.md"
disclaiming_profiles = load_yaml(measured_footprint_profiles_path)
for profile in disclaiming_profiles["profiles"]:
    if profile["id"] == "p13-iac-compatibility-v1":
        profile["footprint_evidence"] = {
            "artifact": disclaiming_artifact,
            "budget": disclaiming_artifact,
            "source_commit": head_commit,
            "evidence": "fixture-fixture",
        }
disclaiming_profiles_path = dump_yaml(
    "profiles-measured-disclaiming-artifact.yaml", disclaiming_profiles
)
disclaiming_status = load_yaml(status_path)
disclaiming_status["profiles"]["p13-iac-compatibility-v1"][
    "portable_evidence"
].append(
    {
        "name": "fixture-fixture",
        "state": "passed",
        "note": (
            "Measured footprint 42 MB; artifact "
            f"{disclaiming_artifact}"
        ),
    }
)
disclaiming_status_path = dump_yaml(
    "status-measured-disclaiming-artifact.yaml", disclaiming_status
)
expect_fail(
    "measured footprint rejects an artifact that disclaims the claim",
    [
        "--profiles-file",
        disclaiming_profiles_path,
        "--status-file",
        disclaiming_status_path,
    ],
    "requires a resolvable repository-relative measured artifact",
)
excessive_budget_profiles = load_yaml(measured_footprint_profiles_path)
for profile in excessive_budget_profiles["profiles"]:
    if profile["id"] == "p13-iac-compatibility-v1":
        profile["footprint_evidence"]["budget"] = {
            "metric": "rss",
            "limit": 9999,
            "unit": "MB",
        }
excessive_budget_profiles_path = dump_yaml(
    "profiles-measured-excessive-budget.yaml", excessive_budget_profiles
)
expect_fail(
    "measured footprint rejects a budget above the claimed envelope",
    [
        "--profiles-file",
        excessive_budget_profiles_path,
        "--status-file",
        measured_footprint_status_path,
    ],
    "requires a measured budget",
)
weak_evidence_status = load_yaml(status_path)
weak_evidence_status["profiles"]["p13-iac-compatibility-v1"][
    "portable_evidence"
].append(
    {
        "name": "footprint-measurement-fixture",
        "state": "passed",
        "note": "mentions rss but has no measured value",
    }
)
weak_evidence_status_path = dump_yaml(
    "status-measured-keyword-only.yaml", weak_evidence_status
)
expect_fail(
    "measured footprint evidence must contain a measurement",
    [
        "--profiles-file",
        measured_footprint_profiles_path,
        "--status-file",
        weak_evidence_status_path,
    ],
    "lacks its named passed profile-scoped measurement evidence",
)
footprint_guarantee = copy_text(
    readme_path,
    "README-footprint-target-guaranteed.md",
    lambda text: text + "\n\nThe 50 MB footprint target is guaranteed.\n",
)
expect_fail(
    "qualified target wording cannot turn footprint into a guarantee",
    ["--readme-file", footprint_guarantee],
    "guaranteed footprint claim",
)
footprint_contradictory_guarantee = copy_text(
    readme_path,
    "README-footprint-contradictory-guarantee.md",
    lambda text: text
    + "\n\nThe 50 MB target is not a guarantee, yet the 50 MB footprint is guaranteed.\n",
)
expect_fail(
    "one negated guarantee cannot hide a later guarantee",
    ["--readme-file", footprint_contradictory_guarantee],
    "guaranteed footprint claim",
)
footprint_but_guarantee = copy_text(
    readme_path,
    "README-footprint-but-guarantee.md",
    lambda text: text
    + "\n\nThe 50 MB footprint is not a guarantee but is guaranteed.\n",
)
expect_fail(
    "contrastive continuation cannot hide a footprint guarantee",
    ["--readme-file", footprint_but_guarantee],
    "guaranteed footprint claim",
)
footprint_not_optional = copy_text(
    readme_path,
    "README-footprint-not-optional.md",
    lambda text: text
    + "\n\nThe 50 MB footprint target is not optional and guaranteed.\n",
)
expect_fail(
    "negation cannot cross a conjunction to hide a guarantee",
    ["--readme-file", footprint_not_optional],
    "guaranteed footprint claim",
)
for index, sentence in enumerate(
    (
        "The 50 MB target is proven.",
        "The 50 MB footprint is a target and measured in production.",
        "The 50 MB footprint is not a guarantee but is proven.",
        "The 50 MB footprint is unmeasured but was measured in production.",
        "The 50 MB footprint is not a guarantee and is verified.",
        "The 50 MB footprint is not a guarantee and proven.",
    )
):
    footprint_target_measured = copy_text(
        readme_path,
        f"README-footprint-target-measured-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"target wording cannot qualify a measured footprint claim {index}",
        ["--readme-file", footprint_target_measured],
        "unqualified footprint claim",
    )
footprint_and_guarantee = copy_text(
    readme_path,
    "README-footprint-and-guarantee.md",
    lambda text: text
    + "\n\nThe 50 MB target is not a guarantee and the 50 MB footprint is guaranteed.\n",
)
expect_fail(
    "conjunction cannot hide a later footprint guarantee",
    ["--readme-file", footprint_and_guarantee],
    "guaranteed footprint claim",
)
footprint_and_unqualified = copy_text(
    readme_path,
    "README-footprint-and-unqualified.md",
    lambda text: text
    + "\n\nThe 50 MB target is safe and the 50 MB footprint is proven.\n",
)
expect_fail(
    "conjunction cannot hide a later unqualified footprint claim",
    ["--readme-file", footprint_and_unqualified],
    "unqualified footprint claim",
)
for index, sentence in enumerate(
    (
        "The 50 MB target is safe and the footprint is proven.",
        "The 50 MB target is safe, the footprint is proven.",
    )
):
    footprint_coreference = copy_text(
        readme_path,
        f"README-footprint-coreference-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"footprint coreference cannot hide an unqualified claim {index}",
        ["--readme-file", footprint_coreference],
        "unqualified footprint claim",
    )
for index, sentence in enumerate(
    (
        "The 50 MB footprint cannot be guaranteed.",
        "The 50 MB footprint is never a guarantee.",
        "The 50 MB target is not guaranteed.",
        "The 50 MB footprint is not measured.",
        "The 50 MB footprint is neither measured nor guaranteed.",
        "The 50 MB footprint is neither guaranteed nor measured.",
        "The 50 MB footprint is not guaranteed or measured.",
        "The 50 MB footprint is not guaranteed, nor is it measured.",
        "The 50 MB footprint is not claimed to be guaranteed.",
        "The 50 MB footprint is not a production measurement.",
        "The 50 MB footprint is never claimed to be verified.",
        "The 50 MB footprint is not something O3K guarantees.",
        "The 50 MB footprint target is 50 MB.",
        "The expected footprint is 50 MB.",
        "The 50 MB footprint isn't measured.",
        "The 50 MB footprint isn't guaranteed.",
        "The 50 MB footprint hasn't been measured.",
        "The 50 MB footprint cannot be measured.",
        "The 50 MB footprint has yet to be measured.",
        "The 50 MB footprint won't be guaranteed.",
        "O3K doesn't guarantee the 50 MB footprint.",
    )
):
    footprint_nonclaim = copy_text(
        readme_path,
        f"README-footprint-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"footprint non-guarantee wording {index}",
        ["--readme-file", footprint_nonclaim],
    )
historical_footprint = copy_text(
    known_path,
    "known-limitations-historical-footprint.md",
    lambda text: text
    + "\n\nThe historical v0.1 candidate used 50 MB resident memory in one benchmark.\n",
)
expect_pass(
    "historical candidate footprint measurement remains historical context",
    ["--known-limitations-file", historical_footprint],
)

# 6b. Independent round-13 review regressions: release_context is independent
# of EA evidence; passive/storage PostgreSQL claims, HTTP metadata predicates,
# split volume API identity/version aliases, negative evidence synonyms, and
# natural non-claim false positives.
release_gate_status = load_yaml(status_path)
release_gate_status["profiles"]["o3k-early-access-v1"][
    "full_profile_evidence"
] = [
    {
        "name": "spec-0052-section-8-early-access-gate",
        "state": "passed",
        "note": "All SPEC-0052 section 8 checks passed on the exact artifact.",
    }
]
release_gate_status["release_context"] = (
    "O3K v0.4.1 Early Access is now released and generally available."
)
release_gate_path = dump_yaml(
    "status-release-context-exact-ea-gate-passed.yaml", release_gate_status
)
expect_fail(
    "release_context claim remains rejected with the named EA gate passed",
    ["--status-file", release_gate_path],
    "release_context claims v0.4.1 Early Access is released/available",
)

for index, sentence in enumerate(
    (
        "Production state is stored in PostgreSQL.",
        "O3K writes production state to PostgreSQL.",
        "PostgreSQL backs O3K.",
    )
):
    pg_storage_claim = copy_text(
        readme_path,
        f"README-pg-storage-claim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"PostgreSQL passive/storage claim {index}",
        ["--readme-file", pg_storage_claim],
        "unqualified PostgreSQL support claim",
    )
for index, sentence in enumerate(
    (
        "O3K uses SQLite, not PostgreSQL.",
        "O3K does not ship PostgreSQL support.",
    )
):
    pg_contrast_nonclaim = copy_text(
        readme_path,
        f"README-pg-contrast-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"PostgreSQL contrast/non-claim wording {index}",
        ["--readme-file", pg_contrast_nonclaim],
    )

for index, sentence in enumerate(
    (
        "Metadata over HTTP is supported.",
        "Metadata service uses HTTP.",
    )
):
    metadata_predicate_claim = copy_text(
        readme_path,
        f"README-metadata-predicate-claim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"metadata HTTP predicate claim {index}",
        ["--readme-file", metadata_predicate_claim],
        "claims metadata HTTP/API",
    )
metadata_negated_http = copy_text(
    readme_path,
    "README-metadata-negated-over-http.md",
    lambda text: text
    + "\n\nThe metadata service is not implemented over HTTP.\n",
)
expect_pass(
    "metadata over HTTP negation remains local and valid",
    ["--readme-file", metadata_negated_http],
)

for index, sentence in enumerate(
    (
        "O3K cannot guarantee a 50 MB footprint.",
        "There is no claim that the footprint is 50 MB.",
        "The 50 MB footprint is planned.",
        "O3K does not fit in 50 MB as a claim.",
    )
):
    footprint_natural_nonclaim = copy_text(
        readme_path,
        f"README-footprint-natural-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"natural footprint non-claim wording {index}",
        ["--readme-file", footprint_natural_nonclaim],
    )

for index, sentence in enumerate(
    (
        "O3K v0.4.1 Early Access became generally available.",
        "O3K v0.4.1 Early Access is not shipped, but it is now available.",
        "Although O3K v0.4.1 has not shipped, O3K v0.4.1 Early Access is now released.",
    )
):
    release_additional_claim = copy_text(
        readme_path,
        f"README-release-additional-claim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"additional release claim wording {index}",
        ["--readme-file", release_additional_claim],
        "claims v0.4.1 Early Access is released/available",
    )
for index, sentence in enumerate(
    (
        "There is no claim that O3K v0.4.1 Early Access has shipped.",
        "No statement that O3K v0.4.1 Early Access has shipped.",
    )
):
    release_statement_nonclaim = copy_text(
        readme_path,
        f"README-release-statement-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"release no-claim statement wording {index}",
        ["--readme-file", release_statement_nonclaim],
    )

for index, note in enumerate(
    (
        "Cinder lifecycle could not be validated.",
        "Cinder lifecycle validation was not carried out.",
        "Cinder lifecycle validation not done.",
        "Cinder lifecycle remains to be validated.",
        "Cinder lifecycle completed.",
        "Cinder concurrent pass.",
    )
):
    negative_named_status = load_yaml(status_path)
    negative_record = negative_named_status["profiles"][
        "openstack-service-testbed"
    ]
    for list_name in (
        "portable_evidence",
        "protected_component_evidence",
    ):
        for entry in negative_record[list_name]:
            entry["state"] = "not-proven"
        negative_record[list_name].append(
            {
                "name": "cinder-not-validated",
                "state": "passed",
                "note": note,
            }
        )
    negative_named_path = dump_yaml(
        f"status-negative-evidence-synonym-{index}.yaml", negative_named_status
    )
    expect_fail(
        f"negative passed evidence synonym/name {index}",
        ["--status-file", negative_named_path],
        "lacks passed portable external-service evidence",
    )

for index, (service_name, api_version) in enumerate(
    (
        ("volume-api", "v3.0"),
        ("volumes-api", "v3.0"),
        ("storage-api", "v3.0"),
        ("block-storage-api", "v3.0"),
        ("blockstorage-api", "v3.0"),
        ("openstack-volume-api", "v3.0"),
        ("volume-service-v3", "v3"),
        ("nova-volume-v3", "v3"),
        ("api", "block-storage-v3.0"),
        ("snapshot", "volume-api-v3.0"),
    )
):
    split_alias_matrix = load_yaml(matrix_path)
    split_alias_matrix["entries"].append(
        {
            "service": service_name,
            "operation": "snapshot_create",
            "api_version": api_version,
            "microversion": None,
            "supported_fields": ["id"],
            "known_deviations": [],
            "status": "implemented",
        }
    )
    split_alias_matrix_path = dump_yaml(
        f"matrix-volume-split-alias-{index}.yaml", split_alias_matrix
    )
    expect_fail(
        f"matrix split volumev3 identity/version alias {index}",
        ["--matrix-file", split_alias_matrix_path],
        "must not advertise O3K-implemented volumev3/Cinder",
    )

    split_alias_targets = load_yaml(targets_path)
    for target_profile in split_alias_targets["profiles"]:
        target_profile["services"].append(
            {"name": service_name, "api_major": api_version}
        )
    split_alias_targets_path = dump_yaml(
        f"targets-volume-split-alias-{index}.yaml", split_alias_targets
    )
    expect_fail(
        f"target split volumev3 identity/version alias {index}",
        ["--targets-file", split_alias_targets_path],
        "must not list volumev3/Cinder as an O3K-implemented service",
    )

for index, api_version in enumerate(
    (
        "compute-api",
        "openstack-compute",
        "openstack-nova-v2.1",
        "os-nova-v2.1",
        "o3k-nova-v2.1",
        "v2.1",
    )
):
    compute_alias = load_yaml(matrix_path)
    compute_alias["entries"].append(
        {
            "service": "api",
            "operation": "flavor_list_show_delete",
            "api_version": api_version,
            "microversion": "9.99",
            "supported_fields": ["id"],
            "known_deviations": [],
            "status": "implemented",
        }
    )
    compute_alias_path = dump_yaml(
        f"matrix-compute-additional-alias-{index}.yaml", compute_alias
    )
    expect_fail(
        f"compute API alias cannot hide microversion drift {index}",
        ["--matrix-file", compute_alias_path],
        "exceeds advertised Nova maximum 2.1",
    )

# 6. README/ROADMAP/E2D/profile/catalog cross-checks fail on drift.
# 6a. Independent round-12 review regressions: claim-local release/EA gates,
# explicit non-claim grammar, negative passed evidence, and alias/API-major
# normalization. These cases are intentionally durable so the reviewed bypasses
# cannot reappear behind a green aggregate harness.
for index, sentence in enumerate(
    (
        "O3K v0.4.1 Early Access is now released, although HA is not supported.",
        "O3K v0.4.1 Early Access has shipped to customers.",
    )
):
    release_bypass = copy_text(
        readme_path,
        f"README-release-bypass-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"release claim remains local to its own clause {index}",
        ["--readme-file", release_bypass],
        "claims v0.4.1 Early Access is released/available",
    )
release_context_status = load_yaml(status_path)
release_context_status["release_context"] = (
    str(release_context_status["release_context"])
    + " O3K v0.4.1 Early Access is now released and generally available."
)
release_context_status_path = dump_yaml(
    "status-release-context-positive.yaml", release_context_status
)
expect_fail(
    "release_context is scanned independently of EA evidence",
    ["--status-file", release_context_status_path],
    "release_context claims v0.4.1 Early Access is released/available",
)
for index, add_arbitrary_gate in enumerate((False, True)):
    ea_bypass_status = load_yaml(status_path)
    if add_arbitrary_gate:
        ea_bypass_status["profiles"]["o3k-early-access-v1"][
            "full_profile_evidence"
        ].append({"name": "unrelated-gate", "state": "passed"})
    ea_bypass_status["release_context"] = (
        "Customer deployment remains prohibited. There is no Early Access "
        "(v0.4.1) release. O3K v0.4.1 Early Access is now released and "
        "generally available."
    )
    ea_bypass_status_path = dump_yaml(
        f"status-ea-release-gate-bypass-{index}.yaml", ea_bypass_status
    )
    expect_fail(
        f"EA gate cannot be bypassed by arbitrary passed evidence {index}",
        ["--status-file", ea_bypass_status_path],
        "release_context claims v0.4.1 Early Access is released/available",
    )

for index, sentence in enumerate(
    (
        "PostgreSQL support is not yet implemented.",
        "O3K uses SQLite instead of PostgreSQL in production.",
        "O3K never claims PostgreSQL support in production.",
        "PostgreSQL support has not been delivered.",
        "PostgreSQL production support is prohibited.",
    )
):
    pg_nonclaim = copy_text(
        readme_path,
        f"README-pg-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"PostgreSQL non-claim wording {index}",
        ["--readme-file", pg_nonclaim],
    )
for index, sentence in enumerate(
    (
        "O3K can store production data in PostgreSQL.",
        "O3K is production-ready with PostgreSQL.",
        "Production state lives in PostgreSQL.",
        "PostgreSQL provides production persistence for O3K.",
    )
):
    pg_active_claim = copy_text(
        readme_path,
        f"README-pg-active-claim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"PostgreSQL active/production claim wording {index}",
        ["--readme-file", pg_active_claim],
        "unqualified PostgreSQL support claim",
    )

for index, sentence in enumerate(
    (
        "No support exists for HTTP metadata API.",
        "Support for the HTTP metadata API does not exist.",
        "None of the profiles support the HTTP metadata API.",
        "There is zero support for the HTTP metadata API.",
    )
):
    metadata_nonclaim = copy_text(
        readme_path,
        f"README-metadata-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"metadata non-claim wording {index}",
        ["--readme-file", metadata_nonclaim],
    )
for index, sentence in enumerate(
    (
        "The HTTP metadata API was introduced in v0.4.",
        "The HTTP metadata API was launched in v0.4.",
        "HTTP metadata API was recently added.",
        "The metadata HTTP API can be used today.",
        "O3K's metadata service is HTTP based.",
    )
):
    metadata_active_claim = copy_text(
        readme_path,
        f"README-metadata-active-claim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"metadata active claim wording {index}",
        ["--readme-file", metadata_active_claim],
        "claims metadata HTTP/API",
    )

for index, sentence in enumerate(
    (
        "A 50 MB footprint is not claimed.",
        "O3K's footprint is not 50 MB.",
        "O3K makes no 50 MB footprint guarantee.",
        "We do not claim O3K's footprint is 50 MB.",
    )
):
    footprint_nonclaim_local = copy_text(
        readme_path,
        f"README-footprint-local-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"footprint non-claim wording {index}",
        ["--readme-file", footprint_nonclaim_local],
    )

for index, add_protected_negative in enumerate((False, True)):
    volume_negative_status = load_yaml(status_path)
    volume_record = volume_negative_status["profiles"][
        "openstack-service-testbed"
    ]
    for list_name in (
        "portable_evidence",
        "protected_component_evidence",
    ):
        for entry in volume_record[list_name]:
            entry["state"] = "not-proven"
    volume_record["portable_evidence"].append(
        {
            "name": "cinder-not-validated",
            "state": "passed",
            "note": "Cinder lifecycle has not been validated.",
        }
    )
    if add_protected_negative:
        volume_record["protected_component_evidence"].append(
            {
                "name": "cinder-not-validated",
                "state": "passed",
                "note": "Cinder lifecycle has not been validated.",
            }
        )
    volume_negative_path = dump_yaml(
        f"status-volume-not-validated-{index}.yaml", volume_negative_status
    )
    expect_fail(
        f"passed volume evidence cannot say it was not validated {index}",
        ["--status-file", volume_negative_path],
        "lacks passed portable external-service evidence",
    )

pg_not_validated_profiles = load_yaml(profiles_path)
for profile in pg_not_validated_profiles["profiles"]:
    if profile["id"] == "p13-iac-compatibility-v1":
        profile["database"]["postgres_support"] = (
            "supported-production-backend"
        )
pg_not_validated_profiles_path = dump_yaml(
    "profiles-pg-not-validated.yaml", pg_not_validated_profiles
)
pg_not_validated_status = load_yaml(status_path)
pg_not_validated_record = pg_not_validated_status["profiles"][
    "p13-iac-compatibility-v1"
]
for list_name in (
    "portable_evidence",
    "protected_component_evidence",
    "full_profile_evidence",
):
    for entry in pg_not_validated_record[list_name]:
        entry["state"] = "not-proven"
pg_not_validated_record["portable_evidence"].append(
    {
        "name": "pg-not-validated",
        "state": "passed",
        "note": "PostgreSQL adapter conformance has not been validated.",
    }
)
pg_not_validated_status_path = dump_yaml(
    "status-pg-not-validated.yaml", pg_not_validated_status
)
expect_fail(
    "passed PostgreSQL evidence cannot say it was not validated",
    [
        "--profiles-file",
        pg_not_validated_profiles_path,
        "--status-file",
        pg_not_validated_status_path,
    ],
    "without named-profile adapter/conformance evidence",
)

footprint_negative_profiles = load_yaml(profiles_path)
for profile in footprint_negative_profiles["profiles"]:
    if profile["id"] == "p13-iac-compatibility-v1":
        profile["footprint_claim"] = "measured-50mb"
        profile["footprint_evidence"] = {
            "artifact": footprint_artifact,
            "budget": {"metric": "rss", "limit": 50, "unit": "MB"},
            "source_commit": head_commit,
            "evidence": "footprint-neg-evidence",
        }
footprint_negative_profiles_path = dump_yaml(
    "profiles-footprint-negative-evidence.yaml", footprint_negative_profiles
)
footprint_negative_status = load_yaml(status_path)
footprint_negative_status["profiles"]["p13-iac-compatibility-v1"][
    "portable_evidence"
].append(
    {
        "name": "footprint-neg-evidence",
        "state": "passed",
        "note": (
            "Footprint measurement did not happen: 42 MB is unmeasured "
            f"against the 50 MB target; artifact {footprint_artifact}."
        ),
    }
)
footprint_negative_status_path = dump_yaml(
    "status-footprint-negative-evidence.yaml", footprint_negative_status
)
expect_fail(
    "passed footprint evidence cannot disclaim its measurement",
    [
        "--profiles-file",
        footprint_negative_profiles_path,
        "--status-file",
        footprint_negative_status_path,
    ],
    "lacks its named passed profile-scoped measurement evidence",
)

for index, (service_name, api_version) in enumerate(
    (
        ("storage", "block-storage-v3.0"),
        ("volume-api-v3", "v3"),
    )
):
    alias_matrix = load_yaml(matrix_path)
    alias_matrix["entries"].append(
        {
            "service": service_name,
            "operation": "snapshot_create",
            "api_version": api_version,
            "microversion": None,
            "supported_fields": ["id"],
            "known_deviations": [],
            "status": "implemented",
        }
    )
    alias_matrix_path = dump_yaml(
        f"matrix-volumev3-api-alias-{index}.yaml", alias_matrix
    )
    expect_fail(
        f"matrix volumev3 API alias {index}",
        ["--matrix-file", alias_matrix_path],
        "must not advertise O3K-implemented volumev3/Cinder",
    )

    alias_targets = load_yaml(targets_path)
    for target_profile in alias_targets["profiles"]:
        target_profile["services"].append(
            {"name": service_name, "api_major": api_version}
        )
    alias_targets_path = dump_yaml(
        f"targets-volumev3-api-alias-{index}.yaml", alias_targets
    )
    expect_fail(
        f"target volumev3 API alias {index}",
        ["--targets-file", alias_targets_path],
        "must not list volumev3/Cinder as an O3K-implemented service",
    )

compute_alias_matrix = load_yaml(matrix_path)
compute_alias_matrix["entries"].append(
    {
        "service": "api",
        "operation": "flavor_list_show_delete",
        "api_version": "openstack-compute-v2.1",
        "microversion": "9.99",
        "supported_fields": ["id"],
        "known_deviations": [],
        "status": "implemented",
    }
)
compute_alias_matrix_path = dump_yaml(
    "matrix-compute-api-version-alias.yaml", compute_alias_matrix
)
expect_fail(
    "compute api_version alias cannot hide microversion drift",
    ["--matrix-file", compute_alias_matrix_path],
    "exceeds advertised Nova maximum 2.1",
)

release_readme = copy_text(
    readme_path,
    "README-release-claim.md",
    lambda text: text
    + "\n\nO3K v0.4.1 Early Access is now released and available.\n",
)
expect_fail(
    "README claims v0.4.1 Early Access released",
    ["--readme-file", release_readme],
    "claims v0.4.1 Early Access is released/available",
)
for index, (label, sentence, needle) in enumerate(
    (
        (
            "gap register metadata claim",
            "HTTP metadata API is supported.",
            "claims metadata HTTP/API",
        ),
        (
            "gap register PostgreSQL claim",
            "O3K supports PostgreSQL in production.",
            "unqualified PostgreSQL support claim",
        ),
        (
            "gap register footprint claim",
            "The 50 MB footprint is guaranteed.",
            "guaranteed footprint claim",
        ),
    )
):
    gap_claim = copy_text(
        gap_path,
        f"gap-register-claim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(label, ["--gap-register-file", gap_claim], needle)
stale_p15_status = load_yaml(status_path)
stale_p15_status["milestones"]["p15"]["status"] = "in-progress"
stale_p15_status_path = dump_yaml("status-p15-in-progress.yaml", stale_p15_status)
expect_fail(
    "ROADMAP claims P15 completion while current-state does not",
    ["--status-file", stale_p15_status_path],
    "claims P15 completion",
)
catalog_drift = load_yaml(matrix_path)
catalog_drift["profile"] = "other-profile"
catalog_drift_path = dump_yaml("matrix-profile-drift.yaml", catalog_drift)
expect_fail(
    "compatibility matrix profile drift",
    ["--matrix-file", catalog_drift_path],
    "compatibility matrix profile drifted",
)
volumev3_matrix = load_yaml(matrix_path)
volumev3_matrix["entries"].append(
    {
        "service": "volumev3",
        "operation": "volume_create",
        "api_version": "cinder-v3",
        "microversion": None,
        "supported_fields": [],
        "known_deviations": [],
        "status": "implemented",
    }
)
volumev3_matrix_path = dump_yaml("matrix-volumev3-claim.yaml", volumev3_matrix)
expect_fail(
    "matrix advertises O3K-implemented volumev3",
    ["--matrix-file", volumev3_matrix_path],
    "must not advertise O3K-implemented volumev3/Cinder",
)
cross_check_ok = copy_text(
    readme_path,
    "README-cross-check-ok.md",
    lambda text: text
    + "\n\nHistorical release-claim material remains candidate-scoped.\n",
)
expect_pass("README keeps historical claim context", ["--readme-file", cross_check_ok])

# 6c. Independent round-14 review regressions: coordinated release predicates
# and bare v0.4.1 subjects, clause-local metadata negation with can-serve,
# PostgreSQL storage articles/with/never/instead-of scope, not-yet footprint
# non-claims, negative evidence synonyms, and split generic v3 volumev3 aliases.
for index, sentence in enumerate(
    (
        "O3K v0.4.1 Early Access is not released and is now available.",
        "O3K v0.4.1 Early Access is not yet released. "
        "It is now generally available.",
        "O3K v0.4.1 Early Access is not yet released. "
        "However, it is now available.",
        "O3K v0.4.1 Early Access is not yet released. Available now.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Generally available today.",
        "O3K v0.4.1 Early Access is not yet released. "
        "It is currently in preview. It is now available.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Details remain limited. Available now.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Officially available today.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Now officially available.",
        "O3K v0.4.1 Early Access is not yet released. Officially GA.",
        "O3K v0.4.1 Early Access is not yet released, "
        "and we can confirm it is now available.",
        "O3K v0.4.1 Early Access is not yet released, "
        "and we can confirm it becomes available.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Available immediately.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Commercially available today.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Available starting today.",
        "O3K v0.4.1 Early Access is not yet released. "
        "It remains available today.",
        "O3K v0.4.1 Early Access is not yet released. "
        "It is now publicly available.",
        "O3K v0.4.1 Early Access is not yet released. "
        "It is currently available.",
        "O3K v0.4.1 Early Access is not yet released. "
        "It is now commercially available.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Early Access launches today.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Early Access ships today.",
        "O3K v0.4.1 Early Access is not merely planned but released.",
        "O3K v0.4.1 Early Access, which is not yet released, "
        "is now available.",
        "O3K v0.4.1 Early Access, currently in preview, "
        "is now available.",
        "O3K v0.4.1 is now released and generally available.",
    )
):
    release_coordinated_claim = copy_text(
        readme_path,
        f"README-release-coordinated-claim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"coordinated release predicate remains a claim {index}",
        ["--readme-file", release_coordinated_claim],
        "claims v0.4.1 Early Access is released/available",
    )
for index, sentence in enumerate(
    (
        "O3K v0.4.1 Early Access is not released and is not available.",
        "O3K v0.4.1 Early Access is not merely planned but unreleased.",
        "O3K v0.4.1 Early Access is not yet released.",
        "O3K v0.4.1 Early Access is not released; "
        "available documentation is limited.",
        "O3K v0.4.1 Early Access is not yet released. "
        "It is currently in preview.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Details remain limited.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Officially unavailable today.",
        "O3K v0.4.1 Early Access is not yet released, "
        "and we can confirm it is not available.",
        "O3K v0.4.1 Early Access is not yet released. "
        "This documentation is available.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Documentation for that build is available.",
        "O3K v0.4.1-rc.2 is released.",
    )
):
    release_coordinated_nonclaim = copy_text(
        readme_path,
        f"README-release-coordinated-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"coordinated release non-claim wording {index}",
        ["--readme-file", release_coordinated_nonclaim],
    )

for index, sentence in enumerate(
    (
        "HTTP metadata API is not enabled, but it is implemented.",
        "HTTP metadata API is not supported; it is implemented.",
        "HTTP metadata API is not enabled and is implemented.",
        "HTTP metadata API is currently not supported, "
        "but it is now available.",
        "HTTP metadata API is currently not supported; it is available.",
        "O3K makes no claim that its HTTP metadata API is supported, "
        "but it is implemented.",
        "The HTTP metadata API can serve instance metadata.",
        "HTTP metadata API is not enabled, but provides instance metadata.",
        "HTTP metadata API is not enabled and supports instance metadata.",
        "HTTP metadata API is not enabled, but provides metadata, "
        "not config-drive.",
        "HTTP metadata API is not enabled, but provides config-drive "
        "and HTTP metadata.",
        "We make no claim about backup and the HTTP metadata API "
        "is supported.",
        "HTTP metadata API is not enabled, but it is still implemented.",
        "HTTP metadata API is not supported; the guest can use it "
        "via HTTP.",
        "We make no claim about backup while HTTP metadata API "
        "is supported.",
        "O3K never claims backup support although HTTP metadata API "
        "is supported.",
        "HTTP metadata API is not enabled, but it is actually implemented.",
        "HTTP metadata API is not enabled, but it is natively supported.",
        "HTTP metadata API is not supported, but guests can use it.",
        "HTTP metadata API is not supported, but guests use it.",
        "We make no claim about backup despite HTTP metadata API "
        "being supported.",
        "HTTP metadata API is not enabled, but it is partially implemented.",
        "HTTP metadata API is not enabled, but it is being implemented.",
        "HTTP metadata API is not supported, but instances rely on it.",
        "HTTP metadata API is not supported, but instances depend upon it.",
        "HTTP metadata API is not supported, but operators use it.",
        "HTTP metadata API is not supported, but administrators use it.",
        "HTTP metadata API is not supported, but tenants query it.",
        "HTTP metadata API is not supported, but callers access it.",
        "HTTP metadata API is not supported, but it is somewhat implemented.",
        "We make no claim about backup notwithstanding HTTP metadata API "
        "is supported.",
        "HTTP metadata API is not documented, but it provides instance "
        "metadata.",
    )
):
    metadata_contrast_claim = copy_text(
        readme_path,
        f"README-metadata-contrast-claim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"metadata later-clause claim is not hidden by negation {index}",
        ["--readme-file", metadata_contrast_claim],
        "claims metadata HTTP/API",
    )
for index, sentence in enumerate(
    (
        "HTTP metadata API is not enabled, but config-drive is supported.",
        "HTTP metadata API is not enabled and it provides config-drive.",
        "HTTP metadata API is not enabled, but provides config-drive.",
        "HTTP metadata API is not enabled, but provides metadata "
        "via config-drive.",
        "HTTP metadata API is not enabled, but supports config-drive "
        "for instances.",
        "O3K makes no claim that its HTTP metadata API is supported.",
        "O3K never claims its HTTP metadata API is supported.",
        "There is no claim that the HTTP metadata API is supported.",
        "We make no claim about backup while HTTP metadata API "
        "remains unsupported.",
        "O3K never claims backup support although HTTP metadata API "
        "is unsupported.",
        "We make no claim about backup despite HTTP metadata API "
        "being unsupported.",
        "HTTP metadata API is not supported, but operators do not use it.",
        "HTTP metadata API is not supported, but it is somewhat "
        "unimplemented.",
        "We make no claim about backup notwithstanding HTTP metadata API "
        "is unsupported.",
        "HTTP metadata API is not documented and is not provided.",
        "HTTP metadata API is not supported, but nobody uses it.",
        "HTTP metadata API is not supported, but no one uses it.",
        "HTTP metadata API is not supported, but no guests use it.",
        "HTTP metadata API is not supported, but nobody relies on it.",
        "HTTP metadata API is not supported, but none of the guests use it.",
        "HTTP metadata API is not supported, but we do not know whether "
        "guests use it.",
        "HTTP metadata API is not supported, but guests may not use it.",
        "HTTP metadata API is not supported, but guests must not use it.",
        "HTTP metadata API is not supported, but guests should not use it.",
        "HTTP metadata API is not supported, but guests will not use it.",
        "HTTP metadata API is not supported, but guests can never use it.",
        "HTTP metadata API is not supported, but guests may not access the "
        "endpoint.",
        "HTTP metadata API is not supported, but neither guest uses it.",
        "HTTP metadata API is not supported, but zero guests use it.",
        "HTTP metadata API is not supported, but nobody uses HTTP metadata.",
    )
):
    metadata_contrast_nonclaim = copy_text(
        readme_path,
        f"README-metadata-contrast-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"metadata contrast non-claim wording {index}",
        ["--readme-file", metadata_contrast_nonclaim],
    )

for index, sentence in enumerate(
    (
        "O3K stores production state in a PostgreSQL database.",
        "O3K writes production state with PostgreSQL.",
        "O3K stores production state via PostgreSQL.",
        "Production state is stored with PostgreSQL.",
        "PostgreSQL is not used for CI and powers production workloads.",
        "PostgreSQL is not supported but is used in production.",
        "PostgreSQL is not used for CI. It powers production workloads.",
        "PostgreSQL is not used for CI; it serves production workloads.",
        "PostgreSQL is not used for CI, but it powers production workloads.",
        "PostgreSQL is not used for CI, though it powers production "
        "workloads.",
        "PostgreSQL is not used for CI, while it serves production workloads.",
        "PostgreSQL is not used for CI, because it powers production workloads.",
        "PostgreSQL is not used for CI, since it serves production workloads.",
        "PostgreSQL is not used for CI. We use it for production.",
        "PostgreSQL is not used for CI. Production workloads use it.",
        "PostgreSQL is not used for CI, because production workloads use it.",
        "PostgreSQL is not used for CI, due to production workloads using it.",
        "PostgreSQL is not used for CI, owing to production workloads using it.",
        "PostgreSQL is not used for CI. We rely upon it for production.",
        "PostgreSQL is not used for CI. Production workloads depend upon it.",
        "PostgreSQL is not used for CI, because production workloads rely "
        "upon it.",
        "PostgreSQL is not used for CI, because production workloads depend "
        "upon it.",
        "PostgreSQL is not used for CI, due to production workloads relying "
        "upon it.",
        "PostgreSQL is not used for CI. Production state is stored in it.",
        "PostgreSQL is not used for CI. We employ it for production.",
        "PostgreSQL is not used for CI. We leverage it for production.",
        "PostgreSQL is not used for CI. We host it in production.",
        "PostgreSQL and MySQL are supported.",
    )
):
    pg_storage_article_claim = copy_text(
        readme_path,
        f"README-pg-storage-article-claim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"PostgreSQL storage claim with article/with {index}",
        ["--readme-file", pg_storage_article_claim],
        "unqualified PostgreSQL support claim",
    )
for index, sentence in enumerate(
    (
        "Production state is never stored in PostgreSQL.",
        "O3K uses SQLite instead of relying on a PostgreSQL backend.",
        "PostgreSQL will never be the production database.",
        "PostgreSQL will never be our production database.",
        "PostgreSQL will never be O3K's production database.",
        "PostgreSQL will never be Acme Corp's production database.",
        "PostgreSQL should not serve as our production database.",
        "PostgreSQL will never be the Acme Corp production database.",
        "PostgreSQL should not be the Acme Corp production database.",
        "PostgreSQL is not used for CI. We do not use it for production.",
        "PostgreSQL is not used for CI, due to no production workloads "
        "using it.",
        "PostgreSQL is not used for CI. We avoid using it.",
        "PostgreSQL is not used for CI. Our team avoids using it in "
        "production.",
        "PostgreSQL is not used for CI. We are not using it in production.",
        "PostgreSQL is not used for CI. We stopped using it.",
        "PostgreSQL is not used for CI. We avoid making use of it.",
        "PostgreSQL is not used for CI. We avoid any use of it.",
        "PostgreSQL is not used for CI. We avoid ever having to use it.",
        "O3K uses SQLite in TestLab; without PostgreSQL, CI is portable.",
        "O3K uses SQLite without PostgreSQL.",
        "PostgreSQL is not used for CI and does not power production "
        "workloads.",
        "O3K does not support PostgreSQL and MySQL in production.",
    )
):
    pg_storage_nonclaim = copy_text(
        readme_path,
        f"README-pg-storage-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"PostgreSQL passive/contrast non-claim wording {index}",
        ["--readme-file", pg_storage_nonclaim],
    )

footprint_not_yet = copy_text(
    readme_path,
    "README-footprint-not-yet-measured.md",
    lambda text: text
    + "\n\nThe 50 MB footprint has not yet been measured.\n",
)
expect_pass(
    "footprint not-yet-measured wording remains a non-claim",
    ["--readme-file", footprint_not_yet],
)
footprint_not_yet_guaranteed = copy_text(
    readme_path,
    "README-footprint-not-yet-guaranteed.md",
    lambda text: text
    + "\n\nThe 50 MB footprint is not yet guaranteed.\n",
)
expect_pass(
    "footprint not-yet-guaranteed wording remains a non-claim",
    ["--readme-file", footprint_not_yet_guaranteed],
)

for index, note in enumerate(
    (
        "Cinder lifecycle never ran.",
        "Cinder lifecycle could not pass.",
        "Cinder lifecycle could not succeed.",
        "Cinder lifecycle never succeeded.",
        "Cinder lifecycle has not succeeded.",
        "Cinder lifecycle wasn't successful.",
        "Cinder lifecycle was not a success.",
        "Cinder lifecycle hasn't been a success.",
        "Cinder lifecycle wasn't a complete success.",
        "Cinder lifecycle didn't work.",
        "Cinder lifecycle wasn't really a success.",
        "Cinder lifecycle wasn't able to succeed.",
        "Cinder lifecycle yielded no success.",
        "Cinder lifecycle was unable to succeed.",
        "Cinder lifecycle was unable to pass.",
        "Cinder lifecycle wasn't capable of passing.",
        "Cinder lifecycle had no successful runs.",
        "Cinder lifecycle had zero successes.",
        "Cinder lifecycle produced no successful result.",
        "Cinder lifecycle was incapable of succeeding.",
        "Cinder lifecycle was incapable of completing.",
        "No success criteria were met; Cinder lifecycle passed.",
        "Cinder lifecycle had no success criteria met.",
        "No success threshold was met; Cinder lifecycle passed.",
        "Cinder lifecycle did not work.",
        "Cinder lifecycle was not working.",
        "Cinder lifecycle does not work.",
        "Cinder lifecycle wasn't working.",
        "Cinder lifecycle isn't working.",
        "Cinder lifecycle never completes.",
        "Cinder lifecycle has yet to succeed.",
        "Cinder lifecycle has yet to finish.",
        "No success criteria were defined, and none were met; "
        "Cinder lifecycle passed.",
        "Cinder lifecycle passed; no success criteria were defined; "
        "none were met.",
        "Cinder lifecycle passed; none of the success criteria were met.",
    )
):
    negative_synonym = load_yaml(status_path)
    negative_record = negative_synonym["profiles"]["openstack-service-testbed"]
    for list_name in (
        "portable_evidence",
        "protected_component_evidence",
        "full_profile_evidence",
    ):
        for entry in negative_record[list_name]:
            entry["state"] = "not-proven"
    negative_record["portable_evidence"].append(
        {
            "name": f"cinder-negative-synonym-{index}",
            "state": "passed",
            "note": note,
        }
    )
    negative_synonym_path = dump_yaml(
        f"status-volumev3-negative-synonym-{index}.yaml", negative_synonym
    )
    expect_fail(
        f"volumev3 negative evidence synonym {index}",
        ["--status-file", negative_synonym_path],
        "lacks passed portable external-service evidence",
    )

for note_index, affirmative_note in enumerate(
    (
        "Cinder lifecycle passed; no operation failed.",
        "Cinder lifecycle passed; no tests were skipped.",
        "Cinder lifecycle passed; no tests were blocked.",
        "Cinder lifecycle passed; no tests were skipped or blocked.",
        "Cinder lifecycle passed; no tests failed or were skipped.",
        "Cinder lifecycle passed; no tests failed and none were skipped.",
        "Cinder lifecycle passed; no tests failed, and none were skipped.",
        "Cinder lifecycle passed; no tests were skipped, blocked, or failed.",
        "Cinder lifecycle passed; no tests failed nor were any skipped.",
        "Cinder lifecycle passed; no tests failed, neither were any skipped.",
        "Cinder lifecycle passed; no tests failed, and neither were any "
        "blocked or skipped.",
        "Cinder lifecycle passed; no tests failed and neither were any "
        "skipped.",
        "Cinder lifecycle passed; no success threshold was defined.",
        "No success threshold was defined; Cinder lifecycle passed.",
        "No success criteria were defined; Cinder lifecycle passed.",
        "Cinder lifecycle passed; no success criteria were explicitly "
        "defined.",
        "Cinder lifecycle passed; no success criteria were formally "
        "specified.",
        "Cinder lifecycle passed; no success criteria or thresholds were "
        "defined.",
    )
):
    affirmative_evidence = load_yaml(status_path)
    affirmative_record = affirmative_evidence["profiles"][
        "openstack-service-testbed"
    ]
    for list_name in (
        "portable_evidence",
        "protected_component_evidence",
        "full_profile_evidence",
    ):
        for entry in affirmative_record[list_name]:
            entry["state"] = "not-proven"
    for list_name, name in (
        ("portable_evidence", "cinder-zero-failure-evidence"),
        ("protected_component_evidence", "real-cinder-zero-failure"),
        ("full_profile_evidence", "service-testbed-live-profile"),
    ):
        affirmative_record[list_name].append(
            {"name": name, "state": "passed", "note": affirmative_note}
        )
    affirmative_evidence_path = dump_yaml(
        f"status-volumev3-zero-failure-affirmative-{note_index}.yaml",
        affirmative_evidence,
    )
    expect_pass(
        f"passed evidence with zero-failure wording remains affirmative "
        f"{note_index}",
        ["--status-file", affirmative_evidence_path],
    )

split_v3_matrix = load_yaml(matrix_path)
for index, (service, operation) in enumerate(
    (
        ("api", "snapshot_create"),
        ("snapshot", "snapshot_create"),
        ("api", "backup_create"),
    )
):
    split_entry = {
        "service": service,
        "operation": operation,
        "api_version": "v3.0",
        "microversion": None,
        "supported_fields": ["id"],
        "known_deviations": [],
        "status": "implemented",
    }
    split_v3_matrix["entries"].append(split_entry)
    split_v3_matrix_path = dump_yaml(
        f"matrix-split-v3-volumev3-{index}.yaml", split_v3_matrix
    )
    expect_fail(
        f"split generic v3 volumev3 matrix alias {index}",
        ["--matrix-file", split_v3_matrix_path],
        "must not advertise O3K-implemented volumev3/Cinder",
    )
    split_v3_matrix["entries"].pop()
split_v3_targets = load_yaml(targets_path)
for profile in split_v3_targets["profiles"]:
    if profile["id"] == "gazpacho-2026.1":
        profile["services"].append({"name": "api", "api_major": "v3.0"})
split_v3_targets_path = dump_yaml(
    "targets-split-v3-volumev3.yaml", split_v3_targets
)
expect_fail(
    "split generic v3 volumev3 target alias",
    ["--targets-file", split_v3_targets_path],
    "must not list volumev3/Cinder as an O3K-implemented service",
)

native_v3_matrix = load_yaml(matrix_path)
for index, service in enumerate(
    ("identity", "keystone-v3", "openstack-identity")
):
    native_v3_matrix["entries"].append(
        {
            "service": service,
            "operation": "project_list",
            "api_version": "v3",
            "microversion": None,
            "supported_fields": ["id"],
            "known_deviations": [],
            "status": "implemented",
        }
    )
    native_v3_matrix_path = dump_yaml(
        f"matrix-native-v3-alias-{index}.yaml", native_v3_matrix
    )
    expect_pass(
        f"native Keystone v3 alias is not volumev3 {index}",
        ["--matrix-file", native_v3_matrix_path],
    )
    native_v3_matrix["entries"].pop()
native_v3_matrix["entries"].append(
    {
        "service": "identity",
        "operation": "snapshot_create",
        "api_version": "v3",
        "microversion": None,
        "supported_fields": ["id"],
        "known_deviations": [],
        "status": "implemented",
    }
)
native_v3_matrix_path = dump_yaml(
    "matrix-native-v3-snapshot-operation.yaml", native_v3_matrix
)
expect_fail(
    "native service alias cannot hide a snapshot operation",
    ["--matrix-file", native_v3_matrix_path],
    "must not advertise O3K-implemented volumev3/Cinder",
)
for index, service in enumerate(
    ("identity", "keystone-v3", "openstack-identity")
):
    native_v3_targets = load_yaml(targets_path)
    for profile in native_v3_targets["profiles"]:
        if profile["id"] == "gazpacho-2026.1":
            profile["services"].append(
                {"name": service, "api_major": "v3"}
            )
    native_v3_targets_path = dump_yaml(
        f"targets-native-v3-alias-{index}.yaml", native_v3_targets
    )
    expect_pass(
        f"native Keystone v3 target alias is not volumev3 {index}",
        ["--targets-file", native_v3_targets_path],
    )

# 6d. Independent round-15 review regressions: release-subject ownership and
# modal/future availability, passive negated metadata actors, PostgreSQL
# employ/leverage/host claims and qualified non-claims, plus success-criteria
# and zero-failure evidence wording.
for index, sentence in enumerate(
    (
        "O3K v0.4.1 Early Access is not yet released. "
        "Early Access is now live.",
        "O3K v0.4.1 Early Access is not yet released. "
        "It will soon be available.",
        "O3K v0.4.1 Early Access is not yet released. "
        "It should be available tomorrow.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Early Access is ready today.",
        "O3K v0.4.1 Early Access is not yet released. "
        "It is expected to be available soon.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Early Access is scheduled for release today.",
    )
):
    release_future_claim = copy_text(
        readme_path,
        f"README-release-future-claim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"release modal/future predicate remains a claim {index}",
        ["--readme-file", release_future_claim],
        "claims v0.4.1 Early Access is released/available",
    )
for index, sentence in enumerate(
    (
        "O3K v0.4.1 Early Access is not yet released. "
        "The v0.4.1 release notes are now available.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Documentation for v0.4.1 Early Access is available.",
    )
):
    release_document_nonclaim = copy_text(
        readme_path,
        f"README-release-document-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"release-note/documentation availability is not an EA claim {index}",
        ["--readme-file", release_document_nonclaim],
    )

for index, sentence in enumerate(
    (
        "HTTP metadata API is used by nobody.",
        "HTTP metadata API is used by no one.",
        "HTTP metadata API is used by none of the guests.",
        "HTTP metadata API is used by neither guest.",
        "HTTP metadata API is not supported, but it is used by nobody.",
    )
):
    metadata_passive_nonclaim = copy_text(
        readme_path,
        f"README-metadata-passive-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"metadata passive negated-actor wording {index}",
        ["--readme-file", metadata_passive_nonclaim],
    )

for index, sentence in enumerate(
    (
        "PostgreSQL is not used for CI. We host a managed PostgreSQL "
        "service in production.",
        "PostgreSQL is not used for CI. We leverage managed PostgreSQL "
        "in production.",
        "PostgreSQL is not used for CI. We host our PostgreSQL cluster "
        "in production.",
        "PostgreSQL is not used for CI. We employ managed PostgreSQL "
        "in production.",
    )
):
    pg_direct_modifier_claim = copy_text(
        readme_path,
        f"README-pg-direct-modifier-claim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"PostgreSQL direct-object qualified claim {index}",
        ["--readme-file", pg_direct_modifier_claim],
        "unqualified PostgreSQL support claim",
    )
for index, sentence in enumerate(
    (
        "PostgreSQL is not used for CI. We do not host PostgreSQL.",
        "PostgreSQL is not used for CI. We do not employ PostgreSQL.",
        "PostgreSQL is not used for CI. We do not leverage PostgreSQL.",
        "PostgreSQL is not used for CI. We don't employ PostgreSQL.",
        "PostgreSQL is not used for CI. We will not host PostgreSQL.",
        "PostgreSQL is not used for CI. We cannot employ PostgreSQL.",
        "PostgreSQL is not used for CI. We never leverage PostgreSQL.",
        "PostgreSQL is not used for CI. We are still not using it in "
        "production.",
        "PostgreSQL is not used for CI. We have not been using it in "
        "production.",
        "PostgreSQL is not used for CI. We stopped any use of it.",
    )
):
    pg_direct_modifier_nonclaim = copy_text(
        readme_path,
        f"README-pg-direct-modifier-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"PostgreSQL direct-object non-claim {index}",
        ["--readme-file", pg_direct_modifier_nonclaim],
    )

for index, note in enumerate(
    (
        "Cinder lifecycle passed; success criteria were not met.",
        "Cinder lifecycle passed; success criteria were unmet.",
        "Cinder lifecycle passed; success criteria were not satisfied.",
        "Cinder lifecycle passed; success criteria were defined but not met.",
        "Cinder lifecycle never started.",
        "Cinder lifecycle did not start.",
        "Cinder lifecycle was unable to start.",
        "Cinder lifecycle has not started.",
    )
):
    negative_criteria = load_yaml(status_path)
    negative_record = negative_criteria["profiles"]["openstack-service-testbed"]
    for list_name in (
        "portable_evidence",
        "protected_component_evidence",
        "full_profile_evidence",
    ):
        for entry in negative_record[list_name]:
            entry["state"] = "not-proven"
    negative_record["portable_evidence"].append(
        {
            "name": f"cinder-negative-criteria-{index}",
            "state": "passed",
            "note": note,
        }
    )
    negative_criteria_path = dump_yaml(
        f"status-volumev3-negative-criteria-{index}.yaml", negative_criteria
    )
    expect_fail(
        f"passed evidence with unmet criteria/not-started wording {index}",
        ["--status-file", negative_criteria_path],
        "lacks passed portable external-service evidence",
    )

for index, note in enumerate(
    (
        "Cinder lifecycle passed; not a single test failed.",
        "Cinder lifecycle passed; nothing failed.",
        "Cinder lifecycle passed; not one test failed.",
        "Cinder lifecycle passed; not any test failed.",
    )
):
    affirmative_criteria = load_yaml(status_path)
    affirmative_record = affirmative_criteria["profiles"][
        "openstack-service-testbed"
    ]
    for list_name in (
        "portable_evidence",
        "protected_component_evidence",
        "full_profile_evidence",
    ):
        for entry in affirmative_record[list_name]:
            entry["state"] = "not-proven"
    for list_name, name in (
        ("portable_evidence", "cinder-zero-failure-evidence"),
        ("protected_component_evidence", "real-cinder-zero-failure"),
        ("full_profile_evidence", "service-testbed-live-profile"),
    ):
        affirmative_record[list_name].append(
            {"name": name, "state": "passed", "note": note}
        )
    affirmative_criteria_path = dump_yaml(
        f"status-volumev3-zero-failure-criteria-{index}.yaml",
        affirmative_criteria,
    )
    expect_pass(
        f"passed evidence with explicit single-zero wording {index}",
        ["--status-file", affirmative_criteria_path],
    )

# 6e. Independent round-16 review regressions: reversed documentation subject
# order, modal/direct launch/ship claims, quantified passive metadata actors,
# perfect-tense PostgreSQL negations, and meet/not-only evidence wording.
for index, sentence in enumerate(
    (
        "O3K v0.4.1 Early Access is not yet released. "
        "Early Access will launch tomorrow.",
        "O3K v0.4.1 Early Access is not yet released. It launches tomorrow.",
        "O3K v0.4.1 Early Access is not yet released. "
        "It will become available tomorrow.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Early Access will ship soon.",
        "O3K v0.4.1 Early Access is not yet released. It should launch soon.",
        "O3K v0.4.1 Early Access is not yet released. "
        "It is expected to launch tomorrow.",
    )
):
    release_modal_action_claim = copy_text(
        readme_path,
        f"README-release-modal-action-claim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"release modal/direct action remains a claim {index}",
        ["--readme-file", release_modal_action_claim],
        "claims v0.4.1 Early Access is released/available",
    )
for index, sentence in enumerate(
    (
        "O3K v0.4.1 Early Access is not yet released. "
        "Documentation for Early Access v0.4.1 is available.",
        "O3K v0.4.1 Early Access is not yet released. "
        "See the release notes for Early Access v0.4.1, now available.",
        "HTTP metadata API is used by no guests.",
        "HTTP metadata API is used by not a single guest.",
        "HTTP metadata API is not supported, but it is used by no guests.",
        "HTTP metadata API is used by no guest.",
        "PostgreSQL is not used for CI. We have not employed PostgreSQL.",
        "PostgreSQL is not used for CI. We have never hosted PostgreSQL.",
        "PostgreSQL is not used for CI. We have not leveraged PostgreSQL.",
        "PostgreSQL is not used for CI. We had not hosted PostgreSQL.",
        "PostgreSQL is not used for CI. We have not hosted PostgreSQL.",
    )
):
    release_metadata_pg_nonclaim = copy_text(
        readme_path,
        f"README-release-metadata-pg-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"release/metadata/PostgreSQL negated wording {index}",
        ["--readme-file", release_metadata_pg_nonclaim],
    )

for index, note in enumerate(
    (
        "Cinder lifecycle cannot meet success criteria.",
        "Cinder lifecycle was unable to meet success criteria.",
        "Cinder lifecycle fails to meet success criteria.",
    )
):
    negative_meet = load_yaml(status_path)
    negative_record = negative_meet["profiles"]["openstack-service-testbed"]
    for list_name in (
        "portable_evidence",
        "protected_component_evidence",
        "full_profile_evidence",
    ):
        for entry in negative_record[list_name]:
            entry["state"] = "not-proven"
    negative_record["portable_evidence"].append(
        {
            "name": f"cinder-negative-meet-{index}",
            "state": "passed",
            "note": note,
        }
    )
    negative_meet_path = dump_yaml(
        f"status-volumev3-negative-meet-{index}.yaml", negative_meet
    )
    expect_fail(
        f"passed evidence with unmet-criteria wording {index}",
        ["--status-file", negative_meet_path],
        "lacks passed portable external-service evidence",
    )

for index, note in enumerate(
    (
        "Cinder lifecycle passed; success criteria were not only met but "
        "exceeded.",
        "Cinder lifecycle passed; tests did not only pass, they excelled.",
    )
):
    affirmative_not_only = load_yaml(status_path)
    affirmative_record = affirmative_not_only["profiles"][
        "openstack-service-testbed"
    ]
    for list_name in (
        "portable_evidence",
        "protected_component_evidence",
        "full_profile_evidence",
    ):
        for entry in affirmative_record[list_name]:
            entry["state"] = "not-proven"
    for list_name, name in (
        ("portable_evidence", "cinder-zero-failure-evidence"),
        ("protected_component_evidence", "real-cinder-zero-failure"),
        ("full_profile_evidence", "service-testbed-live-profile"),
    ):
        affirmative_record[list_name].append(
            {"name": name, "state": "passed", "note": note}
        )
    affirmative_not_only_path = dump_yaml(
        f"status-volumev3-not-only-affirmative-{index}.yaml",
        affirmative_not_only,
    )
    expect_pass(
        f"passed evidence with not-only affirmative wording {index}",
        ["--status-file", affirmative_not_only_path],
    )

# 6f. Independent round-17 review regressions: direct/simple release action
# predicates, affirmative quantified metadata usage, contraction/past-tense and
# only-scoped PostgreSQL claims/non-claims, documentation hosting, contraction
# ability evidence, and affirmative not-skipped/not-blocked evidence.
for index, sentence in enumerate(
    (
        "O3K v0.4.1 Early Access is not yet released. v0.4.1 launched today.",
        "O3K v0.4.1 Early Access is not yet released. "
        "v0.4.1 Early Access launched today.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Early Access releases today.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Early Access publishes today.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Early Access is scheduled to launch tomorrow.",
        "HTTP metadata API is used by no fewer than ten guests.",
        "HTTP metadata API is used by no more than three guests.",
        "PostgreSQL is not used for CI. We used PostgreSQL in production.",
        "PostgreSQL is not used for CI. We have used PostgreSQL in production.",
        "PostgreSQL is not used for CI. We have only hosted PostgreSQL in "
        "production.",
        "PostgreSQL is not used for CI. We have not only employed PostgreSQL "
        "in production.",
        "PostgreSQL is not used for CI. We have not only hosted PostgreSQL "
        "in production.",
    )
):
    release_direct_claim = copy_text(
        readme_path,
        f"README-release-direct-claim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"release direct/PostgreSQL/metadata affirmative claim {index}",
        ["--readme-file", release_direct_claim],
        (
            "claims v0.4.1 Early Access is released/available"
            if index < 5
            else (
                "claims metadata HTTP/API"
                if index < 7
                else "unqualified PostgreSQL support claim"
            )
        ),
    )

for index, sentence in enumerate(
    (
        "PostgreSQL is not used for CI. We haven't employed PostgreSQL.",
        "PostgreSQL is not used for CI. We haven't hosted PostgreSQL.",
        "PostgreSQL is not used for CI. We haven't leveraged PostgreSQL.",
        "PostgreSQL is not used for CI. We hadn't hosted PostgreSQL.",
        "PostgreSQL is not used for CI. We host a guide about PostgreSQL.",
        "PostgreSQL is not used for CI. We host documentation about "
        "PostgreSQL.",
    )
):
    postgres_contraction_doc_nonclaim = copy_text(
        readme_path,
        f"README-postgres-contraction-doc-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"PostgreSQL contraction/documentation non-claim {index}",
        ["--readme-file", postgres_contraction_doc_nonclaim],
    )

for index, note in enumerate(
    (
        "Cinder lifecycle couldn't meet the acceptance criteria.",
        "Cinder lifecycle wasn't able to meet the acceptance criteria.",
        "Cinder lifecycle couldn't satisfy the acceptance criteria.",
    )
):
    negative_contraction = load_yaml(status_path)
    negative_contraction_record = negative_contraction["profiles"][
        "openstack-service-testbed"
    ]
    for list_name in (
        "portable_evidence",
        "protected_component_evidence",
        "full_profile_evidence",
    ):
        for entry in negative_contraction_record[list_name]:
            entry["state"] = "not-proven"
    negative_contraction_record["portable_evidence"].append(
        {
            "name": f"cinder-negative-contraction-{index}",
            "state": "passed",
            "note": note,
        }
    )
    negative_contraction_path = dump_yaml(
        f"status-volumev3-negative-contraction-{index}.yaml",
        negative_contraction,
    )
    expect_fail(
        f"passed evidence with contraction inability wording {index}",
        ["--status-file", negative_contraction_path],
        "lacks passed portable external-service evidence",
    )

for index, note in enumerate(
    (
        "Cinder lifecycle passed; tests were not skipped.",
        "Cinder lifecycle passed; tests were not blocked.",
    )
):
    affirmative_not_skipped = load_yaml(status_path)
    affirmative_not_skipped_record = affirmative_not_skipped["profiles"][
        "openstack-service-testbed"
    ]
    for list_name in (
        "portable_evidence",
        "protected_component_evidence",
        "full_profile_evidence",
    ):
        for entry in affirmative_not_skipped_record[list_name]:
            entry["state"] = "not-proven"
    for list_name, name in (
        ("portable_evidence", "cinder-zero-failure-evidence"),
        ("protected_component_evidence", "real-cinder-zero-failure"),
        ("full_profile_evidence", "service-testbed-live-profile"),
    ):
        affirmative_not_skipped_record[list_name].append(
            {"name": name, "state": "passed", "note": note}
        )
    affirmative_not_skipped_path = dump_yaml(
        f"status-volumev3-not-skipped-affirmative-{index}.yaml",
        affirmative_not_skipped,
    )
    expect_pass(
        f"passed evidence with not-skipped/not-blocked wording {index}",
        ["--status-file", affirmative_not_skipped_path],
    )

# 6g. Independent round-18 review regressions: attributive release -ing nouns,
# auxiliary progressive release claims, exceptive metadata usage, contraction
# progressive and object-level PostgreSQL negations, documentation/reference
# objects, and never/coordinated/not-marked zero-failure evidence.
for index, sentence in enumerate(
    (
        "O3K v0.4.1 Early Access is not yet released. "
        "v0.4.1 publishing pipeline is documented.",
        "O3K v0.4.1 Early Access is not yet released. "
        "v0.4.1 shipping documentation is now available.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Early Access publishing guide is now available.",
    )
):
    release_ing_noun_nonclaim = copy_text(
        readme_path,
        f"README-release-ing-noun-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"release attributive -ing documentation/noun is not a claim {index}",
        ["--readme-file", release_ing_noun_nonclaim],
    )

for index, sentence in enumerate(
    (
        "O3K v0.4.1 Early Access is not yet released. "
        "v0.4.1 will be releasing tomorrow.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Early Access will be publishing tomorrow.",
        "O3K v0.4.1 Early Access is not yet released. "
        "v0.4.1 has been publishing.",
    )
):
    release_aux_progressive_claim = copy_text(
        readme_path,
        f"README-release-aux-progressive-claim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"release auxiliary progressive action remains a claim {index}",
        ["--readme-file", release_aux_progressive_claim],
        "claims v0.4.1 Early Access is released/available",
    )

for index, sentence in enumerate(
    (
        "HTTP metadata API is used by no guests except administrators.",
        "HTTP metadata API is used by no guests other than administrators.",
        "HTTP metadata API is used by none other than administrators.",
        "HTTP metadata API is used by no one other than administrators.",
    )
):
    metadata_exceptive_claim = copy_text(
        readme_path,
        f"README-metadata-exceptive-claim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"metadata exceptive usage remains a claim {index}",
        ["--readme-file", metadata_exceptive_claim],
        "claims metadata HTTP/API",
    )

for index, sentence in enumerate(
    (
        "PostgreSQL is not used for CI. "
        "We haven't been using PostgreSQL in production.",
        "PostgreSQL is not used for CI. We haven't been hosting PostgreSQL.",
        "PostgreSQL is not used for CI. We haven't been leveraging PostgreSQL.",
        "PostgreSQL is not used for CI. We haven't been running PostgreSQL.",
        "PostgreSQL is not used for CI. We haven't been relying on PostgreSQL.",
        "PostgreSQL is not used for CI. We used no PostgreSQL in production.",
        "PostgreSQL is not used for CI. We used the PostgreSQL documentation.",
        "PostgreSQL is not used for CI. We host a guide concerning PostgreSQL.",
    )
):
    postgres_contraction_progressive_nonclaim = copy_text(
        readme_path,
        f"README-postgres-contraction-progressive-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"PostgreSQL progressive/object/documentation non-claim {index}",
        ["--readme-file", postgres_contraction_progressive_nonclaim],
    )

for index, note in enumerate(
    (
        "Cinder lifecycle passed; tests were never skipped.",
        "Cinder lifecycle passed; tests were not skipped and were not blocked.",
        "Cinder lifecycle passed; tests were not marked blocked.",
    )
):
    affirmative_never_skipped = load_yaml(status_path)
    affirmative_never_skipped_record = affirmative_never_skipped["profiles"][
        "openstack-service-testbed"
    ]
    for list_name in (
        "portable_evidence",
        "protected_component_evidence",
        "full_profile_evidence",
    ):
        for entry in affirmative_never_skipped_record[list_name]:
            entry["state"] = "not-proven"
    for list_name, name in (
        ("portable_evidence", "cinder-zero-failure-evidence"),
        ("protected_component_evidence", "real-cinder-zero-failure"),
        ("full_profile_evidence", "service-testbed-live-profile"),
    ):
        affirmative_never_skipped_record[list_name].append(
            {"name": name, "state": "passed", "note": note}
        )
    affirmative_never_skipped_path = dump_yaml(
        f"status-volumev3-never-skipped-affirmative-{index}.yaml",
        affirmative_never_skipped,
    )
    expect_pass(
        f"passed evidence with never/coordinated/not-marked wording {index}",
        ["--status-file", affirmative_never_skipped_path],
    )

# 6h. Independent round-19 review regressions: attributive release state nouns,
# going/set-to future release actions, punctuation/intervening exceptive
# metadata usage, documentation/reference PostgreSQL non-claims, elliptical
# blocked negations, and explicit test-failure evidence.
for index, sentence in enumerate(
    (
        "O3K v0.4.1 Early Access is not yet released. "
        "Early Access shipping guide is now available.",
        "O3K v0.4.1 Early Access is not yet released. "
        "The Early Access launch guide is now available.",
        "PostgreSQL is not used for CI. We host a guide to PostgreSQL.",
        "PostgreSQL is not used for CI. "
        "We used the official documentation for PostgreSQL.",
        "PostgreSQL is not used for CI. We used PostgreSQL's documentation.",
    )
):
    nonclaim = copy_text(
        readme_path,
        f"README-round13-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"round-13 non-claim {index}",
        ["--readme-file", nonclaim],
    )

for index, sentence in enumerate(
    (
        "O3K v0.4.1 Early Access is not yet released. "
        "Early Access is going to launch tomorrow.",
        "O3K v0.4.1 Early Access is not yet released. "
        "v0.4.1 is set to launch tomorrow.",
        "HTTP metadata API is used by no guests, except administrators.",
        "HTTP metadata API is used by no guests at all except administrators.",
        "HTTP metadata API is used by no guests (except administrators).",
        "HTTP metadata API is used by no guests, other than administrators.",
    )
):
    claim = copy_text(
        readme_path,
        f"README-round13-claim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"round-13 claim {index}",
        ["--readme-file", claim],
        (
            "claims v0.4.1 Early Access is released/available"
            if index < 2
            else "claims metadata HTTP/API"
        ),
    )

for index, note in enumerate(
    (
        "Cinder lifecycle passed; tests were not skipped and not blocked.",
        "Cinder lifecycle passed; tests were never skipped and never blocked.",
    )
):
    affirmative_elliptical = load_yaml(status_path)
    record = affirmative_elliptical["profiles"]["openstack-service-testbed"]
    for list_name in (
        "portable_evidence",
        "protected_component_evidence",
        "full_profile_evidence",
    ):
        for entry in record[list_name]:
            entry["state"] = "not-proven"
    for list_name, name in (
        ("portable_evidence", "cinder-zero-failure-evidence"),
        ("protected_component_evidence", "real-cinder-zero-failure"),
        ("full_profile_evidence", "service-testbed-live-profile"),
    ):
        record[list_name].append({"name": name, "state": "passed", "note": note})
    path = dump_yaml(f"status-volumev3-elliptical-blocked-{index}.yaml",
                     affirmative_elliptical)
    expect_pass(
        f"passed evidence with elliptical not/never blocked {index}",
        ["--status-file", path],
    )

for index, note in enumerate(
    (
        "Cinder lifecycle passed; tests had failures.",
        "Cinder lifecycle passed; there were test failures.",
    )
):
    negative_failure = load_yaml(status_path)
    record = negative_failure["profiles"]["openstack-service-testbed"]
    for list_name in (
        "portable_evidence",
        "protected_component_evidence",
        "full_profile_evidence",
    ):
        for entry in record[list_name]:
            entry["state"] = "not-proven"
    record["portable_evidence"].append(
        {"name": f"cinder-failure-note-{index}", "state": "passed", "note": note}
    )
    path = dump_yaml(f"status-volumev3-failure-note-{index}.yaml", negative_failure)
    expect_fail(
        f"passed evidence reporting test failures {index}",
        ["--status-file", path],
        "lacks passed portable external-service evidence",
    )

# 6i. Independent round-20 review regressions: due-to/due-for release
# predicates, possessive documentation references with modifiers, and common
# explicit test-failure evidence wording.
for index, sentence in enumerate(
    (
        "O3K v0.4.1 Early Access is not yet released. "
        "v0.4.1 is due to launch tomorrow.",
        "O3K v0.4.1 Early Access is not yet released. "
        "Early Access is due to release next week.",
        "O3K v0.4.1 Early Access is not yet released. "
        "v0.4.1 is due to be released tomorrow.",
        "O3K v0.4.1 Early Access is not yet released. "
        "v0.4.1 is due for release tomorrow.",
    )
):
    due_claim = copy_text(
        readme_path,
        f"README-round14-due-claim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_fail(
        f"round-14 due release claim {index}",
        ["--readme-file", due_claim],
        "claims v0.4.1 Early Access is released/available",
    )

for index, sentence in enumerate(
    (
        "PostgreSQL is not used for CI. "
        "We use PostgreSQL's official documentation.",
        "PostgreSQL is not used for CI. "
        "We host PostgreSQL's official documentation.",
    )
):
    possessive_nonclaim = copy_text(
        readme_path,
        f"README-round14-possessive-nonclaim-{index}.md",
        lambda text, sentence=sentence: text + f"\n\n{sentence}\n",
    )
    expect_pass(
        f"round-14 possessive documentation non-claim {index}",
        ["--readme-file", possessive_nonclaim],
    )

for index, note in enumerate(
    (
        "Cinder lifecycle passed; tests had a couple of failures.",
        "Cinder lifecycle passed; tests encountered failures.",
    )
):
    failure_evidence = load_yaml(status_path)
    record = failure_evidence["profiles"]["openstack-service-testbed"]
    for list_name in (
        "portable_evidence",
        "protected_component_evidence",
        "full_profile_evidence",
    ):
        for entry in record[list_name]:
            entry["state"] = "not-proven"
    for list_name, name in (
        ("portable_evidence", "cinder-zero-failure-evidence"),
        ("protected_component_evidence", "real-cinder-zero-failure"),
        ("full_profile_evidence", "service-testbed-live-profile"),
    ):
        record[list_name].append({"name": name, "state": "passed", "note": note})
    path = dump_yaml(f"status-volumev3-round14-failure-{index}.yaml",
                     failure_evidence)
    expect_fail(
        f"round-14 explicit test-failure evidence {index}",
        ["--status-file", path],
        "lacks passed portable external-service evidence",
    )

# 7. Human-readable known limitations must reconcile with governed state.
known_drift = copy_text(
    known_path,
    "known-limitations-drift.md",
    lambda text: text.replace(
        "volumev3 is external-hosted only (SPEC-0023)",
        "volumev3 support is provided by O3K",
        1,
    ),
)
expect_fail(
    "known limitations drift from governed volumev3 boundary",
    ["--known-limitations-file", known_drift],
    "known limitations must keep volumev3 documented as external-hosted only",
)
known_ok = copy_text(
    known_path,
    "known-limitations-ok.md",
    lambda text: text
    + "\n\nThis note remains reconciled with docs/status/current-state.yaml.\n",
)
expect_pass("known limitations reconciled note", ["--known-limitations-file", known_ok])

# 8. P15.7 changes use the same mechanism with no bypass.
p157_status = load_yaml(status_path)
for entry in p157_status["profiles"]["small-edge-cloud"]["protected_component_evidence"]:
    if entry.get("name") == "p15-7-multi-building-block-convergence":
        entry["state"] = "not-proven"
p157_status_path = dump_yaml("status-p157-not-proven.yaml", p157_status)
expect_fail(
    "P15.7 evidence downgrade breaks inherited small-edge claim",
    ["--status-file", p157_status_path],
    "inherits non-passed evidence",
)
no_p15_run_status = load_yaml(status_path)
no_p15_run_status["milestones"]["p15"]["evidence"] = ""
no_p15_run_status_path = dump_yaml(
    "status-p15-complete-without-run.yaml", no_p15_run_status
)
expect_fail(
    "P15 completion without protected evidence run fails closed",
    ["--status-file", no_p15_run_status_path],
    "P15 completed status requires a protected evidence run URL",
)

# 9. Release generation fails closed on claim drift before build/output
# mutation, and proceeds past claim validation when the governed inputs agree.
fixture = work / "release-fixture"
for relative in (
    "packaging/make-release.sh",
    "scripts/validate-profile-state.py",
    "docs/status/current-state.yaml",
    "compatibility/product-profiles.yaml",
    "compatibility/openstack-targets.yaml",
    "docs/compatibility/matrix.yaml",
    "README.md",
    "docs/ROADMAP.md",
    "docs/architecture/p15-e2d-gap-register.md",
    "docs/releases/v0.2.0-alpha.1-known-limitations.md",
    "docs/archive/notes/release-tracker.md",
):
    source = root / relative
    destination = fixture / relative
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)


def git(*args):
    return subprocess.run(
        ["git", *args],
        cwd=fixture,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


git("init", "-q")
git("config", "user.email", "claim-validation@example.invalid")
git("config", "user.name", "Claim Validation")
git("add", "-A")
git("commit", "-qm", "fixture baseline")
first_commit = git("rev-parse", "HEAD")
release_status = fixture / "docs/status/current-state.yaml"
fixture_status = yaml.safe_load(release_status.read_text(encoding="utf-8"))
anchor_fixture_structured_commits(fixture, fixture_status, first_commit)
release_status.write_text(
    yaml.safe_dump(fixture_status, sort_keys=False), encoding="utf-8"
)
fixture_profiles_path = fixture / "compatibility/product-profiles.yaml"
fixture_registry = yaml.safe_load(
    fixture_profiles_path.read_text(encoding="utf-8")
)
set_registry_footprint_commits(fixture_registry, first_commit)
fixture_profiles_path.write_text(
    yaml.safe_dump(fixture_registry, sort_keys=False), encoding="utf-8"
)
migrations = fixture / "crates/o3k-store/migrations"
migrations.mkdir(parents=True, exist_ok=True)
(migrations / "0001_fixture.sql").write_text("-- fixture migration\n", encoding="utf-8")
git("add", "-A")
git("commit", "-qm", "fixture source commits and schema")

cargo_dir = work / "release-cargo"
cargo_dir.mkdir(exist_ok=True)
cargo_stub = cargo_dir / "cargo"
cargo_stub.write_text(
    "#!/usr/bin/env bash\ntouch \"${CARGO_MARKER:?}\"\nexit 97\n",
    encoding="utf-8",
)
cargo_stub.chmod(0o755)
dist_dir = work / "release-dist"
marker = work / "release-cargo-invoked"


def run_make_release(extra_env=None, unset=()):
    env = os.environ.copy()
    env.update(
        {
            "PATH": f"{cargo_dir}:{env['PATH']}",
            "CARGO_MARKER": str(marker),
            "O3K_RELEASE_DIST_DIR": str(dist_dir),
        }
    )
    if extra_env:
        env.update(extra_env)
    for key in unset:
        env.pop(key, None)
    return subprocess.run(
        ["bash", str(fixture / "packaging/make-release.sh"), "0.4.1-rc.2", "fake"],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
    )


release_readme_fixture = fixture / "README.md"
release_readme_fixture.write_text(
    release_readme_fixture.read_text(encoding="utf-8")
    + "\n\nO3K v0.4.1 Early Access is now released and available.\n",
    encoding="utf-8",
)
git("add", "-A")
git("commit", "-qm", "fixture claim drift")
blocked = run_make_release()
if blocked.returncode == 0:
    raise SystemExit("ERROR: make-release accepted claim drift")
if "Product-profile status validation FAILED" not in (blocked.stdout + blocked.stderr):
    raise SystemExit(
        "ERROR: make-release claim drift failed for an unexpected reason:\n"
        + blocked.stdout
        + blocked.stderr
    )
if marker.exists() or dist_dir.exists():
    raise SystemExit("ERROR: make-release mutated output or invoked build before claim validation")
print("negative claim case rejected: release generation fails closed on drift")

shutil.copy2(readme_path, fixture / "README.md")
git("add", "-A")
git("commit", "-qm", "fixture valid claims")
allowed = run_make_release(unset=("O3K_UPGRADE_FROM_MIN_VERSION",))
if allowed.returncode == 0:
    raise SystemExit("ERROR: make-release unexpectedly succeeded without upgrade_from")
if "O3K_UPGRADE_FROM_MIN_VERSION is unset" not in (allowed.stdout + allowed.stderr):
    raise SystemExit(
        "ERROR: make-release failed before reaching the next gate after claim validation:\n"
        + allowed.stdout
        + allowed.stderr
    )
if marker.exists() or dist_dir.exists():
    raise SystemExit("ERROR: make-release mutated output or invoked build in positive fixture")
print("positive claim case passed: release generation validates claims before next gate")

print("Claim-family positive/negative mutation tests passed")
PY

echo "Product-profile status governance tests passed"
