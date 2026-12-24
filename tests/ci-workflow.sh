#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
WORKFLOW="${ROOT_DIR}/.github/workflows/ci.yml"

python3 - "${WORKFLOW}" <<'PY'
import copy
import hashlib
import pathlib
import json
import os
import re
import subprocess
import sys
import tempfile
import yaml

try:
    import yaml
except ModuleNotFoundError as error:
    raise SystemExit(
        "tests/ci-workflow.sh requires Python PyYAML (python3-yaml in CI)"
    ) from error

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
workflow = yaml.safe_load(text)
assert isinstance(workflow, dict), "workflow must be a YAML mapping"
assert "git fetch origin main:refs/remotes/origin/main" in text
assert "buf breaking --against '.git#branch=origin/main,subdir=proto'" in text
assert "packaging/*.sh tests/*.sh scripts/*.sh scripts/ci/*.sh" in text
assert "python3 -m compileall -q scripts" in text
assert "actionlint_1.7.7_linux_amd64.tar.gz" in text
assert "023070a287cd8cccd71515fedc843f1985bf96c436b7effaecce67290e7e0757" in text
assert "sha256sum --check --status" in text
assert "run: bash scripts/validate-workflows.sh actionlint" in text
assert "run: bash tests/workflow-validation.sh actionlint" in text
def validate_parity_guards(workflow_text: str) -> None:
    document = yaml.safe_load(workflow_text)
    assert isinstance(document, dict), "CI workflow must parse as a YAML mapping"
    jobs = document.get("jobs")
    assert isinstance(jobs, dict), "CI workflow jobs mapping missing"
    rust_job = jobs.get("rust")
    assert isinstance(rust_job, dict), "rust job missing"
    for key in ("if", "continue-on-error"):
        assert key not in rust_job, (
            "rust job must not be conditionally skipped or allowed to fail: "
            f"{key}"
        )
    steps = rust_job.get("steps")
    assert isinstance(steps, list), "rust job steps must be a list"
    parity_steps = [
        step
        for step in steps
        if isinstance(step, dict)
        and step.get("name") == "Check SQLite/PostgreSQL store schema parity"
    ]
    assert len(parity_steps) == 1, (
        "store schema parity step must appear exactly once in rust job"
    )
    parity_step = parity_steps[0]
    for key in ("if", "continue-on-error"):
        assert key not in parity_step, (
            "store schema parity step must not be conditionally skipped or allowed to fail: "
            f"{key}"
        )
    run_text = parity_step.get("run")
    assert isinstance(run_text, str), (
        "store schema parity step must use a shell run block"
    )
    run_lines = [line.strip() for line in run_text.splitlines()]
    assert "set -euo pipefail" in run_lines, (
        "store schema parity step must use set -euo pipefail"
    )
    self_test_lines = [
        i
        for i, line in enumerate(run_lines)
        if re.match(
            r"^python3 scripts/check-store-schema-parity\.py --self-test(?:\s|$)", line
        )
    ]
    live_lines = [
        i
        for i, line in enumerate(run_lines)
        if re.match(r"^python3 scripts/check-store-schema-parity\.py(?:\s|$)", line)
        and "--self-test" not in line.split()
    ]
    assert len(self_test_lines) == 1, "store schema parity self-test must run exactly once"
    assert len(live_lines) == 1, "store schema parity live check must run exactly once"
    assert self_test_lines[0] < live_lines[0], (
        "store schema parity self-test must precede live check"
    )

    # Resolve GitHub Actions env precedence: workflow < job < step. A later
    # definition overrides an earlier one, so an empty step value must fail.
    effective_present = False
    effective_value = None
    for env_owner, label in (
        (document.get("env"), "workflow"),
        (rust_job.get("env"), "rust job"),
        (parity_step.get("env"), "store schema parity step"),
    ):
        if env_owner is None:
            continue
        assert isinstance(env_owner, dict), f"{label} env must be a mapping"
        if "O3K_DATABASE_URL" in env_owner:
            effective_present = True
            effective_value = env_owner["O3K_DATABASE_URL"]
    assert effective_present, (
        "O3K_DATABASE_URL must be available to the store schema parity step"
    )
    assert isinstance(effective_value, str) and effective_value.strip(), (
        "O3K_DATABASE_URL available to the store schema parity step must have a non-empty string value"
    )


TRAIT_BUDGET_COMMANDS = (
    "python3 scripts/check-store-trait-budget.py --self-test",
    "python3 scripts/check-store-trait-budget.py",
)
TRAIT_BUDGET_RUN = "\n".join(("set -euo pipefail", *TRAIT_BUDGET_COMMANDS))


def normalize_run_scalar(run: str) -> str:
    return run.replace("\r\n", "\n").replace("\r", "\n").strip()


def validate_trait_budget_guards(workflow_text: str) -> None:
    document = yaml.safe_load(workflow_text)
    assert isinstance(document, dict), "CI workflow must parse as a YAML mapping"
    rust_job = document.get("jobs", {}).get("rust")
    assert isinstance(rust_job, dict), "rust job missing"
    steps = rust_job.get("steps")
    assert isinstance(steps, list), "rust job steps must be a list"
    budget_steps = [
        step
        for step in steps
        if isinstance(step, dict)
        and step.get("name") == "Check store repository trait method budget"
    ]
    assert len(budget_steps) == 1, (
        "store repository trait budget step must appear exactly once in rust job"
    )
    budget_step = budget_steps[0]
    for key in ("if", "continue-on-error"):
        assert key not in budget_step, (
            "store trait budget step must not be conditionally skipped or allowed "
            f"to fail: {key}"
        )
    unexpected_step_keys = sorted(set(budget_step) - {"name", "run"})
    assert not unexpected_step_keys, (
        "store trait budget step must contain only name and run, found: "
        f"{', '.join(unexpected_step_keys)}"
    )
    run_text = budget_step.get("run")
    assert isinstance(run_text, str), "store trait budget step must use a shell run block"
    assert normalize_run_scalar(run_text) == TRAIT_BUDGET_RUN, (
        "store trait budget step run must be exactly set -euo pipefail followed by "
        "the self-test and live check commands in order, without shell wrapping"
    )


DOCS_SITE_APT_RUN = "\n".join(
    (
        "set -euo pipefail",
        "scripts/ci/apt-provision.sh install python3-pip python3-venv",
    )
)
DOCS_SITE_PIP_RUN = "\n".join(
    (
        "set -euo pipefail",
        'venv="${RUNNER_TEMP}/o3k-docs-venv"',
        'python3 -m venv "$venv"',
        '"$venv/bin/python" -m pip install --disable-pip-version-check \\',
        "  --require-hashes --no-deps \\",
        "  -r docs/documentation/requirements-site.txt",
        'echo "O3K_DOCS_PYTHON=${venv}/bin/python" >> "$GITHUB_ENV"',
    )
)
DOCS_SITE_MARKDOWN_RUN = "\n".join(
    (
        "set -euo pipefail",
        "python3 scripts/check-markdown-links.py --self-test",
        "python3 scripts/check-markdown-links.py",
    )
)
DOCS_SITE_CLASSIFICATION_RUN = "\n".join(
    (
        "set -euo pipefail",
        "python3 scripts/check-test-script-classification.py --self-test",
        "python3 scripts/check-test-script-classification.py",
    )
)
DOCS_SITE_TEST_RUN = "bash tests/docs-site.sh"
DOCS_SITE_CHECKOUT_USES = (
    "actions/checkout@11d5960a326750d5838078e36cf38b85af677262"
)


READ_ONLY_PERMISSION_LEVELS = {"read", "none"}
FORBIDDEN_JOB_PERMISSION_SCOPES = {"pages", "id-token"}
FORBIDDEN_PAGES_ACTION_MARKERS = (
    "upload-pages-artifact",
    "deploy-pages",
    "configure-pages",
    "github-pages",
    "gh-pages",
    "upload_pages_artifact",
    "deploy_pages",
    "configure_pages",
    "github_pages",
    "gh_pages",
)
FORBIDDEN_PUBLICATION_RE = re.compile(
    r"(?:"
    r"upload[-_\s]?pages[-_\s]?artifact|deploy[-_\s]?pages|"
    r"configure[-_\s]?pages|github[-_\s]?pages|gh[-_\s]?pages|"
    r"gh\s+deploy|mkdocs\s+gh[-_\s]?deploy|"
    r"pages[-_\s]+(?:deploy|publish|upload|artifact)|"
    r"(?:deploy|publish|upload)[-_\s]+(?:the[-_\s]+)?"
    r"(?:docs?|documentation|site|pages?)|"
    r"(?:docs?|documentation|site|pages?)[-_\s]+(?:deploy|publish|upload)"
    r")",
    re.IGNORECASE,
)
ALLOWED_NON_DOCS_SITE_ACTIONS = frozenset(
    (
        DOCS_SITE_CHECKOUT_USES,
        "dtolnay/rust-toolchain@4cda84d5c5c54efe2404f9d843567869ab1699d4",
        "Swatinem/rust-cache@e18b497796c12c097a38f9edb9d0641fb99eee32",
        "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02",
        "bufbuild/buf-setup-action@a47c93e0b1648d5651a065437926377d060baa99",
        "EmbarkStudios/cargo-deny-action@3c6349835b2b7b196a839186cb8b78e02f7b5f25",
    )
)
ALLOWED_NON_DOCS_SITE_REUSABLE_WORKFLOWS: frozenset[str] = frozenset()
# Every non-docs-site job is pinned to its reviewed read/build/test structure
# (excluding job-level permissions, which are validated read-only separately).
# Adding or changing any non-docs-site job or step requires an explicit,
# reviewed update to this signature allowlist.
NON_DOCS_SITE_JOB_SIGNATURES = {
    "postgres-wal-pressure": "242e48d125788a20faa14f06dd94222422b3902a0110eafbfd6c53205b789df7",
    "rust": "1420f3cb54bd6345ffca03abd74e0c45e3ee5f2e5df89d294c597c5adec8e27a",
    "ea-check12-operator-bootstrap": "bc7b2fea86e0eae91cb098eadec32a5c661828546862332a5875c3ebbd19c135",
    "macos-check": "99fa5d5f69b3253f06e29746a8e28507705c6bb2c004e12d4b02ee128402257d",
    "cargo-test": "d3e3a177bd8dfc3cdc8a11314a52a60cb4636e6536bbc4ae3c5b0e21922d0776",
    "araf-p2-convergence": "16fd5e518ac0aec33e35ff9e0dfa179ec3d89c5f0613a7bde243a9ce61c2bd14",
    "installer-negative": "3ee5c67b0e66e2143b86dc66df65fd23c0ece67dbbe04daec574716d63546114",
    "oci-identity-smoke": "93e88e147763c28a1b37d85783f7bc11850041a87d2257a4af0b899ce6a39dcb",
    "supply-chain": "ab1fa20e10f8c73e7dd540010be21ad7eee54986db9b4f6fc5aa642eac33f1e1",
    "tempest-preflight": "22027c873f6f8b7ed461353604ab7182e1031732616929d5533b4c273a71acac",
}


def non_docs_site_job_signature(job: dict) -> str:
    filtered = {key: value for key, value in job.items() if key != "permissions"}
    try:
        payload = json.dumps(
            filtered,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise AssertionError(
            f"non-docs-site job is not a canonical structural mapping: {error}"
        ) from error
    return hashlib.sha256(payload).hexdigest()


def validate_non_docs_site_job_signatures(jobs: dict) -> None:
    expected_names = set(NON_DOCS_SITE_JOB_SIGNATURES)
    observed_names = {
        name for name in jobs if isinstance(name, str) and name != "docs-site"
    }
    unexpected = sorted(observed_names - expected_names)
    assert not unexpected, (
        "CI workflow has unapproved job(s) missing from the reviewed structural "
        "signature allowlist: "
        f"{', '.join(unexpected)}; update NON_DOCS_SITE_JOB_SIGNATURES in "
        "tests/ci-workflow.sh only as part of a reviewed CI change"
    )
    missing = sorted(expected_names - observed_names)
    assert not missing, (
        "CI workflow is missing reviewed structural signature job(s): "
        f"{', '.join(missing)}; update NON_DOCS_SITE_JOB_SIGNATURES in "
        "tests/ci-workflow.sh only as part of a reviewed CI change"
    )
    for name in sorted(expected_names):
        job = jobs[name]
        assert isinstance(job, dict), f"job {name!r} must be a mapping"
        actual = non_docs_site_job_signature(job)
        assert actual == NON_DOCS_SITE_JOB_SIGNATURES[name], (
            f"job {name!r} differs from its reviewed read/build/test structural "
            f"signature {NON_DOCS_SITE_JOB_SIGNATURES[name]}; observed {actual}; "
            "update NON_DOCS_SITE_JOB_SIGNATURES in tests/ci-workflow.sh only "
            "as part of a reviewed CI change"
        )


def assert_no_publication_text(value: str, *, location: str) -> None:
    lowered = value.lower()
    for marker in FORBIDDEN_PAGES_ACTION_MARKERS:
        assert marker not in lowered, (
            f"{location} must not reference forbidden Pages/publish marker "
            f"{marker!r}: {value!r}"
        )
    assert not FORBIDDEN_PUBLICATION_RE.search(value), (
        f"{location} must not upload/deploy/publish documentation: {value!r}"
    )


def validate_no_publication_strings(value, *, location: str) -> None:
    if isinstance(value, str):
        assert_no_publication_text(value, location=location)
        return
    if isinstance(value, dict):
        for key, nested in value.items():
            key_text = str(key)
            assert_no_publication_text(key_text, location=f"{location} key")
            validate_no_publication_strings(
                nested, location=f"{location}.{key_text}"
            )
        return
    if isinstance(value, list):
        for index, nested in enumerate(value):
            validate_no_publication_strings(
                nested, location=f"{location}[{index}]"
            )


def validate_workflow_publication_guards(document: dict) -> None:
    jobs = document.get("jobs")
    assert isinstance(jobs, dict), "CI workflow jobs mapping missing"
    validate_non_docs_site_job_signatures(jobs)
    for job_name, job in jobs.items():
        assert isinstance(job_name, str), f"job name must be a string: {job_name!r}"
        assert isinstance(job, dict), f"job {job_name!r} must be a mapping"
        assert_no_publication_text(job_name, location="job key")
        validate_no_publication_strings(job, location=f"job {job_name!r}")
        if "permissions" in job:
            permissions = job["permissions"]
            assert isinstance(permissions, dict), (
                f"job {job_name!r} permissions must be a read-only mapping"
            )
            for scope, level in permissions.items():
                assert isinstance(scope, str) and scope, (
                    f"job {job_name!r} permission scope must be a non-empty string"
                )
                assert scope.lower() not in FORBIDDEN_JOB_PERMISSION_SCOPES, (
                    f"job {job_name!r} must not request Pages or OIDC permission: "
                    f"{scope}: {level!r}"
                )
                assert isinstance(level, str) and level in READ_ONLY_PERMISSION_LEVELS, (
                    f"job {job_name!r} must not request write permission: "
                    f"{scope}: {level!r}"
                )
        if job_name == "docs-site":
            continue
        if "uses" in job:
            job_uses = job["uses"]
            assert isinstance(job_uses, str), (
                f"job {job_name!r} reusable workflow uses must be a string"
            )
            assert job_uses in ALLOWED_NON_DOCS_SITE_REUSABLE_WORKFLOWS, (
                f"job {job_name!r} uses an unapproved reusable workflow: "
                f"{job_uses!r}"
            )
        steps = job.get("steps")
        if steps is None:
            continue
        assert isinstance(steps, list), f"job {job_name!r} steps must be a list"
        for index, step in enumerate(steps):
            assert isinstance(step, dict), (
                f"job {job_name!r} step {index} must be a mapping"
            )
            if "uses" in step:
                uses = step["uses"]
                assert isinstance(uses, str), (
                    f"job {job_name!r} step {index} uses must be a string"
                )
                assert uses in ALLOWED_NON_DOCS_SITE_ACTIONS, (
                    f"job {job_name!r} step {index} uses an action outside the "
                    f"approved read/build/test allowlist: {uses!r}"
                )


def validate_docs_site_guards(workflow_text: str) -> None:
    document = yaml.safe_load(workflow_text)
    assert isinstance(document, dict), "CI workflow must parse as a YAML mapping"
    allowed_workflow_keys = {
        "name",
        "on",
        "permissions",
        "concurrency",
        "jobs",
    }
    workflow_keys = {
        "on" if key is True else str(key) for key in document
    }
    unexpected_workflow_keys = sorted(workflow_keys - allowed_workflow_keys)
    assert not unexpected_workflow_keys, (
        "CI workflow has unexpected top-level keys: "
        f"{', '.join(unexpected_workflow_keys)}"
    )
    assert document.get("permissions") == {"contents": "read"}, (
        "CI workflow permissions must remain read-only contents: read"
    )
    jobs = document.get("jobs")
    assert isinstance(jobs, dict), "CI workflow jobs mapping missing"
    validate_workflow_publication_guards(document)
    job = jobs.get("docs-site")
    assert isinstance(job, dict), "docs-site job missing"
    allowed_job_keys = {"name", "runs-on", "timeout-minutes", "steps"}
    assert set(job) == allowed_job_keys, (
        "docs-site job keys must be exactly "
        f"{sorted(allowed_job_keys)}; found {sorted(job)}"
    )
    for key in ("if", "continue-on-error", "permissions", "env", "uses", "with"):
        assert key not in job, f"docs-site job must not set {key}"
    assert job.get("runs-on") == "ubuntu-24.04", (
        "docs-site job must run on pinned ubuntu-24.04"
    )
    assert job.get("timeout-minutes") == 15, (
        "docs-site job must keep its bounded timeout-minutes"
    )
    steps = job.get("steps")
    assert isinstance(steps, list) and steps, "docs-site job steps missing"
    expected_steps = (
        (
            "Install documentation-site Python prerequisites",
            DOCS_SITE_APT_RUN,
            {"name", "timeout-minutes", "run"},
            10,
        ),
        (
            "Install pinned documentation-site dependencies",
            DOCS_SITE_PIP_RUN,
            {"name", "run"},
            None,
        ),
        (
            "Check intra-repository Markdown links",
            DOCS_SITE_MARKDOWN_RUN,
            {"name", "run"},
            None,
        ),
        (
            "Check tests/scripts classification inventory",
            DOCS_SITE_CLASSIFICATION_RUN,
            {"name", "run"},
            None,
        ),
        (
            "Test deterministic offline documentation site",
            DOCS_SITE_TEST_RUN,
            {"name", "run"},
            None,
        ),
    )
    expected_step_count = 1 + len(expected_steps)
    assert len(steps) == expected_step_count, (
        "docs-site job must contain exactly the pinned checkout step plus "
        f"{len(expected_steps)} approved steps, found {len(steps)} steps"
    )
    checkout = steps[0]
    assert isinstance(checkout, dict), "docs-site checkout step must be a mapping"
    assert checkout == {"uses": DOCS_SITE_CHECKOUT_USES}, (
        "docs-site first step must be the exact pinned checkout action without "
        "extra keys"
    )
    for index, (name, expected_run, allowed_keys, timeout) in enumerate(
        expected_steps, start=1
    ):
        step = steps[index]
        assert isinstance(step, dict), f"docs-site step {index} must be a mapping"
        assert set(step) == allowed_keys, (
            f"docs-site step {name!r} keys must be exactly {sorted(allowed_keys)}; "
            f"found {sorted(step)}"
        )
        assert step.get("name") == name, (
            f"docs-site step {index} must be {name!r} in the approved order"
        )
        for key in (
            "if",
            "continue-on-error",
            "shell",
            "working-directory",
            "uses",
            "with",
            "env",
        ):
            assert key not in step, f"docs-site step {name!r} must not set {key}"
        if timeout is not None:
            assert step.get("timeout-minutes") == timeout, (
                f"docs-site step {name!r} timeout-minutes changed"
            )
        run_text = step.get("run")
        assert isinstance(run_text, str), (
            f"docs-site step {name!r} must use a shell run block"
        )
        assert normalize_run_scalar(run_text) == expected_run, (
            f"docs-site step {name!r} run changed from the fail-closed command block"
        )

MERGE_GROUP_SKIPPED_HEAVY_JOBS = (
    "postgres-wal-pressure",
    "macos-check",
    "araf-p2-convergence",
    "oci-identity-smoke",
)
MERGE_GROUP_REQUIRED_JOBS = (
    "rust",
    "cargo-test",
    "supply-chain",
    "installer-negative",
    "tempest-preflight",
)
MERGE_GROUP_SKIP_CONDITION = "github.event_name != 'merge_group'"


def validate_merge_group_guards(document: dict) -> None:
    jobs = document.get("jobs")
    assert isinstance(jobs, dict), "CI workflow jobs mapping missing"
    for name in MERGE_GROUP_SKIPPED_HEAVY_JOBS:
        job = jobs.get(name)
        assert isinstance(job, dict), f"heavy job {name!r} missing"
        assert job.get("if") == MERGE_GROUP_SKIP_CONDITION, (
            f"non-required heavy job {name!r} must be skipped only on merge_group "
            f"with if: {MERGE_GROUP_SKIP_CONDITION!r}, found {job.get('if')!r}"
        )
    for name in MERGE_GROUP_REQUIRED_JOBS:
        job = jobs.get(name)
        assert isinstance(job, dict), f"required job {name!r} missing"
        assert "if" not in job, (
            f"required job {name!r} must not have a job-level if that could skip "
            f"it on merge_group, found {job.get('if')!r}"
        )


validate_parity_guards(text)
validate_trait_budget_guards(text)
validate_docs_site_guards(text)
validate_merge_group_guards(workflow)


def assert_merge_group_mutation_rejected(label: str, mutate) -> None:
    candidate = copy.deepcopy(workflow)
    mutate(candidate["jobs"])
    try:
        validate_merge_group_guards(candidate)
    except AssertionError:
        return
    raise AssertionError(f"merge_group guard mutation was not rejected: {label}")


for name in MERGE_GROUP_SKIPPED_HEAVY_JOBS:
    assert_merge_group_mutation_rejected(
        f"{name} skip condition removed",
        lambda jobs, name=name: jobs[name].pop("if", None),
    )
    assert_merge_group_mutation_rejected(
        f"{name} skip condition changed",
        lambda jobs, name=name: jobs[name].__setitem__(
            "if", "github.event_name != 'pull_request'"
        ),
    )

for name in MERGE_GROUP_REQUIRED_JOBS:
    assert_merge_group_mutation_rejected(
        f"required job {name} gains a job-level if",
        lambda jobs, name=name: jobs[name].__setitem__(
            "if", "github.event_name != 'merge_group'"
        ),
    )

trait_budget_run_block = (
    "        run: |\n"
    "          set -euo pipefail\n"
    "          python3 scripts/check-store-trait-budget.py --self-test\n"
    "          python3 scripts/check-store-trait-budget.py\n"
)
trait_budget_step_header = (
    "      - name: Check store repository trait method budget\n"
)
assert trait_budget_step_header + trait_budget_run_block in text
trait_budget_guard_mutations = (
    (
        "store trait budget early exit 0",
        text.replace(
            trait_budget_run_block,
            "        run: |\n"
            "          set -euo pipefail\n"
            "          exit 0\n"
            "          python3 scripts/check-store-trait-budget.py --self-test\n"
            "          python3 scripts/check-store-trait-budget.py\n",
            1,
        ),
    ),
    (
        "store trait budget || true",
        text.replace(
            trait_budget_run_block,
            "        run: |\n"
            "          set -euo pipefail\n"
            "          python3 scripts/check-store-trait-budget.py --self-test\n"
            "          python3 scripts/check-store-trait-budget.py || true\n",
            1,
        ),
    ),
    (
        "store trait budget if false wrapper",
        text.replace(
            trait_budget_run_block,
            "        run: |\n"
            "          set -euo pipefail\n"
            "          if false; then\n"
            "            python3 scripts/check-store-trait-budget.py --self-test\n"
            "            python3 scripts/check-store-trait-budget.py\n"
            "          fi\n",
            1,
        ),
    ),
    (
        "store trait budget missing self-test",
        text.replace(
            trait_budget_run_block,
            "        run: |\n"
            "          set -euo pipefail\n"
            "          python3 scripts/check-store-trait-budget.py\n",
            1,
        ),
    ),
    (
        "store trait budget missing live check",
        text.replace(
            trait_budget_run_block,
            "        run: |\n"
            "          set -euo pipefail\n"
            "          python3 scripts/check-store-trait-budget.py --self-test\n",
            1,
        ),
    ),
    (
        "store trait budget reversed order",
        text.replace(
            trait_budget_run_block,
            "        run: |\n"
            "          set -euo pipefail\n"
            "          python3 scripts/check-store-trait-budget.py\n"
            "          python3 scripts/check-store-trait-budget.py --self-test\n",
            1,
        ),
    ),
    (
        "store trait budget missing set -euo pipefail",
        text.replace(
            trait_budget_run_block,
            "        run: |\n"
            "          python3 scripts/check-store-trait-budget.py --self-test\n"
            "          python3 scripts/check-store-trait-budget.py\n",
            1,
        ),
    ),
    (
        "store trait budget step shell override",
        text.replace(
            trait_budget_step_header,
            trait_budget_step_header + '        shell: "true {0}"\n',
            1,
        ),
    ),
    (
        "store trait budget step working-directory key",
        text.replace(
            trait_budget_step_header,
            trait_budget_step_header + "        working-directory: /tmp\n",
            1,
        ),
    ),
)
for label, mutated in trait_budget_guard_mutations:
    assert mutated != text, f"{label} mutation did not apply"
    try:
        validate_trait_budget_guards(mutated)
    except AssertionError:
        pass
    else:
        raise AssertionError(f"{label} mutation unexpectedly passed trait budget guards")


def assert_docs_site_mutation_rejected(label: str, mutate) -> None:
    candidate = copy.deepcopy(workflow)
    mutate(candidate["jobs"]["docs-site"])
    dumped = yaml.safe_dump(candidate, sort_keys=False)
    try:
        validate_docs_site_guards(dumped)
    except AssertionError:
        return
    raise AssertionError(f"docs-site mutation unexpectedly passed guards: {label}")


def assert_docs_site_workflow_mutation_rejected(
    label: str, mutate, expected_fragment: str | None = None
) -> None:
    candidate = copy.deepcopy(workflow)
    mutate(candidate)
    dumped = yaml.safe_dump(candidate, sort_keys=False)
    try:
        validate_docs_site_guards(dumped)
    except AssertionError as error:
        if expected_fragment is not None:
            assert expected_fragment in str(error), (
                f"docs-site workflow mutation {label!r} failed without "
                f"expected {expected_fragment!r}: {error}"
            )
        return
    raise AssertionError(
        f"docs-site workflow mutation unexpectedly passed guards: {label}"
    )


def assert_docs_site_workflow_text_mutation_rejected(
    label: str, mutated: str, expected_fragment: str | None = None
) -> None:
    assert mutated != text, f"{label} mutation did not apply"
    try:
        validate_docs_site_guards(mutated)
    except AssertionError as error:
        if expected_fragment is not None:
            assert expected_fragment in str(error), (
                f"docs-site workflow mutation {label!r} failed without "
                f"expected {expected_fragment!r}: {error}"
            )
        return
    raise AssertionError(
        f"docs-site workflow mutation unexpectedly passed guards: {label}"
    )


def docs_site_step(job: dict, name: str) -> dict:
    matches = [
        step
        for step in job["steps"]
        if isinstance(step, dict) and step.get("name") == name
    ]
    assert len(matches) == 1, name
    return matches[0]


assert_docs_site_mutation_rejected(
    "docs-site job-level if", lambda job: job.__setitem__("if", False)
)
assert_docs_site_mutation_rejected(
    "docs-site job-level continue-on-error",
    lambda job: job.__setitem__("continue-on-error", True),
)
assert_docs_site_mutation_rejected(
    "docs-site unpinned runner",
    lambda job: job.__setitem__("runs-on", "ubuntu-latest"),
)
assert_docs_site_mutation_rejected(
    "docs-site missing timeout",
    lambda job: job.pop("timeout-minutes", None),
)
assert_docs_site_mutation_rejected(
    "docs-site test step if",
    lambda job: docs_site_step(job, "Test deterministic offline documentation site").__setitem__(
        "if", False
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site test step continue-on-error",
    lambda job: docs_site_step(job, "Test deterministic offline documentation site").__setitem__(
        "continue-on-error", True
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site test step shell override",
    lambda job: docs_site_step(job, "Test deterministic offline documentation site").__setitem__(
        "shell", "true {0}"
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site test step working-directory override",
    lambda job: docs_site_step(job, "Test deterministic offline documentation site").__setitem__(
        "working-directory", "/tmp"
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site test command || true",
    lambda job: docs_site_step(job, "Test deterministic offline documentation site").__setitem__(
        "run", "bash tests/docs-site.sh || true"
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site test command replaced",
    lambda job: docs_site_step(job, "Test deterministic offline documentation site").__setitem__(
        "run", "true"
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site test step missing",
    lambda job: job.__setitem__(
        "steps",
        [
            step
            for step in job["steps"]
            if step.get("name") != "Test deterministic offline documentation site"
        ],
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site apt step if",
    lambda job: docs_site_step(job, "Install documentation-site Python prerequisites").__setitem__(
        "if", False
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site apt missing python3-venv",
    lambda job: docs_site_step(job, "Install documentation-site Python prerequisites").__setitem__(
        "run",
        "set -euo pipefail\nscripts/ci/apt-provision.sh install python3-pip",
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site pip missing --require-hashes",
    lambda job: docs_site_step(job, "Install pinned documentation-site dependencies").__setitem__(
        "run",
        DOCS_SITE_PIP_RUN.replace("--require-hashes --no-deps", "--no-deps"),
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site pip missing --no-deps",
    lambda job: docs_site_step(job, "Install pinned documentation-site dependencies").__setitem__(
        "run",
        DOCS_SITE_PIP_RUN.replace("--require-hashes --no-deps", "--require-hashes"),
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site pip missing requirements lock",
    lambda job: docs_site_step(job, "Install pinned documentation-site dependencies").__setitem__(
        "run",
        DOCS_SITE_PIP_RUN.replace(
            "  -r docs/documentation/requirements-site.txt\n", ""
        ),
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site Markdown missing self-test",
    lambda job: docs_site_step(job, "Check intra-repository Markdown links").__setitem__(
        "run",
        "\n".join(
            (
                "set -euo pipefail",
                "python3 scripts/check-markdown-links.py",
            )
        ),
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site Markdown reversed order",
    lambda job: docs_site_step(job, "Check intra-repository Markdown links").__setitem__(
        "run",
        "\n".join(
            (
                "set -euo pipefail",
                "python3 scripts/check-markdown-links.py",
                "python3 scripts/check-markdown-links.py --self-test",
            )
        ),
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site classification missing live check",
    lambda job: docs_site_step(job, "Check tests/scripts classification inventory").__setitem__(
        "run",
        "\n".join(
            (
                "set -euo pipefail",
                "python3 scripts/check-test-script-classification.py --self-test",
            )
        ),
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site classification step if",
    lambda job: docs_site_step(job, "Check tests/scripts classification inventory").__setitem__(
        "if", False
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site job-level permissions escalation",
    lambda job: job.__setitem__(
        "permissions",
        {"contents": "read", "pages": "write", "id-token": "write"},
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site job-level env override",
    lambda job: job.__setitem__("env", {"O3K_DOCS_SITE_URL": "https://evil.invalid/"}),
)
assert_docs_site_mutation_rejected(
    "docs-site duplicate checkout step",
    lambda job: job["steps"].insert(1, {"uses": DOCS_SITE_CHECKOUT_USES}),
)
assert_docs_site_mutation_rejected(
    "docs-site reordered test steps",
    lambda job: job["steps"].__setitem__(slice(1, 3), list(reversed(job["steps"][1:3]))),
)
assert_docs_site_mutation_rejected(
    "docs-site test step uses override",
    lambda job: docs_site_step(job, "Test deterministic offline documentation site").__setitem__(
        "uses", "actions/upload-pages-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02"
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site test step with override",
    lambda job: docs_site_step(job, "Test deterministic offline documentation site").__setitem__(
        "with", {"path": "target/docs-site"}
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site appended upload-pages-artifact step",
    lambda job: job["steps"].append(
        {
            "uses": "actions/upload-pages-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02",
            "with": {"path": "target/docs-site"},
        }
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site appended deploy-pages step",
    lambda job: job["steps"].append(
        {
            "name": "Deploy to GitHub Pages",
            "uses": "actions/deploy-pages@d6db90164ac5ed86f2b6aed7e0febac5b3c0c03e",
            "with": {"artifact_name": "github-pages"},
        }
    ),
)
assert_docs_site_mutation_rejected(
    "docs-site appended publish run step",
    lambda job: job["steps"].append(
        {
            "name": "Publish documentation",
            "run": "gh-pages --dist target/docs-site",
        }
    ),
)
assert_docs_site_workflow_mutation_rejected(
    "docs-site workflow permissions escalation",
    lambda document: document.__setitem__(
        "permissions",
        {"contents": "read", "pages": "write", "id-token": "write"},
    ),
)
assert_docs_site_workflow_mutation_rejected(
    "docs-site workflow missing permissions",
    lambda document: document.pop("permissions", None),
)
assert_docs_site_workflow_mutation_rejected(
    "docs-site workflow unexpected top-level key",
    lambda document: document.__setitem__("env", {"O3K_DOCS_SITE_URL": "https://x.invalid/"}),
)
assert_docs_site_workflow_mutation_rejected(
    "added docs-publish job with pages write and Pages actions",
    lambda document: document["jobs"].__setitem__(
        "docs-publish",
        {
            "runs-on": "ubuntu-24.04",
            "permissions": {
                "contents": "read",
                "pages": "write",
                "id-token": "write",
            },
            "steps": [
                {"uses": DOCS_SITE_CHECKOUT_USES},
                {
                    "uses": "actions/upload-pages-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02",
                    "with": {"path": "target/docs-site"},
                },
                {
                    "uses": "actions/deploy-pages@d6db90164ac5ed86f2b6aed7e0febac5b3c0c03e",
                },
            ],
        },
    ),
)
assert_docs_site_workflow_mutation_rejected(
    "added publish job with gh-pages deploy step",
    lambda document: document["jobs"].__setitem__(
        "docs-publish",
        {
            "runs-on": "ubuntu-24.04",
            "steps": [
                {"uses": DOCS_SITE_CHECKOUT_USES},
                {
                    "name": "Deploy documentation",
                    "run": "npx gh-pages --dist target/docs-site",
                },
            ],
        },
    ),
)
assert_docs_site_workflow_mutation_rejected(
    "added job with deploy-pages action and read-only permissions",
    lambda document: document["jobs"].__setitem__(
        "docs-publish",
        {
            "runs-on": "ubuntu-24.04",
            "permissions": {"contents": "read"},
            "steps": [
                {
                    "uses": "actions/deploy-pages@d6db90164ac5ed86f2b6aed7e0febac5b3c0c03e",
                }
            ],
        },
    ),
)
assert_docs_site_workflow_mutation_rejected(
    "existing rust job pages write permission escalation",
    lambda document: document["jobs"]["rust"].__setitem__(
        "permissions",
        {"contents": "read", "pages": "write", "id-token": "write"},
    ),
)
assert_docs_site_workflow_mutation_rejected(
    "existing rust job write-all permission escalation",
    lambda document: document["jobs"]["rust"].__setitem__("permissions", "write-all"),
)
assert_docs_site_workflow_mutation_rejected(
    "existing rust job pages read permission",
    lambda document: document["jobs"]["rust"].__setitem__(
        "permissions", {"contents": "read", "pages": "read"}
    ),
)
assert_docs_site_workflow_mutation_rejected(
    "existing rust job id-token write permission escalation",
    lambda document: document["jobs"]["rust"].__setitem__(
        "permissions", {"contents": "read", "id-token": "write"}
    ),
)
assert_docs_site_workflow_mutation_rejected(
    "added publish job via reusable workflow uses",
    lambda document: document["jobs"].__setitem__(
        "docs-publish",
        {
            "uses": ".github/workflows/publish-docs.yml",
        },
    ),
)
assert_docs_site_workflow_mutation_rejected(
    "existing rust job upload-pages-artifact step",
    lambda document: document["jobs"]["rust"]["steps"].append(
        {
            "uses": "actions/upload-pages-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02",
            "with": {"path": "target/docs-site"},
        }
    ),
)
assert_docs_site_workflow_mutation_rejected(
    "existing rust job publish run step",
    lambda document: document["jobs"]["rust"]["steps"].append(
        {
            "name": "Publish documentation",
            "run": "gh-pages --dist target/docs-site",
        }
    ),
)
assert_docs_site_workflow_mutation_rejected(
    "added benign-key job with job-level env gh-pages command",
    lambda document: document["jobs"].__setitem__(
        "release-helper",
        {
            "runs-on": "ubuntu-24.04",
            "env": {"PUBLISH_CMD": "gh-pages --dist target/docs-site"},
            "steps": [
                {"uses": DOCS_SITE_CHECKOUT_USES},
                {"run": 'bash -c "$PUBLISH_CMD"'},
            ],
        },
    ),
)
assert_docs_site_workflow_mutation_rejected(
    "existing rust job step-level env mkdocs gh-deploy command",
    lambda document: document["jobs"]["rust"]["steps"].append(
        {
            "name": "Innocent helper",
            "env": {"PUBLISH_CMD": "mkdocs gh-deploy --force"},
            "run": 'bash -c "$PUBLISH_CMD"',
        }
    ),
)
assert_docs_site_workflow_mutation_rejected(
    "added benign-key job with with-value gh-pages reference",
    lambda document: document["jobs"].__setitem__(
        "checkout-helper",
        {
            "runs-on": "ubuntu-24.04",
            "steps": [
                {
                    "uses": DOCS_SITE_CHECKOUT_USES,
                    "with": {"ref": "gh-pages"},
                }
            ],
        },
    ),
)
assert_docs_site_workflow_mutation_rejected(
    "added misleading docs-publish job key with benign step",
    lambda document: document["jobs"].__setitem__(
        "docs-publish",
        {
            "runs-on": "ubuntu-24.04",
            "steps": [{"uses": DOCS_SITE_CHECKOUT_USES}],
        },
    ),
)
assert_docs_site_workflow_mutation_rejected(
    "added benign-key job with unapproved third-party action",
    lambda document: document["jobs"].__setitem__(
        "helper",
        {
            "runs-on": "ubuntu-24.04",
            "steps": [
                {"uses": "example/workflow-helper@0123456789abcdef0123456789abcdef01234567"}
            ],
        },
    ),
)

obfuscated_publication_jobs = (
    (
        "helper env split gh/pages publication command",
        {
            "runs-on": "ubuntu-24.04",
            "env": {"A": "gh", "B": "pages"},
            "steps": [
                {"uses": DOCS_SITE_CHECKOUT_USES},
                {"run": 'bash -c "$A-$B --dist target/docs-site"'},
            ],
        },
    ),
    (
        "helper base64 decoded gh-pages publication command",
        {
            "runs-on": "ubuntu-24.04",
            "env": {"PUB": "Z2gtcGFnZXM="},
            "steps": [
                {"uses": DOCS_SITE_CHECKOUT_USES},
                {
                    "run": 'bash -c "$(echo "$PUB" | base64 -d) --dist target/docs-site"'
                },
            ],
        },
    ),
    (
        "helper printf hex gh-pages publication command",
        {
            "runs-on": "ubuntu-24.04",
            "steps": [
                {"uses": DOCS_SITE_CHECKOUT_USES},
                {
                    "run": r'''bash -c "$(printf '\x67\x68\x2d\x70\x61\x67\x65\x73') --dist target/docs-site"'''
                },
            ],
        },
    ),
    (
        "helper inline assignment gh-pages publication command",
        {
            "runs-on": "ubuntu-24.04",
            "steps": [
                {"uses": DOCS_SITE_CHECKOUT_USES},
                {"run": 'a=gh; b=pages; "$a-$b" --dist target/docs-site'},
            ],
        },
    ),
    (
        "helper matrix-split gh-pages publication command",
        {
            "runs-on": "ubuntu-24.04",
            "strategy": {"matrix": {"prefix": ["gh"], "suffix": ["pages"]}},
            "steps": [
                {"uses": DOCS_SITE_CHECKOUT_USES},
                {
                    "name": "Validate documentation",
                    "run": '"${{ matrix.prefix }}-${{ matrix.suffix }}" --dist target/docs-site',
                },
            ],
        },
    ),
    (
        "helper clean-name split-variable publication command",
        {
            "name": "Validate documentation",
            "runs-on": "ubuntu-24.04",
            "env": {"A": "gh", "B": "pages"},
            "steps": [
                {"uses": DOCS_SITE_CHECKOUT_USES},
                {
                    "name": "Validate documentation",
                    "run": 'bash -c "$A-$B --dist target/docs-site"',
                },
            ],
        },
    ),
    (
        "helper allowlisted upload-artifact on target/docs-site",
        {
            "runs-on": "ubuntu-24.04",
            "steps": [
                {"uses": DOCS_SITE_CHECKOUT_USES},
                {
                    "uses": "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02",
                    "with": {"path": "target/docs-site"},
                },
            ],
        },
    ),
)
for label, job in obfuscated_publication_jobs:
    assert_docs_site_workflow_mutation_rejected(
        label,
        lambda document, job=job: document["jobs"].__setitem__("helper", job),
        expected_fragment="structural signature",
    )
shared_split_env = {"A": "gh", "B": "pages"}
assert_docs_site_workflow_mutation_rejected(
    "helper YAML-anchor split-variable publication command",
    lambda document: document["jobs"].__setitem__(
        "helper-anchor",
        {
            "runs-on": "ubuntu-24.04",
            "env": shared_split_env,
            "steps": [
                {"uses": DOCS_SITE_CHECKOUT_USES},
                {
                    "env": shared_split_env,
                    "run": 'bash -c "$A-$B --dist target/docs-site"',
                },
            ],
        },
    ),
    expected_fragment="structural signature",
)
yaml_anchor_mutation = (
    text.rstrip()
    + "\n"
    + "  helper-anchor:\n"
    + "    runs-on: ubuntu-24.04\n"
    + "    env: &split_pub_env\n"
    + "      A: gh\n"
    + "      B: pages\n"
    + "    steps:\n"
    + "      - uses: " + DOCS_SITE_CHECKOUT_USES + "\n"
    + "      - env: *split_pub_env\n"
    + '        run: bash -c "$A-$B --dist target/docs-site"\n'
)
assert_docs_site_workflow_text_mutation_rejected(
    "helper explicit YAML-anchor split-variable publication command",
    yaml_anchor_mutation,
    expected_fragment="structural signature",
)
assert_docs_site_workflow_mutation_rejected(
    "existing rust job split-variable publication command",
    lambda document: document["jobs"]["rust"]["steps"].append(
        {
            "name": "Validate documentation",
            "env": {"A": "gh", "B": "pages"},
            "run": 'bash -c "$A-$B --dist target/docs-site"',
        }
    ),
    expected_fragment="structural signature",
)
assert_docs_site_workflow_mutation_rejected(
    "added benign clean-name job requires signature allowlist update",
    lambda document: document["jobs"].__setitem__(
        "helper",
        {
            "name": "Validate documentation",
            "runs-on": "ubuntu-24.04",
            "steps": [
                {"uses": DOCS_SITE_CHECKOUT_USES},
                {"run": "echo helper"},
            ],
        },
    ),
    expected_fragment="structural signature",
)

read_only_permissions_workflow = copy.deepcopy(workflow)
read_only_permissions_workflow["jobs"]["rust"]["permissions"] = {
    "contents": "read",
    "actions": "read",
}
validate_docs_site_guards(yaml.safe_dump(read_only_permissions_workflow, sort_keys=False))

maint_steps = [
    step
    for step in workflow["jobs"]["rust"]["steps"]
    if isinstance(step, dict)
    and step.get("name") == "Maintainability architecture guardrails"
]
assert len(maint_steps) == 1, "maintainability guardrail step must appear exactly once"
maint_env = maint_steps[0].get("env")
assert isinstance(maint_env, dict), "maintainability guardrail step env missing"
assert maint_env.get("O3K_MAINTAINABILITY_BASELINE_BASE") == (
    "${{ github.event.pull_request.base.sha || github.event.merge_group.base_sha || github.event.before }}"
), "maintainability baseline base env must select the protected base revision"

parity_step_header = "      - name: Check SQLite/PostgreSQL store schema parity\n"
rust_job_header = "  rust:\n"
job_url_line = (
    "      O3K_DATABASE_URL: postgres://o3k:password@127.0.0.1:5432/o3k_workspace_test_ci\n"
)
assert parity_step_header in text
assert rust_job_header in text
assert job_url_line in text
parity_guard_mutations = (
    (
        "rust job if override",
        text.replace(rust_job_header, rust_job_header + "    if: false\n", 1),
    ),
    (
        "rust job quoted if override",
        text.replace(rust_job_header, rust_job_header + '    "if": false\n', 1),
    ),
    (
        "rust job single-quoted if override",
        text.replace(rust_job_header, rust_job_header + "    'if': false\n", 1),
    ),
    (
        "rust job continue-on-error override",
        text.replace(
            rust_job_header, rust_job_header + "    continue-on-error: true\n", 1
        ),
    ),
    (
        "rust job quoted continue-on-error override",
        text.replace(
            rust_job_header,
            rust_job_header + '    "continue-on-error": true\n',
            1,
        ),
    ),
    (
        "rust job merge-key if override",
        text.replace(
            rust_job_header,
            rust_job_header + "    <<: *parity_guard_base\n",
            1,
        ).replace(
            "jobs:\n",
            "jobs:\n  x-parity-guard-base: &parity_guard_base\n    if: false\n",
            1,
        ),
    ),
    (
        "store schema parity step if override",
        text.replace(
            parity_step_header, parity_step_header + "        if: ${{ false }}\n", 1
        ),
    ),
    (
        "store schema parity step quoted if override",
        text.replace(
            parity_step_header,
            parity_step_header + '        "if": ${{ false }}\n',
            1,
        ),
    ),
    (
        "store schema parity step single-quoted if override",
        text.replace(
            parity_step_header,
            parity_step_header + "        'if': ${{ false }}\n",
            1,
        ),
    ),
    (
        "store schema parity step continue-on-error override",
        text.replace(
            parity_step_header,
            parity_step_header + "        continue-on-error: true\n",
            1,
        ),
    ),
    (
        "store schema parity step quoted continue-on-error override",
        text.replace(
            parity_step_header,
            parity_step_header + '        "continue-on-error": true\n',
            1,
        ),
    ),
    (
        "store schema parity step merge-key continue-on-error override",
        text.replace(
            parity_step_header,
            parity_step_header
            + "        <<: &parity_step_guard_base\n"
            + "          continue-on-error: true\n",
            1,
        ),
    ),
    (
        "empty O3K_DATABASE_URL job env",
        text.replace(job_url_line, '      O3K_DATABASE_URL: ""\n', 1),
    ),
    (
        "empty O3K_DATABASE_URL step env",
        text.replace(
            parity_step_header,
            parity_step_header
            + '        env:\n          O3K_DATABASE_URL: ""\n',
            1,
        ),
    ),
)
for label, mutated in parity_guard_mutations:
    assert mutated != text, f"{label} mutation did not apply"
    try:
        validate_parity_guards(mutated)
    except AssertionError:
        pass
    else:
        raise AssertionError(f"{label} mutation unexpectedly passed parity guards")

assert "run: bash tests/real-libvirt-harness.sh" in text
assert "run: bash tests/real-libvirt-guest-abi-guards.sh" in text
assert "run: bash tests/real-libvirt-guest-abi-selftest.sh" in text
assert "run: bash tests/p13_1_provider_harness.sh" in text
assert "run: bash tests/openapi-governance.sh" in text
assert "run: bash tests/toolchain-evidence.sh" in text
assert "run: cargo test --workspace --all-features\n" in text
# P13.5F1 PostgreSQL conformance must remain a mandatory step in the rust job,
# which owns the PostgreSQL service and workspace database environment. Parse
# the YAML structurally so spacing variants, job/step guards, comment-only
# command text, shell-level masking, and step-level environment overrides
# cannot bypass this check.
P13_F1_COMMAND = "cargo test -p o3k-store --test postgres_p13_f1 --all-features -- --ignored --nocapture"
P13_5F_VALIDATOR_COMMANDS = (
    "python3 -I scripts/validate_p13_5f_evidence.py --self-test",
    "python3 -I scripts/validate_p13_5f_evidence.py docs/compatibility/p13-5/p13-5f-backend-parity-aggregate-evidence.json",
)
P13_5F_VALIDATOR_RUN = "\n".join(P13_5F_VALIDATOR_COMMANDS)
EXPECTED_DATABASE_URL = "postgres://o3k:password@127.0.0.1:5432/o3k_workspace_test_ci"

def active_run_lines(run: str) -> list[str]:
    return [
        line.strip()
        for line in run.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]

def validate_rust_workflow(document: dict) -> None:
    jobs = document.get("jobs")
    assert isinstance(jobs, dict), "workflow jobs missing"
    rust_job = jobs.get("rust")
    assert isinstance(rust_job, dict), "rust job missing"
    assert "if" not in rust_job, "rust job must not be conditional"
    assert "continue-on-error" not in rust_job, "rust job must not be allowed to fail"
    services = rust_job.get("services")
    assert isinstance(services, dict), "rust job services missing"
    postgres = services.get("postgres")
    assert isinstance(postgres, dict), "rust job postgres service missing"
    assert postgres.get("image") == "postgres:16.4", "rust job postgres must use postgres:16.4"
    job_env = rust_job.get("env")
    assert isinstance(job_env, dict), "rust job env missing"
    assert job_env.get("O3K_DATABASE_URL") == EXPECTED_DATABASE_URL, "rust job O3K_DATABASE_URL missing or changed"
    assert job_env.get("O3K_TEST_DATABASE_PURPOSE") == "workspace", "rust job O3K_TEST_DATABASE_PURPOSE must be workspace"
    steps = rust_job.get("steps")
    assert isinstance(steps, list) and steps, "rust job steps missing"

    matching_steps = []
    command_occurrences = 0
    for step in steps:
        if not isinstance(step, dict):
            continue
        run = step.get("run")
        if not isinstance(run, str):
            continue
        matches = active_run_lines(run).count(P13_F1_COMMAND)
        command_occurrences += matches
        if matches:
            matching_steps.append(step)
    assert command_occurrences == 1, "rust job must contain exactly one non-commented postgres_p13_f1 command line"
    assert len(matching_steps) == 1, "rust job must contain exactly one postgres_p13_f1 command step"
    step = matching_steps[0]
    assert step.get("name") == "P13.5F1 PostgreSQL provider registration conformance (mandatory)"
    assert normalize_run_scalar(step["run"]) == P13_F1_COMMAND, (
        "postgres_p13_f1 step run must be exactly the standalone command without shell wrapping"
    )
    assert "if" not in step, "postgres_p13_f1 step must not be conditional"
    assert "continue-on-error" not in step, "postgres_p13_f1 step must not be allowed to fail"
    step_env = step.get("env")
    if step_env is not None:
        assert isinstance(step_env, dict), "postgres_p13_f1 step env must be a mapping"
    effective_url = (step_env or {}).get("O3K_DATABASE_URL", EXPECTED_DATABASE_URL)
    assert isinstance(effective_url, str) and effective_url.strip(), "postgres_p13_f1 effective O3K_DATABASE_URL must be non-empty"
    assert effective_url == EXPECTED_DATABASE_URL, "postgres_p13_f1 step must not override O3K_DATABASE_URL"
    effective_purpose = (step_env or {}).get("O3K_TEST_DATABASE_PURPOSE", "workspace")
    assert effective_purpose == "workspace", "postgres_p13_f1 step must not override O3K_TEST_DATABASE_PURPOSE"

    validator_steps = []
    for step in steps:
        if not isinstance(step, dict):
            continue
        run = step.get("run")
        if not isinstance(run, str):
            continue
        lines = active_run_lines(run)
        if any(command in lines for command in P13_5F_VALIDATOR_COMMANDS):
            validator_steps.append(step)
    assert len(validator_steps) == 1, "rust job must contain exactly one P13.5F aggregate evidence validator step"
    validator_step = validator_steps[0]
    assert validator_step.get("name") == "Validate committed P13.5F backend-parity aggregate evidence"
    assert normalize_run_scalar(validator_step["run"]) == P13_5F_VALIDATOR_RUN, (
        "P13.5F aggregate evidence validator step run must be exactly the self-test and artifact commands"
    )
    assert "if" not in validator_step, "P13.5F aggregate evidence validator step must not be conditional"
    assert "continue-on-error" not in validator_step, "P13.5F aggregate evidence validator step must not be allowed to fail"

validate_rust_workflow(workflow)
rust_steps = workflow["jobs"]["rust"]["steps"]
yaml_install_steps = [
    index
    for index, step in enumerate(rust_steps)
    if isinstance(step, dict)
    and isinstance(step.get("run"), str)
    and "python3-yaml" in step["run"]
    and "apt-provision.sh install" in step["run"]
]
ci_workflow_steps = [
    index
    for index, step in enumerate(rust_steps)
    if isinstance(step, dict)
    and isinstance(step.get("run"), str)
    and "tests/ci-workflow.sh" in step["run"]
]
assert yaml_install_steps and ci_workflow_steps and min(yaml_install_steps) < min(ci_workflow_steps), (
    "rust job must install python3-yaml before running tests/ci-workflow.sh"
)

def find_p13_step(rust_job: dict) -> dict:
    return next(
        step
        for step in rust_job["steps"]
        if isinstance(step, dict)
        and step.get("name") == "P13.5F1 PostgreSQL provider registration conformance (mandatory)"
    )

def find_p13_evidence_step(rust_job: dict) -> dict:
    return next(
        step
        for step in rust_job["steps"]
        if isinstance(step, dict)
        and step.get("name") == "Validate committed P13.5F backend-parity aggregate evidence"
    )

def assert_workflow_mutation_rejected(label: str, mutate) -> None:
    candidate = copy.deepcopy(workflow)
    mutate(candidate["jobs"]["rust"])
    try:
        validate_rust_workflow(candidate)
    except AssertionError:
        return
    raise AssertionError(f"CI workflow mutation was not rejected: {label}")

assert_workflow_mutation_rejected("job-level if", lambda rust: rust.__setitem__("if", False))
assert_workflow_mutation_rejected("job-level continue-on-error", lambda rust: rust.__setitem__("continue-on-error", True))
assert_workflow_mutation_rejected("step-level if", lambda rust: find_p13_step(rust).__setitem__("if", False))
assert_workflow_mutation_rejected("step-level continue-on-error", lambda rust: find_p13_step(rust).__setitem__("continue-on-error", True))
assert_workflow_mutation_rejected("validator step-level if", lambda rust: find_p13_evidence_step(rust).__setitem__("if", False))
assert_workflow_mutation_rejected("validator step-level continue-on-error", lambda rust: find_p13_evidence_step(rust).__setitem__("continue-on-error", True))

def _comment_only_command(rust_job: dict) -> None:
    find_p13_step(rust_job)["run"] = f"# {P13_F1_COMMAND}\necho skipped\n"

assert_workflow_mutation_rejected("postgres_p13_f1 command only in a comment", _comment_only_command)

def _heredoc_wrapped_command(rust_job: dict) -> None:
    find_p13_step(rust_job)["run"] = f"cat <<'EOF'\n{P13_F1_COMMAND}\nEOF\n"

assert_workflow_mutation_rejected("postgres_p13_f1 command hidden in a heredoc", _heredoc_wrapped_command)

def _if_false_wrapped_command(rust_job: dict) -> None:
    find_p13_step(rust_job)["run"] = f"if false; then\n  {P13_F1_COMMAND}\nfi\n"

assert_workflow_mutation_rejected("postgres_p13_f1 command gated by if false", _if_false_wrapped_command)

def _empty_step_database_url(rust_job: dict) -> None:
    find_p13_step(rust_job)["env"] = {"O3K_DATABASE_URL": ""}

assert_workflow_mutation_rejected("step env empty O3K_DATABASE_URL", _empty_step_database_url)

def _different_step_database_url(rust_job: dict) -> None:
    find_p13_step(rust_job)["env"] = {
        "O3K_DATABASE_URL": "postgres://o3k:password@127.0.0.1:5432/other"
    }

assert_workflow_mutation_rejected("step env different O3K_DATABASE_URL", _different_step_database_url)

def _missing_validator_artifact_command(rust_job: dict) -> None:
    find_p13_evidence_step(rust_job)["run"] = f"{P13_5F_VALIDATOR_COMMANDS[0]}\n"

assert_workflow_mutation_rejected("P13.5F aggregate evidence artifact validation command missing", _missing_validator_artifact_command)

normalized_workflow = copy.deepcopy(workflow)
find_p13_step(normalized_workflow["jobs"]["rust"])["run"] = f"{P13_F1_COMMAND}\n"
find_p13_evidence_step(normalized_workflow["jobs"]["rust"])["run"] = f"{P13_5F_VALIDATOR_RUN}\n"
validate_rust_workflow(normalized_workflow)
# ADR-0133: the all-features cargo test runs in its own job with the native
# libvirt link prerequisites and the shared PostgreSQL workspace database.
cargo_test_job = re.search(r"^  cargo-test:\n((?:    .*\n|\n)*)", text, re.MULTILINE)
assert cargo_test_job, "cargo-test job missing"
cargo_test_body = cargo_test_job.group(1)
for needle in (
    "run: cargo test --workspace --all-features\n",
    "libvirt-dev pkg-config",
    "run: cargo clean -p virt-sys\n",
    "image: postgres:16.4",
    "O3K_TEST_DATABASE_PURPOSE: workspace",
):
    assert needle in cargo_test_body, needle
assert text.count("run: cargo test --workspace --all-features\n") == 1
# SPEC-0052 §8 check-12 EA real-process evidence must stay wired into a
# protected mandatory CI lane with the pinned PostgreSQL 16 service. Parse the
# YAML structurally so job/step guards cannot silently skip it.
check12_job = workflow["jobs"].get("ea-check12-operator-bootstrap")
assert isinstance(check12_job, dict), "check-12 EA operator bootstrap job missing"
for key in ("if", "continue-on-error"):
    assert key not in check12_job, f"check-12 EA job must not set {key}"
check12_services = check12_job.get("services")
assert isinstance(check12_services, dict), "check-12 EA job services missing"
check12_postgres = check12_services.get("postgres")
assert isinstance(check12_postgres, dict), "check-12 EA job postgres service missing"
assert check12_postgres.get("image") == "postgres:16.4", (
    "check-12 EA job postgres must use postgres:16.4"
)
check12_env = check12_job.get("env")
assert isinstance(check12_env, dict), "check-12 EA job env missing"
assert check12_env.get("O3K_DATABASE_URL") == EXPECTED_DATABASE_URL, (
    "check-12 EA job O3K_DATABASE_URL missing or changed"
)
assert check12_env.get("O3K_TEST_DATABASE_PURPOSE") == "workspace", (
    "check-12 EA job O3K_TEST_DATABASE_PURPOSE must be workspace"
)
check12_steps = check12_job.get("steps")
assert isinstance(check12_steps, list) and check12_steps, "check-12 EA job steps missing"
check12_run_lines = []
for step in check12_steps:
    assert isinstance(step, dict), "check-12 EA job step must be a mapping"
    for key in ("if", "continue-on-error"):
        assert key not in step, f"check-12 EA step must not set {key}"
    run = step.get("run")
    if isinstance(run, str):
        check12_run_lines.extend(active_run_lines(run))
for needle in (
    "cargo build -p o3k --bin o3k --all-features",
    "cargo test -p o3k-store --lib --all-features \\",
    "concurrent_sqlite_bootstrap_has_exactly_one_winner -- --nocapture",
    "cargo test -p o3k-store --test postgres_governance --all-features \\",
    "postgres_bootstrap_initial_operator_concurrency_and_rollback -- --nocapture",
    "postgres_bootstrap_distinct_installation_ids_are_globally_serialized -- --nocapture",
    "cargo test -p o3k --lib --all-features bootstrap_cli -- --nocapture",
    "cargo test -p o3kd --test check12_ea_operator_bootstrap_process \\",
    "--all-features -- --ignored --nocapture",
):
    assert needle in check12_run_lines, f"check-12 EA lane missing: {needle}"
assert any("sudo -E env" in line for line in check12_run_lines), (
    "check-12 EA real-process suite must run with root privileges"
)
# Issue #1359: macOS remains a compile plus targeted portable/fail-closed
# test surface, with Linux-only production boundaries refusing instead of
# silently succeeding.
macos_job = re.search(r"^  macos-check:\n((?:    .*\n|\n)*)", text, re.MULTILINE)
assert macos_job, "macos-check job missing"
macos_body = macos_job.group(1)
for needle in (
    "run: cargo check --workspace --all-targets --locked\n",
    "run: cargo test -p o3k-store --lib access_lock --locked\n",
    "cargo test -p o3k-compute-agent --lib non_linux --locked",
    "cargo test -p o3k --lib non_linux --locked",
    "cargo test -p o3k --bin o3k non_linux --locked",
    "cargo test -p o3k --test non_linux_cli non_linux --locked",
    "cargo test -p o3kd --lib non_linux --locked",
    "cargo test -p o3kd --bin o3kd non_linux --locked",
    "cargo test -p o3k-enrollment-issuer --bin o3k-enrollment-issuer non_linux --locked",
    "cargo test -p o3k-compute-bin --bin o3k-compute-bin non_linux --locked",
):
    assert needle in macos_body, needle
# Every #1089 evidence lane normalizes its artifact through one validator.
assert "run: python3 -I scripts/validate_pp6_evidence.py --self-test" in text
tablespace_text = (pathlib.Path(sys.argv[1]).parent / "pp6-postgres-tablespace-pressure.yml").read_text(
    encoding="utf-8"
)
for case in (
    "postgres-outage",
    "postgres-resource-pressure",
    "postgres-server-pressure",
    "postgres-wal-pressure",
    "sqlite-disk-pressure",
    "sqlite-memory-pressure",
):
    assert f"validate_pp6_evidence.py --case {case} " in text, case
memory_lane = text.split("- name: PP.6 bounded SQLite memory-pressure evidence", 1)[1].split(
    "- name: Upload PP.6 SQLite memory-pressure evidence", 1
)[0]
assert "bash tests/sqlite-memory-pressure.sh" in memory_lane
assert "validate_pp6_evidence.py --case sqlite-memory-pressure" in memory_lane
assert "if [[" not in memory_lane, "memory evidence validation must also run for NOT_RUN"
memory_harness = (pathlib.Path(sys.argv[1]).parent.parent.parent / "tests/sqlite-memory-pressure.sh").read_text(
    encoding="utf-8"
)
memory_harness_path = pathlib.Path(sys.argv[1]).parent.parent.parent / "tests/sqlite-memory-pressure.sh"
assert memory_harness.count("--ignored --exact sqlite_memory_pressure_kills_only_child_and_replays_operation") == 2, (
    "setup/recovery and allocator invocations must explicitly select the ignored pressure test"
)
assert 'docker_cgroup_version="$(docker info --format \'{{.CgroupVersion}}\'' in memory_harness
assert '"$docker_cgroup_version" != "2"' in memory_harness
assert 'builder_user="$(id -u):$(id -g)"' in memory_harness
assert '--memory=4g --memory-swap=4g --cpus=2' in memory_harness
assert '--user "$builder_user"' in memory_harness
assert '--env RUSTUP_TOOLCHAIN=1.97.1' in memory_harness
assert 'root_owned_target_file=' in memory_harness
assert 'docker rm -f "$container"' in memory_harness

# Docker Engine's CgroupVersion field is "2" on cgroup v2, not "cgroup2".
# Exercise only the harness preflight with a Docker stub: cgroup v2 advances to
# pulling the pinned image and inspecting it, while cgroup v1 blocks first.
# The stub never creates a container or runs the pressure operation.
with tempfile.TemporaryDirectory(prefix="pp6-memory-preflight-") as directory:
    root = pathlib.Path(directory)
    docker_bin = root / "bin"
    docker_bin.mkdir()
    docker_stub = docker_bin / "docker"
    pull_probe = root / "pull-probe"
    image_probe = root / "image-probe"
    docker_stub.write_text(
        """#!/usr/bin/env bash
set -euo pipefail
if [[ $1 == info ]]; then printf '%s\\n' "$MOCK_DOCKER_CGROUP_VERSION"; exit 0; fi
if [[ $1 == pull ]]; then
  [[ "$*" == *"rust@sha256:408fe88047cef61a2087653b0c5255fa51c0f2d6d94ddedd7a2562a9b91a46f6"* ]]
  touch "$MOCK_PULL_PROBE"
  exit "${MOCK_PULL_STATUS:-0}"
fi
if [[ $1 == image && $2 == inspect ]]; then touch "$MOCK_IMAGE_PROBE"; exit 1; fi
echo 'unexpected docker invocation' >&2; exit 97
""",
        encoding="utf-8",
    )
    docker_stub.chmod(0o755)

    def run_preflight(version: str, label: str, pull_status: str = "0") -> tuple[dict, bool, bool]:
        runner_temp = root / label
        env = os.environ.copy()
        env.update(
            {
                "PATH": f"{docker_bin}:{env['PATH']}",
                "RUNNER_TEMP": str(runner_temp),
                "MOCK_DOCKER_CGROUP_VERSION": version,
                "MOCK_PULL_PROBE": str(pull_probe),
                "MOCK_IMAGE_PROBE": str(image_probe),
                "MOCK_PULL_STATUS": pull_status,
            }
        )
        subprocess.run(["bash", str(memory_harness_path)], env=env, check=True, capture_output=True, text=True)
        artifact = json.loads((runner_temp / "pp6-sqlite-memory-pressure.json").read_text())
        return artifact, pull_probe.exists(), image_probe.exists()

    artifact, image_was_pulled, image_was_probed = run_preflight("2", "cgroup-v2")
    assert artifact["disposition"] == "INFRASTRUCTURE_BLOCKED"
    assert artifact["reason"] == "pinned image inspect failed after pull"
    assert image_was_pulled, "cgroup v2 must provision the exact immutable image first"
    assert image_was_probed, "Docker Engine cgroup version 2 was incorrectly rejected"
    pull_probe.unlink()
    image_probe.unlink()

    artifact, image_was_pulled, image_was_probed = run_preflight("2", "image-pull-blocked", "1")
    assert artifact["disposition"] == "INFRASTRUCTURE_BLOCKED"
    assert artifact["reason"] == "pinned image pull failed"
    assert image_was_pulled, "image pull failure must be reported after a real pull attempt"
    assert not image_was_probed, "failed image pull must block before image inspection or setup"
    pull_probe.unlink()

    artifact, image_was_pulled, image_was_probed = run_preflight("1", "cgroup-v1")
    assert artifact["disposition"] == "INFRASTRUCTURE_BLOCKED"
    assert artifact["reason"] == "Docker or cgroup v2 capability unavailable"
    assert not image_was_pulled, "cgroup v1 must block before image setup"
    assert not image_was_probed, "cgroup v1 must block before container/image setup"
assert "validate_pp6_evidence.py --case postgres-tablespace-pressure " in tablespace_text
# Every workflow that provides a required status check must run for merge
# queue groups, or the queue waits forever on the missing check.
for required_check_workflow in ("ci.yml", "component-cinder-mock.yml"):
    workflow_text = (pathlib.Path(sys.argv[1]).parent / required_check_workflow).read_text(
        encoding="utf-8"
    )
    triggers = re.search(r"^on:\n((?:[ \t]+.*\n|\n)*)", workflow_text, re.MULTILINE)
    assert triggers and re.search(r"^  merge_group:", triggers.group(1), re.MULTILINE), required_check_workflow
    # Concurrency must be workflow-level so it governs every job in the run.
    concurrency = re.search(r"^concurrency:\n((?:[ \t]+.*\n)*)", workflow_text, re.MULTILINE)
    assert concurrency, required_check_workflow
    assert "cancel-in-progress: ${{ github.event_name == 'pull_request' }}" in concurrency.group(1), required_check_workflow
    assert "github.event_name == 'pull_request' && github.ref || github.run_id" in concurrency.group(1), required_check_workflow

CINDER_MOCK_REQUIRED_JOB = "cinder-mock"
CINDER_MOCK_REQUIRED_NAME = (
    "Mock Cinder Component Test (not a real Cinder deployment)"
)
cinder_mock_workflow = yaml.safe_load(
    (pathlib.Path(sys.argv[1]).parent / "component-cinder-mock.yml").read_text(
        encoding="utf-8"
    )
)


def validate_cinder_mock_required_check(document: dict) -> None:
    jobs = document.get("jobs")
    assert isinstance(jobs, dict), "component-cinder-mock.yml jobs mapping missing"
    job = jobs.get(CINDER_MOCK_REQUIRED_JOB)
    assert isinstance(job, dict), f"required job {CINDER_MOCK_REQUIRED_JOB!r} missing"
    assert job.get("name") == CINDER_MOCK_REQUIRED_NAME, (
        f"required job {CINDER_MOCK_REQUIRED_JOB!r} name must be exactly "
        f"{CINDER_MOCK_REQUIRED_NAME!r}, found {job.get('name')!r}"
    )
    for key in ("if", "continue-on-error"):
        assert key not in job, (
            f"required job {CINDER_MOCK_REQUIRED_JOB!r} must not set job-level "
            f"{key}, found {job.get(key)!r}"
        )
    steps = job.get("steps")
    assert isinstance(steps, list) and steps, (
        f"required job {CINDER_MOCK_REQUIRED_JOB!r} steps missing"
    )
    for index, step in enumerate(steps):
        assert isinstance(step, dict), (
            f"required job {CINDER_MOCK_REQUIRED_JOB!r} step {index} must be a mapping"
        )
        for key in ("if", "continue-on-error"):
            assert key not in step, (
                f"required job {CINDER_MOCK_REQUIRED_JOB!r} step {index} must not "
                f"set {key}, found {step.get(key)!r}"
            )


validate_cinder_mock_required_check(cinder_mock_workflow)


def assert_cinder_mock_mutation_rejected(label: str, mutate) -> None:
    candidate = copy.deepcopy(cinder_mock_workflow)
    mutate(candidate["jobs"][CINDER_MOCK_REQUIRED_JOB])
    try:
        validate_cinder_mock_required_check(candidate)
    except AssertionError:
        return
    raise AssertionError(
        f"component-cinder-mock.yml guard mutation was not rejected: {label}"
    )


assert_cinder_mock_mutation_rejected(
    "cinder-mock job-level if",
    lambda job: job.__setitem__("if", "github.event_name != 'merge_group'"),
)
assert_cinder_mock_mutation_rejected(
    "cinder-mock job-level continue-on-error",
    lambda job: job.__setitem__("continue-on-error", True),
)
assert_cinder_mock_mutation_rejected(
    "cinder-mock step-level if",
    lambda job: job["steps"][0].__setitem__("if", "github.event_name != 'merge_group'"),
)
assert_cinder_mock_mutation_rejected(
    "cinder-mock step-level continue-on-error",
    lambda job: job["steps"][0].__setitem__("continue-on-error", True),
)
assert_cinder_mock_mutation_rejected(
    "cinder-mock display name changed",
    lambda job: job.__setitem__("name", "Mock Cinder Component Test"),
)
assert_cinder_mock_mutation_rejected(
    "cinder-mock display name removed",
    lambda job: job.pop("name", None),
)
assert "POSTGRES_DB: o3k_workspace_test_ci" in text
assert "O3K_TEST_DATABASE_PURPOSE: workspace" in text
assert "Prepare separate endpoint PostgreSQL test database" in text
assert "endpoint_db=o3k_endpoint_test_ci" in text
assert "O3K_TEST_DATABASE_PURPOSE: endpoint" in text
assert "o3k_endpoint_test_ci" in text
assert "run: bash tests/packaging-safety.sh" in text
assert "name: Test EA pre-manifest uninstall recovery" in text
assert "run: sudo bash tests/ea-premanifest-uninstall-recovery.sh" in text
assert "run: bash tests/release-fault-injection-disabled.sh" in text
assert "run: bash tests/packaging-bundle.sh" in text
assert "run: bash tests/doctor-process.sh" in text
assert "run: bash tests/upgrade-process.sh" in text
assert "run: bash tests/helm-lint-and-template.sh" in text
assert "run: bash tests/kubernetes-version-consistency.sh" in text
assert "run: sudo bash tests/installer-negative.sh" in text
assert "run: bash tests/pp4-core-installer-contract.sh" in text
assert "run: bash tests/test-ea-identity-envelope.sh" in text
assert "run: bash tests/ea-storage-lock-lifecycle.sh" in text
assert "run: bash tests/ea-storage-admission-fence.sh" in text
assert "run: bash tests/ea-storage-transaction-negative.sh" in text
assert "run: bash tests/release-consumer-trust.sh" in text
assert "run: bash tests/adr-governance.sh" in text
for self_test, live_check in (
    (
        "python3 scripts/check-markdown-links.py --self-test",
        "python3 scripts/check-markdown-links.py\n",
    ),
    (
        "python3 scripts/check-test-script-classification.py --self-test",
        "python3 scripts/check-test-script-classification.py\n",
    ),
):
    assert self_test in text, self_test
    assert live_check in text, live_check
    assert text.index(self_test) < text.index(live_check), (
        f"{self_test} must precede its live check"
    )
# SPEC-0052 §8 RC2 acceptance record guard must remain an unconditional rust-job
# step with an active self-test followed by the live invocation.
RC2_GUARD_STEP_NAME = "Validate RC2 acceptance record invariants"
RC2_GUARD_SELF_TEST = (
    "python3 tests/ea-qualification/test-acceptance-matrix-rc2.py --self-test"
)
RC2_GUARD_LIVE = "python3 tests/ea-qualification/test-acceptance-matrix-rc2.py"
RC2_GUARD_RUN = "\n".join(
    ("set -euo pipefail", RC2_GUARD_SELF_TEST, RC2_GUARD_LIVE)
)


def find_rc2_guard_step(rust_job: dict) -> dict:
    matches = [
        step
        for step in rust_job.get("steps", [])
        if isinstance(step, dict) and step.get("name") == RC2_GUARD_STEP_NAME
    ]
    assert len(matches) == 1, "rust job must contain exactly one RC2 acceptance guard step"
    return matches[0]


def validate_rc2_acceptance_guard(document: dict) -> None:
    jobs = document.get("jobs")
    assert isinstance(jobs, dict), "workflow jobs missing"
    rust_job = jobs.get("rust")
    assert isinstance(rust_job, dict), "rust job missing"
    steps = rust_job.get("steps")
    assert isinstance(steps, list), "rust job steps missing"
    matching_steps = [
        step
        for step in steps
        if isinstance(step, dict) and step.get("name") == RC2_GUARD_STEP_NAME
    ]
    assert len(matching_steps) == 1, (
        "rust job must contain exactly one RC2 acceptance guard step"
    )
    step = matching_steps[0]
    for key in ("if", "continue-on-error"):
        assert key not in step, f"RC2 acceptance guard step must not set {key}"
    run = step.get("run")
    assert isinstance(run, str), "RC2 acceptance guard step must use a shell run block"
    lines = active_run_lines(run)
    assert lines.count(RC2_GUARD_SELF_TEST) == 1, (
        "RC2 acceptance guard step must actively run the guard self-test exactly once"
    )
    assert lines.count(RC2_GUARD_LIVE) == 1, (
        "RC2 acceptance guard step must actively run the live guard exactly once"
    )
    assert lines.index(RC2_GUARD_SELF_TEST) < lines.index(RC2_GUARD_LIVE), (
        "RC2 acceptance guard self-test must precede its live invocation"
    )
    assert normalize_run_scalar(run) == RC2_GUARD_RUN, (
        "RC2 acceptance guard step run must be exactly set -euo pipefail followed "
        "by the self-test and live guard commands in order"
    )


validate_rc2_acceptance_guard(workflow)


def assert_rc2_guard_mutation_rejected(label: str, mutate) -> None:
    candidate = copy.deepcopy(workflow)
    mutate(candidate["jobs"]["rust"])
    try:
        validate_rc2_acceptance_guard(candidate)
    except AssertionError:
        return
    raise AssertionError(f"RC2 acceptance guard mutation was not rejected: {label}")


def _replace_rc2_guard_run(rust_job: dict, run: str) -> None:
    find_rc2_guard_step(rust_job)["run"] = run


assert_rc2_guard_mutation_rejected(
    "RC2 guard step-level if",
    lambda rust: find_rc2_guard_step(rust).__setitem__("if", False),
)
assert_rc2_guard_mutation_rejected(
    "RC2 guard step-level continue-on-error",
    lambda rust: find_rc2_guard_step(rust).__setitem__("continue-on-error", True),
)
assert_rc2_guard_mutation_rejected(
    "RC2 guard live invocation commented out",
    lambda rust: _replace_rc2_guard_run(
        rust,
        f"set -euo pipefail\n{RC2_GUARD_SELF_TEST}\n# {RC2_GUARD_LIVE}\n",
    ),
)
assert_rc2_guard_mutation_rejected(
    "RC2 guard self-test commented out",
    lambda rust: _replace_rc2_guard_run(
        rust,
        f"set -euo pipefail\n# {RC2_GUARD_SELF_TEST}\n{RC2_GUARD_LIVE}\n",
    ),
)
assert_rc2_guard_mutation_rejected(
    "RC2 guard live invocation removed",
    lambda rust: _replace_rc2_guard_run(
        rust, f"set -euo pipefail\n{RC2_GUARD_SELF_TEST}\n"
    ),
)
assert_rc2_guard_mutation_rejected(
    "RC2 guard self-test removed",
    lambda rust: _replace_rc2_guard_run(
        rust, f"set -euo pipefail\n{RC2_GUARD_LIVE}\n"
    ),
)
assert_rc2_guard_mutation_rejected(
    "RC2 guard live invocation weakened with || true",
    lambda rust: _replace_rc2_guard_run(
        rust,
        f"set -euo pipefail\n{RC2_GUARD_SELF_TEST}\n{RC2_GUARD_LIVE} || true\n",
    ),
)
assert_rc2_guard_mutation_rejected(
    "RC2 guard wrapped in if false",
    lambda rust: _replace_rc2_guard_run(
        rust,
        f"set -euo pipefail\nif false; then\n  {RC2_GUARD_SELF_TEST}\n  {RC2_GUARD_LIVE}\nfi\n",
    ),
)
assert_rc2_guard_mutation_rejected(
    "RC2 guard reversed order",
    lambda rust: _replace_rc2_guard_run(
        rust,
        f"set -euo pipefail\n{RC2_GUARD_LIVE}\n{RC2_GUARD_SELF_TEST}\n",
    ),
)
assert_rc2_guard_mutation_rejected(
    "RC2 guard step removed",
    lambda rust: rust.__setitem__(
        "steps",
        [
            step
            for step in rust["steps"]
            if not (isinstance(step, dict) and step.get("name") == RC2_GUARD_STEP_NAME)
        ],
    ),
)
# The installer-negative matrix skip is vacuous on any non-24.04 runner:
# the dedicated job must stay pinned to ubuntu-24.04.
assert re.search(r"^  installer-negative:\s*\n\s+runs-on: ubuntu-24\.04", text, re.MULTILINE) is not None
assert "run: node --test packaging/get-o3k-worker/test.mjs" in text
assert "run: bash packaging/get-o3k-worker/sync.sh --check" in text
assert "run: cargo test --workspace\n" not in text
assert "protobuf-compiler libvirt-dev pkg-config" in text
assert "cargo clean -p virt-sys" in text
assert "scripts/ci/apt-provision.sh install" in text
assert "apt-get update" not in text
for workflow in pathlib.Path(sys.argv[1]).parent.glob("*.y*ml"):
    workflow_text = workflow.read_text(encoding="utf-8")
    assert "apt-get update" not in workflow_text, workflow
    assert "apt-get install" not in workflow_text, workflow
assert "git fetch origin main:refs/heads/main" not in text
assert "buf breaking --against '.git#branch=main,subdir=proto'" not in text
assert "sha256sum result.json sbom.spdx.json > SHA256SUMS" in text
assert "path: target/testlab-artifacts/" not in text
artifact_paths = re.findall(r"^\s+target/testlab-artifacts/[^\s]+$", text, re.MULTILINE)
assert artifact_paths == [
    "            target/testlab-artifacts/result.json",
    "            target/testlab-artifacts/sbom.spdx.json",
    "            target/testlab-artifacts/SHA256SUMS",
], artifact_paths
for forbidden in (
    "target/testlab-artifacts/o3kd.log",
    "target/testlab-artifacts/openstack-cli-error.log",
    "target/testlab-artifacts/server-show.json",
    "target/testlab-artifacts/server-list.json",
    "target/testlab-artifacts/server-show-after-reboot.json",
    "target/testlab-artifacts/console.log",
    "target/testlab-artifacts/console-error.log",
    "target/testlab-artifacts/credentials",
    "target/testlab-artifacts/secrets",
):
    assert forbidden not in text, forbidden

for workflow in pathlib.Path(sys.argv[1]).parent.glob("*.y*ml"):
    for line in workflow.read_text(encoding="utf-8").splitlines():
        if "uses:" in line:
            assert re.search(r"uses:\s+[^\s]+@[0-9a-f]{40}(?:\s+#.*)?$", line), line
real_host = pathlib.Path(sys.argv[1]).parent / "real-host-validation.yml"
real_host_text = real_host.read_text(encoding="utf-8")
assert "github.repository == 'o3kio/o3k'" in real_host_text
assert "github.event_name == 'workflow_dispatch'" in real_host_text
assert "github.ref == 'refs/heads/main' || inputs.target_sha != ''" in real_host_text
assert "target_sha:" in real_host_text
assert "ref: ${{ inputs.target_sha || github.sha }}" in real_host_text
assert "target/real-host-workflow-artifacts/console.log" not in real_host_text
assert "target/real-host-workflow-artifacts/server-show.json" not in real_host_text
assert "target/real-host-workflow-artifacts/openstack-cli-result.json" in real_host_text
assert "target/real-host-workflow-artifacts/console-result.json" in real_host_text
assert "Download and verify CirrOS image" in real_host_text
assert "id: image" in real_host_text
assert "steps.bootstrap.outcome == 'success' && steps.image.outcome == 'success'" in real_host_text
assert "CIRROS_IMAGE_URL: https://download.cirros-cloud.net/0.6.3/cirros-0.6.3-x86_64-disk.img" in real_host_text
assert "CIRROS_IMAGE_SHA256: 7d6355852aeb6dbcd191bcda7cd74f1536cfe5cbf8a10495a7283a8396e4b75b" in real_host_text
assert "printf 'O3K_TESTLAB_IMAGE_PATH=%s\\n'" in real_host_text
assert "--connect-timeout 15 --max-time 300" in real_host_text
assert "O3K_TESTLAB_CONSOLE_REQUEST_TIMEOUT_SECONDS: 25" in real_host_text
assert "timeout-minutes: 120" in real_host_text
assert "Bootstrap disposable TestLab" in real_host_text
assert "scripts/bootstrap-disposable-testlab.sh" in real_host_text
assert "scripts/cleanup-disposable-testlab.sh" in real_host_text
assert "disposable-testlab-bootstrap.json" in real_host_text
real_cinder = pathlib.Path(sys.argv[1]).parent / "real-cinder-testbed.yml"
real_cinder_text = real_cinder.read_text(encoding="utf-8")
assert "if: github.repository == 'o3kio/o3k' && github.ref == 'refs/heads/main'" in real_cinder_text
assert "scripts/real-cinder-testbed-runner.sh --keep" in real_cinder_text
assert "scripts/real-cinder-pre-run-guard.sh" in real_cinder_text
assert "scripts/real-cinder-post-run-guard.sh" in real_cinder_text
assert "Remove run-owned state root" in real_cinder_text
assert "real-cinder-environment.json" in real_cinder_text
assert "tempest-cinder-summary.json" in real_cinder_text
assert "real-cinder-runner-result.json" in real_cinder_text
PY

echo "CI workflow contract tests passed"
