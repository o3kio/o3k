#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
WORKFLOW="${ROOT_DIR}/.github/workflows/ci.yml"

python3 - "${WORKFLOW}" <<'PY'
import pathlib
import json
import os
import re
import subprocess
import sys
import tempfile
import yaml

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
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


validate_parity_guards(text)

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
assert "run: bash tests/p13_1_provider_harness.sh" in text
assert "run: bash tests/openapi-governance.sh" in text
assert "run: bash tests/toolchain-evidence.sh" in text
assert "run: cargo test --workspace --all-features\n" in text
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
assert "POSTGRES_DB: o3k_workspace_test_ci" in text
assert "O3K_TEST_DATABASE_PURPOSE: workspace" in text
assert "Prepare separate endpoint PostgreSQL test database" in text
assert "endpoint_db=o3k_endpoint_test_ci" in text
assert "O3K_TEST_DATABASE_PURPOSE: endpoint" in text
assert "o3k_endpoint_test_ci" in text
assert "run: bash tests/packaging-safety.sh" in text
assert "run: bash tests/packaging-bundle.sh" in text
assert "run: bash tests/doctor-process.sh" in text
assert "run: bash tests/upgrade-process.sh" in text
assert "run: bash tests/helm-lint-and-template.sh" in text
assert "run: bash tests/kubernetes-version-consistency.sh" in text
assert "run: sudo bash tests/installer-negative.sh" in text
assert "run: bash tests/pp4-core-installer-contract.sh" in text
assert "run: bash tests/release-consumer-trust.sh" in text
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
