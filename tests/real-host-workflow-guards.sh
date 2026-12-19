#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/o3k-real-host-guards.XXXXXX")"
trap 'rm -rf -- "${WORK_DIR}"' EXIT
FAKE_BIN="${WORK_DIR}/bin"
mkdir -p "${FAKE_BIN}"
for command in ip qemu-img openstack curl; do
    printf '#!/usr/bin/env bash\nexit 0\n' >"${FAKE_BIN}/${command}"
    chmod +x "${FAKE_BIN}/${command}"
done
cat >"${FAKE_BIN}/virsh" <<'SH'
#!/usr/bin/env bash
if [[ "$*" == "-c qemu:///system uri" ]]; then echo qemu:///system; fi
if [[ "$*" == "-c qemu:///system list --all --name" && "${O3K_FAKE_VIRSH_DIRTY:-false}" == true ]]; then
    echo o3k-preexisting-domain
fi
if [[ "$*" == "-c qemu:///system list --all --name" && "${O3K_FAKE_VIRSH_STALE_P157:-false}" == true ]]; then
    [[ -f "${O3K_FAKE_VIRSH_STALE_STATE:?}" ]] || echo o3k-p15-7-12345-block-b
fi
if [[ "$*" == "-c qemu:///system list --all --name" && "${O3K_FAKE_VIRSH_STALE_P157_UNOWNED:-false}" == true ]]; then
    echo o3k-p15-7-12345-block-b
fi
if [[ "$*" == "-c qemu:///system dumpxml o3k-p15-7-12345-block-b" && "${O3K_FAKE_VIRSH_STALE_P157:-false}" == true ]]; then
    echo '<domain><description>o3k-p15-7-journey-owned=12345</description></domain>'
fi
if [[ "$*" == "-c qemu:///system dumpxml o3k-p15-7-12345-block-b" && "${O3K_FAKE_VIRSH_STALE_P157_UNOWNED:-false}" == true ]]; then
    echo '<domain><description>o3k-p15-7-journey-owned=12345-foreign</description></domain>'
fi
if [[ "$*" == "-c qemu:///system destroy o3k-p15-7-12345-block-b" || "$*" == "-c qemu:///system undefine o3k-p15-7-12345-block-b --nvram" || "$*" == "-c qemu:///system undefine o3k-p15-7-12345-block-b" ]]; then
    : >"${O3K_FAKE_VIRSH_STALE_STATE:?}"
fi
if [[ "$*" == "-c qemu:///system domuuid o3k-p15-7-12345-block-b" && ! -f "${O3K_FAKE_VIRSH_STALE_STATE:-}" ]]; then
    echo 00000000-0000-0000-0000-000000000123
    exit 0
fi
if [[ "$*" == "-c qemu:///system domuuid o3k-p15-7-12345-block-b" ]]; then
    exit 1
fi
POOL_DIR="${O3K_FAKE_VIRSH_POOL_DIR:-}"
if [[ -n "${POOL_DIR}" && "$*" == "-c qemu:///system pool-list --all --name" ]]; then
    for f in "${POOL_DIR}"/*.pool; do
        [[ -e "$f" ]] || continue
        name="${f##*/}"; name="${name%.pool}"
        echo "$name"
    done
fi
if [[ -n "${POOL_DIR}" && "$*" == "-c qemu:///system pool-list --all --details" ]]; then
    printf ' Name                 State      Autostart  Persistent  Capacity     Allocation   Available\n'
    for f in "${POOL_DIR}"/*.pool; do
        [[ -e "$f" ]] || continue
        IFS='|' read -r n p st auto <"$f"
        printf ' %-20s %-10s %-10s %-10s %-12s %-12s %s\n' \
            "$n" "$st" "${auto:-no}" yes - - -
    done
fi
if [[ -n "${POOL_DIR}" && "$*" == "-c qemu:///system pool-dumpxml "* ]]; then
    cat "${POOL_DIR}/${!#}.xml"
fi
if [[ -n "${POOL_DIR}" && "$*" == "-c qemu:///system pool-info "* ]]; then
    IFS='|' read -r n p st auto <"${POOL_DIR}/${!#}.pool"
    printf 'Name: %s\nState: %s\nAutostart: %s\n' "$n" "$st" "${auto:-no}"
fi
if [[ -n "${POOL_DIR}" && "$*" == "-c qemu:///system pool-destroy "* ]]; then
    name="${!#}"
    IFS='|' read -r n p st auto <"${POOL_DIR}/${name}.pool"
    printf '%s|%s|inactive|%s\n' "$n" "$p" "${auto:-no}" >"${POOL_DIR}/${name}.pool"
fi
if [[ -n "${POOL_DIR}" && "$*" == "-c qemu:///system pool-undefine "* ]]; then
    if [[ "${O3K_FAKE_VIRSH_POOL_UNDEFINE_FAIL:-false}" == true ]]; then
        echo "pool undefine failed (fake)" >&2
        exit 1
    fi
    name="${!#}"
    rm -f -- "${POOL_DIR}/${name}.pool" "${POOL_DIR}/${name}.xml"
fi
SH
chmod +x "${FAKE_BIN}/virsh"
cat >"${FAKE_BIN}/ip" <<'SH'
#!/usr/bin/env bash
if [[ "${O3K_FAKE_IP_DIRTY:-false}" == true ]]; then
    echo '2: foreign0: <BROADCAST> mtu 1500 state UP'
fi
if [[ "${O3K_FAKE_IP_OWNED_LEAK:-false}" == true ]]; then
    echo '3: o3k-tap-leak: <BROADCAST> mtu 1500 state UP'
fi
if [[ "${O3K_FAKE_IP_UNSTABLE:-false}" == true ]]; then
    counter_file="${O3K_FAKE_IP_COUNTER:?}"
    count=0
    [[ -f "${counter_file}" ]] && count="$(<"${counter_file}")"
    count=$((count + 1))
    printf '%s\n' "${count}" >"${counter_file}"
    echo "${count}: unstable0: <BROADCAST> mtu 1500 state UP"
fi
if [[ "${O3K_FAKE_IP_DOCKER:-false}" == true ]]; then
    echo '9: docker0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP'
    echo "10: ${O3K_FAKE_IP_DOCKER_VETH:-vethaaaaaaa}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 master docker0 state UP"
fi
SH
chmod +x "${FAKE_BIN}/ip"
cat >"${FAKE_BIN}/openstack" <<'SH'
#!/usr/bin/env bash
if [[ "${O3K_FAKE_OPENSTACK_FAILURE:-false}" == true ]]; then
    echo 'Authorization: Bearer password=should-not-appear' >&2
    exit 1
fi
if [[ "$*" == flavor\ list\ * ]]; then
    if [[ "${O3K_FAKE_OPENSTACK_LEAK:-false}" == true ]]; then
        echo '[{"ID":"leaked-openstack-resource","Name":"o3k-testlab-flavor"}]'
    else
        echo '[]'
    fi
    exit 0
fi
if [[ "$*" == *" list "* && "${O3K_FAKE_OPENSTACK_LEAK:-false}" == true ]]; then
    case "$*" in
        server\ list\ *) name=o3k-testlab-server ;;
        image\ list\ *) name=o3k-testlab-image ;;
        network\ list\ *) name=o3k-testlab-network ;;
        subnet\ list\ *) name=o3k-testlab-subnet ;;
        *) name=o3k-testlab-flavor ;;
    esac
    printf '[{"ID":"leaked-openstack-resource","Name":"%s"}]\n' "$name"
    exit 0
fi
if [[ "$*" == *" list "* ]]; then
    echo '[]'
    exit 0
fi
SH
chmod +x "${FAKE_BIN}/openstack"

export PATH="${FAKE_BIN}:${PATH}" O3K_REAL_HOST_ARTIFACT_DIR="${WORK_DIR}/artifacts"
export O3K_REAL_HOST_KVM_PATH=/dev/null GITHUB_REPOSITORY=o3kio/o3k
export GITHUB_EVENT_NAME=workflow_dispatch GITHUB_HEAD_REF='' GITHUB_BASE_REF='' GITHUB_REF=refs/heads/main
export GITHUB_OUTPUT="${WORK_DIR}/github-output" O3K_TEST_SECRET=do-not-upload-this-value
export O3K_REAL_HOST_OPENSTACK_INVENTORY=true OS_PASSWORD=fake-password
export O3K_REAL_HOST_PROTECTED_PATHS="${WORK_DIR}/protected-state.txt"
export O3K_REAL_HOST_WORKFLOW_RUN_ID=guard-run-1 O3K_REAL_HOST_WORKFLOW_RUN_ATTEMPT=1
export GITHUB_SHA=0123456789abcdef0123456789abcdef01234567
export O3K_FAKE_VIRSH_POOL_DIR="${WORK_DIR}/fake-pools"
mkdir -p "${O3K_REAL_HOST_ARTIFACT_DIR}" "${O3K_FAKE_VIRSH_POOL_DIR}"
printf 'original protected state\n' >"${O3K_REAL_HOST_PROTECTED_PATHS}"
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/runner-capabilities.json" <<'PY'
import json, sys
json.dump({"artifact_type": "runner-capabilities", "schema_version": 1,
           "status": "passed", "redacted": True,
           "workflow_run_id": "guard-run-1", "workflow_run_attempt": "1",
           "source_commit": "0123456789abcdef0123456789abcdef01234567",
           "finished_at": 1},
          open(sys.argv[1], "w", encoding="utf-8"))
PY
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/disposable-testlab-bootstrap.json" <<'PY'
import json, sys
json.dump({"artifact_type": "disposable-testlab-bootstrap", "status": "passed",
           "provider": "agent", "redacted": True},
          open(sys.argv[1], "w", encoding="utf-8"))
PY

bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"
grep -qx 'ready=true' "${GITHUB_OUTPUT}"
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/real-host-workflow-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["status"] == "ready" and value["redacted"] is True
assert set(value["inventory_baseline"]["openstack"]["resources"]) == {
    "server", "image", "network", "subnet", "flavor"
}
assert "do-not-upload-this-value" not in json.dumps(value)
assert "environment_variables" not in value
assert value["inventory_baseline"]["foreign_state"]["protected_paths_sha256"]
assert value["inventory_baseline"]["network_links"] == []
PY

python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/disposable-testlab-bootstrap.json" <<'PY'
import json, sys
path = sys.argv[1]
value = json.load(open(path, encoding="utf-8"))
value["provider"] = "fake"
json.dump(value, open(path, "w", encoding="utf-8"))
PY
if bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"; then
    echo "fake provider was accepted for real-host evidence" >&2
    exit 1
fi
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/real-host-workflow-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["status"] == "blocked"
assert value["reason"] == "provider_mode_not_agent"
assert value["provider"] == "fake"
PY
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/disposable-testlab-bootstrap.json" <<'PY'
import json, sys
path = sys.argv[1]
value = json.load(open(path, encoding="utf-8"))
value["provider"] = "agent"
json.dump(value, open(path, "w", encoding="utf-8"))
PY

unset O3K_REAL_HOST_PROTECTED_PATHS
if bash "${ROOT_DIR}/scripts/real-host-owned-inventory.sh" "${WORK_DIR}/missing-protected-paths.json"; then
    echo "missing protected-path configuration was accepted" >&2
    exit 1
fi
export O3K_REAL_HOST_PROTECTED_PATHS="${WORK_DIR}/protected-state.txt"

export O3K_FAKE_OPENSTACK_FAILURE=true
if bash "${ROOT_DIR}/scripts/real-host-owned-inventory.sh" "${WORK_DIR}/failed-openstack.json"; then
    echo "failed OpenStack inventory was accepted" >&2
    exit 1
fi
python3 - "${WORK_DIR}/failed-openstack.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["status"] == "unavailable"
assert value["reason"] == "command_failed:openstack:server:list:unknown"
assert "should-not-appear" not in json.dumps(value)
assert "Authorization" not in json.dumps(value)
PY
unset O3K_FAKE_OPENSTACK_FAILURE

unset OS_PASSWORD
if bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"; then
    echo "requested OpenStack inventory without credentials was accepted" >&2
    exit 1
fi
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/real-host-workflow-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["status"] == "blocked"
assert value["reason"] == "owned_inventory_unavailable"
PY
export OS_PASSWORD=fake-password

export O3K_FAKE_IP_UNSTABLE=true O3K_FAKE_IP_COUNTER="${WORK_DIR}/ip-counter"
if bash "${ROOT_DIR}/scripts/real-host-owned-inventory.sh" "${WORK_DIR}/unstable.json"; then
    echo "unstable inventory was accepted" >&2
    exit 1
fi
python3 - "${WORK_DIR}/unstable.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["status"] == "unavailable" and value["reason"] == "inventory_not_stable"
PY
unset O3K_FAKE_IP_UNSTABLE O3K_FAKE_IP_COUNTER

python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/runner-capabilities.json" <<'PY'
import json, sys
json.dump({"artifact_type": "runner-capabilities", "schema_version": 1,
           "status": "failed", "reason": "runner_labels_mismatch", "redacted": True,
           "workflow_run_id": "guard-run-1", "workflow_run_attempt": "1",
           "source_commit": "0123456789abcdef0123456789abcdef01234567",
           "finished_at": 1},
          open(sys.argv[1], "w", encoding="utf-8"))
PY
: >"${GITHUB_OUTPUT}"
if bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"; then
    echo "failed capability probe was accepted" >&2
    exit 1
fi
if grep -q '^ready=true$' "${GITHUB_OUTPUT}"; then
    echo "failed capability probe marked guard ready" >&2
    exit 1
fi
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/real-host-workflow-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value == {"artifact_type": "real-host-workflow-result",
                 "status": "blocked", "reason": "capability_probe_failed",
                 "redacted": True, "finished_at": value["finished_at"]}
PY

python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/runner-capabilities.json" <<'PY'
import json, sys
json.dump({"artifact_type": "runner-capabilities", "schema_version": 1,
           "status": "passed", "redacted": True,
           "workflow_run_id": "guard-run-1", "workflow_run_attempt": "1",
           "source_commit": "0123456789abcdef0123456789abcdef01234567",
           "finished_at": 1},
          open(sys.argv[1], "w", encoding="utf-8"))
PY

export GITHUB_REPOSITORY=attacker/o3k-rust
if bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"; then
    echo "non-canonical repository was accepted" >&2
    exit 1
fi
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/real-host-workflow-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["status"] == "blocked" and value["reason"] == "non_canonical_repository"
PY

export GITHUB_REPOSITORY=o3kio/o3k
export GITHUB_REF=refs/heads/feature-untrusted
if bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"; then
    echo "non-main source ref was accepted" >&2
    exit 1
fi
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/real-host-workflow-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["status"] == "blocked" and value["reason"] == "untrusted_source_ref"
PY
export GITHUB_REF=refs/heads/main

export O3K_FAKE_VIRSH_DIRTY=true
if bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"; then
    echo "pre-existing owned resource was accepted" >&2
    exit 1
fi
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/real-host-workflow-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["status"] == "blocked" and value["reason"] == "baseline_not_clean"
assert "do-not-upload-this-value" not in json.dumps(value)
PY
unset O3K_FAKE_VIRSH_DIRTY
bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"

export O3K_FAKE_VIRSH_STALE_P157=true O3K_FAKE_VIRSH_STALE_STATE="${WORK_DIR}/stale-p157-state"
rm -f -- "${O3K_FAKE_VIRSH_STALE_STATE}"
bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"
test -f "${O3K_FAKE_VIRSH_STALE_STATE}"
unset O3K_FAKE_VIRSH_STALE_P157 O3K_FAKE_VIRSH_STALE_STATE

export O3K_FAKE_VIRSH_STALE_P157_UNOWNED=true O3K_FAKE_VIRSH_STALE_STATE="${WORK_DIR}/stale-p157-unowned-state"
rm -f -- "${O3K_FAKE_VIRSH_STALE_STATE}"
if bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"; then
    echo "unowned P15.7-shaped domain unexpectedly passed the baseline guard" >&2
    exit 1
fi
test ! -e "${O3K_FAKE_VIRSH_STALE_STATE}"
unset O3K_FAKE_VIRSH_STALE_P157_UNOWNED O3K_FAKE_VIRSH_STALE_STATE
bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"

python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/libvirt-result.json" <<'PY'
import json, sys
json.dump({"status": "passed", "redacted": True}, open(sys.argv[1], "w", encoding="utf-8"))
PY
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/compute-agent-process-mtls-result.json" <<'PY'
import json, sys
json.dump({
    "artifact_type": "compute-agent-process-mtls",
    "status": "passed",
    "redacted": True,
    "scope": "o3kd-compute-service-to-scheduler-to-agent-to-libvirt",
    "evidence": {
        "command": "inspect",
        "command_state": "accepted",
        "operation_state": "succeeded",
        "observation_state": "running",
        "observation_operation_state": "succeeded",
        "resource_source": "real-lifecycle-server",
        "redacted": True,
        "transitions": ["accepted", "operation_succeeded", "observation_succeeded"],
        "transport": "mutual_tls",
    },
}, open(sys.argv[1], "w", encoding="utf-8"))
PY
export O3K_REAL_HOST_WORKFLOW_STEP_STATUS=success
bash "${ROOT_DIR}/scripts/real-host-post-run-guard.sh"
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/real-host-workflow-result.json" <<'PY'
import json, sys
val = json.load(open(sys.argv[1], encoding="utf-8"))
assert val["status"] == "passed", f"Line 255 failed, val={val}"
PY
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/resource-leak-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["artifact_type"] == "resource-leak-result"
assert value["status"] == "passed"
PY

# Docker bridge ports (kernel-named veth* enslaved to docker0) are anonymous
# positional artifacts whose names are random per container lifecycle: a
# differently-named veth at the after snapshot must NOT count as a
# foreign-state change, while docker0 itself remains part of the digest.
export O3K_FAKE_IP_DOCKER=true O3K_FAKE_IP_DOCKER_VETH=vethbase000
bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"
export O3K_FAKE_IP_DOCKER_VETH=vethafter999
export O3K_REAL_HOST_WORKFLOW_STEP_STATUS=success
bash "${ROOT_DIR}/scripts/real-host-post-run-guard.sh"
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/real-host-workflow-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["status"] == "passed", f"docker veth was treated as foreign state: {value}"
assert value.get("foreign_state_changed") is not True
PY
unset O3K_FAKE_IP_DOCKER O3K_FAKE_IP_DOCKER_VETH
bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"

# The overall guard must not turn a failed P15.7 journey into a green workflow.
bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/p15-7-gate-result.json" <<'PY'
import json, sys
json.dump({"artifact_type": "o3k-p15-7-gate-result", "status": "failed",
           "reason": "evidence_validation_failed", "redacted": True},
          open(sys.argv[1], "w", encoding="utf-8"))
PY
export O3K_REAL_HOST_P15_7_STEP_STATUS=failure
if bash "${ROOT_DIR}/scripts/real-host-post-run-guard.sh"; then
    echo "failed P15.7 gate was accepted as workflow pass" >&2
    exit 1
fi
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/real-host-workflow-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["status"] == "failed" and value["reason"] == "p15_7_gate_failed", value
assert value["p15_7_step_status"] == "failure"
assert value["p15_7_status"] == "failed"
PY
unset O3K_REAL_HOST_P15_7_STEP_STATUS
rm -f "${O3K_REAL_HOST_ARTIFACT_DIR}/p15-7-gate-result.json"

# Seed a fresh ready preflight for the independent microgate guard regression.
# The post-run guard rewrites the same artifact with its final result, so save
# the preflight snapshot and restore it before checking the green path.
bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/real-host-workflow-result.json" \
  "${WORK_DIR}/microgate-preflight-ready.json" <<'PY'
import json, shutil, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["status"] == "ready", value
shutil.copyfile(sys.argv[1], sys.argv[2])
PY

# A PP.5 microgate lane is green only if the protected microgate and S1
# initial-state artifacts both passed in the same run.
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/pp5-protected-harness-microgate.json" \
  "${O3K_REAL_HOST_ARTIFACT_DIR}/pp5-lane-initial-state.json" <<'PY'
import json, sys
common = {"workflow_run_id": "guard-run-1",
          "tested_source_sha": "0123456789abcdef0123456789abcdef01234567", "redacted": True}
json.dump({**common, "artifact_type": "pp5-protected-harness-microgate", "status": "failed"},
          open(sys.argv[1], "w", encoding="utf-8"))
json.dump({**common, "artifact_type": "pp5-lane-initial-state", "status": "passed"},
          open(sys.argv[2], "w", encoding="utf-8"))
PY
export O3K_REAL_HOST_PP5_LANE=harness-microgate O3K_REAL_HOST_PP5_MICROGATE_STEP_STATUS=failure
if bash "${ROOT_DIR}/scripts/real-host-post-run-guard.sh"; then
    echo "failed PP.5 microgate was accepted by the post-run guard" >&2
    exit 1
fi
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/real-host-workflow-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["status"] == "failed" and value["reason"] == "pp5_harness_microgate_failed", value
assert value["microgate_step_status"] == "failure" and value["microgate_status"] == "failed"
PY
export O3K_REAL_HOST_PP5_MICROGATE_STEP_STATUS=success
cp -- "${WORK_DIR}/microgate-preflight-ready.json" \
  "${O3K_REAL_HOST_ARTIFACT_DIR}/real-host-workflow-result.json"
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/pp5-protected-harness-microgate.json" <<'PY'
import json, sys
path = sys.argv[1]
value = json.load(open(path, encoding="utf-8"))
value["status"] = "passed"
json.dump(value, open(path, "w", encoding="utf-8"))
PY
bash "${ROOT_DIR}/scripts/real-host-post-run-guard.sh"
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/real-host-workflow-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["status"] == "passed", value
assert value["microgate_step_status"] == "success" and value["microgate_status"] == "passed"
PY
unset O3K_REAL_HOST_PP5_LANE O3K_REAL_HOST_PP5_MICROGATE_STEP_STATUS

# schema_version 3 snapshots (extended inventory) are accepted by both guards
V3_ROOT="${WORK_DIR}/v3-state"
mkdir -p "${V3_ROOT}/data/dhcp"
printf '{"config": null, "bindings": {}}\n' >"${V3_ROOT}/data/dhcp/state.json"
for migration in "${ROOT_DIR}"/crates/o3k-store/migrations/*.sql; do
    sqlite3 "${V3_ROOT}/data/o3k.sqlite" <"${migration}"
done
export O3K_REAL_HOST_STATE_ROOT="${V3_ROOT}"
bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/real-host-workflow-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
baseline = value["inventory_baseline"]
assert baseline["schema_version"] == 3, baseline.get("schema_version")
assert baseline["status"] == "available", baseline
assert baseline["managed_state"]["status"] == "available", baseline["managed_state"]
assert baseline["durable"]["status"] == "available", baseline["durable"]
assert baseline["dhcp"]["status"] == "available", baseline["dhcp"]
PY
bash "${ROOT_DIR}/scripts/real-host-post-run-guard.sh"
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/resource-leak-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["status"] == "passed", value
PY
unset O3K_REAL_HOST_STATE_ROOT

export O3K_REAL_HOST_WORKFLOW_STEP_STATUS=success
bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"
printf 'mutated protected state\n' >"${O3K_REAL_HOST_PROTECTED_PATHS}"
export O3K_FAKE_VIRSH_DIRTY=true O3K_FAKE_OPENSTACK_LEAK=true O3K_FAKE_IP_DIRTY=true O3K_FAKE_IP_OWNED_LEAK=true
if bash "${ROOT_DIR}/scripts/real-host-post-run-guard.sh"; then
    echo "owned resource leak was accepted" >&2
    exit 1
fi
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/real-host-workflow-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["status"] == "failed" and value["reason"] == "resource_leak_detected"
assert "o3k-preexisting-domain" in value["leaks"]["domains"]
assert "o3k-tap-leak" in value["leaks"]["network_links"]
assert "leaked-openstack-resource" in value["leaks"]["openstack"]["image"]
assert "leaked-openstack-resource" in value["leaks"]["openstack"]["flavor"]
assert value["foreign_state_changed"] is True
assert "foreign0" not in json.dumps(value)
assert "do-not-upload-this-value" not in json.dumps(value)
PY
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/resource-leak-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["status"] == "failed"
assert value["foreign_state_changed"] is True
PY
unset O3K_FAKE_VIRSH_DIRTY O3K_FAKE_OPENSTACK_LEAK O3K_FAKE_IP_DIRTY O3K_FAKE_IP_OWNED_LEAK

python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/runner-capabilities.json" <<'PY'
import json, sys
value = {"artifact_type": "runner-capabilities", "schema_version": 1,
         "status": "passed", "redacted": True, "finished_at": 1,
         "workflow_run_id": "old-run", "workflow_run_attempt": "1",
         "source_commit": "0123456789abcdef0123456789abcdef01234567"}
json.dump(value, open(sys.argv[1], "w", encoding="utf-8"))
PY
if bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"; then
    echo "stale capability artifact was accepted" >&2
    exit 1
fi
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/real-host-workflow-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["status"] == "blocked"
assert value["reason"] == "capability_probe_unavailable"
PY

python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/runner-capabilities.json" <<'PY'
import json, sys
json.dump({"artifact_type": "runner-capabilities", "schema_version": 1,
           "status": "passed", "redacted": True, "finished_at": 1,
           "workflow_run_id": "guard-run-1", "workflow_run_attempt": "1",
           "source_commit": "0123456789abcdef0123456789abcdef01234567"},
          open(sys.argv[1], "w", encoding="utf-8"))
PY

python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/libvirt-result.json" <<'PY'
import json, sys
json.dump({"status": "skipped", "redacted": True}, open(sys.argv[1], "w", encoding="utf-8"))
PY
bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"
# --- P15.7 libvirt storage-pool baseline fixtures --------------------------
# The pre-run guard first runs the stale-pool sweep (reaping only fully
# proven pools), then blocks on any inventory pool whose ownership evidence is
# broken (`ambiguous`) while accepting fully-proven (`active_owned`) pools.
# These scenarios run against an isolated artifact dir so they do not disturb
# the shared baseline/result used by the rest of this harness.
POOL_ARTIFACT_DIR="${WORK_DIR}/pool-artifacts"
POOL_IMG_ROOT="${WORK_DIR}/pool-img-root"
mkdir -p "${POOL_ARTIFACT_DIR}" "${POOL_IMG_ROOT}"
cat >"${POOL_ARTIFACT_DIR}/runner-capabilities.json" <<'JSON'
{"artifact_type": "runner-capabilities", "schema_version": 1, "status": "passed",
 "redacted": true, "workflow_run_id": "guard-run-1", "workflow_run_attempt": "1",
 "source_commit": "0123456789abcdef0123456789abcdef01234567", "finished_at": 1}
JSON
cat >"${POOL_ARTIFACT_DIR}/disposable-testlab-bootstrap.json" <<'JSON'
{"artifact_type": "disposable-testlab-bootstrap", "status": "passed",
 "provider": "agent", "redacted": true}
JSON
printf 'pool protected baseline\n' >"${POOL_ARTIFACT_DIR}/protected.txt"
add_fake_pool() {
    local name="$1" path="$2" state="$3"
    printf '%s|%s|%s|no\n' "$name" "$path" "$state" >"${O3K_FAKE_VIRSH_POOL_DIR}/${name}.pool"
    cat >"${O3K_FAKE_VIRSH_POOL_DIR}/${name}.xml" <<XML
<pool type="dir">
  <name>${name}</name>
  <target><path>${path}</path></target>
</pool>
XML
}
add_fake_pool_marker() {
    local path="$1" run="$2" name="$3"
    mkdir -p "$path"
    printf 'o3k-p15-7-pool-owned-v1\nrun=%s\npool=%s\npath=%s\nsource_sha=unknown\n' \
        "$run" "$name" "$path" >"$path/.o3k-p15-7-pool-owned"
}
clear_fake_pools() {
    rm -f -- "${O3K_FAKE_VIRSH_POOL_DIR}"/*.pool "${O3K_FAKE_VIRSH_POOL_DIR}"/*.xml
    rm -rf -- "${POOL_IMG_ROOT:?}"/*
}
run_pool_guard() {
    env O3K_REAL_HOST_ARTIFACT_DIR="${POOL_ARTIFACT_DIR}" \
        O3K_REAL_HOST_PROTECTED_PATHS="${POOL_ARTIFACT_DIR}/protected.txt" \
        O3K_P15_7_LIBVIRT_IMAGE_ROOT="${POOL_IMG_ROOT}" \
        bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"
}
unset O3K_FAKE_VIRSH_POOL_UNDEFINE_FAIL
# A conforming pool with a broken ownership record (no durable marker) is
# ambiguous and must block the guard (fail closed).
clear_fake_pools
AMB_NAME="o3k-p15-7-12345"; AMB_PATH="${POOL_IMG_ROOT}/${AMB_NAME}"
mkdir -p "${AMB_PATH}"
add_fake_pool "${AMB_NAME}" "${AMB_PATH}" running
if run_pool_guard; then
    echo "an ambiguous pool passed the baseline guard" >&2
    exit 1
fi
python3 - "${POOL_ARTIFACT_DIR}/real-host-workflow-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["status"] == "blocked" and value["reason"] == "baseline_not_clean", value
assert any(p["classification"] == "ambiguous" for p in value["inventory_baseline"]["pools"])
PY
# A fully-proven (active_owned) pool does NOT block the guard.  Keep libvirt
# from actually reaping it so the inventory still sees it at the check.
clear_fake_pools
OWN_NAME="o3k-p15-7-12345"; OWN_PATH="${POOL_IMG_ROOT}/${OWN_NAME}"
add_fake_pool "${OWN_NAME}" "${OWN_PATH}" running
add_fake_pool_marker "${OWN_PATH}" 12345 "${OWN_NAME}"
O3K_FAKE_VIRSH_POOL_UNDEFINE_FAIL=true run_pool_guard \
    || { echo "an active_owned pool blocked the baseline guard" >&2; exit 1; }
python3 - "${POOL_ARTIFACT_DIR}/real-host-workflow-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value["status"] == "ready" and value["reason"] == "ready", value
assert any(p["classification"] == "active_owned" for p in value["inventory_baseline"]["pools"])
PY
unset O3K_FAKE_VIRSH_POOL_UNDEFINE_FAIL
clear_fake_pools
if bash "${ROOT_DIR}/scripts/real-host-post-run-guard.sh"; then
    echo "skipped lifecycle was accepted as a pass" >&2
    exit 1
fi
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/real-host-workflow-result.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
assert data.get("status") == "skipped", f"Expected skipped, got {data}"
PY

bash "${ROOT_DIR}/scripts/real-host-pre-run-guard.sh"
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/libvirt-result.json" <<'PY'
import json, sys
json.dump({"status": "passed", "redacted": True}, open(sys.argv[1], "w", encoding="utf-8"))
PY
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/compute-agent-process-mtls-result.json" <<'PY'
import json, sys
json.dump({"artifact_type": "compute-agent-process-mtls", "status": "failed",
           "reason": "process_probe_failed_test", "redacted": True},
          open(sys.argv[1], "w", encoding="utf-8"))
PY
export O3K_REAL_HOST_WORKFLOW_STEP_STATUS=success
if bash "${ROOT_DIR}/scripts/real-host-post-run-guard.sh"; then
    echo "failed compute agent process probe was accepted as workflow pass" >&2
    exit 1
fi
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/real-host-workflow-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value.get("status") == "failed", f"Expected failed status, got {value}"
assert value.get("reason") == "compute_agent_process_probe_failed", f"Expected probe failed reason, got {value}"
PY
python3 - "${O3K_REAL_HOST_ARTIFACT_DIR}/resource-leak-result.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
assert value.get("status") == "passed", f"Expected passed leak status, got {value}"
assert value.get("reason") == "no_resource_leak_detected", f"Expected no leak reason, got {value}"
PY

python3 - "${ROOT_DIR}/.github/workflows/real-host-validation.yml" <<'PY'
import pathlib, re, sys
import os, subprocess
from pathlib import Path
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
preflight_text = pathlib.Path(sys.argv[1]).with_name("p15-7-protected-preflight.yml").read_text(encoding="utf-8")
dispatch_text = pathlib.Path(sys.argv[1]).with_name("p15-7-protected-dispatch.yml").read_text(encoding="utf-8")
dispatch_trigger = dispatch_text.split("permissions:", 1)[0]
assert re.search(r"(?m)^on:\s*\n  workflow_dispatch:\s*$", dispatch_trigger)
assert not re.search(r"(?m)^  push:", dispatch_trigger), "protected full validation must not launch on a main push"
for needle in ("P15.7 protected preflight", "id-token: write",
               "scripts/p15-7-protected-preflight.sh", "target_sha:",
               "if-no-files-found: error",
               '"$workspace/target/lvm-real-guest-artifacts"'):
    assert needle in preflight_text, needle
workflow_step = text.split("      - name: Run public real-host lifecycle\n", 1)[1]
workflow_step = workflow_step.split("        run: bash tests/testlab-libvirt.sh\n", 1)[0]
assert "scripts/p15-7-campaign-lock.py acquire" in text
assert "scripts/p15-7-harness-qualification.sh" in text
assert "O3K_P15_7_CAMPAIGN_LOCK_PATH" in text
assert "          OS_PASSWORD:" not in workflow_step

# Exercise the exact shell predicate embedded in the workflow.  A listener
# snapshot with no matching port must be considered free; a matching local or
# wildcard listener must be considered occupied.
port_free_match = re.search(
    r"(?ms)^\s+port_free\(\) \{\n(?P<body>.*?)^\s+\}", text
)
assert port_free_match, "workflow must retain a testable port_free predicate"
port_free_function = text[port_free_match.start():port_free_match.end()]
port_free_script = f'listeners="$MOCK_LISTENERS"\n{port_free_function}\nport_free "$PORT"'
for port, listeners, expected in (
    ("28080", "", 0),
    ("28080", "LISTEN 0 128 127.0.0.1:28080 0.0.0.0:*\n", 1),
    ("28080", "LISTEN 0 128 0.0.0.0:28080 0.0.0.0:*\n", 1),
    ("28080", "LISTEN 0 128 127.0.0.1:28081 0.0.0.0:*\n", 0),
):
    env = os.environ.copy()
    env.update(PORT=port, MOCK_LISTENERS=listeners)
    result = subprocess.run(["bash", "-c", port_free_script], env=env, check=False)
    assert result.returncode == expected, (
        f"port_free({port}) returned {result.returncode} for listeners {listeners!r}; "
        f"expected {expected}"
    )
for needle in ("workflow_dispatch:",
               "runs-on: [self-hosted, linux, x64, kvm, libvirt, o3k-testlab]",
               "cancel-in-progress: false", "environment: o3k-real-host-validation",
               "Allocate run-scoped TestLab ports", "O3K_TESTLAB_COMPUTE_HEALTH_PORT",
               "listeners=\"$(ss -H -ltn", "port_free()", "no free run-scoped TestLab port triplet is available",
               "O3K_TESTLAB_AUTO_SELECT_PORTS: \"true\"",
               "Bootstrap disposable TestLab",
               "scripts/bootstrap-disposable-testlab.sh",
               "O3K_PROVIDER: agent",
               "O3K_AGENT_INSPECT_PROBE_RESOURCE_FILE:",
               "scripts/cleanup-disposable-testlab.sh",
               "disposable-testlab-bootstrap.json",
               "Probe runner capabilities", "runner-capabilities.json",
               "Download and verify CirrOS image",
               "CIRROS_IMAGE_SHA256: 7d6355852aeb6dbcd191bcda7cd74f1536cfe5cbf8a10495a7283a8396e4b75b",
               "sha256sum --check --strict --status",
               "O3K_TESTLAB_IMAGE_PATH=",
               "continue-on-error: true", "timeout-minutes: 120",
               "contents: read",
               "if: always()", "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02",
               "retention-days: 14",
               "target/real-host-workflow-artifacts/console-result.json",
               "target/real-host-workflow-artifacts/p15-7-orphan-repair-checkpoint.json",
               "target/real-host-workflow-artifacts/p15-7-contender-evidence.json",
               "Run compute-agent process-boundary evidence",
               "tests/real-compute-agent-process-mtls.sh",
               "compute-agent-process-mtls-result.json",
               "Run selected PP.5 acceptance lane",
               "tests/p15_7_scale_composition.sh",
               "Protected P15.7 authority and capacity preflight",
               "scripts/p15-7-protected-preflight.sh",
               "O3K_P15_7_OPERATOR_EXCHANGE_COMMAND:",
               "O3K_P15_7_OIDC_ISSUER:",
               "O3K_P15_7_OIDC_AUDIENCE:",
               "O3K_P15_7_OIDC_DISCOVERY_URL:",
               "O3K_P15_7_REAL_HOST: \"1\"",
               "O3K_P15_7_PROFILE: small-edge-cloud",
               "O3K_P15_7_OPERATOR_TOKEN_FILE",
               "O3K_P15_7_JOURNEY_COMMAND:",
               "p15-7-scale-composition-evidence.json",
               "p15-7-gate-result.json",
               "pp5-s5-scale-result.json",
               "pp5-s1-boundary-smoke-result.json",
               "pp5-s2-boundary-smoke-result.json",
               "p15-7-boundary-smoke-evidence.json",
               "pp5-1035-crash-recovery-result.json",
               "pp5-host-maintenance-result.json",
               "pp5-overall-result.json",
               "O3K_REAL_HOST_P15_7_STEP_STATUS:",
               "Install pinned P13.4 provider tools and build runtime",
               "scripts/ci/apt-provision.sh install unzip",
               "scripts/p13_2_provider_tools.sh",
               "OpenTofu v1.12.6",
               "2840ef5e25598f85591cf984825a8a19b9de498782cfe253e6d3e78740fbd5dc",
               "Provision disposable tagged P13.4 LVM profile",
               "scripts/lvm-testlab-profile.sh provision",
               "Run P13.4 native Volume provider gate",
               "tests/p13_4_provider_volume_smoke.sh",
               "O3K_LVM_VOLUME_GROUP",
               "Run P13.4 VolumeAttachment provider gate",
               "tests/p13_4_provider_volume_attachment_smoke.sh",
               "Run P13.4 storage recovery and fencing tests",
               "Provision isolated PP.5 PostgreSQL purpose databases",
               "scripts/provision_pp5_postgres.py provision",
               "o3k_p13_test_",
               "Bind P13.4 to isolated PP.5 PostgreSQL",
               "-p o3k-store --test postgres_p13_4_storage",
               "O3K_TEST_DATABASE_PURPOSE: p13",
               "Verify PP.5 PostgreSQL isolation after P13.4",
               "Run P13.4 real LVM/libvirt guest gate",
               "scripts/real-lvm-guest-gate.sh",
               "p13-4-storage-evidence.json",
               "lvm-real-guest-result.json",
               "Stop storage-phase disposable TestLab",
               "Prepare fresh generic TestLab image",
               "phase=generic",
               "steps.generic_image.outcome == 'success'",
               "Bootstrap fresh generic TestLab",
               "Fresh generic TestLab pre-run guard",
               "steps.generic_guard.outputs.ready == 'true'"):
    assert needle in text, needle
for cleanup_name, expected_run in (
        ("Stop storage-phase disposable TestLab", 'O3K_TESTLAB_RUN_ID: ${{ github.run_id }}'),
        ("Stop and remove PP.5 lane TestLab before database cleanup",
         'O3K_TESTLAB_RUN_ID: ${{ github.run_id }}-pp5')):
    cleanup_step = text.split(f"      - name: {cleanup_name}\n", 1)[1].split(
        "\n      - name:", 1)[0]
    assert expected_run in cleanup_step
    assert 'O3K_P15_7_SOURCE_SHA: ${{ inputs.target_sha || github.sha }}' in cleanup_step
assert "Repair prior protected artifact ownership" in text
assert 'repair_tree()' in text
assert 'runner_uid="${O3K_PREFLIGHT_RUNNER_UID:-$(id -u)}"' in text
assert 'sudo -n test -L "$path"' in text
assert 'sudo -n realpath -e -- "$path"' in text
assert 'find -P "$path" -xdev' in text
assert 'refusing symlink or special file under checkout path' in text
assert 'sudo -n find -P "$path" -xdev -type d -exec chmod 0700' in text
assert 'sudo -n find -P "$path" -xdev -type f -exec chmod 0600' in text
assert 'sudo -n -u "#$runner_uid" find -P "$path" -xdev -print' in text
assert "github.repository == 'o3kio/o3k'" in text
assert "github.event_name == 'workflow_dispatch'" in text
assert "github.ref == 'refs/heads/main' || inputs.target_sha != ''" in text
assert "ref: ${{ inputs.target_sha || github.sha }}" in text
assert "persist-credentials: false" in text
assert "Verify immutable source checkout" in text
assert text.index("Verify immutable source checkout") < text.index("Protected P15.7 authority and capacity preflight")
pg_preflight = "Run PP5 fast PostgreSQL prerequisite qualification"
assert text.index("Verify immutable source checkout") < text.index(pg_preflight)
assert text.index(pg_preflight) < text.index("Protected P15.7 authority and capacity preflight")
pg_step = text.split(f"- name: {pg_preflight}", 1)[1].split("\n      - ", 1)[0]
assert "continue-on-error:" not in pg_step
assert "if:" not in pg_step
assert "scripts/pp5-fast-gate.sh qualification" in text
prepare_pg = "Prepare local PP.5 PostgreSQL for authoritative S5"
assert prepare_pg in text
assert text.index(pg_preflight) < text.index(prepare_pg)
prepare_pg_step = text.split(f"- name: {prepare_pg}", 1)[1].split("\n      - ", 1)[0]
assert "python3 scripts/pp5-runner-prerequisite.py" in prepare_pg_step
assert "O3K_PP5_RUN_ID:" in prepare_pg_step
assert "O3K_PP5_SOURCE_SHA:" in prepare_pg_step
assert "O3K_PP5_POSTGRES_ADMIN_URL:" in prepare_pg_step
assert text.index(prepare_pg) < text.index("Protected P15.7 authority and capacity preflight")
assert text.index(prepare_pg) < text.index("Provision isolated PP.5 PostgreSQL purpose databases")
fast_gate_text = pathlib.Path("scripts/pp5-fast-gate.sh").read_text(encoding="utf-8")
assert "scripts/pp5-runner-prerequisite.py" in fast_gate_text
assert Path("scripts/pp5-fast-gate.sh").is_file()
assert Path("scripts/pp5-runner-prerequisite.py").is_file()
assert "pp5-postgres-preflight*.json" in text
assert "pp5-runner-prerequisite*.json" in text
assert "Restore local PP.5 PostgreSQL service state" in text
assert "pp5-runner-prerequisite.py restore" in text
assert "pp5-runner-postgres-service-state.json" in text
assert text.index("Protected P15.7 authority and capacity preflight") < text.index("Bootstrap disposable TestLab")
bootstrap_names = ("Bootstrap disposable TestLab", "Bootstrap fresh generic TestLab")
source_binding = "O3K_P15_7_SOURCE_SHA: ${{ inputs.target_sha || github.sha }}"
target_sha = "1" * 40
workflow_sha = "2" * 40
assert target_sha != workflow_sha
for bootstrap_name in bootstrap_names:
    block = text.split(f"      - name: {bootstrap_name}\n", 1)[1].split("\n      - name:", 1)[0]
    # Exercise the source-binding contract without provisioning VMs.  This
    # models bootstrap-disposable-testlab.sh's explicit-env-first selection:
    # the correct binding passes, omission falls back to workflow SHA and
    # fails, and an incorrect explicit binding fails.
    assert source_binding in block, bootstrap_name
    correct = target_sha if source_binding in block else workflow_sha
    assert correct == target_sha, bootstrap_name
    omitted_block = block.replace(source_binding, "")
    omitted = target_sha if source_binding in omitted_block else workflow_sha
    assert omitted == workflow_sha and omitted != target_sha, bootstrap_name
    incorrect_block = block.replace(source_binding, "O3K_P15_7_SOURCE_SHA: " + "3" * 40)
    incorrect = target_sha if source_binding in incorrect_block else workflow_sha
    assert incorrect == workflow_sha and incorrect != target_sha, bootstrap_name
assert "O3K_P15_7_SOURCE_SHA: ${{ github.sha }}" not in text
assert 'SOURCE_COMMIT="${O3K_P15_7_SOURCE_SHA:-${GITHUB_SHA:-' in pathlib.Path("scripts/bootstrap-disposable-testlab.sh").read_text(encoding="utf-8")
assert 'actual_source_commit="$(git -C "$ROOT_DIR" rev-parse HEAD' in pathlib.Path("scripts/bootstrap-disposable-testlab.sh").read_text(encoding="utf-8")
assert '[[ "$actual_source_commit" == "$SOURCE_COMMIT" ]]' in pathlib.Path("scripts/bootstrap-disposable-testlab.sh").read_text(encoding="utf-8")
assert 'WORKFLOW_REVISION_SHA: ${{ github.sha }}' in text
assert 'test "${WORKFLOW_REVISION_SHA}" = "${TARGET_SHA}"' in text
generic_cleanup_step = text.split("      - name: Stop and prove generic TestLab epoch absent\n", 1)[1].split(
    "\n      - name:", 1
)[0]
assert "O3K_P15_7_SOURCE_SHA: ${{ inputs.target_sha || github.sha }}" in generic_cleanup_step
assert '--source-sha "${O3K_P15_7_SOURCE_SHA}"' in generic_cleanup_step
assert 'cleanup_status=125' in generic_cleanup_step
assert 'inventory_status=125' in generic_cleanup_step
absence_gate = generic_cleanup_step.index('if test "${workload_absence_status}" -eq 0; then')
teardown_command = generic_cleanup_step.index('bash scripts/cleanup-disposable-testlab.sh')
post_teardown_inventory = generic_cleanup_step.index('scripts/real-host-owned-inventory.py')
assert absence_gate < teardown_command < post_teardown_inventory
assert generic_cleanup_step.index('workload_absence_status=0') < absence_gate
dispatcher = pathlib.Path(sys.argv[1]).with_name("p15-7-protected-dispatch.yml").read_text(encoding="utf-8")
preflight = pathlib.Path(sys.argv[1]).with_name("p15-7-protected-preflight.yml").read_text(encoding="utf-8")
assert 'inputs[target_sha]=${TARGET_SHA}' in dispatcher
assert 'inputs[lane]=${PP5_LANE}' in dispatcher
assert '-f "ref=${WORKFLOW_REF}"' in dispatcher
assert 'inputs[target_sha]:' in preflight or 'target_sha:' in preflight
assert 'inputs[lane]=${PP5_LANE}' not in preflight  # lane is JSON-bound in the protected config
assert '"ref": ref' in preflight
assert '"lane": lane' in preflight
assert 'WORKFLOW_REVISION_SHA: ${{ github.sha }}' in preflight
assert "if: always() && steps.protected_preflight.outcome == 'success'" in text
assert text.count("if: always() && steps.protected_preflight.outcome == 'success'") >= 5
assert "id-token: write" in text
assert "O3K_P15_7_OPERATOR_TOKEN:" not in text
assert "pp5-postgres-purpose-map.json" in text
assert "O3K_P15_7_POSTGRES_MODE=external" in text
assert "O3K_P15_7_EXTERNAL_PG_TARGET" in text
assert "p15-7-postgres-ownership.json" not in text
assert "p13-4-postgres-ownership.json" not in text
assert "postgres:16.4" not in text
assert "target/real-host-workflow-artifacts/console.log" not in text
assert "target/real-host-workflow-artifacts/server-show.json" not in text
p15_image_step = text.split("      - name: Prepare pinned P15.7 VM host image\n", 1)[1]
p15_image_step = p15_image_step.split("      - name: Run selected PP.5 acceptance lane\n", 1)[0]
# Large owned images are tracked by their marker and exact cleanup path. They
# must not enter the protected-path inventory, whose bounded file-size policy
# is intentionally fail-closed.
assert "O3K_REAL_HOST_PROTECTED_PATHS" not in p15_image_step
assert "if: steps.protected_preflight.outcome == 'success' && steps.guard.outputs.ready == 'true'" in text
assert "test \"${outcome}\" = success" in text
assert pathlib.Path(sys.argv[1]).parents[2].joinpath("scripts/real-host-owned-inventory.sh").exists()
post_guard = pathlib.Path(sys.argv[1]).parents[2].joinpath("scripts/real-host-post-run-guard.sh").read_text(encoding="utf-8")
assert "compute-agent-process-mtls-result.json" in post_guard
assert "compute_agent_process_probe_failed" in post_guard
assert "p15-7-gate-result.json" in post_guard
assert "p15_7_gate_failed" in post_guard
assert "p15_7_gate_blocked" in post_guard
generic_cleanup = "Stop and prove generic TestLab epoch absent"
pp5_bootstrap = "Bootstrap fresh PP.5 lane TestLab"
lane_guard = "Verify fresh PP.5 lane preconditions"
selected_lane = "Run selected PP.5 acceptance lane"
generic_cleanup_guard = text.split(f"      - name: {generic_cleanup}\n", 1)[1].split("\n      - name:", 1)[0]
assert "pre-teardown-api-absence" in generic_cleanup_guard
assert generic_cleanup_guard.index("pre-teardown-api-absence") < generic_cleanup_guard.index("cleanup-disposable-testlab.sh")
assert generic_cleanup_guard.index("cleanup-disposable-testlab.sh") < generic_cleanup_guard.index("real-host-owned-inventory.py")
assert generic_cleanup_guard.index("real-host-owned-inventory.py") < generic_cleanup_guard.index("post-teardown-host-absence")
assert "--workload-status \"${workload_absence_status}\"" in generic_cleanup_guard
assert "--cleanup-status \"${cleanup_status}\"" in generic_cleanup_guard
assert "--inventory-status \"${host_absence_status}\"" in generic_cleanup_guard
assert "env -i" in generic_cleanup_guard and "/usr/bin/python3" in generic_cleanup_guard
assert "pp5-generic-host-absence-after.json" in generic_cleanup_guard
assert "--lifecycle \"target/real-host-workflow-artifacts/openstack-cli-result.json\"" in generic_cleanup_guard
assert text.index("Run public real-host lifecycle") < text.index(generic_cleanup)
assert text.index(generic_cleanup) < text.index("Bind PP.5 lane to campaign PostgreSQL")
assert text.index("Bind PP.5 lane to campaign PostgreSQL") < text.index(pp5_bootstrap)
binding = text.split("      - name: Bind PP.5 lane to campaign PostgreSQL\n", 1)[1].split("\n      - name:", 1)[0]
assert "run: bash scripts/pp5-bind-campaign-postgres.sh" in binding
assert "O3K_PP5_POSTGRES_ADMIN_URL: ${{ secrets.O3K_PP5_POSTGRES_ADMIN_URL }}" in binding
assert "steps.generic_cleanup.outcome == 'success'" in binding
provisioning = text.split("      - name: Provision isolated PP.5 PostgreSQL purpose databases\n", 1)[1].split("\n      - name:", 1)[0]
# Binding must select the same canonical file/identity even on a runner with
# inherited PP.5 settings. Compare the actual workflow step environments.
for key in ("O3K_PP5_RUN_ID", "O3K_PP5_SOURCE_SHA", "O3K_PP5_ARTIFACT_DIR",
            "O3K_PP5_ENV_FILE", "O3K_PP5_POSTGRES_ADMIN_URL"):
    provision_value = next(line.strip() for line in provisioning.splitlines() if line.strip().startswith(key + ":"))
    assert provision_value in binding, key
assert "test \"${O3K_PP5_CAMPAIGN_DATABASE_URL##*/}\"" not in binding
assert text.count("run: python3 scripts/provision_pp5_postgres.py provision") == 1
assert "target/real-host-workflow-artifacts/pp5-campaign-binding.json" in text
assert text.index(pp5_bootstrap) < text.index(lane_guard) < text.index(selected_lane)
assert "O3K_TESTLAB_RUN_ID: ${{ github.run_id }}-generic" in text
assert "O3K_TESTLAB_RUN_ID: ${{ github.run_id }}-pp5" in text
assert "O3K_TESTLAB_RESOURCE_SUFFIX: ${{ github.run_id }}-generic" in text
cli_lifecycle = pathlib.Path(sys.argv[1]).parents[2].joinpath("tests/openstack-cli-libvirt.sh").read_text(encoding="utf-8")
assert '"${GITHUB_RUN_ID:-}" "${RESOURCE_SUFFIX}"' in cli_lifecycle
assert 'name_with_suffix o3k-testlab-image' in cli_lifecycle
assert "steps.pp5_lane_preconditions.outcome == 'success'" in text.split(
    f"      - name: {selected_lane}\n", 1
)[1].split("\n      - name:", 1)[0]
assert "O3K_PP5_LANE_PRECONDITIONS: target/real-host-workflow-artifacts/pp5-lane-preconditions.json" in text
assert "O3K_PP5_WORKSPACE_DATABASE_URL" in text
assert "O3K_PP5_CAMPAIGN_DATABASE_URL" in text
assert "- harness-microgate" in text
microgate_step = text.split("      - name: Run PP.5 protected harness microgate\n", 1)[1].split("\n      - name:", 1)[0]
assert "steps.pp5_lane_preconditions.outcome == 'success'" in microgate_step
assert "env.PP5_LANE == 'harness-microgate' || env.PP5_LANE == 's1-boundary'" in microgate_step
assert "scripts/pp5-protected-harness-microgate.py run" in microgate_step
selected_lane = text.split("      - name: Run selected PP.5 acceptance lane\n", 1)[1].split("\n      - name:", 1)[0]
assert "env.PP5_LANE != 's1-boundary' || steps.pp5_harness_microgate.outcome == 'success'" in selected_lane
assert "O3K_P15_7_WORKLOAD_IMAGE_PHASE: pp5" in selected_lane
host_image = text.split("      - name: Prepare pinned P15.7 VM host image\n", 1)[1].split("\n      - name:", 1)[0]
assert "env.PP5_LANE != 's1-boundary' || steps.pp5_harness_microgate.outcome == 'success'" in host_image
assert "--generic-cleanup" in microgate_step and "--campaign-binding" in microgate_step
assert "--postgres-manifest" in microgate_step and "--generic-baseline" in microgate_step
assert "--microgate-artifact" in microgate_step
assert "--openstack-venv \"${O3K_OPENSTACK_VENV}\"" in microgate_step
pp5_image_step = text.split("      - name: Prepare fresh PP.5 TestLab image\n", 1)[1].split("\n      - name:", 1)[0]
assert "env.PP5_LANE != 'harness-microgate'" in pp5_image_step
assert 'phase=pp5\\n' in pp5_image_step
assert 'phase=generic\\n' not in pp5_image_step
generic_image_step = text.split("      - name: Prepare fresh generic TestLab image\n", 1)[1].split("\n      - name:", 1)[0]
assert 'phase=generic\\n' in generic_image_step
assert 'phase=pp5\\n' not in generic_image_step
pp5_bootstrap_step = text.split("      - name: Bootstrap fresh PP.5 lane TestLab\n", 1)[1].split("\n      - name:", 1)[0]
assert "env.PP5_LANE == 'harness-microgate' || steps.pp5_image.outcome == 'success'" in pp5_bootstrap_step
assert "unset O3K_TESTLAB_ADDITIONAL_AGENT_IDS" in pp5_bootstrap_step
assert '"${PP5_LANE}" == "harness-microgate" || "${PP5_LANE}" == "s1-boundary"' in pp5_bootstrap_step
host_image_step = text.split("      - name: Prepare pinned P15.7 VM host image\n", 1)[1].split(
    "\n      - name: Run selected PP.5 acceptance lane", 1)[0]
assert "env.PP5_LANE != 'harness-microgate'" in host_image_step
assert "env.PP5_LANE != 'harness-microgate'" in text.split(
    "      - name: Install pinned P13.4 provider tools and build runtime\n", 1)[1].split(
        "\n      - name:", 1)[0]
assert "env.PP5_LANE != 'harness-microgate'" in text.split(
    "      - name: Provision disposable tagged P13.4 LVM profile\n", 1)[1].split(
        "\n      - name:", 1)[0]
assert "env.PP5_LANE != 'harness-microgate'" in text.split(
    "      - name: Verify all P13.4 protected storage gates ran\n", 1)[1].split(
        "\n      - name:", 1)[0]
assert "env.PP5_LANE != 'harness-microgate'" in text.split(
    "      - name: Tear down disposable P13.4 LVM profile\n", 1)[1].split(
        "\n      - name:", 1)[0]
epoch_guard = pathlib.Path(sys.argv[1]).parents[2].joinpath("scripts/pp5-testlab-epoch-guard.py").read_text(encoding="utf-8")
assert '"HARNESS_GAP"' in epoch_guard
assert "foreign_state_unchanged" in epoch_guard
assert "run_owned_servers" in epoch_guard and "run_owned_ports" in epoch_guard and "run_owned_domains" in epoch_guard
assert '"openstack", resource, "show", resource_id' in epoch_guard
assert '"openstack", "port", "list", "--all-projects"' not in epoch_guard
assert '"openstack", "server", "list", "--all-projects"' not in epoch_guard
assert '"openstack", "port", "list", "--project", project_id' in epoch_guard
assert '"openstack", "server", "list", "--project", project_id' in epoch_guard
assert "post_teardown_host_absence" in epoch_guard
assert "openstack_api_consulted=False" in epoch_guard
journey = pathlib.Path(sys.argv[1]).parents[2].joinpath("scripts/p15-7-real-host-journey.sh").read_text(encoding="utf-8")
precondition_pos = journey.index('O3K_PP5_LANE_PRECONDITIONS')
workload_pos = journey.index('openstack image create "o3k-p15-7-$RUN_ID-image"')
assert precondition_pos < workload_pos
smoke = pathlib.Path(sys.argv[1]).parents[2].joinpath("tests/pp5_s1_boundary_smoke.sh").read_text(encoding="utf-8")
assert smoke.index("validate-artifact") < smoke.index("p15_7_scale_composition.sh")
assert "pp5-protected-harness-microgate.json" in smoke
observer = pathlib.Path(sys.argv[1]).parents[2].joinpath("scripts/pp5-protected-state-observer.py").read_text(encoding="utf-8")
assert '["sudo", "-n", "cat", "--", str(path)]' in observer
assert "MAX_MARKER_BYTES = 512" in observer
assert "def read_marker_source_sha" in observer
stale_cleanup = pathlib.Path(sys.argv[1]).parents[2].joinpath("scripts/cleanup-stale-testlab-processes.sh").read_text(encoding="utf-8")
assert "read-marker-source-sha" in stale_cleanup
assert 'sudo -n grep' not in stale_cleanup
boundary_pos = journey.index('run_boundary_smoke() {')
server_create_pos = journey.index('"$API/compute/servers"', boundary_pos)
checkpoint_pos = journey.index('record_scale_checkpoint "$phase" "$expected"', boundary_pos)
assert checkpoint_pos < server_create_pos
assert "S1 precondition requires exactly the bootstrap compute host and no child hosts" in journey
assert "S2 precondition requires exactly the bootstrap host and block-a" in journey
assert 'guard.get("status") != "passed"' in journey
assert '"run_owned_servers", "run_owned_ports", "run_owned_domains"' in journey
o3kd = pathlib.Path(sys.argv[1]).parents[2].joinpath("bins/o3kd/src/composition/compute.rs").read_text(encoding="utf-8")
probe = o3kd.split("async fn run_agent_inspect_probe(", 1)[1]
assert ".inspect_server(" in probe
assert "registry.dispatch_command" not in probe
assert "o3kd-compute-service-to-scheduler-to-agent-to-libvirt" in probe
PY

python3 - "${ROOT_DIR}/.github/workflows/real-host-validation.yml" <<'PY'
import pathlib
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")


def step_block(name):
    marker = f"      - name: {name}\n"
    assert marker in text, name
    return text.split(marker, 1)[1].split("\n      - name:", 1)[0]


tools = step_block("Install pinned P13.4 provider tools and build runtime")
assert "cargo build --locked -p o3k-libvirt --example guest-abi-domain" in tools
assert "test -x target/debug/examples/guest-abi-domain" in tools

inputs = step_block("Prepare P13.4 disposable guest inputs")
ubuntu_url = (
    "https://cloud-images.ubuntu.com/releases/releases/noble/"
    "release-20260911/ubuntu-24.04-server-cloudimg-amd64.img"
)
ubuntu_sha = "612b2c0cc1bc413a6cb8c38fd611794caf0f2b436c50013d8b3794db12ad7354"
for needle in (
    f"UBUNTU_IMAGE_URL: {ubuntu_url}",
    f"UBUNTU_IMAGE_SHA256: {ubuntu_sha}",
    'ubuntu_image="${RUNNER_TEMP}/o3k-p13-4-ubuntu-${slug}.img"',
    '"${UBUNTU_IMAGE_URL}"',
    '"${UBUNTU_IMAGE_SHA256}"',
    'O3K_LIBVIRT_ABI_UBUNTU_IMAGE_PATH=',
    "ssh-keygen -q -t ed25519",
):
    assert needle in inputs, needle
assert '"${RUNNER_TEMP}/o3k-p13-4-ubuntu-${slug}.img"' in step_block(
    "Remove P13.4 disposable guest inputs"
)

for name, step_id, kind, image_env in (
    (
        "Run real-libvirt guest CPU and q35 ABI gate",
        "libvirt_abi_guest",
        "cirros",
        'O3K_LIBVIRT_ABI_IMAGE_PATH="${O3K_LVM_GUEST_IMAGE_PATH}"',
    ),
    (
        "Run real-libvirt Ubuntu q35 guest ABI gate",
        "libvirt_abi_guest_ubuntu",
        "ubuntu",
        'O3K_LIBVIRT_ABI_IMAGE_PATH="${O3K_LIBVIRT_ABI_UBUNTU_IMAGE_PATH}"',
    ),
):
    block = step_block(name)
    assert f"id: {step_id}" in block
    assert (
        "if: steps.storage_guest_inputs.outcome == 'success' && "
        "steps.storage_tools.outcome == 'success'" in block
    )
    assert f"O3K_LIBVIRT_ABI_IMAGE_KIND: {kind}" in block
    assert "O3K_LIBVIRT_ABI_RUN_ID: ${{ github.run_id }}" in block
    assert "O3K_LIBVIRT_ABI_RUN_ATTEMPT: ${{ github.run_attempt }}" in block
    assert "O3K_LIBVIRT_ABI_SOURCE_SHA: ${{ inputs.target_sha || github.sha }}" in block
    assert "O3K_LIBVIRT_ABI_RUN_ATTEMPT=" in block
    assert "O3K_LIBVIRT_ABI_SOURCE_SHA=" in block
    assert "O3K_LIBVIRT_ABI_DOMAIN_HELPER=" in block
    assert "guest-abi-domain" in block
    assert image_env in block
    assert "continue-on-error" not in block
    assert "bash scripts/real-libvirt-guest-abi-gate.sh" in block

for name, kind in (
    ("Clean up real-libvirt guest ABI state", "cirros"),
    ("Clean up real-libvirt Ubuntu guest ABI state", "ubuntu"),
):
    block = step_block(name)
    assert "if: always() && steps.storage_guest_inputs.outcome == 'success'" in block
    assert f"O3K_LIBVIRT_ABI_IMAGE_KIND: {kind}" in block
    assert "O3K_LIBVIRT_ABI_RUN_ATTEMPT=" in block
    assert "O3K_LIBVIRT_ABI_SOURCE_SHA=" in block
    assert "O3K_LIBVIRT_ABI_DOMAIN_HELPER=" in block
    assert "bash scripts/real-libvirt-guest-abi-gate.sh cleanup" in block

verify = step_block("Verify all P13.4 protected storage gates ran")
assert "LIBVIRT_ABI_OUTCOME: ${{ steps.libvirt_abi_guest.outcome }}" in verify
assert "LIBVIRT_ABI_UBUNTU_OUTCOME: ${{ steps.libvirt_abi_guest_ubuntu.outcome }}" in verify
assert '"${LIBVIRT_ABI_OUTCOME}"' in verify
assert '"${LIBVIRT_ABI_UBUNTU_OUTCOME}"' in verify

evidence = step_block("Write redacted P13.4 protected storage evidence")
assert "LIBVIRT_ABI_OUTCOME:" in evidence
assert "LIBVIRT_ABI_UBUNTU_OUTCOME:" in evidence
assert '"real_libvirt_guest_abi": os.environ["LIBVIRT_ABI_OUTCOME"]' in evidence
assert (
    '"real_libvirt_ubuntu_guest_abi": os.environ["LIBVIRT_ABI_UBUNTU_OUTCOME"]'
    in evidence
)

validator = step_block("Validate real-libvirt guest ABI evidence artifacts")
for needle in (
    "EXPECTED_RUN_ID: ${{ github.run_id }}",
    "EXPECTED_RUN_ATTEMPT: ${{ github.run_attempt }}",
    "EXPECTED_SOURCE_SHA: ${{ inputs.target_sha || github.sha }}",
    'for kind in ("cirros", "ubuntu"):',
    "path.is_file() and not path.is_symlink()",
    "stat.S_ISREG(path.lstat().st_mode)",
    'assert value.get("run_id") == expected_run_id',
    'assert value.get("run_attempt") == expected_run_attempt',
    'assert value.get("tested_source_sha") == expected_source_sha',
    'assert value.get("status") == "passed"',
    'assert value.get("reason") == "passed"',
    'assert value.get("image_kind") == kind',
    "assert set(required) <= set(observed)",
    'assert cleanup.get("status") == "passed"',
):
    assert needle in validator, needle

abi_upload = step_block("Upload real-libvirt guest ABI artifacts")
assert "if: steps.libvirt_abi_evidence.outcome == 'success'" in abi_upload
assert "target/libvirt-abi-guest-artifacts/libvirt-abi-cirros-result.json" in abi_upload
assert "target/libvirt-abi-guest-artifacts/libvirt-abi-ubuntu-result.json" in abi_upload
assert "if-no-files-found: error" in abi_upload
assert "if-no-files-found: error" in step_block("Upload redacted real-host artifacts")
assert (
    text.index("Clean up real-libvirt guest ABI state")
    < text.index("Validate real-libvirt guest ABI evidence artifacts")
    < text.index("Upload real-libvirt guest ABI artifacts")
)
assert "O3K_LIBVIRT_ABI_IMAGE_PATH: ${{ vars." not in text
assert "O3K_LIBVIRT_ABI_SSH_PRIVATE_KEY: ${{ secrets." not in text
PY

echo "real-host workflow guard tests passed"
python3 "${ROOT_DIR}/tests/pp5_testlab_epoch_guard.py"
