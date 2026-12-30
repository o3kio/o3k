#!/usr/bin/env bash
# EA candidate P13.7 IaC witness wrapper (issue #1437).
#
# Binds a P13.7 real-host IaC run to an exact release candidate identity and
# exact verified release-bundle binary bytes, then emits a candidate witness
# JSON validated independently by scripts/validate_iac_candidate_witness.py.
#
# Modes:
#   preflight   Non-mutating local checks. Prints a JSON plan summary to
#               stdout, creates NO evidence directory, never runs the harness.
#               Requires integrity-only bundle verification to pass and
#               reports full bundle verification pass/fail separately.
#   run         Requires EA_ALLOW_MUTATION=1 and --acknowledge-opentofu-only
#               (or EA_IAC_ACK_OPENTOFU_ONLY=1) and a non-existing --evidence-dir
#               (created 0700). Requires full bundle verification pass, runs
#               preflight checks, executes the P13.7 harness, independently
#               runs scripts/validate_p13_7_evidence.py, writes
#               candidate-iac-witness.json atomically, and validates it with
#               scripts/validate_iac_candidate_witness.py.
#   --help      Show this usage text.
#   --self-test Run tests/ea-qualification/test-candidate-iac-witness.sh.
#
# Runtime posture (code truth of tests/p13_7_real_host_iac_acceptance.sh):
#   runtime_posture = "p13-harness-spawned-daemons-from-verified-bundle-binaries".
#   The P13.7 harness spawns o3kd, the network agent, and the compute agent
#   itself as root on random loopback test ports with its own disposable
#   PostgreSQL database/role, disposable LVM profile, network namespace/bridge,
#   nftables rules, and TLS material. It does NOT run the installed systemd EA
#   services and does NOT spawn a separate o3k-storage daemon (Cinder-compatible
#   block API runs inside o3kd against the disposable LVM pool). Consequently
#   this witness sets not_spec_0052_evidence=true and is NOT SPEC-0052
#   installed-service evidence. OpenTofu 1.12.6 is the only engine the P13.7
#   harness executes; Terraform stays NOT_RUN unless separate real Terraform
#   evidence is supplied and verified.
#
# Bundle binary mapping (make-release.sh layout -> harness env override):
#   bin/o3kd          -> O3K_P13_O3KD        (harness default target/debug/o3kd)
#   bin/o3k-network   -> O3K_P13_NETWORK_BIN (harness default target/debug/o3k-network-bin;
#                                            Cargo target o3k-network-bin in package o3k-network-bin)
#   bin/o3k-compute   -> O3K_P13_COMPUTE_BIN (harness default target/debug/o3k-compute-bin;
#                                            Cargo target o3k-compute-bin; harness copies these
#                                            bytes to its own state bin dir before exec)
#   Every selected binary must resolve inside --bundle-dir, be a regular
#   non-symlink executable, and its sha256 must equal its SHA256SUMS entry.
#   Digests are checked both pre-run and post-run; no target/debug or
#   target/release path is ever passed to the harness.
#
# Inputs (flags / env fallbacks):
#   --candidate-tag EA_CANDIDATE_TAG          rule identical to build-candidate-acceptance-matrix.py
#   --source-sha EA_SOURCE_SHA                40 lower-hex, non-zero
#   --tree-sha EA_TREE_SHA                    40 lower-hex, non-zero
#   --artifact-sha256 EA_ARTIFACT_SHA256      64 lower-hex, non-zero
#   --installer-sha256 EA_INSTALLER_SHA256    64 lower-hex, non-zero
#   --manifest-sha256 EA_MANIFEST_SHA256      64 lower-hex, non-zero
#   --bundle-dir EA_BUNDLE_DIR                absolute non-symlink dir; manifest.json source_commit
#                                             and source_tree (if present) must match source/tree sha
#   --evidence-dir EA_EVIDENCE_DIR            required for run (abs, non-existing, non-symlink)
#   --o3kd-bin / --network-bin / --compute-bin (or EA_O3KD_BIN / EA_NETWORK_BIN / EA_COMPUTE_BIN):
#                                             optional paths defaulting to <bundle>/bin/o3kd,
#                                             bin/o3k-network, bin/o3k-compute; external paths refused
#   --acknowledge-opentofu-only               required for run (or EA_IAC_ACK_OPENTOFU_ONLY=1)
#   --terraform-evidence PATH --terraform-sha256 HEX64 (or EA_TERRAFORM_EVIDENCE /
#                                             EA_TERRAFORM_SHA256): separate Terraform record JSON
#                                             with {"engine":"terraform","version":"...","status":"PASS"|"FAIL"}
#                                             and matching file sha256. Never inferred from OpenTofu.
#   --allow-external-binary                   always refused.
#
# Required toolchain env (verified before any harness execution):
#   O3K_P13_TOFU, O3K_P13_TOFU_ARCHIVE, O3K_P13_PROVIDER_ARCHIVE,
#   O3K_P13_PROVIDER_BINARY, O3K_P13_PROVIDER_SHA256.
#   Default runs python3 scripts/p13_provider_contract.py --verify-tools, checks
#   provider sha256 == O3K_P13_PROVIDER_SHA256, and checks `tofu version` first
#   line reports OpenTofu v1.12.6.
#
# Test-only env seams (ALL refused unless O3K_IAC_WITNESS_TEST_MOCK=1):
#   P13_7_HARNESS         override P13.7 harness path (invoked: bash PATH acceptance)
#   BUNDLE_VERIFIER_BIN   override packaging/verify-release-bundle.sh
#   P13_TOOL_VERIFIER     override bash script run in place of p13_provider_contract.py --verify-tools
# Secret hygiene: O3K_P13_7_PG_ADMIN_URL is never printed or copied into the
# witness JSON; only boolean pg_admin_url_supplied is recorded.
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
# Indirect directory variable: the real root-only P13.7 harness stays evidence-only.
P13_HARNESS_DIR="$ROOT_DIR/tests"
DEFAULT_HARNESS="$P13_HARNESS_DIR/p13_7_real_host_iac_acceptance.sh"
DEFAULT_BUNDLE_VERIFIER="$ROOT_DIR/packaging/verify-release-bundle.sh"
P13_CONTRACT_SCRIPT="$ROOT_DIR/scripts/p13_provider_contract.py"
P13_EVIDENCE_VALIDATOR="$ROOT_DIR/scripts/validate_p13_7_evidence.py"
WITNESS_VALIDATOR="$ROOT_DIR/scripts/validate_iac_candidate_witness.py"
RUNTIME_POSTURE="p13-harness-spawned-daemons-from-verified-bundle-binaries"

die() { echo "run-candidate-iac-witness: ERROR: $*" >&2; exit 2; }

usage() { awk 'NR==1 {next} /^#/ {sub(/^# ?/, ""); print; next} {exit}' "${BASH_SOURCE[0]}"; }

resolve_test_seams() {
    local mock="${O3K_IAC_WITNESS_TEST_MOCK:-0}"
    local name
    for name in P13_7_HARNESS BUNDLE_VERIFIER_BIN P13_TOOL_VERIFIER; do
        if [[ -n "${!name:-}" && "$mock" != "1" ]]; then
            die "$name is a test-only override and requires O3K_IAC_WITNESS_TEST_MOCK=1"
        fi
    done
    if [[ "$mock" == "1" ]]; then
        HARNESS_PATH="${P13_7_HARNESS:-$DEFAULT_HARNESS}"
        BUNDLE_VERIFIER="${BUNDLE_VERIFIER_BIN:-$DEFAULT_BUNDLE_VERIFIER}"
        TOOL_VERIFIER="${P13_TOOL_VERIFIER:-}"
    else
        HARNESS_PATH="$DEFAULT_HARNESS"
        BUNDLE_VERIFIER="$DEFAULT_BUNDLE_VERIFIER"
        TOOL_VERIFIER=""
    fi
}

validate_candidate_values() {
    python3 -B - "$CANDIDATE_TAG" "$SOURCE_SHA" "$TREE_SHA" \
        "$ARTIFACT_SHA256" "$INSTALLER_SHA256" "$MANIFEST_SHA256" <<'PY'
import re, sys
tag, source, tree, art, inst, man = sys.argv[1:7]
tag_re = re.compile(r"v0\.4\.[1-9][0-9]*(-(rc|alpha)\.[1-9][0-9]*)?")
forbidden = {"v0.4.1-rc.1", "v0.4.1-rc.2"}
if not tag_re.fullmatch(tag) or tag in forbidden or tag.startswith("v0.4.0"):
    raise SystemExit(f"invalid or forbidden candidate tag: {tag!r}")
for label, value, pattern in (
    ("source-sha", source, r"[0-9a-f]{40}"),
    ("tree-sha", tree, r"[0-9a-f]{40}"),
    ("artifact-sha256", art, r"[0-9a-f]{64}"),
    ("installer-sha256", inst, r"[0-9a-f]{64}"),
    ("manifest-sha256", man, r"[0-9a-f]{64}"),
):
    if not re.fullmatch(pattern, value) or set(value) == {"0"}:
        raise SystemExit(f"{label} must be non-zero lowercase hex of expected length")
PY
}

verify_bundle_binaries() {
    # Prints JSON {binary_paths, binary_sha256, resolved} on success.
    python3 -B - "$BUNDLE_DIR" "$OPT_O3KD_BIN" "$OPT_NETWORK_BIN" "$OPT_COMPUTE_BIN" \
        "$SOURCE_SHA" "$TREE_SHA" <<'PY'
import hashlib, json, pathlib, sys
bundle_arg, o3kd_opt, net_opt, comp_opt, source_sha, tree_sha = sys.argv[1:7]
bundle_p = pathlib.Path(bundle_arg)
if not bundle_arg.startswith("/") or bundle_p.is_symlink() or not bundle_p.is_dir():
    raise SystemExit(f"--bundle-dir must be an absolute non-symlink directory: {bundle_arg}")
bundle = bundle_p.resolve()

sums = {}
for line in (bundle / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    if len(line) < 67 or line[64:66] not in ("  ", " *"):
        raise SystemExit(f"malformed SHA256SUMS line: {line!r}")
    digest, name = line[:64], line[66:]
    if name.startswith("./"):
        name = name[2:]
    sums[name] = digest

manifest_path = bundle / "manifest.json"
if manifest_path.is_file():
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if "source_commit" in manifest and manifest["source_commit"] != source_sha:
        raise SystemExit("bundle manifest.json source_commit differs from --source-sha")
    if "source_tree" in manifest and manifest["source_tree"] != tree_sha:
        raise SystemExit("bundle manifest.json source_tree differs from --tree-sha")

selected = {}
for comp, default_rel, override in (
    ("o3kd", "bin/o3kd", o3kd_opt),
    ("network", "bin/o3k-network", net_opt),
    ("compute", "bin/o3k-compute", comp_opt),
):
    candidate = pathlib.Path(override) if override else (bundle / default_rel)
    resolved = candidate.resolve()
    if not resolved.is_relative_to(bundle) or resolved == bundle:
        raise SystemExit(f"{comp} binary resolves outside bundle: {candidate}")
    parts = resolved.relative_to(bundle).parts
    if "target" in parts or parts[:2] == ("debug", "release") or resolved.is_symlink():
        raise SystemExit(f"refused binary path (target/symlink): {candidate}")
    if not candidate.is_file() or candidate.is_symlink() or not candidate.exists():
        raise SystemExit(f"{comp} binary missing or non-regular/symlink: {candidate}")
    import os
    if not os.access(resolved, os.X_OK):
        raise SystemExit(f"{comp} binary is not executable: {candidate}")
    rel = resolved.relative_to(bundle).as_posix()
    digest = hashlib.sha256(resolved.read_bytes()).hexdigest()
    if rel not in sums or sums[rel] != digest:
        raise SystemExit(f"{comp} binary sha256 does not match SHA256SUMS entry: {rel}")
    selected[comp] = (rel, digest, str(resolved))

print(json.dumps({
    "binary_paths": {k: v[0] for k, v in selected.items()},
    "binary_sha256": {k: v[1] for k, v in selected.items()},
    "resolved": {k: v[2] for k, v in selected.items()},
}, sort_keys=True))
PY
}

verify_toolchain() {
    local name
    for name in O3K_P13_TOFU O3K_P13_TOFU_ARCHIVE O3K_P13_PROVIDER_ARCHIVE \
                O3K_P13_PROVIDER_BINARY O3K_P13_PROVIDER_SHA256; do
        [[ -n "${!name:-}" ]] || die "required toolchain env $name is unset or empty"
    done
    [[ -x "$O3K_P13_TOFU" ]] || die "O3K_P13_TOFU is not executable: $O3K_P13_TOFU"
    [[ -f "$O3K_P13_TOFU_ARCHIVE" ]] || die "O3K_P13_TOFU_ARCHIVE missing"
    [[ -f "$O3K_P13_PROVIDER_ARCHIVE" ]] || die "O3K_P13_PROVIDER_ARCHIVE missing"
    [[ -f "$O3K_P13_PROVIDER_BINARY" ]] || die "O3K_P13_PROVIDER_BINARY missing"
    [[ "$O3K_P13_PROVIDER_BINARY" == *3.4.0* ]] || die "provider binary filename must identify 3.4.0"
    python3 -B - "$O3K_P13_PROVIDER_SHA256" "$O3K_P13_PROVIDER_BINARY" <<'PY'
import hashlib, pathlib, re, sys
expected, path = sys.argv[1:3]
if not re.fullmatch(r"[0-9a-f]{64}", expected) or set(expected) == {"0"}:
    raise SystemExit("O3K_P13_PROVIDER_SHA256 must be 64 non-zero lowercase hex")
actual = hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
if actual != expected:
    raise SystemExit("provider binary sha256 differs from O3K_P13_PROVIDER_SHA256")
PY
    local first_line
    first_line="$("$O3K_P13_TOFU" version | head -n 1)"
    [[ "$first_line" == "OpenTofu v1.12.6"* ]] || die "unexpected tofu version: $first_line"
    if [[ -n "$TOOL_VERIFIER" ]]; then
        bash "$TOOL_VERIFIER" || die "mock tool verifier failed"
    else
        python3 -B "$P13_CONTRACT_SCRIPT" --verify-tools >/dev/null \
            || die "p13_provider_contract.py --verify-tools failed"
    fi
    PF_PROVIDER_ARCHIVE_SHA="$(sha256sum -- "$O3K_P13_PROVIDER_ARCHIVE" | awk '{print $1}')"
}

PF_BINARY_INFO=""
PF_FULL_VERIFICATION=false
PF_PROVIDER_ARCHIVE_SHA=""

run_preflight_checks() {
    validate_candidate_values || die "candidate identity validation failed"
    [[ -n "$BUNDLE_DIR" ]] || die "--bundle-dir (or EA_BUNDLE_DIR) is required"
    resolve_test_seams
    [[ -f "$BUNDLE_DIR/SHA256SUMS" ]] || die "bundle SHA256SUMS missing"

    if [[ -n "$EVIDENCE_DIR" ]]; then
        [[ "$EVIDENCE_DIR" == /* ]] || die "--evidence-dir must be absolute"
        [[ ! -e "$EVIDENCE_DIR" && ! -L "$EVIDENCE_DIR" ]] \
            || die "--evidence-dir must not pre-exist or be a symlink: $EVIDENCE_DIR"
    fi

    bash "$BUNDLE_VERIFIER" "$BUNDLE_DIR" --integrity-only >/dev/null \
        || die "bundle integrity-only verification failed"
    PF_FULL_VERIFICATION=false
    if bash "$BUNDLE_VERIFIER" "$BUNDLE_DIR" full >/dev/null 2>&1; then
        PF_FULL_VERIFICATION=true
    fi

    PF_BINARY_INFO="$(verify_bundle_binaries)" || die "bundle binary/SHA256SUMS verification failed"
    verify_toolchain

    if [[ -n "$TF_EVIDENCE" || -n "$TF_SHA256" ]]; then
        [[ -n "$TF_EVIDENCE" && -n "$TF_SHA256" ]] \
            || die "both --terraform-evidence and --terraform-sha256 must be supplied together"
        if ! python3 -B - "$TF_EVIDENCE" "$TF_SHA256" <<'PY'
import hashlib, json, pathlib, re, sys
path, expected = sys.argv[1:3]
p = pathlib.Path(path)
if not p.is_file() or p.is_symlink():
    raise SystemExit("terraform evidence must be a regular non-symlink file")
if not re.fullmatch(r"[0-9a-f]{64}", expected) or set(expected) == {"0"}:
    raise SystemExit("terraform-sha256 must be 64 non-zero lowercase hex")
if hashlib.sha256(p.read_bytes()).hexdigest() != expected:
    raise SystemExit("terraform evidence sha256 mismatch")
doc = json.loads(p.read_text(encoding="utf-8"))
if doc.get("engine") != "terraform" or not str(doc.get("version", "")).strip() \
        or doc.get("status") not in ("PASS", "FAIL"):
    raise SystemExit("terraform evidence must carry engine=terraform, non-empty version, status PASS|FAIL")
PY
        then
            die "terraform evidence verification failed"
        fi
    fi
}

print_preflight_summary() {
    python3 -B - "$PF_BINARY_INFO" "$CANDIDATE_TAG" "$SOURCE_SHA" "$BUNDLE_DIR" \
        "$PF_FULL_VERIFICATION" "${EVIDENCE_DIR:-}" "$PF_PROVIDER_ARCHIVE_SHA" <<'PY'
import json, pathlib, sys
info = json.loads(sys.argv[1])
bundle_name = pathlib.Path(sys.argv[4]).resolve().name
print(json.dumps({
    "mode": "preflight",
    "ok": True,
    "candidate_tag": sys.argv[2],
    "source_sha": sys.argv[3],
    "bundle_dir_basename": bundle_name,
    "binary_paths": info["binary_paths"],
    "binary_sha256": info["binary_sha256"],
    "integrity_only_verification": True,
    "full_verification": sys.argv[5] == "true",
    "toolchain_verified": True,
    "opentofu_version": "1.12.6",
    "provider_archive_sha256": sys.argv[7],
    "evidence_dir": sys.argv[6] or None,
}, sort_keys=True))
PY
}

write_witness() {
    local out_path="$1" result="$2" inner_path="$3" post_match="$4" pg_supplied="$5"
    local tmp_path="${out_path}.tmp.$$"
    ROOT_DIR_ENV="$ROOT_DIR" python3 -B - "$tmp_path" "$BUNDLE_DIR" "$PF_BINARY_INFO" \
        "$CANDIDATE_TAG" "$SOURCE_SHA" "$TREE_SHA" "$ARTIFACT_SHA256" \
        "$INSTALLER_SHA256" "$MANIFEST_SHA256" "$result" "$inner_path" \
        "$post_match" "$pg_supplied" "$O3K_P13_PROVIDER_SHA256" \
        "$PF_PROVIDER_ARCHIVE_SHA" "$TF_EVIDENCE" "$TF_SHA256" "$RUNTIME_POSTURE" <<'PY'
import hashlib, json, os, pathlib, sys

(out, bundle_dir, bin_info_raw, tag, source_sha, tree_sha, art_sha, inst_sha,
 man_sha, result, inner_path, post_match, pg_supplied, provider_sha,
 provider_archive_sha, tf_path, tf_sha, posture) = sys.argv[1:19]

info = json.loads(bin_info_raw)
gates = {}
evidence_files = {}
tool_provider_modified = False
if os.path.isfile(inner_path):
    raw = pathlib.Path(inner_path).read_bytes()
    evidence_files["p13-7-evidence.json"] = hashlib.sha256(raw).hexdigest()
    try:
        inner_doc = json.loads(raw.decode("utf-8"))
    except Exception:
        inner_doc = None
    if isinstance(inner_doc, dict):
        rows = inner_doc.get("gates")
        if isinstance(rows, list):
            mapped = {r["gate"]: r.get("result") for r in rows
                      if isinstance(r, dict) and isinstance(r.get("gate"), str)}
            gates = {k: v for k, v in mapped.items() if isinstance(v, str)}
        tc = inner_doc.get("toolchain")
        if isinstance(tc, dict) and type(tc.get("provider_modified")) is bool:
            tool_provider_modified = tc["provider_modified"]

import yaml
contract_path = pathlib.Path(os.environ["ROOT_DIR_ENV"]) / "contracts/iac-openstack-profile-v1.yaml"
contract = yaml.safe_load(contract_path.read_text(encoding="utf-8"))
verified_scope = sorted(r["resource"] for r in contract["resources"]
                        if r["provider_evidence"] != "provider-unverified")
excluded_scope = sorted(r["resource"] for r in contract["resources"]
                        if r["provider_evidence"] == "provider-unverified")

passed = result == "PASS"
tf_engine = "NOT_RUN"
tf_ev_record = None
tf_detail = {
    "status": "NOT_RUN",
    "reason": "P13.7 harness executes OpenTofu 1.12.6 only",
}
if tf_path:
    tf_doc = json.loads(pathlib.Path(tf_path).read_text(encoding="utf-8"))
    tf_engine = tf_doc["status"]
    tf_ev_record = {"sha256": tf_sha, "version": str(tf_doc["version"]), "status": tf_doc["status"]}
    tf_detail = {"status": tf_doc["status"], "reason": "separate verified Terraform evidence record",
                 "version": str(tf_doc["version"])}

doc = {
    "artifact_type": "o3k-ea-candidate-iac-witness",
    "schema_version": 1,
    "candidate": {
        "tag": tag, "source_sha": source_sha, "tree_sha": tree_sha,
        "artifact_sha256": art_sha, "installer_sha256": inst_sha,
        "manifest_sha256": man_sha,
    },
    "profile": "o3k-early-access-v1",
    "iac_profile": "p13-iac-compatibility-v1",
    "runtime_posture": posture,
    "release_bundle": {
        "bundle_dir_basename": pathlib.Path(bundle_dir).resolve().name,
        "binary_paths": info["binary_paths"],
        "binary_sha256": info["binary_sha256"],
        "all_match_sha256s": post_match == "1",
        "full_bundle_verification": True,
    },
    "toolchain": {
        "opentofu_version": "1.12.6",
        "provider": "terraform-provider-openstack/openstack",
        "provider_version": "3.4.0",
        "provider_sha256": provider_sha,
        "provider_archive_sha256": provider_archive_sha,
        "provider_modified": tool_provider_modified if inner_doc else False,
    },
    "gates": gates if passed else {k: v for k, v in gates.items() if isinstance(v, str)},
    "verified_resource_scope": verified_scope,
    "excluded_unverified_resources": excluded_scope,
    "excluded_unverified_reason": "route_evidence: missing",
    "engines": {"opentofu": "PASS" if passed else "FAIL", "terraform": tf_engine},
    "terraform_detail": tf_detail,
    "terraform_evidence": tf_ev_record,
    "witness_passed": passed,
    "result": result,
    "not_spec_0052_evidence": True,
    "compatibility_claim_scope": "bounded profile operations only; not full OpenStack parity",
    "evidence_files": evidence_files,
    "pg_admin_url_supplied": pg_supplied == "1",
}

payload = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
with open(out, "wb") as handle:
    handle.write(payload)
os.chmod(out, 0o600)
PY
    mv -f -- "$tmp_path" "$out_path"
}

mark_witness_failed() {
    local witness_path="$1"
    python3 -B - "$witness_path" <<'PY'
import json, os, sys
p = sys.argv[1]
tmp = p + ".failtmp"
doc = json.load(open(p, encoding="utf-8"))
doc["result"] = "FAIL"
doc["witness_passed"] = False
doc["engines"]["opentofu"] = "FAIL"
with open(tmp, "w", encoding="utf-8") as h:
    h.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")
os.chmod(tmp, 0o600)
os.replace(tmp, p)
PY
}

main() {
    local mode="${1:-}"
    case "$mode" in
        preflight|run) shift ;;
        --help|-h) usage; exit 0 ;;
        --self-test) exec bash "$SCRIPT_DIR/test-candidate-iac-witness.sh" ;;
        *) usage >&2; exit 2 ;;
    esac

    CANDIDATE_TAG="${EA_CANDIDATE_TAG:-}"
    SOURCE_SHA="${EA_SOURCE_SHA:-}"
    TREE_SHA="${EA_TREE_SHA:-}"
    ARTIFACT_SHA256="${EA_ARTIFACT_SHA256:-}"
    INSTALLER_SHA256="${EA_INSTALLER_SHA256:-}"
    MANIFEST_SHA256="${EA_MANIFEST_SHA256:-}"
    BUNDLE_DIR="${EA_BUNDLE_DIR:-}"
    EVIDENCE_DIR="${EA_EVIDENCE_DIR:-}"
    OPT_O3KD_BIN="${EA_O3KD_BIN:-}"
    OPT_NETWORK_BIN="${EA_NETWORK_BIN:-}"
    OPT_COMPUTE_BIN="${EA_COMPUTE_BIN:-}"
    ACK_OPENTOFU_ONLY="${EA_IAC_ACK_OPENTOFU_ONLY:-0}"
    TF_EVIDENCE="${EA_TERRAFORM_EVIDENCE:-}"
    TF_SHA256="${EA_TERRAFORM_SHA256:-}"

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --candidate-tag) CANDIDATE_TAG="${2:?}"; shift 2 ;;
            --source-sha) SOURCE_SHA="${2:?}"; shift 2 ;;
            --tree-sha) TREE_SHA="${2:?}"; shift 2 ;;
            --artifact-sha256) ARTIFACT_SHA256="${2:?}"; shift 2 ;;
            --installer-sha256) INSTALLER_SHA256="${2:?}"; shift 2 ;;
            --manifest-sha256) MANIFEST_SHA256="${2:?}"; shift 2 ;;
            --bundle-dir) BUNDLE_DIR="${2:?}"; shift 2 ;;
            --evidence-dir) EVIDENCE_DIR="${2:?}"; shift 2 ;;
            --o3kd-bin) OPT_O3KD_BIN="${2:?}"; shift 2 ;;
            --network-bin) OPT_NETWORK_BIN="${2:?}"; shift 2 ;;
            --compute-bin) OPT_COMPUTE_BIN="${2:?}"; shift 2 ;;
            --acknowledge-opentofu-only) ACK_OPENTOFU_ONLY=1; shift ;;
            --terraform-evidence) TF_EVIDENCE="${2:?}"; shift 2 ;;
            --terraform-sha256) TF_SHA256="${2:?}"; shift 2 ;;
            --allow-external-binary) die "--allow-external-binary is never permitted for candidate IaC witness" ;;
            *) die "unknown argument: $1" ;;
        esac
    done

    if [[ "$mode" == "run" ]]; then
        [[ "${EA_ALLOW_MUTATION:-0}" == "1" ]] \
            || die "run mode requires EA_ALLOW_MUTATION=1 (root host P13.7 KVM/nftables/LVM execution)"
    fi

    run_preflight_checks
    if [[ "$mode" == "preflight" ]]; then
        print_preflight_summary
        exit 0
    fi

    [[ "$ACK_OPENTOFU_ONLY" == "1" ]] \
        || die "run mode requires --acknowledge-opentofu-only (or EA_IAC_ACK_OPENTOFU_ONLY=1)"
    [[ -n "$EVIDENCE_DIR" ]] || die "run mode requires --evidence-dir"
    [[ "$PF_FULL_VERIFICATION" == "true" ]] \
        || die "full bundle verification did not pass; refusing release-bound run"
    [[ ! -e "$EVIDENCE_DIR" && ! -L "$EVIDENCE_DIR" ]] || die "evidence dir already exists"
    mkdir -m 0700 -- "$EVIDENCE_DIR" || die "could not create evidence dir"
    chmod 0700 "$EVIDENCE_DIR"

    local o3kd_abs net_abs comp_abs p13_json
    o3kd_abs="$(python3 -B -c 'import json,sys; print(json.loads(sys.argv[1])["resolved"]["o3kd"])' "$PF_BINARY_INFO")"
    net_abs="$(python3 -B -c 'import json,sys; print(json.loads(sys.argv[1])["resolved"]["network"])' "$PF_BINARY_INFO")"
    comp_abs="$(python3 -B -c 'import json,sys; print(json.loads(sys.argv[1])["resolved"]["compute"])' "$PF_BINARY_INFO")"
    p13_json="$EVIDENCE_DIR/p13-7-evidence.json"

    echo "WARNING: running P13.7 real-host harness as root on this host (KVM/nftables/LVM/PostgreSQL);" >&2
    echo "         posture is harness-spawned daemons from verified bundle binaries, not systemd EA services." >&2

    local harness_rc=0
    env \
        O3K_P13_O3KD="$o3kd_abs" \
        O3K_P13_NETWORK_BIN="$net_abs" \
        O3K_P13_COMPUTE_BIN="$comp_abs" \
        O3K_P13_7_EVIDENCE_OUTPUT="$p13_json" \
        P13_7_TESTED_RUNTIME_HEAD="$SOURCE_SHA" \
        O3K_P13_TOFU="$O3K_P13_TOFU" \
        O3K_P13_TOFU_ARCHIVE="$O3K_P13_TOFU_ARCHIVE" \
        O3K_P13_PROVIDER_ARCHIVE="$O3K_P13_PROVIDER_ARCHIVE" \
        O3K_P13_PROVIDER_BINARY="$O3K_P13_PROVIDER_BINARY" \
        O3K_P13_PROVIDER_SHA256="$O3K_P13_PROVIDER_SHA256" \
        bash "$HARNESS_PATH" acceptance || harness_rc=$?

    local inner_rc=2
    if [[ -f "$p13_json" ]]; then
        inner_rc=0
        python3 -B "$P13_EVIDENCE_VALIDATOR" "$p13_json" >/dev/null 2>&1 || inner_rc=$?
    fi

    local post_match=0
    if verify_bundle_binaries >/dev/null 2>&1 \
        && python3 -B - "$PF_BINARY_INFO" "$(verify_bundle_binaries)" <<'PY'
import json, sys
a, b = json.loads(sys.argv[1]), json.loads(sys.argv[2])
raise SystemExit(0 if a["binary_sha256"] == b["binary_sha256"] else 1)
PY
    then
        post_match=1
    fi

    local pg_supplied=0
    [[ -n "${O3K_P13_7_PG_ADMIN_URL:-}" ]] && pg_supplied=1

    local witness_path="$EVIDENCE_DIR/candidate-iac-witness.json"
    local prelim="FAIL"
    if [[ "$harness_rc" -eq 0 && "$inner_rc" -eq 0 && "$post_match" -eq 1 ]]; then
        prelim="PASS"
    fi
    write_witness "$witness_path" "$prelim" "$p13_json" "$post_match" "$pg_supplied"

    local witness_rc=0
    python3 -B "$WITNESS_VALIDATOR" "$witness_path" \
        --evidence-dir "$EVIDENCE_DIR" --bundle-dir "$BUNDLE_DIR" >/dev/null \
        || witness_rc=$?
    if [[ "$prelim" == "PASS" && "$witness_rc" -ne 0 ]]; then
        mark_witness_failed "$witness_path"
        prelim="FAIL"
    fi

    if [[ "$prelim" == "PASS" ]]; then
        echo "candidate IaC witness: PASS (result=PASS; terraform=NOT_RUN unless separate evidence; not SPEC-0052 evidence)"
        exit 0
    fi
    if [[ "$harness_rc" -ne 0 ]]; then
        echo "candidate IaC witness: FAIL (harness rc=$harness_rc; witness recorded result=FAIL)" >&2
        exit 1
    fi
    echo "candidate IaC witness: FAIL (evidence validation failed; witness recorded result=FAIL)" >&2
    exit 2
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
