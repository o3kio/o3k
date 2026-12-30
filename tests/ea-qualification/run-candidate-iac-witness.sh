#!/usr/bin/env bash
# EA candidate P13.7 IaC witness wrapper (issue #1437).
#
# Binds a P13.7 real-host IaC run to exact candidate identity digests and exact
# verified release-bundle binary bytes, then emits candidate-iac-witness.json
# checked independently by scripts/validate_iac_candidate_witness.py.
#
# AUTHENTICITY / TRUST ANCHOR (read carefully):
#   verify-release-bundle.sh full mode is ONLY layout, SHA256SUMS integrity,
#   executable, A10/fault-injection string, and glibc-baseline checks — it does
#   NOT verify release signatures. This wrapper proves INTERNAL byte-to-pin
#   consistency between --artifact-sha256, --manifest-sha256,
#   --installer-sha256, candidate source/tree/tag and the extracted bundle
#   files. The values of artifact_sha256 and manifest_sha256 MUST be supplied
#   from externally authenticated, signed release-digests.txt / protected
#   release metadata — NEVER taken from the same untrusted local bundle being
#   tested. Witness release_bundle.release_signature_verified is always false.
#   Inner tested_runtime_head_sha comes from P13_7_TESTED_RUNTIME_HEAD which
#   the harness echoes verbatim (tested_runtime_head_is_self_reported: true);
#   real binding rests on manifest.json + SHA256SUMS + direct binary hashes.
#
# Modes:
#   preflight   Non-mutating local checks. Prints JSON plan summary to stdout
#               (including artifact_pin_in_manifest true/false), creates NO
#               evidence directory, never runs harness. A dev manifest missing
#               release_artifact_sha256 can pass preflight with warning, but
#               mismatches when present always fail preflight.
#   run         Release-bound run. Requires EA_ALLOW_MUTATION=1,
#               --acknowledge-opentofu-only (or EA_IAC_ACK_OPENTOFU_ONLY=1),
#               manifest.release_artifact_sha256 present and matching, full
#               verify-release-bundle.sh mode pass, and non-existing
#               --evidence-dir (created 0700). Runs harness with raw stdout/
#               stderr captured in a 0700 mktemp scratch dir (removed on exit/
#               signals, never copied raw), writes redacted harness-stdout.log
#               and harness-stderr.log into the evidence dir, writes witness
#               atomically, and self-validates WITH --bundle-dir via validator.
#   --help      Show this usage text.
#   --self-test Run tests/ea-qualification/test-candidate-iac-witness.sh.
#
# Runtime posture:
#   runtime_posture = "p13-harness-spawned-daemons-from-verified-bundle-binaries".
#   P13.7 spawns o3kd, network agent, and compute agent itself as root on random
#   loopback test ports with its own disposable PostgreSQL DB/role, disposable
#   LVM pool, netns/bridge/nftables and TLS certs — NOT installed systemd EA
#   services and NO separate o3k-storage daemon. not_spec_0052_evidence is true.
#
# Bundle binary mapping (make-release.sh layout -> harness env override):
#   bin/o3kd          -> O3K_P13_O3KD        (harness default target/debug/o3kd)
#   bin/o3k-network   -> O3K_P13_NETWORK_BIN (harness default target/debug/o3k-network-bin)
#   bin/o3k-compute   -> O3K_P13_COMPUTE_BIN (harness default target/debug/o3k-compute-bin)
#
# Mandatory bundle bindings checked in preflight and run (and re-checked by
# validator --bundle-dir):
#   manifest.json regular non-symlink; sha256(manifest.json) == --manifest-sha256
#   and SHA256SUMS entry; source_commit == --source-sha; source_tree == --tree-sha;
#   version == tag without single leading v; profile_id (if present) ==
#   o3k-early-access-v1; manifest.installer_sha256 == --installer-sha256;
#   sha256(bundle/packaging/get-o3k.sh) == installer_sha256 and its SHA256SUMS
#   entry; manifest.release_artifact_sha256 (when present) == --artifact-sha256;
#   3 binary sha256s == SHA256SUMS entries, inside bundle, not target/debug.
#
# Inputs (flags / env fallbacks):
#   --candidate-tag EA_CANDIDATE_TAG          build-candidate-acceptance-matrix.py rule
#   --source-sha EA_SOURCE_SHA                40 lower-hex, non-zero
#   --tree-sha EA_TREE_SHA                    40 lower-hex, non-zero
#   --artifact-sha256 EA_ARTIFACT_SHA256      64 lower-hex, non-zero (external signed pin)
#   --installer-sha256 EA_INSTALLER_SHA256    64 lower-hex, non-zero (external signed pin)
#   --manifest-sha256 EA_MANIFEST_SHA256      64 lower-hex, non-zero (external signed pin)
#   --bundle-dir EA_BUNDLE_DIR                absolute non-symlink dir
#   --evidence-dir EA_EVIDENCE_DIR            required for run (abs, non-existing, non-symlink)
#   --o3kd-bin / --network-bin / --compute-bin (or EA_O3KD_BIN / EA_NETWORK_BIN / EA_COMPUTE_BIN):
#                                             optional paths inside bundle only
#   --acknowledge-opentofu-only               required for run (or EA_IAC_ACK_OPENTOFU_ONLY=1)
#   --allow-external-binary                   always refused.
#   Terraform flags (--terraform-evidence etc.) are NOT supported and exit 2;
#   Terraform is always NOT_RUN in this witness ("P13.7 harness executes OpenTofu 1.12.6 only").
#
# Required toolchain env: O3K_P13_TOFU, O3K_P13_TOFU_ARCHIVE,
#   O3K_P13_PROVIDER_ARCHIVE, O3K_P13_PROVIDER_BINARY, O3K_P13_PROVIDER_SHA256.
#   Default runs p13_provider_contract.py --verify-tools, provider sha check,
#   and `tofu version` first line OpenTofu v1.12.6.
#
# Test-only env seams (ALL refused unless O3K_IAC_WITNESS_TEST_MOCK=1):
#   P13_7_HARNESS, BUNDLE_VERIFIER_BIN, P13_TOOL_VERIFIER.
# Secret hygiene: O3K_P13_7_PG_ADMIN_URL is never printed; harness output is
#   filtered for postgres(ql)://user:pass@ URIs and password/token= assignments.
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
DEFAULT_HARNESS="$ROOT_DIR/tests/p13_7_real_host_iac_acceptance.sh"
DEFAULT_BUNDLE_VERIFIER="$ROOT_DIR/packaging/verify-release-bundle.sh"
P13_CONTRACT_SCRIPT="$ROOT_DIR/scripts/p13_provider_contract.py"
P13_EVIDENCE_VALIDATOR="$ROOT_DIR/scripts/validate_p13_7_evidence.py"
WITNESS_VALIDATOR="$ROOT_DIR/scripts/validate_iac_candidate_witness.py"
RUNTIME_POSTURE="p13-harness-spawned-daemons-from-verified-bundle-binaries"
SCRATCH_DIR=""

die() { echo "run-candidate-iac-witness: ERROR: $*" >&2; exit 2; }

usage() { awk 'NR==1 {next} /^#/ {sub(/^# ?/, ""); print; next} {exit}' "${BASH_SOURCE[0]}"; }

cleanup_scratch() {
    if [[ -n "${SCRATCH_DIR:-}" && -d "${SCRATCH_DIR:-}" ]]; then
        rm -rf -- "$SCRATCH_DIR"
    fi
    SCRATCH_DIR=""
}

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

verify_bundle_and_binaries() {
    # Prints JSON {binary_paths, binary_sha256, resolved, artifact_pin_in_manifest}.
    python3 -B - "$BUNDLE_DIR" "$OPT_O3KD_BIN" "$OPT_NETWORK_BIN" "$OPT_COMPUTE_BIN" \
        "$CANDIDATE_TAG" "$SOURCE_SHA" "$TREE_SHA" "$ARTIFACT_SHA256" \
        "$INSTALLER_SHA256" "$MANIFEST_SHA256" <<'PY'
import hashlib, json, os, pathlib, sys

(bundle_arg, o3kd_opt, net_opt, comp_opt, tag, source_sha, tree_sha,
 art_sha, inst_sha, man_sha) = sys.argv[1:11]

bundle_p = pathlib.Path(bundle_arg)
if not bundle_arg.startswith("/") or bundle_p.is_symlink() or not bundle_p.is_dir():
    raise SystemExit(f"--bundle-dir must be an absolute non-symlink directory: {bundle_arg}")
bundle = bundle_p.resolve()

sums_path = bundle / "SHA256SUMS"
if not sums_path.is_file() or sums_path.is_symlink():
    raise SystemExit("bundle SHA256SUMS must be a regular non-symlink file")
sums = {}
for line in sums_path.read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    if len(line) < 67 or line[64:66] not in ("  ", " *"):
        raise SystemExit(f"malformed SHA256SUMS line: {line!r}")
    digest, name = line[:64], line[66:]
    if name.startswith("./"):
        name = name[2:]
    sums[name] = digest

manifest_path = bundle / "manifest.json"
if not manifest_path.is_file() or manifest_path.is_symlink():
    raise SystemExit("bundle manifest.json is required and must be a regular non-symlink file")
manifest_raw = manifest_path.read_bytes()
manifest_actual_sha = hashlib.sha256(manifest_raw).hexdigest()
if manifest_actual_sha != man_sha:
    raise SystemExit("sha256(manifest.json) does not equal --manifest-sha256")
if sums.get("manifest.json") != manifest_actual_sha:
    raise SystemExit("SHA256SUMS entry for manifest.json missing or mismatched")
manifest = json.loads(manifest_raw.decode("utf-8"))
if not isinstance(manifest, dict):
    raise SystemExit("manifest.json must be a JSON object")
if manifest.get("source_commit") != source_sha:
    raise SystemExit("manifest.json source_commit missing or differs from --source-sha")
if manifest.get("source_tree") != tree_sha:
    raise SystemExit("manifest.json source_tree missing or differs from --tree-sha")
expected_version = tag[1:] if tag.startswith("v") else tag
if manifest.get("version") != expected_version:
    raise SystemExit(f"manifest.json version must be {expected_version!r} (tag without single leading v)")
if "profile_id" in manifest and manifest["profile_id"] != "o3k-early-access-v1":
    raise SystemExit("manifest.json profile_id must be o3k-early-access-v1 when present")
if manifest.get("installer_sha256") != inst_sha:
    raise SystemExit("manifest.json installer_sha256 differs from --installer-sha256")
if "release_artifact_sha256" in manifest and manifest["release_artifact_sha256"] is not None:
    if manifest["release_artifact_sha256"] != art_sha:
        raise SystemExit("manifest.json release_artifact_sha256 differs from --artifact-sha256")
    artifact_pin = True
else:
    artifact_pin = False

installer_path = bundle / "packaging/get-o3k.sh"
if not installer_path.is_file() or installer_path.is_symlink():
    raise SystemExit("bundle packaging/get-o3k.sh missing or non-regular/symlink")
installer_actual_sha = hashlib.sha256(installer_path.read_bytes()).hexdigest()
if installer_actual_sha != manifest["installer_sha256"]:
    raise SystemExit("bundled packaging/get-o3k.sh sha256 differs from manifest installer_sha256")
if sums.get("packaging/get-o3k.sh") != installer_actual_sha:
    raise SystemExit("SHA256SUMS entry for packaging/get-o3k.sh missing or mismatched")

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
    if "target" in parts or resolved.is_symlink():
        raise SystemExit(f"refused binary path (target/symlink): {candidate}")
    if not candidate.is_file() or candidate.is_symlink() or not os.access(resolved, os.X_OK):
        raise SystemExit(f"{comp} binary missing, symlink, non-regular, or not executable: {candidate}")
    rel = resolved.relative_to(bundle).as_posix()
    digest = hashlib.sha256(resolved.read_bytes()).hexdigest()
    if sums.get(rel) != digest:
        raise SystemExit(f"{comp} binary sha256 does not match SHA256SUMS entry: {rel}")
    selected[comp] = (rel, digest, str(resolved))

print(json.dumps({
    "binary_paths": {k: v[0] for k, v in selected.items()},
    "binary_sha256": {k: v[1] for k, v in selected.items()},
    "resolved": {k: v[2] for k, v in selected.items()},
    "artifact_pin_in_manifest": artifact_pin,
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

PF_BUNDLE_INFO=""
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

    PF_BUNDLE_INFO="$(verify_bundle_and_binaries)" || die "bundle manifest/binary/SHA256SUMS verification failed"
    verify_toolchain
}

print_preflight_summary() {
    python3 -B - "$PF_BUNDLE_INFO" "$CANDIDATE_TAG" "$SOURCE_SHA" "$BUNDLE_DIR" \
        "$PF_FULL_VERIFICATION" "${EVIDENCE_DIR:-}" <<'PY'
import json, pathlib, sys
info = json.loads(sys.argv[1])
print(json.dumps({
    "mode": "preflight",
    "ok": True,
    "candidate_tag": sys.argv[2],
    "source_sha": sys.argv[3],
    "bundle_dir_basename": pathlib.Path(sys.argv[4]).resolve().name,
    "binary_paths": info["binary_paths"],
    "binary_sha256": info["binary_sha256"],
    "integrity_only_verification": True,
    "bundle_verifier_full_mode": sys.argv[5] == "true",
    "artifact_pin_in_manifest": info["artifact_pin_in_manifest"],
    "release_signature_verified": False,
    "toolchain_verified": True,
    "opentofu_version": "1.12.6",
    "evidence_dir": sys.argv[6] or None,
}, sort_keys=True))
PY
}

filter_and_store_harness_logs() {
    local raw_out="$1" raw_err="$2" ev_dir="$3"
    python3 -B - "$raw_out" "$raw_err" "$ev_dir" <<'PY'
import os, pathlib, re, sys, urllib.parse

raw_out, raw_err, ev_dir = sys.argv[1:4]
uri_re = re.compile(r"(postgres(?:ql)?://[^:/\s@]+:)[^@\s]+(@)")
assign_re = re.compile(r"((?:[A-Za-z0-9_]*TOKEN|[A-Za-z0-9_]*PASSWORD|[A-Za-z0-9_]*token|[A-Za-z0-9_]*password|password|token)\s*=\s*['\"]?)[^\s'\"]+")

extra_literals = []
pg_url = os.environ.get("O3K_P13_7_PG_ADMIN_URL", "")
if pg_url:
    try:
        pw = urllib.parse.urlsplit(pg_url).password
        if pw:
            extra_literals.append(pw)
    except ValueError:
        pass

def clean(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    text = uri_re.sub(r"\1<redacted>\2", text)
    text = assign_re.sub(r"\1<redacted>", text)
    for lit in extra_literals:
        text = text.replace(lit, "<redacted>")
    return text

for raw_path, name, stream in (
    (raw_out, "harness-stdout.log", sys.stdout),
    (raw_err, "harness-stderr.log", sys.stderr),
):
    cleaned = clean(pathlib.Path(raw_path).read_bytes() if os.path.exists(raw_path) else b"")
    out_path = pathlib.Path(ev_dir) / name
    out_path.write_text(cleaned, encoding="utf-8")
    os.chmod(out_path, 0o600)
    stream.write(cleaned)
    stream.flush()
PY
}

write_witness() {
    local out_path="$1" result="$2" inner_path="$3" post_match="$4" pg_supplied="$5"
    local tmp_path="${out_path}.tmp.$$"
    ROOT_DIR_ENV="$ROOT_DIR" python3 -B - "$tmp_path" "$BUNDLE_DIR" "$PF_BUNDLE_INFO" \
        "$CANDIDATE_TAG" "$SOURCE_SHA" "$TREE_SHA" "$ARTIFACT_SHA256" \
        "$INSTALLER_SHA256" "$MANIFEST_SHA256" "$result" "$inner_path" \
        "$post_match" "$pg_supplied" "$O3K_P13_PROVIDER_SHA256" \
        "$PF_PROVIDER_ARCHIVE_SHA" "$RUNTIME_POSTURE" <<'PY'
import hashlib, json, os, pathlib, sys

(out, bundle_dir, info_raw, tag, source_sha, tree_sha, art_sha, inst_sha,
 man_sha, result, inner_path, post_match, pg_supplied, provider_sha,
 provider_archive_sha, posture) = sys.argv[1:17]
root = pathlib.Path(os.environ["ROOT_DIR_ENV"])
sys.dont_write_bytecode = True
import importlib.util
spec = importlib.util.spec_from_file_location("wval_scope", root / "scripts/validate_iac_candidate_witness.py")
wval = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wval)
exp = wval.expected_scope(root)

info = json.loads(info_raw)
gates = {}
evidence_files = {}
tool_provider_modified = False
inner_doc = None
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

for log_name in ("harness-stdout.log", "harness-stderr.log"):
    log_path = pathlib.Path(out).parent / log_name
    if log_path.is_file():
        evidence_files[log_name] = hashlib.sha256(log_path.read_bytes()).hexdigest()

passed = result == "PASS"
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
        "bundle_verifier_full_mode": True,
        "release_signature_verified": False,
        "manifest_sha256_verified": True,
        "artifact_pin_in_manifest": bool(info["artifact_pin_in_manifest"]),
    },
    "toolchain": {
        "opentofu_version": "1.12.6",
        "provider": "terraform-provider-openstack/openstack",
        "provider_version": "3.4.0",
        "provider_sha256": provider_sha,
        "provider_archive_sha256": provider_archive_sha,
        "provider_modified": tool_provider_modified if inner_doc else False,
    },
    "gates": gates,
    **exp,
    "scope_source": wval.EXPECTED_SCOPE_SOURCE,
    "contract_provider_unverified_reason": wval.EXPECTED_UNVERIFIED_REASON,
    "engines": {"opentofu": "PASS" if passed else "FAIL", "terraform": "NOT_RUN"},
    "terraform_detail": {
        "status": "NOT_RUN",
        "reason": wval.EXPECTED_TERRAFORM_NOT_RUN_REASON,
    },
    "witness_passed": passed,
    "result": result,
    "not_spec_0052_evidence": True,
    "tested_runtime_head_is_self_reported": True,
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

    [[ -z "${EA_TERRAFORM_EVIDENCE:-}" && -z "${EA_TERRAFORM_SHA256:-}" ]] \
        || die "Terraform evidence env support is removed; Terraform is always NOT_RUN in this witness"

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
            --allow-external-binary) die "--allow-external-binary is never permitted for candidate IaC witness" ;;
            *) die "unknown or unsupported argument: $1" ;;
        esac
    done

    if [[ "$mode" == "run" ]]; then
        [[ "${EA_ALLOW_MUTATION:-0}" == "1" ]] \
            || die "run mode requires EA_ALLOW_MUTATION=1 (root host P13.7 KVM/nftables/LVM execution)"
    fi

    run_preflight_checks
    if [[ "$mode" == "preflight" ]]; then
        if [[ "$(python3 -B -c 'import json,sys; print(json.loads(sys.argv[1])["artifact_pin_in_manifest"])' "$PF_BUNDLE_INFO")" != "True" ]]; then
            echo "WARNING: manifest.json lacks release_artifact_sha256; dev preflight only (run mode refuses)" >&2
        fi
        print_preflight_summary
        exit 0
    fi

    [[ "$ACK_OPENTOFU_ONLY" == "1" ]] \
        || die "run mode requires --acknowledge-opentofu-only (or EA_IAC_ACK_OPENTOFU_ONLY=1)"
    [[ -n "$EVIDENCE_DIR" ]] || die "run mode requires --evidence-dir"
    [[ "$PF_FULL_VERIFICATION" == "true" ]] \
        || die "full verify-release-bundle.sh mode did not pass; refusing release-bound run"
    python3 -B -c 'import json,sys; sys.exit(0 if json.loads(sys.argv[1])["artifact_pin_in_manifest"] else 1)' "$PF_BUNDLE_INFO" \
        || die "run mode requires manifest.release_artifact_sha256 present and equal to --artifact-sha256"
    [[ ! -e "$EVIDENCE_DIR" && ! -L "$EVIDENCE_DIR" ]] || die "evidence dir already exists"
    mkdir -m 0700 -- "$EVIDENCE_DIR" || die "could not create evidence dir"
    chmod 0700 "$EVIDENCE_DIR"

    SCRATCH_DIR="$(mktemp -d)" || die "could not create scratch dir"
    chmod 0700 "$SCRATCH_DIR"
    trap cleanup_scratch EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    local o3kd_abs net_abs comp_abs p13_json
    o3kd_abs="$(python3 -B -c 'import json,sys; print(json.loads(sys.argv[1])["resolved"]["o3kd"])' "$PF_BUNDLE_INFO")"
    net_abs="$(python3 -B -c 'import json,sys; print(json.loads(sys.argv[1])["resolved"]["network"])' "$PF_BUNDLE_INFO")"
    comp_abs="$(python3 -B -c 'import json,sys; print(json.loads(sys.argv[1])["resolved"]["compute"])' "$PF_BUNDLE_INFO")"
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
        bash "$HARNESS_PATH" acceptance \
        >"$SCRATCH_DIR/raw.out" 2>"$SCRATCH_DIR/raw.err" || harness_rc=$?

    filter_and_store_harness_logs "$SCRATCH_DIR/raw.out" "$SCRATCH_DIR/raw.err" "$EVIDENCE_DIR"
    cleanup_scratch

    local inner_rc=2
    if [[ -f "$p13_json" ]]; then
        inner_rc=0
        python3 -B "$P13_EVIDENCE_VALIDATOR" "$p13_json" >/dev/null 2>&1 || inner_rc=$?
    fi

    local post_match=0
    local post_info
    post_info="$(verify_bundle_and_binaries 2>/dev/null || true)"
    if [[ -n "$post_info" ]] && python3 -B - "$PF_BUNDLE_INFO" "$post_info" <<'PY'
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
        echo "candidate IaC witness: PASS (result=PASS; terraform=NOT_RUN; not SPEC-0052 evidence; release_signature_verified=false)"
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
