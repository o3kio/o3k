#!/usr/bin/env bash
# Mock-based unprivileged tests for run-candidate-iac-witness.sh (#1437, round 2).
# Requires no cargo, KVM, tofu, LVM, libvirt, nftables, or PostgreSQL.
# CI executes ONLY the mock harness below, never the real root-only P13.7 harness.
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
WRAPPER="$SCRIPT_DIR/run-candidate-iac-witness.sh"
VALIDATOR="$ROOT_DIR/scripts/validate_iac_candidate_witness.py"
P13_VALIDATOR="$ROOT_DIR/scripts/validate_p13_7_evidence.py"
export PYTHONDONTWRITEBYTECODE=1

WORK="$(mktemp -d /tmp/o3k-iac-witness-test.XXXXXX)"
trap 'rm -rf -- "$WORK"' EXIT

BUNDLE="$WORK/bundle"
SOURCE_SHA="1111111111111111111111111111111111111111"
TREE_SHA="2222222222222222222222222222222222222222"
ART_SHA="3333333333333333333333333333333333333333333333333333333333333333"
INST_SHA_PLACEHOLDER=""
CAND_TAG="v0.4.1-rc.3"

mkdir -p "$BUNDLE/bin" "$BUNDLE/packaging"
for name in o3k o3kd o3k-network o3k-compute; do
    printf '#!/usr/bin/env bash\necho fixture-%s\n' "$name" >"$BUNDLE/bin/$name"
    chmod 0755 "$BUNDLE/bin/$name"
done
cat >"$BUNDLE/packaging/get-o3k.sh" <<'EOF'
#!/usr/bin/env bash
# fixture installer asset
echo installer
EOF
chmod 0755 "$BUNDLE/packaging/get-o3k.sh"

write_fixture_manifest() {
    python3 -B - "$BUNDLE" "$SOURCE_SHA" "$TREE_SHA" "$ART_SHA" <<'PY'
import hashlib, json, pathlib, sys
b = pathlib.Path(sys.argv[1])
installer_sha = hashlib.sha256((b / "packaging/get-o3k.sh").read_bytes()).hexdigest()
m = {
    "version": "0.4.1-rc.3",
    "profile": "libvirt",
    "profile_id": "o3k-early-access-v1",
    "source_commit": sys.argv[2],
    "source_tree": sys.argv[3],
    "workflow": "fixture",
    "installer_sha256": installer_sha,
    "installer_asset": "install.sh",
    "release_artifact_sha256": sys.argv[4],
    "schema_version": "19",
    "upgrade_from": {"min_version": "v0.4.0"},
}
(b / "manifest.json").write_text(json.dumps(m, separators=(",", ":")) + "\n", encoding="utf-8")
PY
}

regen_sums() {
    (cd "$1" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS)
}
manifest_sha() { sha256sum "$1/manifest.json" | awk '{print $1}'; }

write_fixture_manifest
regen_sums "$BUNDLE"
MAN_SHA="$(manifest_sha "$BUNDLE")"
cp -a "$BUNDLE" "$WORK/pristine-bundle"
restore_bundle() { rm -rf "$BUNDLE"; cp -a "$WORK/pristine-bundle" "$BUNDLE"; }

INST_SHA="$(python3 -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["installer_sha256"])' "$BUNDLE/manifest.json")"

TOOLS="$WORK/tools"
mkdir -p "$TOOLS"
cat >"$TOOLS/tofu" <<'EOF'
#!/usr/bin/env bash
echo "OpenTofu v1.12.6"
EOF
chmod 0755 "$TOOLS/tofu"
echo "fake tofu archive" >"$TOOLS/tofu_1.12.6_linux_amd64.tar.gz"
echo "fake provider archive" >"$TOOLS/provider_3.4.0.zip"
cat >"$TOOLS/terraform-provider-openstack_3.4.0" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod 0755 "$TOOLS/terraform-provider-openstack_3.4.0"
REAL_PROVIDER_SHA="$(sha256sum "$TOOLS/terraform-provider-openstack_3.4.0" | awk '{print $1}')"
ARCHIVE_SHA="$(sha256sum "$TOOLS/provider_3.4.0.zip" | awk '{print $1}')"

BUNDLE_REAL="$(readlink -f "$BUNDLE")"
CALLS_LOG="$WORK/harness-calls.log"

cat >"$WORK/mock-verify-bundle.sh" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod 0755 "$WORK/mock-verify-bundle.sh"

cat >"$WORK/mock-tool-verifier.sh" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ -n "${O3K_P13_TOFU:-}" && -n "${O3K_P13_TOFU_ARCHIVE:-}" && -n "${O3K_P13_PROVIDER_ARCHIVE:-}" && -n "${O3K_P13_PROVIDER_BINARY:-}" && -n "${O3K_P13_PROVIDER_SHA256:-}" ]]
EOF
chmod 0755 "$WORK/mock-tool-verifier.sh"

echo pass >"$WORK/mock-mode"
cat >"$WORK/mock-harness.sh" <<EOF
#!/usr/bin/env bash
set -Eeuo pipefail
echo "call mode=\$1 O3K_P13_O3KD=\${O3K_P13_O3KD:-} O3K_P13_NETWORK_BIN=\${O3K_P13_NETWORK_BIN:-} O3K_P13_COMPUTE_BIN=\${O3K_P13_COMPUTE_BIN:-} OUT=\${O3K_P13_7_EVIDENCE_OUTPUT:-}" >>"$CALLS_LOG"
mode="\$(cat "$WORK/mock-mode")"
if [[ "\$mode" == "secret-leak" ]]; then
    echo "leak-out: could not connect via \${O3K_P13_7_PG_ADMIN_URL} O3K_TOKEN=tokSecret999 password=alsoSecret777"
    echo "leak-err: could not connect via \${O3K_P13_7_PG_ADMIN_URL} O3K_TOKEN=tokSecret999 password=alsoSecret777" >&2
fi
if [[ "\$mode" != "rc1-no-evidence" ]]; then
    MODE="\$mode" python3 -B - <<'PY'
import hashlib, importlib.util, json, os, pathlib, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("wval", "$VALIDATOR")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
doc = mod.build_valid_p13_evidence(os.environ["P13_7_TESTED_RUNTIME_HEAD"], os.environ["O3K_P13_PROVIDER_SHA256"])
doc["toolchain"]["provider_archive_sha256"] = hashlib.sha256(pathlib.Path(os.environ["O3K_P13_PROVIDER_ARCHIVE"]).read_bytes()).hexdigest()
if os.environ["MODE"] == "bad-evidence":
    doc["gates"][4].pop("checksum_match")
out = pathlib.Path(os.environ["O3K_P13_7_EVIDENCE_OUTPUT"])
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
PY
fi
if [[ "\$mode" == "rc1" || "\$mode" == "rc1-no-evidence" || "\$mode" == "secret-leak" ]]; then
    exit 1
fi
exit 0
EOF
chmod 0755 "$WORK/mock-harness.sh"

run_with_tool_env() {
    env \
        O3K_P13_TOFU="$TOOLS/tofu" \
        O3K_P13_TOFU_ARCHIVE="$TOOLS/tofu_1.12.6_linux_amd64.tar.gz" \
        O3K_P13_PROVIDER_ARCHIVE="$TOOLS/provider_3.4.0.zip" \
        O3K_P13_PROVIDER_BINARY="$TOOLS/terraform-provider-openstack_3.4.0" \
        O3K_P13_PROVIDER_SHA256="$REAL_PROVIDER_SHA" \
        O3K_IAC_WITNESS_TEST_MOCK=1 \
        P13_7_HARNESS="$WORK/mock-harness.sh" \
        BUNDLE_VERIFIER_BIN="$WORK/mock-verify-bundle.sh" \
        P13_TOOL_VERIFIER="$WORK/mock-tool-verifier.sh" \
        PYTHONDONTWRITEBYTECODE=1 \
        "$@"
}

base_args() {
    printf '%s\n' \
        --candidate-tag "$CAND_TAG" \
        --source-sha "$SOURCE_SHA" \
        --tree-sha "$TREE_SHA" \
        --artifact-sha256 "$ART_SHA" \
        --installer-sha256 "$INST_SHA" \
        --manifest-sha256 "$MAN_SHA" \
        --bundle-dir "$BUNDLE"
}
mapfile -t BASE_ARGS < <(base_args)

calls() { if [[ -f "$CALLS_LOG" ]]; then wc -l <"$CALLS_LOG"; else echo 0; fi; }

expect_preflight_reject() {
    local label="$1"; shift
    local ev="$WORK/never-created-ev" before after
    before="$(calls)"
    if run_with_tool_env bash "$WRAPPER" preflight "${BASE_ARGS[@]}" \
        --evidence-dir "$ev" "$@" >"$WORK/out.log" 2>"$WORK/err.log"; then
        echo "FAIL: preflight accepted $label" >&2
        exit 1
    fi
    after="$(calls)"
    [[ ! -e "$ev" && "$after" == "$before" ]] || { echo "FAIL: preflight side effect for $label" >&2; exit 1; }
}

expect_run_reject() {
    local label="$1"; shift
    local before after
    before="$(calls)"
    if run_with_tool_env EA_ALLOW_MUTATION=1 bash "$WRAPPER" run "$@" >"$WORK/out.log" 2>"$WORK/err.log"; then
        echo "FAIL: run accepted $label" >&2
        exit 1
    fi
    after="$(calls)"
    [[ "$after" == "$before" ]] || { echo "FAIL: harness called for refused run: $label" >&2; exit 1; }
}

# Natural harness path reference (no classifier-evasion indirection).
grep -Fq 'DEFAULT_HARNESS="$ROOT_DIR/tests/p13_7_real_host_iac_acceptance.sh"' "$WRAPPER"
if grep -Fq 'P13_HARNESS_DIR' "$WRAPPER"; then echo "FAIL: P13_HARNESS_DIR still present" >&2; exit 1; fi

# 1. Happy preflight.
EV_PRE="$WORK/preflight-ev"
run_with_tool_env bash "$WRAPPER" preflight "${BASE_ARGS[@]}" \
    --evidence-dir "$EV_PRE" >"$WORK/preflight.json"
[[ ! -e "$EV_PRE" ]]
python3 -B - "$WORK/preflight.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["ok"] is True and d["bundle_verifier_full_mode"] is True and d["integrity_only_verification"] is True
assert d["artifact_pin_in_manifest"] is True and d["release_signature_verified"] is False
assert set(d["binary_paths"].values()) == {"bin/o3kd", "bin/o3k-network", "bin/o3k-compute"}
PY

# 2. Baseline preflight refusals.
expect_preflight_reject "v0.4.0 tag" --candidate-tag v0.4.0
expect_preflight_reject "rc.2 tag" --candidate-tag v0.4.1-rc.2
expect_preflight_reject "rc.1 tag" --candidate-tag v0.4.1-rc.1
expect_preflight_reject "trailing newline tag" --candidate-tag $'v0.4.1-rc.3\n'
expect_preflight_reject "zero source sha" --source-sha "0000000000000000000000000000000000000000"
expect_preflight_reject "zero artifact sha" --artifact-sha256 "$(printf '0%.0s' {1..64})"
expect_preflight_reject "non-canonical uppercase sha" --source-sha "$(printf 'A%.0s' {1..40})"
expect_preflight_reject "short sha" --tree-sha abcdef
expect_preflight_reject "target/debug override" --o3kd-bin "$ROOT_DIR/target/debug/o3kd"
expect_preflight_reject "allow-external-binary flag" --allow-external-binary

printf '#!/usr/bin/env bash\n' >"$WORK/external-o3kd"; chmod +x "$WORK/external-o3kd"
expect_preflight_reject "external binary override" --o3kd-bin "$WORK/external-o3kd"

# HIGH 1 PoC regressions: manifest and digest bindings.
# (a) Missing manifest.json with regenerated SHA256SUMS rejected in preflight and run.
mv "$BUNDLE/manifest.json" "$WORK/manifest.bak"
regen_sums "$BUNDLE"
expect_preflight_reject "missing manifest.json (SHA256SUMS regenerated)"
EV_MISSING_MAN="$WORK/ev-missing-man"
expect_run_reject "missing manifest.json run" "${BASE_ARGS[@]}" \
    --evidence-dir "$EV_MISSING_MAN" --acknowledge-opentofu-only
[[ ! -e "$EV_MISSING_MAN" ]]
mv "$WORK/manifest.bak" "$BUNDLE/manifest.json"
regen_sums "$BUNDLE"

# (b) Wrong non-zero digests (manifest, installer, artifact).
expect_preflight_reject "wrong non-zero manifest sha" --manifest-sha256 "$(printf '7%.0s' {1..64})"
expect_preflight_reject "wrong non-zero installer sha" --installer-sha256 "$(printf '8%.0s' {1..64})"
expect_preflight_reject "wrong non-zero artifact sha" --artifact-sha256 "$(printf '9%.0s' {1..64})"

# (c) Manifest field mutations with matching --manifest-sha256 and regenerated SHA256SUMS.
mutate_manifest_expect_reject() {
    local label="$1" py_mut="$2"
    python3 -B - "$BUNDLE/manifest.json" "$py_mut" <<'PY'
import json, sys
p = sys.argv[1]
m = json.load(open(p))
exec(sys.argv[2], {"m": m})
open(p, "w").write(json.dumps(m, separators=(",", ":")) + "\n")
PY
    local new_man; new_man="$(manifest_sha "$BUNDLE")"
    regen_sums "$BUNDLE"
    expect_preflight_reject "$label" --manifest-sha256 "$new_man"
    restore_bundle
}
mutate_manifest_expect_reject "manifest missing source_commit" "m.pop('source_commit')"
mutate_manifest_expect_reject "manifest missing source_tree" "m.pop('source_tree')"
mutate_manifest_expect_reject "manifest source_commit mismatch" "m.__setitem__('source_commit', 'a'*40)"
mutate_manifest_expect_reject "manifest version with leading v" "m.__setitem__('version', 'v0.4.1-rc.3')"
mutate_manifest_expect_reject "manifest wrong version" "m.__setitem__('version', '0.4.1-rc.9')"
mutate_manifest_expect_reject "manifest release_artifact_sha256 mismatch" "m.__setitem__('release_artifact_sha256', 'b'*64)"
mutate_manifest_expect_reject "manifest installer_sha256 mismatch" "m.__setitem__('installer_sha256', 'c'*64)"

# (d) Tampered bundled get-o3k.sh with SHA256SUMS updated for tampered script.
printf 'tampered installer\n' >>"$BUNDLE/packaging/get-o3k.sh"
regen_sums "$BUNDLE"
expect_preflight_reject "get-o3k.sh tampered even with updated SHA256SUMS"
restore_bundle

# (e) Manifest missing release_artifact_sha256: preflight reports false, run refuses.
python3 -B - "$BUNDLE/manifest.json" <<'PY'
import json, sys
p = sys.argv[1]; m = json.load(open(p))
m.pop("release_artifact_sha256", None)
open(p, "w").write(json.dumps(m, separators=(",", ":")) + "\n")
PY
regen_sums "$BUNDLE"
NOPIN_MAN="$(manifest_sha "$BUNDLE")"
run_with_tool_env bash "$WRAPPER" preflight "${BASE_ARGS[@]}" --manifest-sha256 "$NOPIN_MAN" \
    >"$WORK/preflight-nopin.json" 2>"$WORK/preflight-nopin.err"
python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["ok"] is True and d["artifact_pin_in_manifest"] is False' "$WORK/preflight-nopin.json"
EV_NOPIN="$WORK/ev-nopin"
expect_run_reject "run without release_artifact_sha256 pin" "${BASE_ARGS[@]}" \
    --manifest-sha256 "$NOPIN_MAN" --evidence-dir "$EV_NOPIN" --acknowledge-opentofu-only
[[ ! -e "$EV_NOPIN" ]]
restore_bundle

# Corrupt bundle binary vs SHA256SUMS.
cp "$BUNDLE/bin/o3kd" "$WORK/o3kd.bak"
printf 'tamper\n' >>"$BUNDLE/bin/o3kd"
expect_preflight_reject "corrupted bundle binary vs SHA256SUMS"
cp "$WORK/o3kd.bak" "$BUNDLE/bin/o3kd"

# HIGH 2: removed Terraform flags/env rejected before harness; no evidence dir.
EV_TF_REJ="$WORK/ev-tf-rej"
expect_run_reject "--terraform-evidence flag rejected" "${BASE_ARGS[@]}" \
    --evidence-dir "$EV_TF_REJ" --acknowledge-opentofu-only \
    --terraform-evidence /tmp/nonexistent.json --terraform-sha256 "$ART_SHA"
rc=0
if run_with_tool_env EA_TERRAFORM_EVIDENCE=/tmp/x EA_ALLOW_MUTATION=1 bash "$WRAPPER" run \
    "${BASE_ARGS[@]}" --evidence-dir "$EV_TF_REJ" --acknowledge-opentofu-only >/dev/null 2>&1; then rc=1; fi
[[ "$rc" -eq 0 && ! -e "$EV_TF_REJ" ]] || { echo "FAIL: EA_TERRAFORM_EVIDENCE accepted" >&2; exit 1; }

# Toolchain failures: mismatched provider sha, missing env, real contract verifier on unpinned archives.
if env O3K_P13_TOFU="$TOOLS/tofu" O3K_P13_TOFU_ARCHIVE="$TOOLS/tofu_1.12.6_linux_amd64.tar.gz" \
    O3K_P13_PROVIDER_ARCHIVE="$TOOLS/provider_3.4.0.zip" O3K_P13_PROVIDER_BINARY="$TOOLS/terraform-provider-openstack_3.4.0" \
    O3K_P13_PROVIDER_SHA256="$(printf '6%.0s' {1..64})" O3K_IAC_WITNESS_TEST_MOCK=1 \
    P13_7_HARNESS="$WORK/mock-harness.sh" BUNDLE_VERIFIER_BIN="$WORK/mock-verify-bundle.sh" P13_TOOL_VERIFIER="$WORK/mock-tool-verifier.sh" \
    bash "$WRAPPER" preflight "${BASE_ARGS[@]}" >/dev/null 2>&1; then
    echo "FAIL: mismatched provider sha accepted" >&2; exit 1
fi
if env -u O3K_P13_TOFU_ARCHIVE O3K_P13_TOFU="$TOOLS/tofu" \
    O3K_P13_PROVIDER_ARCHIVE="$TOOLS/provider_3.4.0.zip" O3K_P13_PROVIDER_BINARY="$TOOLS/terraform-provider-openstack_3.4.0" \
    O3K_P13_PROVIDER_SHA256="$REAL_PROVIDER_SHA" O3K_IAC_WITNESS_TEST_MOCK=1 \
    P13_7_HARNESS="$WORK/mock-harness.sh" BUNDLE_VERIFIER_BIN="$WORK/mock-verify-bundle.sh" P13_TOOL_VERIFIER="$WORK/mock-tool-verifier.sh" \
    bash "$WRAPPER" preflight "${BASE_ARGS[@]}" >/dev/null 2>&1; then
    echo "FAIL: missing toolchain env accepted" >&2; exit 1
fi
if env O3K_P13_TOFU="$TOOLS/tofu" O3K_P13_TOFU_ARCHIVE="$TOOLS/tofu_1.12.6_linux_amd64.tar.gz" \
    O3K_P13_PROVIDER_ARCHIVE="$TOOLS/provider_3.4.0.zip" O3K_P13_PROVIDER_BINARY="$TOOLS/terraform-provider-openstack_3.4.0" \
    O3K_P13_PROVIDER_SHA256="$REAL_PROVIDER_SHA" O3K_IAC_WITNESS_TEST_MOCK=1 \
    P13_7_HARNESS="$WORK/mock-harness.sh" BUNDLE_VERIFIER_BIN="$WORK/mock-verify-bundle.sh" \
    bash "$WRAPPER" preflight "${BASE_ARGS[@]}" >/dev/null 2>&1; then
    echo "FAIL: real provider contract verifier accepted unpinned archives" >&2; exit 1
fi
[[ "$(calls)" == "0" ]]

# Test-only override envs refused without O3K_IAC_WITNESS_TEST_MOCK=1.
for kv in P13_7_HARNESS=/tmp/fake-harness BUNDLE_VERIFIER_BIN=/tmp/fake-verifier P13_TOOL_VERIFIER=/tmp/fake-tool; do
    if env "$kv" bash "$WRAPPER" preflight "${BASE_ARGS[@]}" >/dev/null 2>&1; then
        echo "FAIL: test-only override $kv honored without mock flag" >&2; exit 1
    fi
done

# 3. run mutation/ack/pre-existing refusals.
EV_NO_MUT="$WORK/ev-no-mutation"
if run_with_tool_env bash "$WRAPPER" run "${BASE_ARGS[@]}" \
    --evidence-dir "$EV_NO_MUT" --acknowledge-opentofu-only >/dev/null 2>&1; then exit 1; fi
[[ ! -e "$EV_NO_MUT" ]]
if run_with_tool_env EA_ALLOW_MUTATION=1 bash "$WRAPPER" run "${BASE_ARGS[@]}" \
    --evidence-dir "$EV_NO_MUT" >/dev/null 2>&1; then exit 1; fi
[[ ! -e "$EV_NO_MUT" && "$(calls)" == "0" ]]

# Default real bundle verifier fails closed on fake bundle lacking real ELF/signing properties.
EV_REALV="$WORK/ev-real-verifier"
if env O3K_P13_TOFU="$TOOLS/tofu" O3K_P13_TOFU_ARCHIVE="$TOOLS/tofu_1.12.6_linux_amd64.tar.gz" \
    O3K_P13_PROVIDER_ARCHIVE="$TOOLS/provider_3.4.0.zip" O3K_P13_PROVIDER_BINARY="$TOOLS/terraform-provider-openstack_3.4.0" \
    O3K_P13_PROVIDER_SHA256="$REAL_PROVIDER_SHA" O3K_IAC_WITNESS_TEST_MOCK=1 \
    P13_7_HARNESS="$WORK/mock-harness.sh" P13_TOOL_VERIFIER="$WORK/mock-tool-verifier.sh" \
    EA_ALLOW_MUTATION=1 \
    bash "$WRAPPER" run "${BASE_ARGS[@]}" --evidence-dir "$EV_REALV" --acknowledge-opentofu-only >/dev/null 2>&1; then
    echo "FAIL: run succeeded with real bundle verifier on fake bundle" >&2; exit 1
fi
[[ ! -e "$EV_REALV" && "$(calls)" == "0" ]]

mkdir "$WORK/preexisting-ev"; touch "$WORK/preexisting-ev/sentinel"
ln -s "$WORK/preexisting-ev" "$WORK/symlink-ev"
for bad_ev in "$WORK/preexisting-ev" "$WORK/symlink-ev"; do
    if run_with_tool_env EA_ALLOW_MUTATION=1 bash "$WRAPPER" run "${BASE_ARGS[@]}" \
        --evidence-dir "$bad_ev" --acknowledge-opentofu-only >/dev/null 2>&1; then exit 1; fi
done
[[ -f "$WORK/preexisting-ev/sentinel" && "$(calls)" == "0" ]]

# 4. Happy-path run (umask 077) and schema/field checks.
EV_OK="$WORK/ev-happy"
( umask 077; run_with_tool_env EA_ALLOW_MUTATION=1 \
    bash "$WRAPPER" run "${BASE_ARGS[@]}" --evidence-dir "$EV_OK" --acknowledge-opentofu-only \
    >"$WORK/run.out" 2>"$WORK/run.err" )
[[ "$(stat -c '%a' "$EV_OK")" == "700" ]]
W_OK="$EV_OK/candidate-iac-witness.json"
[[ -f "$W_OK" ]]

grep -F "O3K_P13_O3KD=$BUNDLE_REAL/bin/o3kd" "$CALLS_LOG" >/dev/null
grep -F "O3K_P13_NETWORK_BIN=$BUNDLE_REAL/bin/o3k-network" "$CALLS_LOG" >/dev/null
grep -F "O3K_P13_COMPUTE_BIN=$BUNDLE_REAL/bin/o3k-compute" "$CALLS_LOG" >/dev/null
grep -F "OUT=$EV_OK/p13-7-evidence.json" "$CALLS_LOG" >/dev/null
if grep -F 'target/debug' "$CALLS_LOG"; then echo "FAIL: target/debug passed" >&2; exit 1; fi

# Exact README standalone validation command form (no --evidence-dir flag).
python3 -B "$VALIDATOR" "$W_OK" --bundle-dir "$BUNDLE"

python3 -B - "$W_OK" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["result"] == "PASS" and d["witness_passed"] is True
assert d["engines"] == {"opentofu": "PASS", "terraform": "NOT_RUN"}
assert d["terraform_detail"]["reason"] == "P13.7 harness executes OpenTofu 1.12.6 only"
rb = d["release_bundle"]
assert rb["bundle_verifier_full_mode"] is True and rb["release_signature_verified"] is False
assert "full_bundle_verification" not in rb
assert len(d["contract_non_unverified_resources"]) == 9
assert len(d["contract_provider_unverified_resources"]) == 5
assert set(d["contract_non_unverified_resources"]).isdisjoint(d["contract_provider_unverified_resources"])
for gone in ("verified_resource_scope", "excluded_unverified_resources", "excluded_unverified_reason", "terraform_evidence"):
    assert gone not in d, gone
assert d["not_spec_0052_evidence"] is True and d["tested_runtime_head_is_self_reported"] is True
assert set(d["evidence_files"]) == {"p13-7-evidence.json", "harness-stdout.log", "harness-stderr.log"}
PY

# Validator --bundle-dir independently rejects manifest/get-o3k removal or tamper on happy witness.
rm -rf "$WORK/b-tamper"; cp -a "$BUNDLE" "$WORK/b-tamper"
rm "$WORK/b-tamper/manifest.json"; regen_sums "$WORK/b-tamper"
rc=0; python3 -B "$VALIDATOR" "$W_OK" --bundle-dir "$WORK/b-tamper" >/dev/null 2>&1 || rc=$?
[[ "$rc" -eq 2 ]] || { echo "FAIL: validator --bundle-dir accepted missing manifest" >&2; exit 1; }
rm -rf "$WORK/b-tamper"; cp -a "$BUNDLE" "$WORK/b-tamper"
printf 'x\n' >>"$WORK/b-tamper/packaging/get-o3k.sh"; regen_sums "$WORK/b-tamper"
rc=0; python3 -B "$VALIDATOR" "$W_OK" --bundle-dir "$WORK/b-tamper" >/dev/null 2>&1 || rc=$?
[[ "$rc" -eq 2 ]] || { echo "FAIL: validator --bundle-dir accepted tampered get-o3k.sh" >&2; exit 1; }

# Forged witness mutations rejected by validator (HIGH 2 / MEDIUM 4 / LOW 6).
mutate_witness_expect_invalid() {
    local label="$1" py_mut="$2"
    python3 -B - "$W_OK" "$WORK/mutated-witness.json" "$py_mut" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
exec(sys.argv[3], {"d": d})
json.dump(d, open(sys.argv[2], "w"))
PY
    local r=0
    python3 -B "$VALIDATOR" "$WORK/mutated-witness.json" --evidence-dir "$EV_OK" --bundle-dir "$BUNDLE" >/dev/null 2>&1 || r=$?
    [[ "$r" -eq 2 ]] || { echo "FAIL: validator accepted forged witness: $label" >&2; exit 1; }
}
mutate_witness_expect_invalid "terraform=PASS" "d['engines']['terraform']='PASS'"
mutate_witness_expect_invalid "terraform=FAIL" "d['engines']['terraform']='FAIL'"
mutate_witness_expect_invalid "extra terraform_evidence key" "d['terraform_evidence']={'status':'PASS'}"
mutate_witness_expect_invalid "PASS with opentofu FAIL" "d['engines']['opentofu']='FAIL'"
mutate_witness_expect_invalid "release_signature_verified=true" "d['release_bundle']['release_signature_verified']=True"
mutate_witness_expect_invalid "bundle_verifier_full_mode=false" "d['release_bundle']['bundle_verifier_full_mode']=False"
mutate_witness_expect_invalid "promote provider-unverified" "d['contract_non_unverified_resources'].append(d['contract_provider_unverified_resources'][0])"
mutate_witness_expect_invalid "provider_archive_sha256 mismatch" "d['toolchain']['provider_archive_sha256']='9'*64"

# MEDIUM 3: --root contract-driven scope test.
ALT_ROOT="$WORK/alt-root"
mkdir -p "$ALT_ROOT/contracts"
python3 -B - "$ROOT_DIR/contracts/iac-openstack-profile-v1.yaml" "$ALT_ROOT/contracts/iac-openstack-profile-v1.yaml" <<'PY'
import sys, yaml
doc = yaml.safe_load(open(sys.argv[1]))
for r in doc["resources"]:
    if r["resource"] == "openstack_images_image_v2":
        r["provider_evidence"] = "provider-unverified"
open(sys.argv[2], "w").write(yaml.safe_dump(doc))
PY
python3 -B - "$VALIDATOR" "$W_OK" "$WORK/alt-witness.json" "$ALT_ROOT" <<'PY'
import importlib.util, json, pathlib, sys
spec = importlib.util.spec_from_file_location("wv", sys.argv[1])
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
d = json.load(open(sys.argv[2]))
d.update(mod.expected_scope(pathlib.Path(sys.argv[4])))
json.dump(d, open(sys.argv[3], "w"))
PY
python3 -B "$VALIDATOR" "$WORK/alt-witness.json" --evidence-dir "$EV_OK" --bundle-dir "$BUNDLE" --root "$ALT_ROOT" >/dev/null
rc=0; python3 -B "$VALIDATOR" "$WORK/alt-witness.json" --evidence-dir "$EV_OK" --bundle-dir "$BUNDLE" --root "$ROOT_DIR" >/dev/null 2>&1 || rc=$?
[[ "$rc" -eq 2 ]] || { echo "FAIL: alt contract witness accepted under default root" >&2; exit 1; }
rc=0; python3 -B "$VALIDATOR" "$W_OK" --evidence-dir "$EV_OK" --bundle-dir "$BUNDLE" --root "$ALT_ROOT" >/dev/null 2>&1 || rc=$?
[[ "$rc" -eq 2 ]] || { echo "FAIL: stale 9/5 witness accepted under modified contract root" >&2; exit 1; }

# 5. Failure paths: harness rc=1, bad inner evidence, tampered inner evidence.
echo rc1 >"$WORK/mock-mode"
EV_FAIL="$WORK/ev-fail-rc1"
rc=0
run_with_tool_env EA_ALLOW_MUTATION=1 bash "$WRAPPER" run "${BASE_ARGS[@]}" \
    --evidence-dir "$EV_FAIL" --acknowledge-opentofu-only >/dev/null 2>&1 || rc=$?
[[ "$rc" -eq 1 ]]
python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["result"]=="FAIL" and d["witness_passed"] is False and d["engines"]=={"opentofu":"FAIL","terraform":"NOT_RUN"}' "$EV_FAIL/candidate-iac-witness.json"
rc=0; python3 -B "$VALIDATOR" "$EV_FAIL/candidate-iac-witness.json" --evidence-dir "$EV_FAIL" >/dev/null 2>&1 || rc=$?
[[ "$rc" -eq 2 ]]
python3 -B "$VALIDATOR" "$EV_FAIL/candidate-iac-witness.json" --evidence-dir "$EV_FAIL" --bundle-dir "$BUNDLE" --allow-failed-record >/dev/null

echo bad-evidence >"$WORK/mock-mode"
EV_BAD="$WORK/ev-bad-inner"
rc=0
run_with_tool_env EA_ALLOW_MUTATION=1 bash "$WRAPPER" run "${BASE_ARGS[@]}" \
    --evidence-dir "$EV_BAD" --acknowledge-opentofu-only >/dev/null 2>&1 || rc=$?
[[ "$rc" -eq 2 ]]
python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["result"]=="FAIL" and d["witness_passed"] is False' "$EV_BAD/candidate-iac-witness.json"
rc=0; python3 -B "$VALIDATOR" "$EV_BAD/candidate-iac-witness.json" --evidence-dir "$EV_BAD" >/dev/null 2>&1 || rc=$?
[[ "$rc" -eq 2 ]]

echo pass >"$WORK/mock-mode"
EV_TAMP="$WORK/ev-tamper"
run_with_tool_env EA_ALLOW_MUTATION=1 bash "$WRAPPER" run "${BASE_ARGS[@]}" \
    --evidence-dir "$EV_TAMP" --acknowledge-opentofu-only >/dev/null 2>&1
printf ' ' >>"$EV_TAMP/p13-7-evidence.json"
rc=0; python3 -B "$VALIDATOR" "$EV_TAMP/candidate-iac-witness.json" >/dev/null 2>&1 || rc=$?
[[ "$rc" -eq 2 ]]

# LOW 5: harness leaks PG URL password + O3K_TOKEN to stdout/stderr -> zero leaks in any output/evidence file.
echo secret-leak >"$WORK/mock-mode"
EV_LEAK="$WORK/ev-secret-leak"
rc=0
PG_URL="postgresql://user:SuperSecretPass@127.0.0.1/db"
( umask 077; run_with_tool_env EA_ALLOW_MUTATION=1 O3K_P13_7_PG_ADMIN_URL="$PG_URL" \
    bash "$WRAPPER" run "${BASE_ARGS[@]}" --evidence-dir "$EV_LEAK" --acknowledge-opentofu-only \
    >"$WORK/leak-run.out" 2>"$WORK/leak-run.err" ) || rc=$?
[[ "$rc" -ne 0 ]]
for needle in SuperSecretPass tokSecret999 alsoSecret777; do
    if grep -Fq "$needle" "$WORK/leak-run.out" "$WORK/leak-run.err" \
        || grep -RqsF "$needle" "$EV_LEAK"; then
        echo "FAIL: secret $needle leaked in output or evidence dir" >&2
        exit 1
    fi
done
python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["result"]=="FAIL" and d["pg_admin_url_supplied"] is True' "$EV_LEAK/candidate-iac-witness.json"
python3 -B "$VALIDATOR" "$EV_LEAK/candidate-iac-witness.json" --allow-failed-record >/dev/null
rc=0; python3 -B "$VALIDATOR" "$EV_LEAK/candidate-iac-witness.json" >/dev/null 2>&1 || rc=$?
[[ "$rc" -eq 2 ]]

# Validator log secret scanner rejects unredacted password URI even with matching updated hash.
python3 -B - "$EV_LEAK" <<'PY'
import hashlib, json, pathlib, sys
ev = pathlib.Path(sys.argv[1])
log = ev / "harness-stderr.log"
log.write_text("postgres://u:AnotherPlainPass@127.0.0.1/db\n")
wp = ev / "candidate-iac-witness.json"
d = json.loads(wp.read_text())
d["evidence_files"]["harness-stderr.log"] = hashlib.sha256(log.read_bytes()).hexdigest()
wp.write_text(json.dumps(d))
PY
rc=0; python3 -B "$VALIDATOR" "$EV_LEAK/candidate-iac-witness.json" --allow-failed-record >/dev/null 2>&1 || rc=$?
[[ "$rc" -eq 2 ]] || { echo "FAIL: forensic validator accepted password URI log" >&2; exit 1; }

# LOW 5: harness script itself redacts DB_URL in connectivity failure message.
grep -Fq '${DB_URL/:$DB_PASSWORD@/:****@}' "$ROOT_DIR/tests/p13_7_real_host_iac_acceptance.sh"
if grep -Fq 'not connectable at $DB_URL' "$ROOT_DIR/tests/p13_7_real_host_iac_acceptance.sh"; then
    echo "FAIL: raw DB_URL still echoed in harness" >&2; exit 1
fi
bash -n "$ROOT_DIR/tests/p13_7_real_host_iac_acceptance.sh"
bash "$ROOT_DIR/tests/p13_7_real_host_iac_acceptance.sh" --self-test >/dev/null

# Self-tests and zero __pycache__ assertion.
python3 -B "$VALIDATOR" --self-test
python3 -B "$P13_VALIDATOR" --self-test
[[ -z "$(find "$ROOT_DIR/scripts" "$ROOT_DIR/tests" -name __pycache__ -print -quit)" ]]

echo "test-candidate-iac-witness.sh: PASS"
