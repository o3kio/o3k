#!/usr/bin/env bash
# Mock-based unprivileged tests for run-candidate-iac-witness.sh (#1437).
# Requires no cargo, KVM, tofu, LVM, libvirt, nftables, or PostgreSQL.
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
mkdir -p "$BUNDLE/bin"
for name in o3k o3kd o3k-network o3k-compute; do
    printf '#!/usr/bin/env bash\necho fixture-%s\n' "$name" >"$BUNDLE/bin/$name"
    chmod 0755 "$BUNDLE/bin/$name"
done

SOURCE_SHA="1111111111111111111111111111111111111111"
TREE_SHA="2222222222222222222222222222222222222222"
ART_SHA="3333333333333333333333333333333333333333333333333333333333333333"
INST_SHA="4444444444444444444444444444444444444444444444444444444444444444"
MAN_SHA="5555555555555555555555555555555555555555555555555555555555555555"
CAND_TAG="v0.4.1-rc.3"
PROVIDER_SHA="6666666666666666666666666666666666666666666666666666666666666666"

cat >"$BUNDLE/manifest.json" <<EOF
{"version":"0.4.1-rc.3","source_commit":"$SOURCE_SHA","source_tree":"$TREE_SHA","profile_id":"o3k-early-access-v1"}
EOF
(cd "$BUNDLE" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS)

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

BUNDLE_REAL="$(readlink -f "$BUNDLE")"
CALLS_LOG="$WORK/harness-calls.log"

cat >"$WORK/mock-verify-bundle.sh" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
echo "$1 $2" >>"${MOCK_BUNDLE_VERIFY_LOG:-/dev/null}"
exit 0
EOF
chmod 0755 "$WORK/mock-verify-bundle.sh"

cat >"$WORK/mock-tool-verifier.sh" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ -n "${O3K_P13_TOFU:-}" && -n "${O3K_P13_TOFU_ARCHIVE:-}" && -n "${O3K_P13_PROVIDER_ARCHIVE:-}" && -n "${O3K_P13_PROVIDER_BINARY:-}" && -n "${O3K_P13_PROVIDER_SHA256:-}" ]]
echo "mock-tools-verified" >>"${MOCK_TOOL_VERIFY_LOG:-/dev/null}"
EOF
chmod 0755 "$WORK/mock-tool-verifier.sh"

echo pass >"$WORK/mock-mode"
cat >"$WORK/mock-harness.sh" <<EOF
#!/usr/bin/env bash
set -Eeuo pipefail
echo "call mode=\$1 O3K_P13_O3KD=\${O3K_P13_O3KD:-} O3K_P13_NETWORK_BIN=\${O3K_P13_NETWORK_BIN:-} O3K_P13_COMPUTE_BIN=\${O3K_P13_COMPUTE_BIN:-} OUT=\${O3K_P13_7_EVIDENCE_OUTPUT:-}" >>"$CALLS_LOG"
mode="\$(cat "$WORK/mock-mode")"
if [[ "\$mode" != "rc1-no-evidence" ]]; then
    MODE="\$mode" python3 -B - <<'PY'
import importlib.util, json, os, pathlib, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("wval", "$VALIDATOR")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
doc = mod.build_valid_p13_evidence(os.environ["P13_7_TESTED_RUNTIME_HEAD"], os.environ["O3K_P13_PROVIDER_SHA256"])
if os.environ["MODE"] == "bad-evidence":
    doc["gates"][4].pop("checksum_match")
out = pathlib.Path(os.environ["O3K_P13_7_EVIDENCE_OUTPUT"])
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
PY
fi
if [[ "\$mode" == "rc1" || "\$mode" == "rc1-no-evidence" ]]; then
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
        MOCK_BUNDLE_VERIFY_LOG="$WORK/bundle-verify.log" \
        MOCK_TOOL_VERIFY_LOG="$WORK/tool-verify.log" \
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

expect_preflight_reject() {
    local label="$1"; shift
    local ev="$WORK/never-created-ev"
    if run_with_tool_env bash "$WRAPPER" preflight "${BASE_ARGS[@]}" \
        --evidence-dir "$ev" "$@" >"$WORK/out.log" 2>"$WORK/err.log"; then
        echo "FAIL: preflight accepted $label" >&2
        exit 1
    fi
    [[ ! -e "$ev" ]] || { echo "FAIL: preflight created evidence dir for $label" >&2; exit 1; }
    [[ ! -e "$CALLS_LOG" ]] || { echo "FAIL: harness ran during refused preflight ($label)" >&2; exit 1; }
}

# 1. Happy preflight: no harness invocation, no evidence dir, plan summary on stdout.
EV_PRE="$WORK/preflight-ev"
run_with_tool_env bash "$WRAPPER" preflight "${BASE_ARGS[@]}" \
    --evidence-dir "$EV_PRE" >"$WORK/preflight.json"
[[ ! -e "$EV_PRE" && ! -e "$CALLS_LOG" ]]
python3 -B - "$WORK/preflight.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["ok"] is True and d["full_verification"] is True and d["integrity_only_verification"] is True
assert set(d["binary_paths"].values()) == {"bin/o3kd", "bin/o3k-network", "bin/o3k-compute"}
PY

# 2. Preflight refusals.
expect_preflight_reject "v0.4.0 tag" --candidate-tag v0.4.0
expect_preflight_reject "rc.2 tag" --candidate-tag v0.4.1-rc.2
expect_preflight_reject "rc.1 tag" --candidate-tag v0.4.1-rc.1
expect_preflight_reject "trailing newline tag" --candidate-tag $'v0.4.1-rc.3\n'
expect_preflight_reject "zero source sha" --source-sha "0000000000000000000000000000000000000000"
expect_preflight_reject "zero artifact sha" --artifact-sha256 "$(printf '0%.0s' {1..64})"
expect_preflight_reject "non-canonical uppercase sha" --source-sha "$(printf 'A%.0s' {1..40})"
expect_preflight_reject "short sha" --tree-sha abcdef
expect_preflight_reject "external o3kd override" --o3kd-bin "$WORK/external-o3kd"
expect_preflight_reject "target/debug override" --o3kd-bin "$ROOT_DIR/target/debug/o3kd"
expect_preflight_reject "allow-external-binary flag" --allow-external-binary

printf '#!/usr/bin/env bash\n' >"$WORK/external-o3kd"
chmod +x "$WORK/external-o3kd"
expect_preflight_reject "existing external binary override" --o3kd-bin "$WORK/external-o3kd"

cp "$BUNDLE/bin/o3kd" "$WORK/o3kd.bak"
printf 'tamper\n' >>"$BUNDLE/bin/o3kd"
expect_preflight_reject "corrupted bundle binary vs SHA256SUMS"
cp "$WORK/o3kd.bak" "$BUNDLE/bin/o3kd"

# Provider sha mismatch and missing toolchain env.
if env O3K_P13_TOFU="$TOOLS/tofu" O3K_P13_TOFU_ARCHIVE="$TOOLS/tofu_1.12.6_linux_amd64.tar.gz" \
    O3K_P13_PROVIDER_ARCHIVE="$TOOLS/provider_3.4.0.zip" O3K_P13_PROVIDER_BINARY="$TOOLS/terraform-provider-openstack_3.4.0" \
    O3K_P13_PROVIDER_SHA256="$PROVIDER_SHA" O3K_IAC_WITNESS_TEST_MOCK=1 \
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
# Real p13_provider_contract.py --verify-tools must reject unpinned fake archives.
if env O3K_P13_TOFU="$TOOLS/tofu" O3K_P13_TOFU_ARCHIVE="$TOOLS/tofu_1.12.6_linux_amd64.tar.gz" \
    O3K_P13_PROVIDER_ARCHIVE="$TOOLS/provider_3.4.0.zip" O3K_P13_PROVIDER_BINARY="$TOOLS/terraform-provider-openstack_3.4.0" \
    O3K_P13_PROVIDER_SHA256="$REAL_PROVIDER_SHA" O3K_IAC_WITNESS_TEST_MOCK=1 \
    P13_7_HARNESS="$WORK/mock-harness.sh" BUNDLE_VERIFIER_BIN="$WORK/mock-verify-bundle.sh" \
    bash "$WRAPPER" preflight "${BASE_ARGS[@]}" >/dev/null 2>&1; then
    echo "FAIL: real provider contract verifier accepted unpinned archives" >&2; exit 1
fi
[[ ! -e "$CALLS_LOG" ]]

# Test-only override envs refused without O3K_IAC_WITNESS_TEST_MOCK=1.
if P13_7_HARNESS=/tmp/fake-harness bash "$WRAPPER" preflight "${BASE_ARGS[@]}" >/dev/null 2>&1; then
    echo "FAIL: P13_7_HARNESS honored without mock flag" >&2; exit 1
fi
if BUNDLE_VERIFIER_BIN=/tmp/fake-verifier bash "$WRAPPER" preflight "${BASE_ARGS[@]}" >/dev/null 2>&1; then
    echo "FAIL: BUNDLE_VERIFIER_BIN honored without mock flag" >&2; exit 1
fi

# 3. run without EA_ALLOW_MUTATION=1 refuses (0 harness calls, no evidence dir).
EV_NO_MUT="$WORK/ev-no-mutation"
if run_with_tool_env bash "$WRAPPER" run "${BASE_ARGS[@]}" \
    --evidence-dir "$EV_NO_MUT" --acknowledge-opentofu-only >/dev/null 2>&1; then
    echo "FAIL: run succeeded without EA_ALLOW_MUTATION=1" >&2; exit 1
fi
[[ ! -e "$EV_NO_MUT" && ! -e "$CALLS_LOG" ]]

# run with mutation but missing --acknowledge-opentofu-only refuses.
if run_with_tool_env EA_ALLOW_MUTATION=1 bash "$WRAPPER" run "${BASE_ARGS[@]}" \
    --evidence-dir "$EV_NO_MUT" >/dev/null 2>&1; then
    echo "FAIL: run succeeded without opentofu-only ack" >&2; exit 1
fi
[[ ! -e "$EV_NO_MUT" && ! -e "$CALLS_LOG" ]]

# run with default (real) bundle verifier fails closed on fake bundle lacking signed/real binaries.
EV_REALV="$WORK/ev-real-verifier"
if env O3K_P13_TOFU="$TOOLS/tofu" O3K_P13_TOFU_ARCHIVE="$TOOLS/tofu_1.12.6_linux_amd64.tar.gz" \
    O3K_P13_PROVIDER_ARCHIVE="$TOOLS/provider_3.4.0.zip" O3K_P13_PROVIDER_BINARY="$TOOLS/terraform-provider-openstack_3.4.0" \
    O3K_P13_PROVIDER_SHA256="$REAL_PROVIDER_SHA" O3K_IAC_WITNESS_TEST_MOCK=1 \
    P13_7_HARNESS="$WORK/mock-harness.sh" P13_TOOL_VERIFIER="$WORK/mock-tool-verifier.sh" \
    EA_ALLOW_MUTATION=1 \
    bash "$WRAPPER" run "${BASE_ARGS[@]}" --evidence-dir "$EV_REALV" --acknowledge-opentofu-only >/dev/null 2>&1; then
    echo "FAIL: run succeeded with real bundle verifier on fake bundle" >&2; exit 1
fi
[[ ! -e "$EV_REALV" && ! -e "$CALLS_LOG" ]]

# Pre-existing evidence dir and symlink refused without deletion or harness call.
mkdir "$WORK/preexisting-ev"
touch "$WORK/preexisting-ev/sentinel"
ln -s "$WORK/preexisting-ev" "$WORK/symlink-ev"
for bad_ev in "$WORK/preexisting-ev" "$WORK/symlink-ev"; do
    if run_with_tool_env EA_ALLOW_MUTATION=1 bash "$WRAPPER" run "${BASE_ARGS[@]}" \
        --evidence-dir "$bad_ev" --acknowledge-opentofu-only >/dev/null 2>&1; then
        echo "FAIL: pre-existing/symlink evidence dir accepted" >&2; exit 1
    fi
done
[[ -f "$WORK/preexisting-ev/sentinel" && ! -e "$CALLS_LOG" ]]

# 4. Happy-path run (umask 077) and secret-hygiene check.
PG_URL="postgresql://user:SuperSecretPass@127.0.0.1/postgres"
EV_OK="$WORK/ev-happy"
( umask 077; run_with_tool_env EA_ALLOW_MUTATION=1 O3K_P13_7_PG_ADMIN_URL="$PG_URL" \
    bash "$WRAPPER" run "${BASE_ARGS[@]}" --evidence-dir "$EV_OK" --acknowledge-opentofu-only \
    >"$WORK/run.out" 2>"$WORK/run.err" )
[[ "$(stat -c '%a' "$EV_OK")" == "700" ]]
W_OK="$EV_OK/candidate-iac-witness.json"
[[ -f "$W_OK" ]]
grep -Fq 'SuperSecretPass' "$WORK/run.out" "$WORK/run.err" "$W_OK" && {
    echo "FAIL: PostgreSQL admin password leaked" >&2; exit 1; } || true

grep -F "O3K_P13_O3KD=$BUNDLE_REAL/bin/o3kd" "$CALLS_LOG" >/dev/null
grep -F "O3K_P13_NETWORK_BIN=$BUNDLE_REAL/bin/o3k-network" "$CALLS_LOG" >/dev/null
grep -F "O3K_P13_COMPUTE_BIN=$BUNDLE_REAL/bin/o3k-compute" "$CALLS_LOG" >/dev/null
grep -F "OUT=$EV_OK/p13-7-evidence.json" "$CALLS_LOG" >/dev/null
if grep -F 'target/debug' "$CALLS_LOG"; then echo "FAIL: target/debug passed to harness" >&2; exit 1; fi

python3 -B "$VALIDATOR" "$W_OK" --evidence-dir "$EV_OK" --bundle-dir "$BUNDLE"
python3 -B - "$W_OK" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["result"] == "PASS" and d["witness_passed"] is True
assert d["engines"] == {"opentofu": "PASS", "terraform": "NOT_RUN"}
assert d["terraform_evidence"] is None
assert len(d["excluded_unverified_resources"]) == 5
assert set(d["verified_resource_scope"]).isdisjoint(d["excluded_unverified_resources"])
assert d["not_spec_0052_evidence"] is True
assert d["pg_admin_url_supplied"] is True
assert d["runtime_posture"] == "p13-harness-spawned-daemons-from-verified-bundle-binaries"
PY

# Editing engines.terraform to PASS without evidence record fails validator.
sed 's/"terraform": "NOT_RUN"/"terraform": "PASS"/' "$W_OK" >"$WORK/evil-tf.json"
if python3 -B "$VALIDATOR" "$WORK/evil-tf.json" --evidence-dir "$EV_OK" >/dev/null 2>&1; then
    echo "FAIL: validator accepted terraform=PASS without evidence" >&2; exit 1
fi

# Separate real Terraform evidence record (opt-in) is bound and recorded.
TF_JSON="$WORK/tf-record.json"
printf '{"engine":"terraform","version":"1.9.8","status":"PASS"}\n' >"$TF_JSON"
TF_SHA="$(sha256sum "$TF_JSON" | awk '{print $1}')"
EV_TF="$WORK/ev-tf"
run_with_tool_env EA_ALLOW_MUTATION=1 bash "$WRAPPER" run "${BASE_ARGS[@]}" \
    --evidence-dir "$EV_TF" --acknowledge-opentofu-only \
    --terraform-evidence "$TF_JSON" --terraform-sha256 "$TF_SHA" >/dev/null 2>&1
python3 -B "$VALIDATOR" "$EV_TF/candidate-iac-witness.json" --evidence-dir "$EV_TF" >/dev/null
python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["engines"]["terraform"]=="PASS" and d["terraform_evidence"]["version"]=="1.9.8"' "$EV_TF/candidate-iac-witness.json"

# 5. Failure paths: harness rc=1 -> witness FAIL, default validator rc=2, forensic flag rc=0.
echo rc1 >"$WORK/mock-mode"
EV_FAIL="$WORK/ev-fail-rc1"
rc=0
run_with_tool_env EA_ALLOW_MUTATION=1 bash "$WRAPPER" run "${BASE_ARGS[@]}" \
    --evidence-dir "$EV_FAIL" --acknowledge-opentofu-only >/dev/null 2>&1 || rc=$?
[[ "$rc" -ne 0 ]]
python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["result"]=="FAIL" and d["witness_passed"] is False and d["engines"]["opentofu"]=="FAIL"' "$EV_FAIL/candidate-iac-witness.json"
rc=0; python3 -B "$VALIDATOR" "$EV_FAIL/candidate-iac-witness.json" --evidence-dir "$EV_FAIL" >/dev/null 2>&1 || rc=$?
[[ "$rc" -eq 2 ]]
python3 -B "$VALIDATOR" "$EV_FAIL/candidate-iac-witness.json" --allow-failed-record >/dev/null

# 6. Harness exits 0 but inner evidence misses R5 proof -> wrapper FAIL and validator rejects.
echo bad-evidence >"$WORK/mock-mode"
EV_BAD="$WORK/ev-bad-inner"
rc=0
run_with_tool_env EA_ALLOW_MUTATION=1 bash "$WRAPPER" run "${BASE_ARGS[@]}" \
    --evidence-dir "$EV_BAD" --acknowledge-opentofu-only >/dev/null 2>&1 || rc=$?
[[ "$rc" -eq 2 ]]
python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["result"]=="FAIL" and d["witness_passed"] is False' "$EV_BAD/candidate-iac-witness.json"
rc=0; python3 -B "$VALIDATOR" "$EV_BAD/candidate-iac-witness.json" --evidence-dir "$EV_BAD" >/dev/null 2>&1 || rc=$?
[[ "$rc" -eq 2 ]]

# 7. Inner evidence tampered after a passing run -> validator exits 2 (hash mismatch).
echo pass >"$WORK/mock-mode"
EV_TAMP="$WORK/ev-tamper"
run_with_tool_env EA_ALLOW_MUTATION=1 bash "$WRAPPER" run "${BASE_ARGS[@]}" \
    --evidence-dir "$EV_TAMP" --acknowledge-opentofu-only >/dev/null 2>&1
printf ' ' >>"$EV_TAMP/p13-7-evidence.json"
rc=0; python3 -B "$VALIDATOR" "$EV_TAMP/candidate-iac-witness.json" --evidence-dir "$EV_TAMP" >/dev/null 2>&1 || rc=$?
[[ "$rc" -eq 2 ]]

# Validator and upstream self-tests.
python3 -B "$VALIDATOR" --self-test
python3 -B "$P13_VALIDATOR" --self-test
[[ -z "$(find "$ROOT_DIR/scripts" "$ROOT_DIR/tests/ea-qualification" -name __pycache__ -print -quit)" ]]

echo "test-candidate-iac-witness.sh: PASS"
