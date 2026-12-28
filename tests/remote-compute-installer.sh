#!/usr/bin/env bash
# Issue #1425 / ADR-0194: remote `--role compute` installer orchestration tests.
# Runs without cargo, KVM, libvirt, or network access. Positive enrollment
# convergence uses a mocked `o3k enroll-remote` CLI boundary (never a mock of
# the installer's own validation logic).
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/packaging/remote-compute-enrollment.sh"

WORK="$(mktemp -d /tmp/o3k-remote-compute-test.XXXXXX)"
trap 'rm -rf -- "$WORK"' EXIT
WORK="$(cd "$WORK" && pwd -P)"
MY_UID="$(id -u)"
TOKEN_SECRET="tok_SECRET_1425_9f8e7d6c5b4a39281726354453627180"

# Fixture CA and host certificate (public test material only).
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/ca.key" \
  -out "$WORK/ca-src.pem" -days 1 -subj "/CN=O3K-Test-Controller-CA" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/agent.key" \
  -out "$WORK/fixture-cert.pem" -days 1 -subj "/CN=agent" >/dev/null 2>&1
CA_FILE="$WORK/ca.pem"
install -m 0444 "$WORK/ca-src.pem" "$CA_FILE"
ENDPOINT="https://controller.example.test:9443"

pass() { printf 'ok - %s\n' "$1"; }

expect_fail() { # expect_fail LABEL EXPECTED_SUBSTRING -- cmd...
  local label="$1" needle="$2"; shift 2
  local out rc=0
  out="$("$@" 2>&1)" || rc=$?
  if ((rc == 0)); then
    echo "FAIL: $label unexpectedly succeeded" >&2
    exit 1
  fi
  if [[ -n "$needle" && "$out" != *"$needle"* ]]; then
    echo "FAIL: $label failed without expected message '$needle': $out" >&2
    exit 1
  fi
  if [[ "$out" == *"$TOKEN_SECRET"* ]]; then
    echo "FAIL: $label leaked token bytes into output" >&2
    exit 1
  fi
}

# ── 1. install.sh admission: previously unreachable checks and endpoint rules ──
expect_fail "compute fake profile still rejected" "compute role requires the libvirt profile" \
  bash "$ROOT_DIR/packaging/install.sh" --role compute --profile fake
expect_fail "compute without agent-id" "--agent-id is required for compute role" \
  bash "$ROOT_DIR/packaging/install.sh" --role compute --profile libvirt
expect_fail "compute without controller-ca" "--controller-ca is required for compute role" \
  bash "$ROOT_DIR/packaging/install.sh" --role compute --profile libvirt --agent-id compute-a
if grep -Fq 'compute role is unavailable' "$ROOT_DIR/packaging/install.sh"; then
  echo "FAIL: stale compute role rejection still present in install.sh" >&2
  exit 1
fi
pass "install.sh compute hard rejection removed and agent-id/CA checks reachable"

# Root-owned fixtures for real `install.sh` early admission subprocess tests.
SUDO=()
if [[ $EUID -ne 0 ]]; then
  if sudo -n true >/dev/null 2>&1; then SUDO=(sudo -n); fi
fi
ROOT_FIX="$WORK/rootfix"
mkdir -p "$ROOT_FIX"
install -m 0444 "$WORK/ca-src.pem" "$ROOT_FIX/ca.pem"
printf '%s\n' "$TOKEN_SECRET" >"$ROOT_FIX/token"
chmod 0600 "$ROOT_FIX/token"
as_root() { if ((${#SUDO[@]})); then "${SUDO[@]}" "$@"; else "$@"; fi; }
if ((${#SUDO[@]})); then "${SUDO[@]}" chown root:root "$ROOT_FIX/ca.pem" "$ROOT_FIX/token"; fi

expect_install_admission_rejected() { # LABEL -- args...
  local label="$1"; shift 2
  local prefix="$WORK/adm-prefix-$RANDOM$RANDOM" data="$WORK/adm-data-$RANDOM$RANDOM"
  local cfg="$WORK/adm-cfg-$RANDOM$RANDOM" log="$WORK/adm-log-$RANDOM$RANDOM"
  local out rc=0
  out="$("${SUDO[@]}" bash "$ROOT_DIR/packaging/install.sh" --role compute --profile libvirt \
    --prefix "$prefix" --data-dir "$data" --config-dir "$cfg" --log-dir "$log" \
    --noninteractive "$@" 2>&1)" || rc=$?
  if ((rc == 0)); then
    echo "FAIL: install.sh $label unexpectedly succeeded" >&2
    exit 1
  fi
  if [[ "$out" == *"$TOKEN_SECRET"* ]]; then
    echo "FAIL: install.sh $label leaked token" >&2
    exit 1
  fi
  for path in "$prefix" "$data" "$cfg" "$log"; do
    if [[ -e "$path" ]]; then
      echo "FAIL: install.sh $label mutated host before failing: $path" >&2
      exit 1
    fi
  done
}

if [[ $EUID -eq 0 || ${#SUDO[@]} -gt 0 ]]; then
  expect_install_admission_rejected "missing token file" \
    --agent-id compute-a --controller-ca "$ROOT_FIX/ca.pem" --controller-endpoint "$ENDPOINT"
  as_root chmod 0644 "$ROOT_FIX/token"
  expect_install_admission_rejected "non-0600 token (0644)" \
    --agent-id compute-a --controller-ca "$ROOT_FIX/ca.pem" --controller-endpoint "$ENDPOINT" \
    --enrollment-token-file "$ROOT_FIX/token"
  as_root chmod 0600 "$ROOT_FIX/token"
  ln -s "$ROOT_FIX/token" "$ROOT_FIX/token-link"
  expect_install_admission_rejected "symlink token" \
    --agent-id compute-a --controller-ca "$ROOT_FIX/ca.pem" --controller-endpoint "$ENDPOINT" \
    --enrollment-token-file "$ROOT_FIX/token-link"
  (cd "$ROOT_FIX" && expect_install_admission_rejected "relative token" \
    --agent-id compute-a --controller-ca "$ROOT_FIX/ca.pem" --controller-endpoint "$ENDPOINT" \
    --enrollment-token-file token)
  expect_install_admission_rejected "relative CA" \
    --agent-id compute-a --controller-ca ca.pem --controller-endpoint "$ENDPOINT" \
    --enrollment-token-file "$ROOT_FIX/token"
  install -m 0666 "$WORK/ca-src.pem" "$ROOT_FIX/ca-insecure.pem"
  expect_install_admission_rejected "world-writable CA" \
    --agent-id compute-a --controller-ca "$ROOT_FIX/ca-insecure.pem" --controller-endpoint "$ENDPOINT" \
    --enrollment-token-file "$ROOT_FIX/token"
  install -m 0644 "$WORK/ca-src.pem" "$ROOT_FIX/ca-0644.pem"
  expect_install_admission_rejected "owner-writable CA" \
    --agent-id compute-a --controller-ca "$ROOT_FIX/ca-0644.pem" --controller-endpoint "$ENDPOINT" \
    --enrollment-token-file "$ROOT_FIX/token"
  expect_install_admission_rejected "missing explicit endpoint" \
    --agent-id compute-a --controller-ca "$ROOT_FIX/ca.pem" --enrollment-token-file "$ROOT_FIX/token"
  expect_install_admission_rejected "plaintext http endpoint" \
    --agent-id compute-a --controller-ca "$ROOT_FIX/ca.pem" --enrollment-token-file "$ROOT_FIX/token" \
    --controller-endpoint http://controller.example.test:9443
  expect_install_admission_rejected "endpoint with path" \
    --agent-id compute-a --controller-ca "$ROOT_FIX/ca.pem" --enrollment-token-file "$ROOT_FIX/token" \
    --controller-endpoint https://controller.example.test:9443/bootstrap
  mkdir -p "$ROOT_FIX/divergent-cfg"
  printf "O3K_INSTALL_ROLE=compute\nO3K_CONTROLLER_ENDPOINT='https://other.example.test:9443'\n" >"$ROOT_FIX/divergent-cfg/o3k-compute.env"
  # Pre-existing config dir is permitted as an input, but divergent role/endpoint fails closed.
  divergent_out="$("${SUDO[@]}" bash "$ROOT_DIR/packaging/install.sh" --role compute --profile libvirt \
    --prefix "$WORK/div-prefix" --data-dir "$WORK/div-data" --config-dir "$ROOT_FIX/divergent-cfg" \
    --log-dir "$WORK/div-log" --noninteractive --agent-id compute-a \
    --controller-ca "$ROOT_FIX/ca.pem" --controller-endpoint "$ENDPOINT" \
    --enrollment-token-file "$ROOT_FIX/token" 2>&1)" && {
    echo "FAIL: divergent endpoint accepted by install.sh" >&2; exit 1;
  }
  [[ "$divergent_out" == *"diverges from existing compute configuration"* ]] || {
    echo "FAIL: divergent config failed for unexpected reason: $divergent_out" >&2; exit 1;
  }
  [[ ! -e "$WORK/div-prefix" && ! -e "$WORK/div-data" ]]
  pass "install.sh rejects missing/non-0600/symlink/relative token, insecure CA, bad endpoint, divergent config before mutation"
else
  pass "SKIP: passwordless sudo unavailable; install.sh root-admission subprocess cases exercised via helper below"
fi

# ── 2. Helper-level token / CA / endpoint posture validation ──
T_DIR="$WORK/token-cases"
mkdir -p "$T_DIR"
printf '%s' "$TOKEN_SECRET" >"$T_DIR/good"
chmod 0600 "$T_DIR/good"
relative_token_check() { (cd "$1" && o3k_rc_validate_token_file good "$2"); }
relative_ca_check() { (cd "$1" && o3k_rc_validate_ca ca.pem "$2"); }
expect_fail "relative token rejected" "absolute non-root path" \
  relative_token_check "$T_DIR" "$MY_UID"
for bad_mode in 0644 0660 0400 0600; do
  cp "$T_DIR/good" "$T_DIR/mode-$bad_mode"
  chmod "$bad_mode" "$T_DIR/mode-$bad_mode"
done
chmod 4600 "$T_DIR/mode-0600" # setuid bit on 0600 must also fail exact-0600 check
for m in 0644 0660 0400; do
  expect_fail "token mode $m rejected" "exact mode 0600" o3k_rc_validate_token_file "$T_DIR/mode-$m" "$MY_UID"
done
expect_fail "setuid token rejected" "exact mode 0600" o3k_rc_validate_token_file "$T_DIR/mode-0600" "$MY_UID"
ln -s "$T_DIR/good" "$T_DIR/link"
expect_fail "symlink token rejected" "must not traverse symlinks" o3k_rc_validate_token_file "$T_DIR/link" "$MY_UID"
mkdir "$T_DIR/real-sub"
cp "$T_DIR/good" "$T_DIR/real-sub/tok"
chmod 0600 "$T_DIR/real-sub/tok"
ln -s "$T_DIR/real-sub" "$T_DIR/sub-link"
expect_fail "symlink parent of token rejected" "must not traverse symlinks" \
  o3k_rc_validate_token_file "$T_DIR/sub-link/tok" "$MY_UID"
expect_fail "missing token rejected" "regular non-symlink" o3k_rc_validate_token_file "$T_DIR/absent" "$MY_UID"
: >"$T_DIR/empty"; chmod 0600 "$T_DIR/empty"
expect_fail "empty token rejected" "non-empty" o3k_rc_validate_token_file "$T_DIR/empty" "$MY_UID"
python3 -c "open('$T_DIR/big','w').write('x'*4097)"; chmod 0600 "$T_DIR/big"
expect_fail "oversized token rejected" "4096" o3k_rc_validate_token_file "$T_DIR/big" "$MY_UID"
expect_fail "wrong-owner token rejected" "owned by uid" o3k_rc_validate_token_file "$T_DIR/good" "$((MY_UID + 1))"
o3k_rc_validate_token_file "$T_DIR/good" "$MY_UID" || { echo "FAIL: valid 0600 token rejected" >&2; exit 1; }
pass "token file ownership, exact-0600, symlink-chain, size, and path checks pass"

expect_fail "relative CA rejected" "absolute non-root path" relative_ca_check "$WORK" "$MY_UID"
install -m 0644 "$WORK/ca-src.pem" "$WORK/ca-0644-helper.pem"
expect_fail "0644 CA rejected" "read-only" o3k_rc_validate_ca "$WORK/ca-0644-helper.pem" "$MY_UID"
ln -s "$CA_FILE" "$WORK/ca-link.pem"
expect_fail "symlink CA rejected" "must not traverse symlinks" o3k_rc_validate_ca "$WORK/ca-link.pem" "$MY_UID"
printf 'not a certificate' >"$WORK/not-pem.pem"; chmod 0444 "$WORK/not-pem.pem"
expect_fail "malformed CA rejected" "PEM certificate" o3k_rc_validate_ca "$WORK/not-pem.pem" "$MY_UID"
o3k_rc_validate_ca "$CA_FILE" "$MY_UID" || { echo "FAIL: valid 0444 root-expected CA rejected" >&2; exit 1; }

for bad_ep in "http://controller.example.test:9443" "controller.example.test:9443" \
  "https://user:pw@controller.example.test:9443" "https://controller.example.test:9443/path" \
  "https://controller.example.test:9443?q=1" "https://controller.example.test:0" "https://controller.example.test:70000"; do
  expect_fail "endpoint $bad_ep rejected" "" o3k_rc_validate_endpoint "$bad_ep"
done
o3k_rc_validate_endpoint "$ENDPOINT"
pass "controller CA and canonical HTTPS endpoint validation pass"

# ── 3. Mocked canonical `o3k enroll-remote` convergence and retry ──
MOCK_BIN="$WORK/o3k-mock"
MOCK_STATE="$WORK/mock-state"
mkdir -p "$MOCK_STATE"
cat >"$MOCK_BIN" <<'MOCK'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ "${1:-}" == "enroll-remote" ]] || { echo "expected enroll-remote subcommand" >&2; exit 98; }
shift
cred_file="" out_dir="" agent_epoch="" agent_id="" controller="" server_ca=""
while (($#)); do
  case "$1" in
    --controller) controller="$2"; shift 2;;
    --credential-file) cred_file="$2"; shift 2;;
    --agent-id) agent_id="$2"; shift 2;;
    --agent-epoch) agent_epoch="$2"; shift 2;;
    --out-dir) out_dir="$2"; shift 2;;
    --server-ca-file) server_ca="$2"; shift 2;;
    --vcpus|--memory-mb|--disk-gb) shift 2;;
    *) echo "unexpected flag $1" >&2; exit 97;;
  esac
done
if [[ "$*" == *"tok_SECRET_1425"* ]]; then exit 96; fi
for arg in "$controller" "$cred_file" "$agent_epoch" "$agent_id" "$out_dir" "$server_ca"; do
  [[ "$arg" != *"tok_SECRET_1425"* ]] || exit 96
done
count_file="$MOCK_STATE/calls"
count=$(( $(cat "$count_file" 2>/dev/null || echo 0) + 1 ))
printf '%s' "$count" >"$count_file"
printf '%s\n' "$agent_epoch" >>"$MOCK_STATE/epochs"
if [[ ! -f "$out_dir/enrollment-key.pem" ]]; then
  umask 077
  printf 'MOCK-KEY-MATERIAL-%s\n' "$count" >"$out_dir/enrollment-key.pem"
  printf 'MOCK-CSR agent=%s epoch=%s\n' "$agent_id" "$agent_epoch" >"$out_dir/enrollment-request.pem"
fi
sha256sum "$out_dir/enrollment-request.pem" | awk '{print $1}' >>"$MOCK_STATE/csr-sha256s"
mode="$(cat "$MOCK_STATE/mode")"
if [[ "$mode" == fail-first && "$count" == 1 ]]; then
  # Unknown transport outcome after CSR generation; client never erases token.
  echo "simulated lost join response (canary diagnostic)" >&2
  exit 1
fi
if [[ "$mode" == pending-first && "$count" == 1 ]]; then
  printf '{"state":"unknown","grant_id":"g-pending"}\n'
  echo "join is pending or unknown; observe the operation by its durable identity" >&2
  exit 1
fi
[[ -f "$cred_file" ]] || { echo "credential file missing at mock boundary" >&2; exit 95; }
cp "$MOCK_FIXTURE_CERT" "$out_dir/enrollment-cert.pem"
# Mirror remote_enrollment_cli::erase_credential_file after completed join.
rm -f -- "$cred_file"
printf '{"grant_id":"11111111-2222-3333-4444-555555555555","state":"completed","provider_id":"provider-1","operation_id":"op-1","certificate_sha256":"%s"}\n' \
  "$(sha256sum "$out_dir/enrollment-cert.pem" | awk '{print $1}')"
MOCK
chmod 0755 "$MOCK_BIN"
export MOCK_STATE MOCK_FIXTURE_CERT="$WORK/fixture-cert.pem"

run_case_convergence() { # mode dir
  local mode="$1" dir="$2"
  mkdir -p "$dir/cfg" "$dir/data"
  printf '%s\n' "$TOKEN_SECRET" >"$dir/token"
  chmod 0600 "$dir/token"
  export MOCK_STATE="$dir/mock"
  mkdir -p "$MOCK_STATE"
  printf '%s' "$mode" >"$MOCK_STATE/mode"
  cp "$WORK/fixture-cert.pem" "$MOCK_STATE/fixture-cert.pem"
  export MOCK_FIXTURE_CERT="$MOCK_STATE/fixture-cert.pem"
}

# 3a. Lost response / crash before durable completion -> exact-tuple retry converges.
D1="$WORK/conv-fail"
run_case_convergence fail-first "$D1"
first_err="$D1/run1.err"
if o3k_rc_enroll --o3k-binary "$MOCK_BIN" --config-dir "$D1/cfg" --data-dir "$D1/data" \
    --endpoint "$ENDPOINT" --ca-file "$CA_FILE" --token-file "$D1/token" \
    --agent-id compute-b --expected-uid "$MY_UID" 2>"$first_err"; then
  echo "FAIL: first interrupted enrollment unexpectedly succeeded" >&2; exit 1
fi
[[ ! -e "$D1/data/remote-enrollment/result.json" ]] || { echo "FAIL: completion recorded on failed join" >&2; exit 1; }
[[ -f "$D1/token" && -f "$D1/data/remote-enrollment/identity/enrollment-key.pem" ]] || { echo "FAIL: retry state/token not preserved" >&2; exit 1; }
if grep -F "$TOKEN_SECRET" "$first_err" || grep -R -F "$TOKEN_SECRET" "$D1/data/remote-enrollment"; then
  echo "FAIL: token leaked into logs or durable enrollment state" >&2; exit 1
fi
# Retry WITHOUT passing --agent-epoch or --token-file path changes: epoch must come from disk.
o3k_rc_enroll --o3k-binary "$MOCK_BIN" --config-dir "$D1/cfg" --data-dir "$D1/data" \
  --endpoint "$ENDPOINT" --ca-file "$CA_FILE" --token-file "$D1/token" \
  --agent-id compute-b --expected-uid "$MY_UID" >/dev/null
[[ -f "$D1/data/remote-enrollment/result.json" && ! -e "$D1/token" ]] || { echo "FAIL: completed retry state or credential erasure wrong" >&2; exit 1; }
[[ "$(wc -l <"$D1/mock/epochs")" -eq 2 ]] || { echo "FAIL: expected two attempts" >&2; exit 1; }
[[ "$(uniq "$D1/mock/epochs" | wc -l)" -eq 1 ]] || { echo "FAIL: agent epoch changed across retry" >&2; exit 1; }
[[ "$(uniq "$D1/mock/csr-sha256s" | wc -l)" -eq 1 ]] || { echo "FAIL: CSR changed across retry" >&2; exit 1; }
pass "unknown join outcome retries with identical persisted epoch/CSR and completes once"

# Completed retry after client erased token file converges without calling mock again.
calls_before="$(cat "$D1/mock/calls")"
o3k_rc_enroll --o3k-binary "$MOCK_BIN" --config-dir "$D1/cfg" --data-dir "$D1/data" \
  --endpoint "$ENDPOINT" --ca-file "$CA_FILE" --token-file "$D1/token-does-not-exist" \
  --agent-id compute-b --expected-uid "$MY_UID" >/dev/null
[[ "$(cat "$D1/mock/calls")" == "$calls_before" ]] || { echo "FAIL: completed retry re-invoked join" >&2; exit 1; }
# Divergent completed identity must fail closed, never adopt/re-enroll silently.
expect_fail "divergent endpoint on completed enrollment" "diverges" \
  o3k_rc_enroll --o3k-binary "$MOCK_BIN" --config-dir "$D1/cfg" --data-dir "$D1/data" \
  --endpoint "https://other.example.test:9443" --ca-file "$CA_FILE" --token-file "$D1/token-does-not-exist" \
  --agent-id compute-b --expected-uid "$MY_UID"
expect_fail "changed epoch on completed enrollment" "diverges" \
  o3k_rc_preflight "$D1/cfg" "$D1/data" "$ENDPOINT" compute-b "$CA_FILE" "" "epoch-other" "$MY_UID"
pass "completed join retry converges without token or second join; divergent replay fails closed"

# 3b. Join 202 / explicit unknown outcome is never recorded as success.
D2="$WORK/conv-pending"
run_case_convergence pending-first "$D2"
if o3k_rc_enroll --o3k-binary "$MOCK_BIN" --config-dir "$D2/cfg" --data-dir "$D2/data" \
    --endpoint "$ENDPOINT" --ca-file "$CA_FILE" --token-file "$D2/token" \
    --agent-id compute-c --expected-uid "$MY_UID" >/dev/null 2>&1; then
  echo "FAIL: pending join returned success" >&2; exit 1
fi
[[ ! -e "$D2/data/remote-enrollment/result.json" ]] || { echo "FAIL: unknown join marked complete" >&2; exit 1; }
o3k_rc_enroll --o3k-binary "$MOCK_BIN" --config-dir "$D2/cfg" --data-dir "$D2/data" \
  --endpoint "$ENDPOINT" --ca-file "$CA_FILE" --token-file "$D2/token" \
  --agent-id compute-c --expected-uid "$MY_UID" >/dev/null
[[ "$(uniq "$D2/mock/epochs" | wc -l)" -eq 1 ]] || { echo "FAIL: pending retry changed epoch" >&2; exit 1; }
pass "explicit unknown/pending join outcome is never aliased to success"

# 3c. Divergent in-flight retry (endpoint, CA, epoch) rejected before calling mock.
D3="$WORK/conv-divergent"
run_case_convergence fail-first "$D3"
if o3k_rc_enroll --o3k-binary "$MOCK_BIN" --config-dir "$D3/cfg" --data-dir "$D3/data" \
    --endpoint "$ENDPOINT" --ca-file "$CA_FILE" --token-file "$D3/token" \
    --agent-id compute-d --expected-uid "$MY_UID" >/dev/null 2>&1; then
  echo "FAIL: expected attempt-1 failure" >&2; exit 1
fi
calls_d3="$(cat "$D3/mock/calls")"
expect_fail "divergent endpoint mid-attempt" "diverges" \
  o3k_rc_enroll --o3k-binary "$MOCK_BIN" --config-dir "$D3/cfg" --data-dir "$D3/data" \
  --endpoint "https://evil.example.test:9443" --ca-file "$CA_FILE" --token-file "$D3/token" \
  --agent-id compute-d --expected-uid "$MY_UID"
expect_fail "divergent epoch mid-attempt" "diverges" \
  o3k_rc_enroll --o3k-binary "$MOCK_BIN" --config-dir "$D3/cfg" --data-dir "$D3/data" \
  --endpoint "$ENDPOINT" --ca-file "$CA_FILE" --token-file "$D3/token" \
  --agent-id compute-d --agent-epoch other-epoch --expected-uid "$MY_UID"
install -m 0444 "$WORK/fixture-cert.pem" "$D3/other-ca.pem"
expect_fail "divergent CA mid-attempt" "diverges" \
  o3k_rc_enroll --o3k-binary "$MOCK_BIN" --config-dir "$D3/cfg" --data-dir "$D3/data" \
  --endpoint "$ENDPOINT" --ca-file "$D3/other-ca.pem" --token-file "$D3/token" \
  --agent-id compute-d --expected-uid "$MY_UID"
[[ "$(cat "$D3/mock/calls")" == "$calls_d3" ]] || { echo "FAIL: divergent retry reached join client" >&2; exit 1; }
pass "divergent in-flight endpoint/CA/epoch retries fail closed before client invocation"

# 3d. Token bytes never appear in mock argv, environment-visible flags, or logs.
if grep -R -F "$TOKEN_SECRET" "$D1/mock" "$D2/mock" "$D3/mock"; then
  echo "FAIL: token found in mock client argv/invocation records" >&2
  exit 1
fi
pass "token bytes never exposed in argv or logs"

# ── 4. Controller-local trust is never referenced or provisioned by compute path ──
compute_block="$(python3 - "$ROOT_DIR/packaging/install.sh" <<'PY'
from pathlib import Path
import sys
text = Path(sys.argv[1]).read_text()
start = text.index('if [[ "$ROLE" == compute ]]; then\n  # Remote EA compute role')
end = text.index('if [[ "$EA_INSTALL" == 1 && "$EA_INSTALL_STATE" == fresh ]]; then', start)
lines = [line for line in text[start:end].splitlines() if not line.lstrip().startswith('#')]
print("\n".join(lines))
PY
)"
for forbidden in installation-local-provision installation-local-verify installation-identity.json \
  installation-local.key enrollment-issuer.socket o3kd.service ownership.key storage-scope O3K_BOOTSTRAP_SECRET; do
  if [[ "$compute_block" == *"$forbidden"* ]]; then
    echo "FAIL: compute role branch references controller-local trust/authority: $forbidden" >&2
    exit 1
  fi
done
[[ ! -e "$D1/cfg/installation-identity.json" && ! -e "$D1/cfg/installation-local.key" ]] || {
  echo "FAIL: compute enrollment produced controller installation-local trust" >&2; exit 1;
}
pass "compute role branch never copies or provisions controller installation-local trust or starts o3kd/issuer"

bash -n "$ROOT_DIR/packaging/install.sh"
bash -n "$ROOT_DIR/packaging/remote-compute-enrollment.sh"
echo "remote compute installer tests passed"
