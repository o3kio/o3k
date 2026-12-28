#!/usr/bin/env bash
# Issue #1425 / ADR-0194: remote `--role compute` installer orchestration tests.
# Runs without cargo, KVM, libvirt, or network access. Positive enrollment
# convergence uses a mocked `o3k enroll-remote` CLI boundary (never a mock of
# the installer's own validation logic).
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/packaging/remote-compute-enrollment.sh"
source "$ROOT_DIR/packaging/config-env.sh"

WORK="$(mktemp -d /tmp/o3k-remote-compute-test.XXXXXX)"
trap 'rm -rf -- "$WORK"' EXIT
WORK="$(cd "$WORK" && pwd -P)"
MY_UID="$(id -u)"
TOKEN_SECRET="tok_SECRET_1425_9f8e7d6c5b4a39281726354453627180"

# Two distinct fixture CAs: HTTPS bootstrap CA vs controller gRPC server CA.
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/ca.key" \
  -out "$WORK/ca-src.pem" -days 1 -subj "/CN=O3K-Test-Bootstrap-CA" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/grpc-ca.key" \
  -out "$WORK/grpc-ca-src.pem" -days 1 -subj "/CN=O3K-Test-GRPC-CA" >/dev/null 2>&1
CA_FILE="$WORK/ca.pem"
install -m 0444 "$WORK/ca-src.pem" "$CA_FILE"
CONTROL_CA_FILE="$WORK/grpc-ca.pem"
install -m 0644 "$WORK/grpc-ca-src.pem" "$CONTROL_CA_FILE"
ENDPOINT="https://controller.example.test:9443"
CONTROL_EP="https://controller.example.test:50051"
SERVER_NAME="o3k-control-plane"

pass() { printf 'ok - %s\n' "$1"; }

expect_fail() { # expect_fail LABEL EXPECTED_SUBSTRING cmd...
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

# ── F1/L7 (help): usage documents the three distinct trust inputs and flags ──
help_text="$(bash "$ROOT_DIR/packaging/install.sh" --help)"
for token in --enrollment-token-file --controller-ca --compute-control-endpoint \
  --compute-control-ca --compute-server-name O3K_COMPUTE_CONTROL_ADDR "/etc/o3k/tls/ca.pem" \
  "enrollment-credential create"; do
  [[ "$help_text" == *"$token"* ]] || { echo "FAIL: --help omits $token" >&2; exit 1; }
done
pass "install.sh --help documents all remote compute flags and distinct trust inputs"

# ── 1. install.sh admission: previously unreachable checks and endpoint rules ──
expect_fail "compute fake profile still rejected" "compute role requires the libvirt profile" \
  bash "$ROOT_DIR/packaging/install.sh" --role compute --profile fake
expect_fail "compute without agent-id" "--agent-id is required for compute role" \
  bash "$ROOT_DIR/packaging/install.sh" --role compute --profile libvirt
expect_fail "compute without controller-ca" "--controller-ca is required for compute role" \
  bash "$ROOT_DIR/packaging/install.sh" --role compute --profile libvirt --agent-id compute-a
expect_fail "compute without compute-control-endpoint" "--compute-control-endpoint is required for compute role" \
  bash "$ROOT_DIR/packaging/install.sh" --role compute --profile libvirt --agent-id compute-a \
  --controller-ca "$CA_FILE"
expect_fail "compute without compute-control-ca" "--compute-control-ca is required for compute role" \
  bash "$ROOT_DIR/packaging/install.sh" --role compute --profile libvirt --agent-id compute-a \
  --controller-ca "$CA_FILE" --compute-control-endpoint "$CONTROL_EP"
if grep -Fq 'compute role is unavailable' "$ROOT_DIR/packaging/install.sh"; then
  echo "FAIL: stale compute role rejection still present in install.sh" >&2
  exit 1
fi
pass "install.sh compute hard rejection removed and all required compute flags reachable"

SUDO=()
if [[ $EUID -ne 0 ]]; then
  if sudo -n true >/dev/null 2>&1; then SUDO=(sudo -n); fi
fi
as_root() { if ((${#SUDO[@]})); then "${SUDO[@]}" "$@"; else "$@"; fi; }

ROOT_FIX="$WORK/rootfix"
mkdir -p "$ROOT_FIX"
install -m 0444 "$WORK/ca-src.pem" "$ROOT_FIX/ca.pem"
install -m 0644 "$WORK/grpc-ca-src.pem" "$ROOT_FIX/control-ca.pem"
printf '%s\n' "$TOKEN_SECRET" >"$ROOT_FIX/token"
chmod 0600 "$ROOT_FIX/token"
if ((${#SUDO[@]})); then "${SUDO[@]}" chown root:root "$ROOT_FIX/ca.pem" "$ROOT_FIX/control-ca.pem" "$ROOT_FIX/token"; fi

BASE_ARGS=(--agent-id compute-a --controller-ca "$ROOT_FIX/ca.pem" \
  --enrollment-token-file "$ROOT_FIX/token" --controller-endpoint "$ENDPOINT" \
  --compute-control-endpoint "$CONTROL_EP" --compute-control-ca "$ROOT_FIX/control-ca.pem")

expect_install_admission_rejected() { # LABEL -- args... (later duplicate flags override BASE_ARGS)
  local label="$1"; shift
  local prefix="$WORK/adm-prefix-$RANDOM$RANDOM" data="$WORK/adm-data-$RANDOM$RANDOM"
  local cfg="$WORK/adm-cfg-$RANDOM$RANDOM" log="$WORK/adm-log-$RANDOM$RANDOM"
  local out rc=0
  out="$("${SUDO[@]}" bash "$ROOT_DIR/packaging/install.sh" --role compute --profile libvirt \
    --prefix "$prefix" --data-dir "$data" --config-dir "$cfg" --log-dir "$log" \
    --noninteractive "${BASE_ARGS[@]}" "$@" 2>&1)" || rc=$?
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
  expect_install_admission_rejected "missing token file" --enrollment-token-file "$ROOT_FIX/missing-token"
  as_root chmod 0644 "$ROOT_FIX/token"
  expect_install_admission_rejected "non-0600 token (0644)"
  as_root chmod 0600 "$ROOT_FIX/token"
  ln -s "$ROOT_FIX/token" "$ROOT_FIX/token-link"
  expect_install_admission_rejected "symlink token" --enrollment-token-file "$ROOT_FIX/token-link"
  (cd "$ROOT_FIX" && expect_install_admission_rejected "relative token" --enrollment-token-file token)
  expect_install_admission_rejected "relative CA" --controller-ca ca.pem
  install -m 0666 "$WORK/ca-src.pem" "$ROOT_FIX/ca-insecure.pem"
  expect_install_admission_rejected "world-writable CA" --controller-ca "$ROOT_FIX/ca-insecure.pem"
  install -m 0664 "$WORK/grpc-ca-src.pem" "$ROOT_FIX/control-ca-groupwrite.pem"
  expect_install_admission_rejected "group-writable compute control CA" --compute-control-ca "$ROOT_FIX/control-ca-groupwrite.pem"
  expect_install_admission_rejected "userinfo bootstrap endpoint" --controller-endpoint "https://user@controller.example.test:9443"
  expect_install_admission_rejected "trailing-dot bootstrap host" --controller-endpoint "https://controller.example.test.:9443"
  expect_install_admission_rejected "plaintext http endpoint" --controller-endpoint http://controller.example.test:9443
  expect_install_admission_rejected "endpoint with path" --controller-endpoint https://controller.example.test:9443/bootstrap
  expect_install_admission_rejected "control endpoint without port" --compute-control-endpoint https://controller.example.test
  expect_install_admission_rejected "control endpoint with path" --compute-control-endpoint https://controller.example.test:50051/grpc
  for bad_gb in 0 00 1.5; do
    out_env="$("${SUDO[@]}" env O3K_COMPUTE_MAX_DISK_GB="$bad_gb" bash "$ROOT_DIR/packaging/install.sh" \
      --role compute --profile libvirt --prefix "$WORK/disk-p-$bad_gb" --data-dir "$WORK/disk-d" \
      --config-dir "$WORK/disk-c" --log-dir "$WORK/disk-l" "${BASE_ARGS[@]}" 2>&1)" && {
      echo "FAIL: O3K_COMPUTE_MAX_DISK_GB=$bad_gb accepted" >&2; exit 1; }
    [[ "$out_env" == *"positive integer >= 1"* && ! -e "$WORK/disk-p-$bad_gb" ]] || { echo "FAIL: disk=$bad_gb failure wrong: $out_env" >&2; exit 1; }
  done

  # Missing explicit controller endpoint: run without --controller-endpoint from base.
  no_ep_out="$("${SUDO[@]}" bash "$ROOT_DIR/packaging/install.sh" --role compute --profile libvirt \
    --prefix "$WORK/noep-p" --data-dir "$WORK/noep-d" --config-dir "$WORK/noep-c" --log-dir "$WORK/noep-l" \
    --noninteractive --agent-id compute-a --controller-ca "$ROOT_FIX/ca.pem" \
    --enrollment-token-file "$ROOT_FIX/token" --compute-control-endpoint "$CONTROL_EP" \
    --compute-control-ca "$ROOT_FIX/control-ca.pem" 2>&1)" && {
    echo "FAIL: missing explicit endpoint accepted" >&2; exit 1; }
  [[ "$no_ep_out" == *"--controller-endpoint is required"* && ! -e "$WORK/noep-p" ]] || {
    echo "FAIL: missing explicit endpoint failed wrong: $no_ep_out" >&2; exit 1; }

  mkdir -p "$ROOT_FIX/divergent-cfg"
  printf "O3K_INSTALL_ROLE=compute\nO3K_CONTROLLER_ENDPOINT='https://other.example.test:9443'\n" >"$ROOT_FIX/divergent-cfg/o3k-compute.env"
  divergent_out="$("${SUDO[@]}" bash "$ROOT_DIR/packaging/install.sh" --role compute --profile libvirt \
    --prefix "$WORK/div-prefix" --data-dir "$WORK/div-data" --config-dir "$ROOT_FIX/divergent-cfg" \
    --log-dir "$WORK/div-log" --noninteractive "${BASE_ARGS[@]}" 2>&1)" && {
    echo "FAIL: divergent endpoint accepted by install.sh" >&2; exit 1;
  }
  [[ "$divergent_out" == *"diverges from existing compute configuration"* && ! -e "$WORK/div-prefix" ]] || {
    echo "FAIL: divergent config failed for unexpected reason: $divergent_out" >&2; exit 1;
  }
  pass "install.sh rejects insecure token/CA/endpoint/disk_gb/divergent config before any mutation"
fi

# ── 2. Helper-level token / CA / endpoint / server-name posture validation ──
T_DIR="$WORK/token-cases"
mkdir -p "$T_DIR"
printf '%s' "$TOKEN_SECRET" >"$T_DIR/good"
chmod 0600 "$T_DIR/good"
relative_token_check() { (cd "$1" && o3k_rc_validate_token_file good "$2"); }
relative_ca_check() { (cd "$1" && o3k_rc_validate_ca ca.pem "$2"); }
expect_fail "relative token rejected" "absolute non-root path" relative_token_check "$T_DIR" "$MY_UID"
for m in 0644 0660 0400; do
  cp "$T_DIR/good" "$T_DIR/mode-$m"; chmod "$m" "$T_DIR/mode-$m"
  expect_fail "token mode $m rejected" "exact mode 0600" o3k_rc_validate_token_file "$T_DIR/mode-$m" "$MY_UID"
done
cp "$T_DIR/good" "$T_DIR/mode-setuid"; chmod 4600 "$T_DIR/mode-setuid"
expect_fail "setuid token rejected" "exact mode 0600" o3k_rc_validate_token_file "$T_DIR/mode-setuid" "$MY_UID"
ln -s "$T_DIR/good" "$T_DIR/link"
expect_fail "symlink token rejected" "must not traverse symlinks" o3k_rc_validate_token_file "$T_DIR/link" "$MY_UID"
mkdir "$T_DIR/real-sub"; cp "$T_DIR/good" "$T_DIR/real-sub/tok"; chmod 0600 "$T_DIR/real-sub/tok"
ln -s "$T_DIR/real-sub" "$T_DIR/sub-link"
expect_fail "symlink parent of token rejected" "must not traverse symlinks" o3k_rc_validate_token_file "$T_DIR/sub-link/tok" "$MY_UID"
expect_fail "missing token rejected" "regular non-symlink" o3k_rc_validate_token_file "$T_DIR/absent" "$MY_UID"
: >"$T_DIR/empty"; chmod 0600 "$T_DIR/empty"
expect_fail "empty token rejected" "non-empty" o3k_rc_validate_token_file "$T_DIR/empty" "$MY_UID"
python3 -c "open('$T_DIR/big','w').write('x'*4097)"; chmod 0600 "$T_DIR/big"
expect_fail "oversized token rejected" "4096" o3k_rc_validate_token_file "$T_DIR/big" "$MY_UID"
expect_fail "wrong-owner token rejected" "owned by uid" o3k_rc_validate_token_file "$T_DIR/good" "$((MY_UID + 1))"
o3k_rc_validate_token_file "$T_DIR/good" "$MY_UID"
pass "token file ownership, exact-0600, symlink-chain, size, and path checks pass"

expect_fail "relative CA rejected" "absolute non-root path" relative_ca_check "$WORK" "$MY_UID"
install -m 0644 "$WORK/ca-src.pem" "$WORK/ca-0644-helper.pem"
expect_fail "0644 bootstrap CA rejected (must be read-only for enroll-remote)" "read-only" o3k_rc_validate_ca "$WORK/ca-0644-helper.pem" "$MY_UID"
ln -s "$CA_FILE" "$WORK/ca-link.pem"
expect_fail "symlink CA rejected" "must not traverse symlinks" o3k_rc_validate_ca "$WORK/ca-link.pem" "$MY_UID"
printf 'not a certificate' >"$WORK/not-pem.pem"; chmod 0444 "$WORK/not-pem.pem"
expect_fail "malformed CA rejected" "PEM certificate" o3k_rc_validate_ca "$WORK/not-pem.pem" "$MY_UID"
o3k_rc_validate_ca "$CA_FILE" "$MY_UID"

# Compute control CA: 0644 allowed (controller's /etc/o3k/tls/ca.pem mode), group write rejected.
o3k_rc_validate_control_ca "$CONTROL_CA_FILE" "$MY_UID"
install -m 0660 "$WORK/grpc-ca-src.pem" "$WORK/grpc-0660.pem"
expect_fail "group-writable control CA rejected" "group/world-writable" o3k_rc_validate_control_ca "$WORK/grpc-0660.pem" "$MY_UID"
relative_ctl_ca_check() { (cd "$WORK" && o3k_rc_validate_control_ca grpc-ca.pem "$MY_UID"); }
expect_fail "relative control CA rejected" "absolute non-root path" relative_ctl_ca_check

for bad_ep in "http://controller.example.test:9443" "controller.example.test:9443" \
  "https://user@controller.example.test:9443" "https://user:pw@controller.example.test:9443" \
  "https://example.com.:9443" "https://example..com:9443" "https://.example.com:9443" \
  "https://-bad.example.com:9443" "https://bad-.example.com:9443" "https://exa mple.com:9443" \
  "https://[::gg]:9443" "https://[::1]:9443/" "https://controller.example.test:9443/path" \
  "https://controller.example.test:9443?q=1" "https://controller.example.test:9443#frag" \
  "https://controller.example.test:9443:" "https://controller.example.test:0" "https://controller.example.test:70000" \
  "https://999.1.1.1:9443" "https://0x7f000001:9443" "https://0x7f.1:9443" "https://123:9443" "https://example.123:9443"; do
  expect_fail "bootstrap endpoint $bad_ep rejected" "" o3k_rc_validate_endpoint "$bad_ep"
done
o3k_rc_validate_endpoint "$ENDPOINT"
o3k_rc_validate_endpoint "https://controller.example.com:9443"
o3k_rc_validate_endpoint "https://host1:9443"
o3k_rc_validate_endpoint "https://[2001:db8::10]:9443"
for bad_cep in "https://controller.example.test" "https://controller.example.test:50051/" \
  "https://u@controller.example.test:50051" "https://example.com.:50051" "http://h:50051" "https://h:0" \
  "https://999.1.1.1:50051" "https://0x7f000001:50051" "https://0x7f.1:50051" "https://123:50051" \
  "https://0x7f.0x7f:50051" "https://host.123:50051"; do
  expect_fail "control endpoint $bad_cep rejected" "" o3k_rc_validate_control_endpoint "$bad_cep"
done
o3k_rc_validate_control_endpoint "$CONTROL_EP"
o3k_rc_validate_control_endpoint "https://[::1]:50051"

for bad_sn in "bad name" "trailing.dot." "evil/name" "-lead.example.com" "a..b.com" ""; do
  expect_fail "server name $bad_sn rejected" "" o3k_rc_validate_server_name "$bad_sn"
done
o3k_rc_validate_server_name "$SERVER_NAME"
pass "bootstrap endpoint, control endpoint, server name, and both CA validators pass (L7 cross-checked with validate_remote_controller)"

# Controller O3K_COMPUTE_CONTROL_ADDR python guard: extract exact shipped heredoc and exercise.
controller_guard_py="$(python3 - "$ROOT_DIR/packaging/install.sh" <<'PY'
from pathlib import Path
import sys
s = Path(sys.argv[1]).read_text()
anchor = 'python3 - "$O3K_COMPUTE_CONTROL_ADDR" "${O3K_EA_REMOTE_COMPUTE:-0}" <<\'PY\' || exit 2\n'
i = s.index(anchor) + len(anchor)
j = s.index('\nPY\n', i)
print(s[i:j])
PY
)"
run_ctl_guard() { python3 -c "$controller_guard_py" "$1" "$2"; }
run_ctl_guard 127.0.0.1:50051 0
run_ctl_guard 10.10.0.5:50051 1
expect_fail "non-loopback bind without opt-in fails" "O3K_EA_REMOTE_COMPUTE=1" run_ctl_guard 10.10.0.5:50051 0
expect_fail "DNS bind address rejected" "numeric" run_ctl_guard controller.example.com:50051 1
expect_fail "bad bind port rejected" "port" run_ctl_guard 10.10.0.5:99999 1
grep -Fq 'O3K_COMPUTE_CONTROL_ADDR' crates/o3k-config/src/lib.rs
grep -Fq 'DEFAULT_COMPUTE_CONTROL_ADDR: &str = "127.0.0.1:50051"' crates/o3k-config/src/types.rs
grep -Fq 'WebPkiClientVerifier::builder' crates/o3k-compute-agent/src/service.rs
pass "controller compute gRPC bind defaults to loopback, non-loopback opt-in is explicit, and mTLS stays mandatory"

# ── 3. Mocked canonical `o3k enroll-remote` convergence, retry, and recovery ──
MOCK_BIN="$WORK/o3k-mock"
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
for arg in "$@" "$controller" "$cred_file" "$agent_epoch" "$agent_id" "$out_dir" "$server_ca"; do
  [[ "$arg" != *"tok_SECRET_1425"* ]] || { echo "token leaked into mock argv" >&2; exit 96; }
done
[[ "$cred_file" != *"tok_SECRET_1425"* ]] || exit 96
count_file="$MOCK_STATE/calls"
count=$(( $(cat "$count_file" 2>/dev/null || echo 0) + 1 ))
printf '%s' "$count" >"$count_file"
printf '%s\n' "$agent_epoch" >>"$MOCK_STATE/epochs"
if [[ ! -f "$out_dir/enrollment-key.pem" ]]; then
  umask 077
  openssl req -new -newkey rsa:2048 -nodes -keyout "$out_dir/enrollment-key.pem" \
    -out "$out_dir/enrollment-request.pem" -subj "/CN=$agent_id" \
    -addext "subjectAltName=URI:urn:o3k:compute:agent:$agent_id,URI:urn:o3k:compute:epoch:$agent_epoch" >/dev/null 2>&1
  chmod 0600 "$out_dir/enrollment-key.pem"
fi
sha256sum "$out_dir/enrollment-request.pem" | awk '{print $1}' >>"$MOCK_STATE/csr-sha256s"
mode="$(cat "$MOCK_STATE/mode")"
if [[ "$mode" == fail-first && "$count" == 1 ]]; then
  echo "simulated lost join response (canary diagnostic)" >&2
  exit 1
fi
if [[ "$mode" == cert-then-fail && "$count" == 1 ]]; then
  openssl x509 -req -in "$out_dir/enrollment-request.pem" \
    -CA "$MOCK_FIXTURE_CA" -CAkey "$MOCK_FIXTURE_KEY" -CAserial "$MOCK_STATE/ca.srl" -CAcreateserial \
    -days 1 -sha256 -out "$out_dir/enrollment-cert.pem" \
    -extfile <(printf 'subjectAltName=URI:urn:o3k:compute:agent:%s,URI:urn:o3k:compute:epoch:%s\n' "$agent_id" "$agent_epoch") >/dev/null 2>&1
  chmod 0644 "$out_dir/enrollment-cert.pem"
  echo "simulated network loss during mTLS join after certificate issue" >&2
  exit 1
fi
if [[ "$mode" == pending-first && "$count" == 1 ]]; then
  printf '{"state":"unknown","grant_id":"g-pending"}\n'
  echo "join is pending or unknown; observe the operation by its durable identity" >&2
  exit 1
fi
[[ -f "$cred_file" ]] || { echo "credential file missing at mock boundary" >&2; exit 95; }
openssl x509 -req -in "$out_dir/enrollment-request.pem" \
  -CA "$MOCK_FIXTURE_CA" -CAkey "$MOCK_FIXTURE_KEY" -CAserial "$MOCK_STATE/ca.srl" -CAcreateserial \
  -days 1 -sha256 -out "$out_dir/enrollment-cert.pem" \
  -extfile <(printf 'subjectAltName=URI:urn:o3k:compute:agent:%s,URI:urn:o3k:compute:epoch:%s\n' "$agent_id" "$agent_epoch") >/dev/null 2>&1
chmod 0644 "$out_dir/enrollment-cert.pem"
cert_sha="$(openssl x509 -in "$out_dir/enrollment-cert.pem" -outform DER | sha256sum | awk '{print $1}')"
# Mirror remote_enrollment_cli::erase_credential_file after completed join (line 734).
rm -f -- "$cred_file"
printf '{"grant_id":"11111111-2222-3333-4444-555555555555","state":"completed","provider_id":"provider-1","operation_id":"op-1","certificate_sha256":"%s"}\n' "$cert_sha"
MOCK
chmod 0755 "$MOCK_BIN"
export MOCK_FIXTURE_CA="$WORK/ca-src.pem" MOCK_FIXTURE_KEY="$WORK/ca.key"

rc_enroll_dir() { # dir token_file [extra flags...]
  local d="$1" tok="$2"; shift 2
  o3k_rc_enroll --o3k-binary "$MOCK_BIN" --config-dir "$d/cfg" --data-dir "$d/data" \
    --endpoint "$ENDPOINT" --control-endpoint "$CONTROL_EP" --control-ca-file "$CONTROL_CA_FILE" \
    --server-name "$SERVER_NAME" --ca-file "$CA_FILE" --token-file "$tok" \
    --agent-id compute-b --expected-uid "$MY_UID" "$@"
}

init_case() { # mode dir
  local mode="$1" dir="$2"
  mkdir -p "$dir/cfg" "$dir/data" "$dir/mock"
  printf '%s\n' "$TOKEN_SECRET" >"$dir/token"
  chmod 0600 "$dir/token"
  printf '%s' "$mode" >"$dir/mock/mode"
  export MOCK_STATE="$dir/mock"
}

# 3a. Lost response -> exact-tuple retry converges.
D1="$WORK/conv-fail"
init_case fail-first "$D1"
export MOCK_STATE="$D1/mock"
expect_fail "first interrupted enrollment fails" "" rc_enroll_dir "$D1" "$D1/token"
[[ ! -e "$D1/data/remote-enrollment/result.json" ]] || { echo "FAIL: completion recorded on failed join" >&2; exit 1; }
[[ -f "$D1/token" && -f "$D1/data/remote-enrollment/identity/enrollment-key.pem" ]] || { echo "FAIL: retry state/token not preserved" >&2; exit 1; }
rc_enroll_dir "$D1" "$D1/token" >/dev/null
[[ -f "$D1/data/remote-enrollment/result.json" && ! -e "$D1/token" ]] || { echo "FAIL: completed retry state or credential erasure wrong" >&2; exit 1; }
[[ "$(wc -l <"$D1/mock/epochs")" -eq 2 ]] || { echo "FAIL: expected two attempts" >&2; exit 1; }
[[ "$(uniq "$D1/mock/epochs" | wc -l)" -eq 1 ]] || { echo "FAIL: agent epoch changed across retry" >&2; exit 1; }
[[ "$(uniq "$D1/mock/csr-sha256s" | wc -l)" -eq 1 ]] || { echo "FAIL: CSR changed across retry" >&2; exit 1; }
if grep -R -F "$TOKEN_SECRET" "$D1/mock" "$D1/data/remote-enrollment"; then
  echo "FAIL: token leaked into mock argv or durable state" >&2; exit 1
fi
pass "unknown join outcome retries with identical persisted epoch/CSR and completes once"

calls_before="$(cat "$D1/mock/calls")"
rc_enroll_dir "$D1" "$D1/token-does-not-exist" >/dev/null
[[ "$(cat "$D1/mock/calls")" == "$calls_before" ]] || { echo "FAIL: completed retry re-invoked join" >&2; exit 1; }
expect_fail "divergent endpoint on completed enrollment" "diverges" \
  rc_enroll_dir "$D1" "$D1/token-does-not-exist" --endpoint "https://other.example.test:9443"
expect_fail "divergent control endpoint on completed enrollment" "diverges" \
  rc_enroll_dir "$D1" "$D1/token-does-not-exist" --control-endpoint "https://other.example.test:50051"
pass "completed join retry converges without token or second join; divergent replay fails closed"

# 3b. Join 202 / explicit unknown outcome never marked completed.
D2="$WORK/conv-pending"
init_case pending-first "$D2"
expect_fail "pending-first attempt returns non-zero" "" rc_enroll_dir "$D2" "$D2/token"
[[ ! -e "$D2/data/remote-enrollment/result.json" ]] || { echo "FAIL: unknown join marked complete" >&2; exit 1; }
rc_enroll_dir "$D2" "$D2/token" >/dev/null
[[ "$(uniq "$D2/mock/epochs" | wc -l)" -eq 1 ]] || { echo "FAIL: pending retry changed epoch" >&2; exit 1; }
pass "explicit unknown/pending join outcome is never aliased to success"

# 3c. Divergent in-flight endpoint/control-endpoint/control-CA/server-name/epoch rejected before client.
D3="$WORK/conv-divergent"
init_case fail-first "$D3"
expect_fail "attempt-1 fails" "" rc_enroll_dir "$D3" "$D3/token"
calls_d3="$(cat "$D3/mock/calls")"
expect_fail "divergent endpoint mid-attempt" "diverges" rc_enroll_dir "$D3" "$D3/token" --endpoint "https://evil.example.test:9443"
expect_fail "divergent control endpoint mid-attempt" "compute_control_endpoint" rc_enroll_dir "$D3" "$D3/token" --control-endpoint "https://evil.example.test:50051"
install -m 0444 "$WORK/grpc-ca-src.pem" "$D3/other-ca.pem"
install -m 0444 "$WORK/ca-src.pem" "$D3/other-ctl-ca.pem"
expect_fail "divergent CA mid-attempt" "ca_sha256" rc_enroll_dir "$D3" "$D3/token" --ca-file "$D3/other-ca.pem"
expect_fail "divergent control CA mid-attempt" "compute_control_ca_sha256" rc_enroll_dir "$D3" "$D3/token" --control-ca-file "$D3/other-ctl-ca.pem"
expect_fail "divergent server name mid-attempt" "compute_server_name" rc_enroll_dir "$D3" "$D3/token" --server-name other-san.example.test
expect_fail "divergent epoch mid-attempt" "agent_epoch" rc_enroll_dir "$D3" "$D3/token" --agent-epoch other-epoch
[[ "$(cat "$D3/mock/calls")" == "$calls_d3" ]] || { echo "FAIL: divergent retry reached join client" >&2; exit 1; }
pass "divergent in-flight endpoint/control-endpoint/CA/server-name/epoch retries fail closed before client invocation"

# 3d. M5 fault window (a): client exited 0 + erased token + last-client-result.json
# durably persisted, wrapper crashed BEFORE result.json atomic rename. The
# post-crash disk state is byte-identical to removing result.json after a
# successful helper run that already persisted last-client-result.json.
DA="$WORK/fault-window-a"
init_case ok "$DA"
rc_enroll_dir "$DA" "$DA/token" >/dev/null
st="$DA/data/remote-enrollment"
[[ -f "$st/last-client-result.json" && ! -e "$DA/token" ]] || { echo "FAIL: setup for window (a) wrong" >&2; exit 1; }
rm -f -- "$st/result.json"
calls_a="$(cat "$DA/mock/calls")"
# Retry without token file path at all: must recover provider_id/grant_id from durable client result.
rc_enroll_dir "$DA" "" >/dev/null
[[ -f "$st/result.json" ]] || { echo "FAIL: window (a) recovery did not write result.json" >&2; exit 1; }
[[ "$(python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); print(r["provider_id"], r["operation_id"], r["recovery"])' "$st/result.json")" == "provider-1 op-1 client-result-after-erased-credential" ]] || {
  echo "FAIL: window (a) recovery lost provider/operation identity" >&2; exit 1;
}
[[ "$(cat "$DA/mock/calls")" == "$calls_a" ]] || { echo "FAIL: window (a) recovery re-ran client" >&2; exit 1; }
pass "M5 window (a): token erased + last-client-result.json persisted recovers exact provider/grant IDs without token or client re-run"

# 3e. Required (a): token ABSENT + valid key/cert/CSR but NO durable exit-0
# last-client-result.json -> NEVER completed. This is exactly the dangerous
# state after remote_enrollment_cli writes enrollment-cert.pem BEFORE join.
DB="$WORK/no-false-completed"
init_case ok "$DB"
rc_enroll_dir "$DB" "$DB/token" >/dev/null
st="$DB/data/remote-enrollment"
rm -f -- "$st/result.json" "$st/last-client-result.json"
# Remove token to represent post-join/lost-token operator state without client exit-0 proof.
rm -f -- "$DB/token"
key_before="$(sha256sum "$st/identity/enrollment-key.pem")"
cert_before="$(sha256sum "$st/identity/enrollment-cert.pem")"
csr_before="$(sha256sum "$st/identity/enrollment-request.pem")"
calls_b="$(cat "$DB/mock/calls")"
err_a="$(rc_enroll_dir "$DB" "" 2>&1)" && { echo "FAIL: bare identity + absent token falsely completed" >&2; exit 1; }
[[ "$err_a" == *"unproven"* && "$err_a" == *"fresh mode-0600"* ]] || { echo "FAIL: bare identity refusal lacks explicit credential guidance: $err_a" >&2; exit 1; }
[[ ! -e "$st/result.json" ]] || { echo "FAIL: result.json written without join proof" >&2; exit 1; }
[[ "$(sha256sum "$st/identity/enrollment-key.pem")" == "$key_before" \
  && "$(sha256sum "$st/identity/enrollment-cert.pem")" == "$cert_before" \
  && "$(sha256sum "$st/identity/enrollment-request.pem")" == "$csr_before" ]] || {
  echo "FAIL: non-destructive refusal mutated key/CSR/cert" >&2; exit 1;
}
[[ "$(cat "$DB/mock/calls")" == "$calls_b" ]] || { echo "FAIL: tokenless bare-identity path invoked client" >&2; exit 1; }
pass "round-3 (a): bare key/cert/CSR + absent token + no client exit-0 proof never writes completed and preserves identity"

# 3f. Required (b): EXPLICIT nonexistent --enrollment-token-file path + bare
# identity -> nonzero refusal (token path only accepted as missing on
# already-proven durable join completion / durable exit-0 client result).
err_b="$(rc_enroll_dir "$DB" "$DB/explicit-nonexistent-token" 2>&1)" && { echo "FAIL: explicit nonexistent token path accepted" >&2; exit 1; }
[[ "$err_b" == *"enrollment token file does not exist and durable join completion is unproven"* ]] || {
  echo "FAIL: explicit missing token refusal message unclear: $err_b" >&2; exit 1;
}
[[ ! -e "$st/result.json" && "$(cat "$DB/mock/calls")" == "$calls_b" ]] || { echo "FAIL: case (b) wrote state or called client" >&2; exit 1; }

# Exact reviewer reproduction: cert issued (enrollment-cert.pem written by
# client), network-fail during mTLS join -> wrapper exits nonzero and writes
# NO result.json / NO last-client-result.json; token file lost/removed by
# operator or explicit nonexistent path must NOT produce completed. Then a
# FRESH mode-0600 token file re-presented by the operator resumes with the
# SAME key/CSR/epoch and server replay converges.
DR="$WORK/repro-issue-then-netfail"
init_case cert-then-fail "$DR"
expect_fail "attempt-1 post-issue join network failure" "" rc_enroll_dir "$DR" "$DR/token"
st="$DR/data/remote-enrollment"
[[ -f "$st/identity/enrollment-cert.pem" && ! -e "$st/result.json" && ! -e "$st/last-client-result.json" ]] || {
  echo "FAIL: post-issue pre-join failure setup wrong" >&2; exit 1;
}
rm -f -- "$DR/token"
expect_fail "post-issue network-fail + absent token never completes" "unproven" rc_enroll_dir "$DR" ""
expect_fail "post-issue network-fail + nonexistent token path never completes" "does not exist" rc_enroll_dir "$DR" "$DR/missing"
[[ ! -e "$st/result.json" ]] || { echo "FAIL: unproven join marked completed in reviewer repro" >&2; exit 1; }
# Operator obtains a fresh credential for the SAME host enrollment into a new 0600 file.
printf '%s\n' "$TOKEN_SECRET" >"$DR/fresh-token"
chmod 0600 "$DR/fresh-token"
rc_enroll_dir "$DR" "$DR/fresh-token" >/dev/null
[[ -f "$st/result.json" && ! -e "$DR/fresh-token" ]] || { echo "FAIL: fresh credential did not converge" >&2; exit 1; }
[[ "$(uniq "$DR/mock/epochs" | wc -l)" -eq 1 ]] || { echo "FAIL: resumed enrollment changed epoch" >&2; exit 1; }
[[ "$(uniq "$DR/mock/csr-sha256s" | wc -l)" -eq 1 ]] || { echo "FAIL: resumed enrollment changed CSR" >&2; exit 1; }
pass "round-3 reviewer repro: issued-but-unjoined cert never completes; fresh credential resumes identical epoch/CSR to completed join"

# Required (c): token ABSENT (or explicitly nonexistent path) + valid
# fsync-persisted last-client-result.json + matching identity -> tokenless
# recovery succeeds using durable exit-0 proof (also covered by window (a)).
cc_calls_before="$(cat "$DA/mock/calls")"
rm -f -- "$DA/data/remote-enrollment/result.json"
rc_enroll_dir "$DA" "$DA/nonexistent-after-erase" >/dev/null
[[ -f "$DA/data/remote-enrollment/result.json" ]] || { echo "FAIL: explicit nonexistent token + valid client exit-0 proof did not recover" >&2; exit 1; }
[[ "$(cat "$DA/mock/calls")" == "$cc_calls_before" ]] || { echo "FAIL: valid tokenless recovery re-ran client" >&2; exit 1; }
pass "round-3 (c): token absent or nonexistent path + valid durable last-client-result.json recovers successfully"

# Cross-check negative: durable exit-0 last-client-result.json exists but
# local identity was substituted/corrupted -> cross-check fails closed without
# rewriting completion and without mutating identity.
DD="$WORK/recovery-crosscheck-mismatch"
init_case ok "$DD"
rc_enroll_dir "$DD" "$DD/token" >/dev/null
st="$DD/data/remote-enrollment"
rm -f -- "$st/result.json"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$DD/other.key" -out "$DD/other.pem" -days 1 -subj "/CN=other" >/dev/null 2>&1
cp "$DD/other.pem" "$st/identity/enrollment-cert.pem"
expect_fail "tokenless recovery rejects mismatched local cert vs client result" "do not correspond" rc_enroll_dir "$DD" ""
[[ ! -e "$st/result.json" ]] || { echo "FAIL: mismatched cross-check wrote completed result.json" >&2; exit 1; }
if grep -R -Fq 'verified-local-identity-after-erased-credential' "$ROOT_DIR/packaging" "$st"; then
  echo "FAIL: misleading identity-only recovery label still exists" >&2; exit 1
fi
pass "tokenless recovery cross-checks identity against durable client proof and never emits identity-only label"

# Fresh missing token with NO durable identity or client output fails closed.
DN="$WORK/fault-no-evidence"
mkdir -p "$DN/cfg" "$DN/data"
expect_fail "missing token with no recoverable evidence rejected" "unproven" \
  rc_enroll_dir "$DN" "$DN/missing-token"
pass "fresh missing-token state without proof fails closed with credential re-presentation guidance"

# ── 4. H5 runtime directories & polkit rule (both non-root/mock and source-checked root modes) ──
RT_DATA="$WORK/rt-data"
mkdir -p "$RT_DATA"
chmod 0755 "$RT_DATA"
o3k_rc_prepare_runtime "$RT_DATA" 0
[[ "$(stat -c '%a' "$RT_DATA")" == 711 ]] || { echo "FAIL: DATA_DIR mode != 0711" >&2; exit 1; }
[[ "$(stat -c '%a' "$RT_DATA/compute")" == 2710 ]] || { echo "FAIL: COMPUTE_DATA_DIR mode != 2710" >&2; exit 1; }
[[ "$(stat -c '%a' "$RT_DATA/compute/image-cache")" == 2770 ]] || { echo "FAIL: image-cache mode != 2770" >&2; exit 1; }
[[ "$(stat -c '%a' "$RT_DATA/compute/image-cache/overlays")" == 2770 ]] || { echo "FAIL: overlays mode != 2770" >&2; exit 1; }
o3k_rc_install_polkit_rule "$ROOT_DIR/packaging/50-o3k-libvirt.rules" "$WORK/polkit/rules.d/50-o3k-libvirt.rules"
[[ "$(stat -c '%a' "$WORK/polkit/rules.d/50-o3k-libvirt.rules")" == 644 ]] && cmp -s "$ROOT_DIR/packaging/50-o3k-libvirt.rules" "$WORK/polkit/rules.d/50-o3k-libvirt.rules"
grep -Fq 'chown -R o3k-compute:kvm "$compute_dir"' packaging/remote-compute-enrollment.sh
grep -Fq 'install -d -o o3k-compute -g kvm -m 2770' packaging/remote-compute-enrollment.sh
pass "H5 runtime directory modes (0711/2710/2770) and polkit rule installation verified"

# ── 5. L7 config ledger matches controller format and uninstall coverage ──
LC="$WORK/ledger-cfg"
mkdir -p "$LC/tls"
cp "$CONTROL_CA_FILE" "$LC/tls/ca.pem"
cp "$DB/data/remote-enrollment/identity/enrollment-cert.pem" "$LC/tls/agent.pem"
cp "$DB/data/remote-enrollment/identity/enrollment-key.pem" "$LC/tls/agent-key.pem"
chmod 0640 "$LC/tls/agent-key.pem"
printf 'compute-b\n' >"$LC/tls/agent-id"
printf 'abc123\n' >"$LC/tls/agent-fingerprint"
printf 'O3K_INSTALL_ROLE=compute\nO3K_COMPUTE_AGENT_EPOCH=%s\n' "$(cat "$DB/data/remote-enrollment/agent-epoch")" >"$LC/o3k-compute.env"
chmod 0600 "$LC/o3k-compute.env"
o3k_rc_write_compute_ledger "$LC"
o3k_verify_config_ledger "$LC"
[[ "$(stat -c '%a' "$LC/.o3k-config-files")" == 600 ]] || { echo "FAIL: ledger mode != 0600" >&2; exit 1; }
# Tamper detection via strict validator:
cp "$LC/o3k-compute.env" "$LC/saved.env"
printf 'O3K_INSTALL_ROLE=changed\n' >>"$LC/o3k-compute.env"
expect_fail "ledger catches modified compute env" "operator-modified" o3k_verify_config_ledger "$LC"
mv "$LC/saved.env" "$LC/o3k-compute.env"
o3k_verify_config_ledger "$LC"
grep -Fq 'o3k-compute.env' packaging/uninstall.sh
grep -Fq 'config_file_owned "tls/$file"' packaging/uninstall.sh
grep -Eq 'for file in ca\.pem server\.pem server-key\.pem agent\.pem agent-key\.pem agent-id agent-fingerprint' packaging/uninstall.sh
pass "L7 compute CONFIG_FILE_LEDGER passes o3k_verify_config_ledger, rejects tamper, and maps to uninstall ledger keys"

# ── 6. C2 bundle completeness: sourced helpers in make-release & packaging-bundle & SHA256SUMS ──
python3 - "$ROOT_DIR" <<'PY'
from pathlib import Path
import re, sys
root = Path(sys.argv[1])
inst = (root / "packaging/install.sh").read_text()
sourced = set(re.findall(r'source\s+"\$ROOT_DIR/packaging/([A-Za-z0-9._-]+\.sh)"', inst))
sourced.update(re.findall(r'source\s+"\$\(dirname "\$0"\)/([A-Za-z0-9._-]+\.sh)"', inst))
assert "remote-compute-enrollment.sh" in sourced, sourced
mr = (root / "packaging/make-release.sh").read_text()
pb = (root / "tests/packaging-bundle.sh").read_text()
loop_body = pb[pb.index("for file in"):pb.index("; do", pb.index("for file in"))]
for name in sorted(sourced):
    assert f'"$ROOT_DIR/packaging/{name}"' in mr, f"{name} missing from make-release.sh"
    assert re.search(rf"(?<![A-Za-z0-9_.-]){re.escape(name)}(?![A-Za-z0-9_.-])", loop_body), f"{name} missing from packaging-bundle.sh"
print(f"bundle lists contain all {len(sourced)} sourced packaging helpers: {sorted(sourced)}")
PY

# Simulate make-release's packaging file copy and global SHA256SUMS rule and
# prove remote-compute-enrollment.sh lands inside the verified SHA256SUMS set.
python3 - "$ROOT_DIR" "$WORK" <<'PY'
from pathlib import Path
import shutil, subprocess, sys
root, work = Path(sys.argv[1]), Path(sys.argv[2])
mr = (root / "packaging/make-release.sh").read_text()
import re
names = set()
for line in mr.splitlines():
    if line.startswith("cp ") and '"$OUT_DIR/packaging/"' in line:
        names.update(re.findall(r'"\$ROOT_DIR/packaging/([A-Za-z0-9._-]+)"', line))
bundle = work / "sim-bundle"
(bundle / "packaging").mkdir(parents=True)
(bundle / "manifest.json").write_text('{"version":"test"}\n')
for name in sorted(names):
    src = root / "packaging" / name
    if src.is_file():
        shutil.copy2(src, bundle / "packaging" / name)
assert (bundle / "packaging" / "remote-compute-enrollment.sh").is_file()
subprocess.run(["bash", "-c", 'find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS'], cwd=bundle, check=True)
sums = (bundle / "SHA256SUMS").read_text()
assert "  ./packaging/remote-compute-enrollment.sh" in sums, sums
subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=bundle, check=True, capture_output=True)
print("simulated bundle SHA256SUMS covers and verifies remote-compute-enrollment.sh")
PY

# ── 7. Compute TLS/env uses control CA/endpoint/server name, never controller trust ──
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
[[ "$compute_block" == *'"$COMPUTE_CONTROL_CA:ca.pem:0644"'* ]] || { echo "FAIL: tls/ca.pem not sourced from COMPUTE_CONTROL_CA" >&2; exit 1; }
[[ "$compute_block" != *'"$CONTROLLER_CA:ca.pem:'* ]] || { echo "FAIL: bootstrap controller-ca still used as gRPC tls/ca.pem" >&2; exit 1; }
for required in 'O3K_COMPUTE_CONTROL_ENDPOINT=%q' 'O3K_COMPUTE_SERVER_NAME=%q' 'o3k_rc_prepare_runtime' 'o3k_rc_write_compute_ledger' 'o3k_rc_install_polkit_rule' 'o3k_verify_config_ledger'; do
  [[ "$compute_block" == *"$required"* ]] || { echo "FAIL: compute branch missing $required" >&2; exit 1; }
done
grep -Fq '"O3K_COMPUTE_CONTROL_ENDPOINT=$CONTROLLER_ENDPOINT"' "$ROOT_DIR/packaging/install.sh"
pass "C2/C3 compute branch wires gRPC control CA/endpoint/server-name separately and touches no controller-local trust"

# ── 8. REGRESSION (round 3 item 1 class): execute REAL staged install.sh past
# preflight THROUGH enrollment/publish/service-decision boundary and exit 0.
# Catches unbound variables like `--memory-mb "$memory_mb"` under `set -u`.
STAGE="$WORK/full-stage"
mkdir -p "$STAGE/packaging" "$STAGE/scripts" "$STAGE/bin"
for f in install.sh remote-compute-enrollment.sh installer-transaction.sh ea-storage-admission.sh \
  config-env.sh reset.sh uninstall.sh diagnose.sh bootstrap-certs.sh bootstrap-testlab.sh \
  o3kd.service o3k-compute.service 50-o3k-libvirt.rules backup-trust.example.json; do
  cp "$ROOT_DIR/packaging/$f" "$STAGE/packaging/$f"
done
# Stub only preflight.sh (KVM/libvirt host gate) in the staged tree; install.sh and all helpers are real.
printf '#!/usr/bin/env bash\nexit 0\n' >"$STAGE/packaging/preflight.sh"
chmod 0755 "$STAGE/packaging/preflight.sh"
cp "$ROOT_DIR/scripts/generate-passwords.sh" "$STAGE/scripts/generate-passwords.sh"
chmod 0755 "$STAGE/scripts/generate-passwords.sh"
for b in o3kd-stub o3k-compute-stub; do
  printf '#!/usr/bin/env bash\nexit 0\n' >"$STAGE/bin/$b"
  chmod 0755 "$STAGE/bin/$b"
done
# Test-only fixture CA files must be readable by the unprivileged sandbox uid.
chmod 0644 "$WORK/ca.key" "$WORK/ca-src.pem"
FULL_RUN="$WORK/full-run"
mkdir -p "$FULL_RUN"
chmod 0711 "$WORK"
install -m 0444 "$WORK/ca-src.pem" "$FULL_RUN/bootstrap-ca.pem"
install -m 0644 "$WORK/grpc-ca-src.pem" "$FULL_RUN/control-ca.pem"
printf '%s\n' "$TOKEN_SECRET" >"$FULL_RUN/token"
chmod 0600 "$FULL_RUN/token"
FULL_MOCK_STATE="$FULL_RUN/mock-state"
mkdir -p "$FULL_MOCK_STATE"
printf 'ok' >"$FULL_MOCK_STATE/mode"
chmod -R a+rwX "$FULL_MOCK_STATE"

MOCK_SYSTEMCTL_DIR="$WORK/mock-systemctl-bin"
mkdir -p "$MOCK_SYSTEMCTL_DIR"
cat >"$MOCK_SYSTEMCTL_DIR/systemctl" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"${SYSTEMCTL_LOG_FILE:-/dev/null}"
exit 0
SH
chmod 0755 "$MOCK_SYSTEMCTL_DIR/systemctl"

run_full_installer() {
  local args=(
    "$STAGE/packaging/install.sh"
    --role compute --profile libvirt --noninteractive
    --prefix "$FULL_RUN/prefix" --data-dir "$FULL_RUN/data"
    --config-dir "$FULL_RUN/config" --log-dir "$FULL_RUN/log"
    --binary "$STAGE/bin/o3kd-stub" --compute-binary "$STAGE/bin/o3k-compute-stub"
    --o3k-binary "$MOCK_BIN"
    --agent-id compute-full --agent-epoch epoch-full-1
    --controller-endpoint "$ENDPOINT" --controller-ca "$FULL_RUN/bootstrap-ca.pem"
    --compute-control-endpoint "$CONTROL_EP" --compute-control-ca "$FULL_RUN/control-ca.pem"
    --compute-server-name "$SERVER_NAME" --enrollment-token-file "$FULL_RUN/token"
  )
  local envs=(
    "MOCK_STATE=$FULL_MOCK_STATE" "MOCK_FIXTURE_CA=$MOCK_FIXTURE_CA"
    "MOCK_FIXTURE_KEY=$MOCK_FIXTURE_KEY" "PATH=$MOCK_SYSTEMCTL_DIR:$PATH"
    "SYSTEMCTL_LOG_FILE=$FULL_RUN/systemctl.log"
  )
  if [[ $EUID -eq 0 ]]; then
    # Run the non-root custom-path install as unprivileged nobody so no host
    # users/chown/systemd/polkit paths are touched; chown fixture tree to nobody.
    chown -R 65534:65534 "$FULL_RUN" "$STAGE"
    chmod 0755 "$STAGE" "$STAGE/packaging" "$STAGE/scripts"
    setpriv --reuid=65534 --regid=65534 --clear-groups env "${envs[@]}" bash -u "${args[@]}"
  else
    env "${envs[@]}" bash -u "${args[@]}"
  fi
}
full_out="$(run_full_installer 2>&1)" || {
  echo "FAIL: real staged install.sh --role compute did not exit 0:" >&2
  printf '%s\n' "$full_out" >&2
  exit 1
}
FC="$FULL_RUN/config"
FD="$FULL_RUN/data"
grep -Fq "O3K_COMPUTE_CONTROL_ENDPOINT=$CONTROL_EP" "$FC/o3k-compute.env" || { echo "FAIL: env missing O3K_COMPUTE_CONTROL_ENDPOINT" >&2; exit 1; }
grep -Fq "O3K_COMPUTE_SERVER_NAME=$SERVER_NAME" "$FC/o3k-compute.env" || { echo "FAIL: env missing O3K_COMPUTE_SERVER_NAME" >&2; exit 1; }
cmp -s "$FC/tls/ca.pem" "$FULL_RUN/control-ca.pem" || { echo "FAIL: tls/ca.pem is not byte-identical to --compute-control-ca" >&2; exit 1; }
if cmp -s "$FC/tls/ca.pem" "$FULL_RUN/bootstrap-ca.pem"; then
  echo "FAIL: tls/ca.pem wrongly equals --controller-ca bootstrap CA" >&2
  exit 1
fi
o3k_verify_config_ledger "$FC" || { echo "FAIL: full install config ledger failed verification" >&2; exit 1; }
[[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["state"])' "$FD/remote-enrollment/result.json")" == completed ]] || {
  echo "FAIL: full install result.json state is not completed" >&2; exit 1;
}
[[ "$(cat "$FD/compute/agent-id")" == compute-full ]] || { echo "FAIL: COMPUTE_DATA_DIR/agent-id mismatch" >&2; exit 1; }
if [[ -s "$FULL_RUN/systemctl.log" ]] && grep -Eq 'o3kd\.service|enrollment-issuer' "$FULL_RUN/systemctl.log"; then
  echo "FAIL: full compute install touched o3kd or issuer services" >&2
  exit 1
fi
pass "round-3 regression: real staged install.sh --role compute under bash -u exits 0 through enrollment/publish with correct CA, env, and ledger"

bash -n "$ROOT_DIR/packaging/install.sh"
bash -n "$ROOT_DIR/packaging/remote-compute-enrollment.sh"
bash -n "$ROOT_DIR/packaging/make-release.sh"
bash -n "$ROOT_DIR/tests/packaging-bundle.sh"
echo "remote compute installer tests passed"
