#!/usr/bin/env bash
# Mock-harness contract tests for ea-remote-campaign-install.sh (#1432).
# Executes the real orchestrator and its real remote bash bodies against a
# dependency-injected fake ea-testlab transport, per-guest filesystem sandboxes,
# fake bundle scripts, and real openssl certificates. Never touches host LVM,
# block devices, KVM, or real SSH.
set -Eeuo pipefail
umask 077

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ORCH="${ORCH_OVERRIDE:-$ROOT_DIR/tests/ea-qualification/ea-remote-campaign-install.sh}"
bash -n "$ORCH"
[[ -x "$ORCH" ]] || chmod +x "$ORCH"

WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT
chmod 700 "$WORK"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

mkdir -p "$WORK/certs" "$WORK/mock-bin" "$WORK/sandboxes" "$WORK/logs" "$WORK/tmp-base" "$WORK/campaign"
CERTS="$WORK/certs"
MOCK_BIN="$WORK/mock-bin"
SANDBOXES="$WORK/sandboxes"
LOGS="$WORK/logs"

gen_ca() {
  local name=$1 cn=$2
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$cn" \
    -keyout "$CERTS/$name-key.pem" -out "$CERTS/$name.pem" >/dev/null 2>"$WORK/openssl.log" || { cat "$WORK/openssl.log" >&2; return 1; }
  chmod 0600 "$CERTS/$name-key.pem"
}
gen_ca https-ca 'O3K test HTTPS CA'
gen_ca grpc-ca 'O3K test gRPC CA'
gen_ca client-ca 'O3K test client CA'

# Server certificate valid for controller management IP 10.253.240.10.
gen_server() {
  local name=$1 san_ip=$2 san_dns=${3:-}
  openssl req -newkey rsa:2048 -nodes -subj "/CN=${san_dns:-$san_ip}" \
    -keyout "$CERTS/$name-key.pem" -out "$WORK/$name.csr" >/dev/null 2>"$WORK/openssl.log" || { cat "$WORK/openssl.log" >&2; return 1; }
  chmod 0600 "$CERTS/$name-key.pem"
  local ext=$'basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName='
  if [[ -n "$san_dns" ]]; then
    ext+="DNS:$san_dns,IP:$san_ip"
  else
    ext+="IP:$san_ip"
  fi
  printf '%s\n' "$ext" >"$WORK/$name.ext"
  openssl x509 -req -in "$WORK/$name.csr" -CA "$CERTS/https-ca.pem" -CAkey "$CERTS/https-ca-key.pem" \
    -CAcreateserial -days 1 -extfile "$WORK/$name.ext" -out "$CERTS/$name.pem" >/dev/null 2>&1
}
gen_server server-good 10.253.240.10
gen_server server-wrong 10.253.240.99
cp "$CERTS/server-good.pem" "$CERTS/server.pem"
cp "$CERTS/server-good-key.pem" "$CERTS/server-key.pem"

# Stage controller-side TLS paths inside controller guest a sandbox (paths on
# guest a are /etc/o3k/remote-tls/... and mapped by fake transport).
CTRL_TLS_SANDBOX="$SANDBOXES/a/etc/o3k/remote-tls"
mkdir -p "$CTRL_TLS_SANDBOX"
cp "$CERTS/server.pem" "$CTRL_TLS_SANDBOX/server.pem"
cp "$CERTS/server-key.pem" "$CTRL_TLS_SANDBOX/server-key.pem"
cp "$CERTS/client-ca.pem" "$CTRL_TLS_SANDBOX/client-ca.pem"
chmod 0600 "$CTRL_TLS_SANDBOX/server-key.pem"

# Build a valid-shaped EA release archive with stub packaging entry points.
BUNDLE_SRC="$WORK/bundle-src/o3k-camp-test"
mkdir -p "$BUNDLE_SRC/packaging" "$BUNDLE_SRC/bin"
for b in o3kd o3k o3k-compute; do
  printf '#!/usr/bin/env bash\nexit 0\n' >"$BUNDLE_SRC/bin/$b"
  chmod 0755 "$BUNDLE_SRC/bin/$b"
done
cat >"$BUNDLE_SRC/manifest.json" <<'JSON'
{"profile_id":"o3k-early-access-v1","installation_security_profile":"early-access-v1","installation_authority":"installation-local"}
JSON
printf 'stub sums\n' >"$BUNDLE_SRC/SHA256SUMS"

cat >"$BUNDLE_SRC/packaging/verify-release-bundle.sh" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ -f "$1/manifest.json" ]] || exit 1
exit 0
SH
printf '#!/usr/bin/env bash\nexit 0\n' >"$BUNDLE_SRC/packaging/ea-preflight.sh"
printf '#!/usr/bin/env bash\nexit 0\n' >"$BUNDLE_SRC/packaging/preflight.sh"
cat >"$BUNDLE_SRC/packaging/ea-storage-admission.sh" <<'SH'
o3k_check_raw_storage_device() {
  [[ "$1" == /dev/vdb || "$1" == /dev/vdb* ]] || return 1
  printf '%s\n' "$1" >>"${MOCK_GUEST_ROOT:?}/storage-checks.log"
  return 0
}
SH
cat >"$BUNDLE_SRC/packaging/bootstrap-certs.sh" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
out=/etc/o3k/tls
while (($#)); do
  case "$1" in --output-dir) out=$2; shift 2;; *) shift;; esac
done
mkdir -p "$out"
cp "${MOCK_FIXTURE_CA:?}" "$out/ca.pem"
SH

cat >"$BUNDLE_SRC/packaging/install.sh" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
role='' aid='' bep='' cep='' ca_https='' ca_grpc='' tok='' epoch=''
args=("$@")
while (($#)); do
  case "$1" in
    --role) role=$2; shift 2;;
    --agent-id) aid=$2; shift 2;;
    --controller-endpoint) bep=$2; shift 2;;
    --compute-control-endpoint) cep=$2; shift 2;;
    --controller-ca) ca_https=$2; shift 2;;
    --compute-control-ca) ca_grpc=$2; shift 2;;
    --enrollment-token-file) tok=$2; shift 2;;
    --agent-epoch) epoch=$2; shift 2;;
    --profile|--release-artifact-sha256|--binary|--compute-binary|--o3k-binary|--compute-server-name) shift 2;;
    *) shift;;
  esac
done
g=${MOCK_GUEST_ROOT:?}
python3 - "$g/install.jsonl" "$role" "$aid" "$bep" "$cep" "$ca_https" "$ca_grpc" "$tok" "$epoch" -- "${args[@]}" <<'PY'
import hashlib, json, os, pathlib, sys
out = pathlib.Path(sys.argv[1])
vals = sys.argv[2:10]
argv_rest = sys.argv[11:]
role, aid, bep, cep, cah, cag, tok, epoch = vals
rec = {
    'role': role, 'agent_id': aid, 'controller_endpoint': bep,
    'compute_control_endpoint': cep, 'controller_ca': cah, 'compute_control_ca': cag,
    'token_file': tok, 'agent_epoch': epoch,
    'argv': argv_rest, 'ea_remote_enrollment': os.environ.get('O3K_EA_REMOTE_ENROLLMENT'),
    'ea_remote_compute': os.environ.get('O3K_EA_REMOTE_COMPUTE'),
    'compute_control_addr': os.environ.get('O3K_COMPUTE_CONTROL_ADDR'),
    'listen_addr': os.environ.get('O3K_REMOTE_ENROLLMENT_LISTEN_ADDR'),
    'cidrs': os.environ.get('O3K_REMOTE_ENROLLMENT_MANAGEMENT_CIDRS'),
    'tls_cert_env': os.environ.get('O3K_REMOTE_ENROLLMENT_TLS_SERVER_CERTIFICATE'),
    'tls_key_env': os.environ.get('O3K_REMOTE_ENROLLMENT_TLS_SERVER_PRIVATE_KEY'),
    'tls_ca_env': os.environ.get('O3K_REMOTE_ENROLLMENT_TLS_CLIENT_CA'),
    'lvm_vg_env': os.environ.get('O3K_LVM_VOLUME_GROUP'),
}
if role == 'compute' and os.path.isfile(cah) and os.path.isfile(cag):
    rec['ca_https_sha'] = hashlib.sha256(pathlib.Path(cah).read_bytes()).hexdigest()
    rec['ca_grpc_sha'] = hashlib.sha256(pathlib.Path(cag).read_bytes()).hexdigest()
with out.open('a') as f:
    f.write(json.dumps(rec, sort_keys=True) + '\n')
PY

if [[ "$role" == controller ]]; then
  [[ "${O3K_EA_REMOTE_ENROLLMENT:-}" == 1 && "${O3K_EA_REMOTE_COMPUTE:-}" == 1 ]] || { echo 'controller missing opt-in env' >&2; exit 21; }
  [[ -n "${O3K_COMPUTE_CONTROL_ADDR:-}" && -n "${O3K_REMOTE_ENROLLMENT_MANAGEMENT_CIDRS:-}" ]] || exit 22
  mkdir -p "$g/etc/o3k"
  printf 'O3K_BOOTSTRAP_SECRET=mock-local-bootstrap-secret\n' >"$g/etc/o3k/o3kd.env"
  chmod 0600 "$g/etc/o3k/o3kd.env"
  touch "$g/controller-installed.marker"
  exit 0
fi

[[ "$role" == compute ]] || exit 23
if [[ -n "${MOCK_FAIL_LETTER:-}" && "${MOCK_LETTER:-}" == "${MOCK_FAIL_LETTER}" ]]; then
  echo "injected compute failure on $MOCK_LETTER" >&2
  exit 42
fi
[[ -n "$bep" && -n "$cep" && "$bep" != "$cep" ]] || exit 24
[[ -f "$ca_https" && "$(stat -c %a "$ca_https")" == 444 ]] || { echo 'https ca not 0444' >&2; exit 25; }
[[ -f "$ca_grpc" && ! "$ca_https" -ef "$ca_grpc" ]] || exit 26
! cmp -s "$ca_https" "$ca_grpc" || { echo 'bootstrap and gRPC CA bytes identical' >&2; exit 27; }
[[ -f "$tok" && ! -L "$tok" && "$(stat -c %a "$tok")" == 600 && -s "$tok" ]] || { echo 'bad token file' >&2; exit 28; }
tok_mode=$(stat -c %a "$tok")
tok_sha=$(sha256sum "$tok" | awk '{print $1}')
printf '%s %s\n' "$tok_mode" "$tok_sha" >>"$g/token-observations.log"
# Simulate enroll-remote erasing compute credential on completed join.
rm -f -- "$tok"
mkdir -p "$g/var/lib/o3k/remote-enrollment"
python3 - "$g/var/lib/o3k/remote-enrollment/result.json" "$aid" "$bep" "$cep" <<'PY'
import json, sys
p, aid, bep, cep = sys.argv[1:]
json.dump({'state': 'completed', 'agent_id': aid, 'provider_id': f'provider-uuid-{aid}',
           'controller_endpoint': bep, 'compute_control_endpoint': cep,
           'certificate_sha256': 'a' * 64}, open(p, 'w'))
PY
exit 0
SH

for f in verify-release-bundle.sh ea-preflight.sh preflight.sh bootstrap-certs.sh install.sh; do
  chmod 0755 "$BUNDLE_SRC/packaging/$f"
done
BUNDLE="$WORK/bundle.tar.gz"
tar -czf "$BUNDLE" -C "$WORK/bundle-src" ./o3k-camp-test
BUNDLE_SHA=$(sha256sum "$BUNDLE" | awk '{print $1}')
INSTALLER_SHA=$(sha256sum "$BUNDLE_SRC/packaging/install.sh" | awk '{print $1}')

# Fake storage verifier (replaces host libvirt/qemu-img inspection in unit tests).
cat >"$WORK/storage-verifier.sh" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
printf '%s %s %s\n' "${LIBVIRT_DEFAULT_URI:-unset}" "$1" "$2" >>"${MOCK_STORAGE_LOG:?}"
[[ "$2" == /dev/vdb && -z "${MOCK_VERIFIER_FAIL:-}" ]] || exit 1
SH
chmod 0755 "$WORK/storage-verifier.sh"

# Fake sudo/install wrappers in mock bin (run unprivileged inside sandbox).
cat >"$MOCK_BIN/sudo" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
while [[ "${1:-}" == -n || "${1:-}" == -H ]]; do shift; done
exec "$@"
SH
cat >"$MOCK_BIN/install" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
out=()
while (($#)); do
  case "$1" in
    -o|-g) shift 2;;
    *) out+=("$1"); shift;;
  esac
done
exec /usr/bin/install "${out[@]}"
SH
for tool in apt-get cloud-init systemctl curl; do
  printf '#!/usr/bin/env bash\nexit 0\n' >"$MOCK_BIN/$tool"
done
chmod 0755 "$MOCK_BIN/sudo" "$MOCK_BIN/install" "$MOCK_BIN/apt-get" "$MOCK_BIN/cloud-init" "$MOCK_BIN/systemctl" "$MOCK_BIN/curl"

# Dependency-injected ea-testlab replacement: maps guest absolute paths into a
# per-letter sandbox and executes remote commands locally. Never logs stdin.
cat >"$WORK/ea-testlab-mock" <<'PY'
#!/usr/bin/env python3
import json, os, pathlib, subprocess, sys

assert len(sys.argv) >= 4 and sys.argv[1] == 'ssh', sys.argv
letter = sys.argv[2]
cmd = sys.argv[3]
log_dir = pathlib.Path(os.environ['MOCK_LOG_DIR'])
log_dir.mkdir(parents=True, exist_ok=True)
with (log_dir / 'transport-argv.jsonl').open('a') as fh:
    fh.write(json.dumps({'letter': letter, 'argv': sys.argv[1:]}) + '\n')

base = pathlib.Path(os.environ['MOCK_SANDBOX_ROOT']) / letter
for sub in ('var/tmp', 'etc/o3k', 'var/lib/o3k/.campaign-remote', 'usr/local/bin'):
    (base / sub).mkdir(parents=True, exist_ok=True)

def remap(text):
    for prefix in ('/var/lib/o3k', '/etc/o3k', '/var/tmp', '/usr/local/bin'):
        text = text.replace(prefix, str(base) + prefix)
    return text

mapped_cmd = remap(cmd)
raw_stdin = sys.stdin.buffer.read()
if 'bash -s --' in cmd:
    stdin_bytes = remap(raw_stdin.decode('utf-8')).encode('utf-8')
else:
    stdin_bytes = raw_stdin

env = dict(os.environ)
env['PATH'] = os.environ['MOCK_BIN_DIR'] + ':' + env.get('PATH', '')
env['MOCK_GUEST_ROOT'] = str(base)
env['MOCK_LETTER'] = letter
proc = subprocess.run(['bash', '-c', mapped_cmd], input=stdin_bytes, env=env)
sys.exit(proc.returncode)
PY
chmod 0755 "$WORK/ea-testlab-mock"

# Pre-stage fake /usr/local/bin/o3k credential mint CLI on every guest.
for letter in a b c d; do
  groot="$SANDBOXES/$letter"
  mkdir -p "$groot/usr/local/bin"
  cat >"$groot/usr/local/bin/o3k" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ "${O3K_BOOTSTRAP_SECRET:-}" == mock-local-bootstrap-secret ]] || { echo 'missing local bootstrap secret env' >&2; exit 31; }
[[ "${1:-}" == enrollment-credential && "${2:-}" == create ]] || exit 32
shift 2
aid='' out='' epoch=''
while (($#)); do
  case "$1" in
    --agent-id) aid=$2; shift 2;;
    --out) out=$2; shift 2;;
    --agent-epoch) epoch=$2; shift 2;;
    *) shift;;
  esac
done
[[ -n "$aid" && -n "$out" && ! -L "$out" ]] || exit 33
umask 077
printf 'CAMPAIGN_TOKEN_SECRET_%s' "$aid" >"$out"
chmod 0600 "$out"
printf '%s %s\n' "$aid" "$epoch" >>"${MOCK_GUEST_ROOT}/mints.log"
printf '{"state":"minted","agent_id":"%s"}\n' "$aid"
SH
  chmod 0755 "$groot/usr/local/bin/o3k"
done

# Campaign config and ownership record matching ea-testlab v2 format.
POOL_ROOT="$WORK/campaign/pool"
mkdir -p "$POOL_ROOT"
CONFIG_FILE="$WORK/campaign/ea-config.env"
cat >"$CONFIG_FILE" <<EOF
EA_RUN_ID=test-run
EA_NETWORK=test-net
EA_NETWORK_UUID=11111111-1111-1111-1111-111111111111
EA_POOL=test-pool
EA_POOL_UUID=22222222-2222-2222-2222-222222222222
EA_DOMAIN_PREFIX=o3k-test-
EA_POOL_ROOT=$POOL_ROOT
EA_NETWORK_CIDR=10.253.240.0/24
EA_HOSTS=3
EOF
cat >"$POOL_ROOT/.ea-owned" <<'EOF'
o3k-ea-qualification-owned-v2
host_a=o3k-test-a|controller|11111111-1111-1111-1111-111111111111|d|s|l
host_b=o3k-test-b|compute|22222222-2222-2222-2222-222222222222|d|s|l
host_c=o3k-test-c|compute|33333333-3333-3333-3333-333333333333|d|s|l
host_d=o3k-test-d|compute|44444444-4444-4444-4444-444444444444|d|s|l
EOF

HTTPS_CA_SHA=$(sha256sum "$CERTS/https-ca.pem" | awk '{print $1}')
GRPC_CA_SHA=$(sha256sum "$CERTS/grpc-ca.pem" | awk '{print $1}')
SERVER_GOOD_SHA=$(sha256sum "$CERTS/server.pem" | awk '{print $1}')

COMMON_ENV=(
  "EA_CONFIG_FILE=$CONFIG_FILE"
  "EA_TESTLAB_BIN=$WORK/ea-testlab-mock"
  "EA_STORAGE_VERIFIER=$WORK/storage-verifier.sh"
  "EA_BUNDLE_ARCHIVE=$BUNDLE"
  "EA_BUNDLE_SHA256=$BUNDLE_SHA"
  "EA_INSTALLER_SHA256=$INSTALLER_SHA"
  "EA_CONTROLLER_ENDPOINT=https://10.253.240.10:9443"
  "EA_COMPUTE_CONTROL_ENDPOINT=https://10.253.240.10:50051"
  "EA_MANAGEMENT_CIDR=10.253.240.0/24"
  "EA_CONTROLLER_BIND_IP=10.253.240.10"
  "EA_TLS_SERVER_CERT=/etc/o3k/remote-tls/server.pem"
  "EA_TLS_SERVER_KEY=/etc/o3k/remote-tls/server-key.pem"
  "EA_TLS_CLIENT_CA=/etc/o3k/remote-tls/client-ca.pem"
  "EA_CONTROLLER_CA_FILE=$CERTS/https-ca.pem"
  "EA_LOCAL_SERVER_CERT_FILE=$CERTS/server.pem"
  "MOCK_LOG_DIR=$LOGS"
  "MOCK_SANDBOX_ROOT=$SANDBOXES"
  "MOCK_BIN_DIR=$MOCK_BIN"
  "MOCK_FIXTURE_CA=$CERTS/grpc-ca.pem"
  "MOCK_STORAGE_LOG=$LOGS/storage-verifier.log"
  "TMPDIR=$WORK/tmp-base"
  "EA_EVIDENCE_DIR=$WORK/ev-preflight-never-created"
)
mkdir -p "$WORK/tmp-base"

expect_preflight_fail() {
  local label=$1
  shift
  local envs=() cli=() item
  for item in "$@"; do
    if [[ "$item" == *=* && ${#cli[@]} -eq 0 ]]; then envs+=("$item"); else cli+=("$item"); fi
  done
  if env "${COMMON_ENV[@]}" "${envs[@]}" bash "$ORCH" preflight "${cli[@]}" >/dev/null 2>"$WORK/last-err"; then
    fail "preflight unexpectedly accepted: $label"
  fi
  [[ ! -s "$LOGS/transport-argv.jsonl" ]] || fail "preflight $label contacted SSH transport"
}

expect_preflight_fail 'loopback CIDR 127.0.0.0/8' EA_MANAGEMENT_CIDR=127.0.0.0/8
expect_preflight_fail 'loopback /32 CIDR' EA_MANAGEMENT_CIDR=127.0.0.1/32
expect_preflight_fail 'empty CIDR' EA_MANAGEMENT_CIDR=
expect_preflight_fail 'CIDR excluding controller bind IP' EA_MANAGEMENT_CIDR=10.253.241.0/24
expect_preflight_fail 'equal bootstrap and gRPC ports' EA_COMPUTE_CONTROL_ENDPOINT=https://10.253.240.10:9443
expect_preflight_fail 'userinfo in URL' 'EA_CONTROLLER_ENDPOINT=https://user:pw@10.253.240.10:9443'
expect_preflight_fail 'trailing dot host' EA_CONTROLLER_ENDPOINT=https://controller.example.:9443
expect_preflight_fail 'URL path component' EA_CONTROLLER_ENDPOINT=https://10.253.240.10:9443/path
expect_preflight_fail 'URL trailing slash path' EA_CONTROLLER_ENDPOINT=https://10.253.240.10:9443/
expect_preflight_fail 'non-IP controller bind address' EA_CONTROLLER_BIND_IP=controller.example
expect_preflight_fail 'control endpoint host differs from bind IP' EA_COMPUTE_CONTROL_ENDPOINT=https://10.253.240.99:50051
expect_preflight_fail 'cert SAN mismatch via openssl -checkip' EA_LOCAL_SERVER_CERT_FILE="$CERTS/server-wrong.pem"
expect_preflight_fail 'missing bundle sha' EA_BUNDLE_SHA256=
expect_preflight_fail 'wrong bundle sha' EA_BUNDLE_SHA256=0000000000000000000000000000000000000000000000000000000000000000
expect_preflight_fail 'missing installer sha pin' EA_INSTALLER_SHA256=
expect_preflight_fail 'hosts without controller c' --hosts a,b
expect_preflight_fail 'four hosts without explicit opt-in' --hosts a,b,c,d
expect_preflight_fail 'duplicate agent IDs' EA_AGENT_ID_C=o3k-ea-compute-b
expect_preflight_fail 'relative controller CA path' EA_TLS_CLIENT_CA=relative/ca.pem

# HIGH PoC regressions: single-quote / shell-metacharacter / whitespace paths and
# malicious domain prefix must fail locally with zero SSH and zero marker file.
INJ_MARKER="$WORK/pwned-marker"
for bad_path in "/etc/o3k/x' ; touch $INJ_MARKER ; echo '" "/etc/o3k/has space/cert.pem"; do
  expect_preflight_fail "unsafe TLS server cert path $bad_path" EA_TLS_SERVER_CERT="$bad_path"
  inj_ev="$WORK/ev-inj-$(printf '%s' "$bad_path" | sha256sum | cut -c1-12)"
  if env "${COMMON_ENV[@]}" EA_ALLOW_MUTATION=1 EA_EVIDENCE_DIR="$inj_ev" EA_TLS_SERVER_CERT="$bad_path" \
    bash "$ORCH" install >/dev/null 2>&1; then
    fail 'install accepted unsafe TLS server cert path'
  fi
  [[ ! -e "$inj_ev" ]] || fail 'unsafe path created evidence dir before failing preflight'
done
expect_preflight_fail 'quote injection in client CA path' "EA_TLS_CLIENT_CA=/etc/o3k/ca';\$()"
expect_preflight_fail 'quote injection in remote gRPC CA path' "EA_COMPUTE_CONTROL_CA_REMOTE=/etc/o3k/ca';id"
expect_preflight_fail 'metacharacters in compute server name' 'EA_COMPUTE_SERVER_NAME=bad;id'
expect_preflight_fail 'quote in VG selector' EA_CONTROLLER_STORAGE_DEVICE=/dev/vdb "EA_CONTROLLER_STORAGE_VG=vg'x" EA_CONTROLLER_STORAGE_POOL=pool
[[ ! -e "$INJ_MARKER" ]] || fail 'injection marker file was created'

CFG_NOPREFIX="$WORK/cfg-noprefix.env"
grep -v '^EA_DOMAIN_PREFIX=' "$CONFIG_FILE" >"$CFG_NOPREFIX"
for bad_prefix in "evil' ; touch $INJ_MARKER ; #" 'bad prefix' 'prefix-$()'; do
  if env "${COMMON_ENV[@]}" EA_CONFIG_FILE="$CFG_NOPREFIX" EA_DOMAIN_PREFIX="$bad_prefix" \
    bash "$ORCH" preflight >/dev/null 2>&1; then
    fail "preflight accepted malicious EA_DOMAIN_PREFIX: $bad_prefix"
  fi
  if env "${COMMON_ENV[@]}" EA_CONFIG_FILE="$CFG_NOPREFIX" EA_DOMAIN_PREFIX="$bad_prefix" \
    EA_ALLOW_MUTATION=1 EA_EVIDENCE_DIR="$WORK/ev-bad-prefix" bash "$ORCH" install >/dev/null 2>&1; then
    fail "install accepted malicious EA_DOMAIN_PREFIX: $bad_prefix"
  fi
done
# Valid-charset typo in prefix still mismatches ownership-record domain names.
expect_preflight_fail 'domain prefix mismatches ownership domains' EA_CONFIG_FILE="$CFG_NOPREFIX" EA_DOMAIN_PREFIX=typo-
[[ ! -e "$INJ_MARKER" && ! -s "$LOGS/transport-argv.jsonl" ]] || fail 'prefix injection reached marker or SSH transport'

# Storage requirement flag: fail closed unless device+VG+pool all supplied.
expect_preflight_fail 'require-spec-storage without storage env' EA_REQUIRE_SPEC_STORAGE=1
expect_preflight_fail 'require-spec-storage flag without storage' --require-spec-storage
expect_preflight_fail 'require-spec-storage with only device' EA_REQUIRE_SPEC_STORAGE=1 EA_CONTROLLER_STORAGE_DEVICE=/dev/vdb
st_plan=$(env "${COMMON_ENV[@]}" EA_CONTROLLER_STORAGE_DEVICE=/dev/vdb EA_CONTROLLER_STORAGE_VG=o3kvg EA_CONTROLLER_STORAGE_POOL=o3lpool \
  EA_COMPUTE_SOURCE_IPS=10.253.240.21,10.253.240.22 bash "$ORCH" preflight --require-spec-storage)
python3 - "$st_plan" <<'PY'
import json, sys
p = json.loads(sys.argv[1])
assert p['controller_storage_enabled'] is True and p['spec_0052_storage_checks_ready'] is True
assert p['compute_source_ips'] == ['10.253.240.21', '10.253.240.22']
assert p['compute_source_ips_policy'] == 'consistency-only (not a firewall/ACL)'
assert 'TCP 9443' in p['firewall_action_item'] and 'TCP 50051' in p['firewall_action_item']
PY
expect_preflight_fail 'compute source IP outside CIDR' EA_COMPUTE_SOURCE_IPS=10.253.241.20
bash "$ORCH" -h >/dev/null
help_out=$(bash "$ORCH" --help)
grep -Fq 'SPEC-0052 checks 5 and 8' <<<"$help_out"
grep -Fq 'consistency-only (not a firewall/ACL)' <<<"$help_out"

# Missing ownership record fails both preflight and install before any SSH or mkdir.
mv "$POOL_ROOT/.ea-owned" "$WORK/.ea-owned.saved"
set +e
env "${COMMON_ENV[@]}" bash "$ORCH" preflight >/dev/null 2>&1
miss_pre_rc=$?
env "${COMMON_ENV[@]}" EA_ALLOW_MUTATION=1 EA_EVIDENCE_DIR="$WORK/ev-missing-owned" bash "$ORCH" install >/dev/null 2>&1
miss_inst_rc=$?
set -e
mv "$WORK/.ea-owned.saved" "$POOL_ROOT/.ea-owned"
[[ "$miss_pre_rc" -ne 0 && "$miss_inst_rc" -ne 0 ]] || fail 'missing .ea-owned was not rejected'
[[ ! -e "$WORK/ev-missing-owned" && ! -s "$LOGS/transport-argv.jsonl" ]] || fail 'missing ownership record caused mutation/SSH'

mkdir -p "$WORK/reused-evidence"
expect_preflight_fail 'reused existing EA_EVIDENCE_DIR' EA_EVIDENCE_DIR="$WORK/reused-evidence"

# Valid preflight emits redacted plan JSON on stdout and creates neither dir nor SSH calls.
plan_out=$(env "${COMMON_ENV[@]}" bash "$ORCH" preflight)
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["redacted"] is True and d["hosts"]==["a","b","c"]; assert d["controller_storage_enabled"] is False and d["spec_0052_storage_checks_ready"] is False; assert d["compute_source_ips_policy"]=="consistency-only (not a firewall/ACL)"; assert "TOKEN" not in sys.argv[1]' "$plan_out"
four_plan=$(env "${COMMON_ENV[@]}" bash "$ORCH" preflight --hosts a,b,c,d --allow-supplemental-fourth)
python3 -c 'import json,sys; assert json.loads(sys.argv[1])["hosts"]==["a","b","c","d"]' "$four_plan"
[[ ! -e "$WORK/reused-evidence/remote-campaign-install.json" ]] || fail 'preflight wrote into evidence dir'
[[ ! -s "$LOGS/transport-argv.jsonl" ]] || fail 'preflight used transport'
pass 'preflight validation matrix (CIDR, ports, canonical URLs, bind IP, SAN, digests, fresh evidence dir, topology)'

# Install without explicit mutation confirm must fail before ANY SSH call and
# before creating the evidence directory.
no_confirm_ev="$WORK/ev-no-confirm"
if env "${COMMON_ENV[@]}" EA_EVIDENCE_DIR="$no_confirm_ev" bash "$ORCH" install >/dev/null 2>&1; then
  fail 'install succeeded without EA_ALLOW_MUTATION=1'
fi
[[ ! -s "$LOGS/transport-argv.jsonl" ]] || fail 'missing mutation confirm still invoked transport'
[[ ! -e "$no_confirm_ev" ]] || fail 'missing mutation confirm created evidence dir'
pass 'install refuses without EA_ALLOW_MUTATION=1 before transport or evidence creation'

# Controller storage verifier failure must abort before controller install.sh
# (no halfway mutation after an unowned/unsafe disk check).
rm -f "$LOGS/storage-verifier.log"
st_fail_ev="$WORK/ev-storage-precheck-fail"
if env "${COMMON_ENV[@]}" EA_ALLOW_MUTATION=1 MOCK_VERIFIER_FAIL=1 \
  EA_CONTROLLER_STORAGE_DEVICE=/dev/vdb EA_CONTROLLER_STORAGE_VG=o3kvg EA_CONTROLLER_STORAGE_POOL=o3lpool \
  EA_EVIDENCE_DIR="$st_fail_ev" bash "$ORCH" install >/dev/null 2>&1; then
  fail 'controller storage precheck failure was ignored'
fi
[[ ! -e "$SANDBOXES/a/controller-installed.marker" && ! -e "$SANDBOXES/a/install.jsonl" ]] || fail 'controller install.sh ran despite failed storage precheck'
python3 - "$st_fail_ev/remote-campaign-install.json" "$LOGS/storage-verifier.log" <<'PY'
import json, sys
ev = json.load(open(sys.argv[1]))
assert ev['status'] == 'partial' and ev['failed_letter'] == 'a', ev['failed_letter']
assert ev['controller_storage_enabled'] is True
lines = open(sys.argv[2]).read().splitlines()
assert len(lines) == 1 and lines[0].startswith('qemu:///system '), lines
PY
rm -f "$LOGS/transport-argv.jsonl"
pass 'controller storage precheck fails before controller install.sh with failed_letter=a and qemu:///system'

# Remote SAN mismatch on controller must abort before install.sh and before any compute SSH.
rm -rf -- "$SANDBOXES/a/etc/o3k/remote-tls/server.pem"
cp "$CERTS/server-wrong.pem" "$SANDBOXES/a/etc/o3k/remote-tls/server.pem"
mismatch_ev="$WORK/ev-remote-san-mismatch"
if env "${COMMON_ENV[@]}" EA_ALLOW_MUTATION=1 EA_LOCAL_SERVER_CERT_FILE= EA_EVIDENCE_DIR="$mismatch_ev" bash "$ORCH" install >/dev/null 2>&1; then
  fail 'install proceeded past wrong-SAN controller certificate'
fi
[[ ! -e "$SANDBOXES/a/controller-installed.marker" ]] || fail 'controller install ran despite SAN mismatch'
python3 - "$mismatch_ev/remote-campaign-install.json" <<'PY'
import json, sys
ev = json.load(open(sys.argv[1]))
assert ev['status'] == 'partial' and ev['failed_letter'] == 'a' and ev['qualified'] is False, ev
PY
python3 - "$LOGS/transport-argv.jsonl" <<'PY' || fail 'compute hosts were contacted on SAN mismatch'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
assert rows and all(r['letter'] == 'a' for r in rows), rows
PY
rm -f -- "$LOGS/transport-argv.jsonl"
cp "$CERTS/server.pem" "$SANDBOXES/a/etc/o3k/remote-tls/server.pem"
pass 'install checks controller server SAN before guest installer/compute mutation'

# Happy-path install under bash -x to verify token bytes never enter xtrace or argv.
HAPPY_EV="$WORK/ev-happy"
HAPPY_TMP="$WORK/tmp-happy"
mkdir -p "$HAPPY_TMP"
rm -f "$LOGS/storage-verifier.log"
env "${COMMON_ENV[@]}" EA_ALLOW_MUTATION=1 EA_EVIDENCE_DIR="$HAPPY_EV" TMPDIR="$HAPPY_TMP" \
  bash -x "$ORCH" install >"$LOGS/happy.stdout" 2>"$LOGS/happy.xtrace"
grep -Fq 'WARNING: native storage is disabled; SPEC-0052 checks 5 and 8 cannot be executed or passed' "$LOGS/happy.xtrace" || \
  fail 'default install did not emit native-storage-disabled SPEC-0052 warning'

python3 - "$LOGS/transport-argv.jsonl" "$LOGS/happy.xtrace" "$HAPPY_EV" "$SANDBOXES" "$HTTPS_CA_SHA" "$GRPC_CA_SHA" <<'PY'
import hashlib, json, os, pathlib, stat, sys
argv_file, xtrace_file, ev_dir, sandboxes = sys.argv[1:5]
https_ca_sha, grpc_ca_sha = sys.argv[5:7]
raw_argv = pathlib.Path(argv_file).read_text()
xtrace = pathlib.Path(xtrace_file).read_text()
for secret in ('CAMPAIGN_TOKEN_SECRET_o3k-ea-compute-b', 'CAMPAIGN_TOKEN_SECRET_o3k-ea-compute-c'):
    assert secret not in raw_argv, 'token leaked into transport argv'
    assert secret not in xtrace, 'token leaked into bash -x trace'
    for p in pathlib.Path(ev_dir).rglob('*'):
        if p.is_file():
            assert secret not in p.read_text(errors='ignore'), f'token leaked into evidence {p}'
assert 'PRIVATE KEY' not in pathlib.Path(ev_dir).joinpath('remote-campaign-install.json').read_text()

mode = stat.S_IMODE(os.stat(ev_dir).st_mode)
assert mode == 0o700, oct(mode)
ev = json.loads(pathlib.Path(ev_dir, 'remote-campaign-install.json').read_text())
assert ev['status'] == 'completed' and ev['qualified'] is False and ev['spec_0052_qualified'] is False
assert ev['controller_storage_enabled'] is False and ev['spec_0052_storage_checks_ready'] is False
assert ev['compute_source_ips_policy'] == 'consistency-only (not a firewall/ACL)' and 'firewall_action_item' in ev
assert set(ev['gate_topology']['domains']) == {'a', 'b', 'c'}
assert ev['supplemental_fourth'] is None

sand = pathlib.Path(sandboxes)
ca = json.loads('[' + ','.join(l for l in (sand / 'a/install.jsonl').read_text().splitlines()) + ']')
ctrl = [r for r in ca if r['role'] == 'controller']
assert len(ctrl) == 1
c = ctrl[0]
assert c['ea_remote_enrollment'] == '1' and c['ea_remote_compute'] == '1'
assert c['compute_control_addr'] == '10.253.240.10:50051'
assert c['listen_addr'] == '10.253.240.10:9443'
assert c['cidrs'] == '10.253.240.0/24'
assert c['tls_cert_env'].endswith('/etc/o3k/remote-tls/server.pem') and c['tls_key_env'] and c['tls_ca_env']

mints = (sand / 'a/mints.log').read_text().splitlines()
assert len(mints) == 2 and [m.split()[0] for m in mints] == ['o3k-ea-compute-b', 'o3k-ea-compute-c'], mints
assert not list((sand / 'a/var/lib/o3k/.campaign-remote').glob('bootstrap-*.token')), 'controller token source files not cleaned'

providers = []
for letter, expected_aid in (('b', 'o3k-ea-compute-b'), ('c', 'o3k-ea-compute-c')):
    calls = [json.loads(l) for l in (sand / f'{letter}/install.jsonl').read_text().splitlines()]
    comp = [r for r in calls if r['role'] == 'compute']
    assert len(comp) == 1
    r = comp[0]
    assert r['controller_endpoint'] == 'https://10.253.240.10:9443'
    assert r['compute_control_endpoint'] == 'https://10.253.240.10:50051'
    assert r['controller_endpoint'] != r['compute_control_endpoint']
    assert r['controller_ca'] != r['compute_control_ca']
    assert r['controller_ca'].endswith('controller-https-ca.pem')
    assert r['compute_control_ca'].endswith('controller-grpc-ca.pem')
    assert r['ca_https_sha'] == https_ca_sha, (r['ca_https_sha'], https_ca_sha)
    assert r['ca_grpc_sha'] == grpc_ca_sha
    assert r['lvm_vg_env'] is None
    assert '--release-artifact-sha256' in r['argv']
    assert '--installation-security-profile' not in r['argv']
    obs = (sand / f'{letter}/token-observations.log').read_text().split()
    expected_tok_sha = hashlib.sha256(f'CAMPAIGN_TOKEN_SECRET_{expected_aid}'.encode()).hexdigest()
    assert obs[0] == '600' and obs[1] == expected_tok_sha, (obs, expected_tok_sha)
    assert not (sand / f'{letter}/var/lib/o3k/.campaign-remote').joinpath(f'bootstrap-{expected_aid}.token').exists()
    providers.append(ev['gate_topology']['domains'][letter]['provider_id'])
    assert providers[-1] == f'provider-uuid-{expected_aid}'
assert ev['expected']['EA_EXPECTED_PROVIDERS'] == ','.join(providers)
assert ev['expected']['EA_EXPECTED_HOSTS'] is None
PY

[[ -z "$(ls -A "$HAPPY_TMP")" ]] || fail 'happy-path local temp directory not cleaned'
[[ "$(grep -c . "$LOGS/storage-verifier.log")" == 2 ]] || fail 'expected compute /dev/vdb storage verifier checks for b and c'
grep -Eq '^qemu:///system o3k-test-[bc] /dev/vdb$' "$LOGS/storage-verifier.log" || fail 'storage verifier not pinned to qemu:///system'
pass 'happy-path install: remote env, per-agent mint/stream/erase, 0444 vs gRPC CA separation, evidence JSON, zero token persistence'

# Failure on compute b: partial non-qualified evidence, trap cleanup of local
# temp files and controller minted credentials, no token material anywhere.
rm -f -- "$LOGS/transport-argv.jsonl"
FAIL_TMP="$WORK/tmp-fail"
mkdir -p "$FAIL_TMP"
FAIL_EV="$WORK/ev-fail-b"
set +e
env "${COMMON_ENV[@]}" EA_ALLOW_MUTATION=1 MOCK_FAIL_LETTER=b \
  EA_EVIDENCE_DIR="$FAIL_EV" TMPDIR="$FAIL_TMP" bash "$ORCH" install >/dev/null 2>"$LOGS/fail.err"
fail_rc=$?
set -e
[[ "$fail_rc" -ne 0 ]] || fail 'injected compute b failure returned success'
python3 - "$FAIL_EV/remote-campaign-install.json" "$LOGS/transport-argv.jsonl" <<'PY'
import json, pathlib, sys
ev = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert ev['status'] == 'partial' and ev['qualified'] is False and ev['spec_0052_qualified'] is False
assert ev['failed_letter'] == 'b'
assert ev['gate_topology']['domains']['b'] is None
assert ev['expected']['EA_EXPECTED_PROVIDERS'] is None
for p in pathlib.Path(sys.argv[1]).parent.rglob('*'):
    if p.is_file():
        assert 'CAMPAIGN_TOKEN_SECRET_' not in p.read_text(errors='ignore')
raw = pathlib.Path(sys.argv[2]).read_text()
assert 'CAMPAIGN_TOKEN_SECRET_' not in raw
PY
[[ -z "$(ls -A "$FAIL_TMP")" ]] || fail 'failure trap left local temp files behind'
if find "$SANDBOXES/a/var/lib/o3k/.campaign-remote" -name 'bootstrap-*.token' | grep -q .; then
  fail 'failure trap left controller minted token files behind'
fi
pass 'compute-b failure records partial/NOT-qualified evidence and traps clean local/controller token state'

echo 'remote campaign install contract tests passed'
