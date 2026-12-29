#!/usr/bin/env bash
# ADR-0194 multi-guest EA campaign installer (issue #1432). Operator-invoked;
# never qualifies SPEC-0052 by itself and never writes token bytes to the
# orchestrator filesystem, argv, or logs.
set -Eeuo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

die() { echo "ea-remote-campaign-install: $*" >&2; exit 1; }

usage() {
  cat <<EOF
usage: $0 preflight|install [options] (-h|--help)

SPEC-0052 STORAGE REQUIREMENT: by default native controller storage is disabled,
so SPEC-0052 checks 5 and 8 CANNOT be executed or passed. Pass
--require-spec-storage (or EA_REQUIRE_SPEC_STORAGE=1) with all three of
EA_CONTROLLER_STORAGE_DEVICE=/dev/vdb, EA_CONTROLLER_STORAGE_VG, and
EA_CONTROLLER_STORAGE_POOL to fail closed unless native controller storage is
selected. plan/evidence JSON always reports controller_storage_enabled and
spec_0052_storage_checks_ready honestly.

options:
  --hosts a,b,c|a,b,c,d   guest letters (default a,b,c; four hosts require
                          --allow-supplemental-fourth)
  --allow-supplemental-fourth
  --require-spec-storage  fail unless controller storage device/VG/pool are all set
                          (also EA_REQUIRE_SPEC_STORAGE=1)
  --evidence-dir DIR      fresh, unused absolute path (EA_EVIDENCE_DIR)

required configuration (flags or environment):
  --bundle-archive FILE         EA_BUNDLE_ARCHIVE
  --bundle-sha256 HEX           EA_BUNDLE_SHA256
  --installer-sha256 HEX        EA_INSTALLER_SHA256 (operator pin of packaging/install.sh)
  --controller-endpoint URL     EA_CONTROLLER_ENDPOINT (https://host:port, port 9443 typical)
  --compute-control-endpoint URL EA_COMPUTE_CONTROL_ENDPOINT (https://host:port, e.g. 50051)
  --management-cidr CIDR        EA_MANAGEMENT_CIDR (non-loopback management CIDR)
  --controller-bind-ip IP       EA_CONTROLLER_BIND_IP (non-loopback controller IP literal)

controller TLS material paths on controller a (absolute safe-charset, non-symlink):
  EA_TLS_SERVER_CERT, EA_TLS_SERVER_KEY, EA_TLS_CLIENT_CA
optional local checks / trust inputs:
  EA_LOCAL_SERVER_CERT_FILE     local copy of listener server cert for preflight openssl SAN check
  EA_CONTROLLER_CA_FILE         local PEM of HTTPS listener CA pinned by compute --controller-ca
  EA_COMPUTE_SERVER_NAME        default o3k-control-plane ([A-Za-z0-9.-] labels)
  EA_AGENT_ID_B / EA_AGENT_ID_C / EA_AGENT_ID_D, EA_AGENT_EPOCH_B / _C / _D
  EA_COMPUTE_SOURCE_IPS         optional comma-separated compute source IPs inside CIDR:
                                consistency-only (not a firewall/ACL). Orchestrator does
                                NOT configure firewall rules; restricting inbound TCP
                                bootstrap and gRPC ports to management subnet/compute IPs
                                is a manual operator firewall action item.
  EA_CONTROLLER_STORAGE_DEVICE  controller-only blank disk (must be /dev/vdb) with
                                EA_CONTROLLER_STORAGE_VG and EA_CONTROLLER_STORAGE_POOL
  EA_STORAGE_VERIFIER           default verify-campaign-storage-device.sh (run with
                                LIBVIRT_DEFAULT_URI=qemu:///system; caller needs system
                                libvirt access / libvirt-group or sudo permissions)
  EA_TESTLAB_BIN                default $SCRIPT_DIR/ea-testlab.sh
  EA_CONFIG_FILE                campaign config (same contract as ea-testlab.sh; its
                                EA_POOL_ROOT/.ea-owned ownership record is REQUIRED)
mutation gate: install also requires EA_ALLOW_MUTATION=1
EOF
}

SUBCOMMAND=${1:-}
case "$SUBCOMMAND" in preflight|install) shift;; -h|--help) usage; exit 0;; *) usage >&2; exit 2;; esac

hosts_csv=a,b,c
allow_fourth=0
require_spec_storage=${EA_REQUIRE_SPEC_STORAGE:-0}
evidence_dir=${EA_EVIDENCE_DIR:-}
bundle_archive=${EA_BUNDLE_ARCHIVE:-}
bundle_sha=${EA_BUNDLE_SHA256:-}
installer_sha=${EA_INSTALLER_SHA256:-}
controller_endpoint=${EA_CONTROLLER_ENDPOINT:-}
control_endpoint=${EA_COMPUTE_CONTROL_ENDPOINT:-}
mgmt_cidr=${EA_MANAGEMENT_CIDR:-}
controller_bind_ip=${EA_CONTROLLER_BIND_IP:-}

while (($#)); do
  case "$1" in
    --hosts) hosts_csv=${2:?}; shift 2;;
    --allow-supplemental-fourth) allow_fourth=1; shift;;
    --require-spec-storage) require_spec_storage=1; shift;;
    --evidence-dir) evidence_dir=${2:?}; shift 2;;
    --bundle-archive) bundle_archive=${2:?}; shift 2;;
    --bundle-sha256) bundle_sha=${2:?}; shift 2;;
    --installer-sha256) installer_sha=${2:?}; shift 2;;
    --controller-endpoint) controller_endpoint=${2:?}; shift 2;;
    --compute-control-endpoint) control_endpoint=${2:?}; shift 2;;
    --management-cidr) mgmt_cidr=${2:?}; shift 2;;
    --controller-bind-ip) controller_bind_ip=${2:?}; shift 2;;
    *) usage >&2; exit 2;;
  esac
done

sq() { printf '%q' "$1"; }

# Build remote root command with every value %q-quoted as a separate argv word;
# strict allowlists below also exclude every shell metacharacter.
remote_sudo_bash_cmd() {
  local out='sudo -n bash -s --' item quoted
  for item in "$@"; do
    printf -v quoted '%q' "$item"
    out+=" $quoted"
  done
  printf '%s' "$out"
}

guest_ssh_root_script() {
  local letter=$1
  shift
  guest_ssh "$letter" "$(remote_sudo_bash_cmd "$@")"
}

tls_server_cert=${EA_TLS_SERVER_CERT:-}
tls_server_key=${EA_TLS_SERVER_KEY:-}
tls_client_ca=${EA_TLS_CLIENT_CA:-}
local_server_cert=${EA_LOCAL_SERVER_CERT_FILE:-}
https_ca_file=${EA_CONTROLLER_CA_FILE:-}
compute_server_name=${EA_COMPUTE_SERVER_NAME:-o3k-control-plane}
storage_device=${EA_CONTROLLER_STORAGE_DEVICE:-}
storage_vg=${EA_CONTROLLER_STORAGE_VG:-}
storage_pool=${EA_CONTROLLER_STORAGE_POOL:-}
ea_testlab_bin=${EA_TESTLAB_BIN:-$SCRIPT_DIR/ea-testlab.sh}
storage_verifier=${EA_STORAGE_VERIFIER:-$SCRIPT_DIR/verify-campaign-storage-device.sh}
compute_control_ca_remote=${EA_COMPUTE_CONTROL_CA_REMOTE:-/etc/o3k/tls/ca.pem}

validate_abs_path() {
  local label=$1 value=$2
  [[ "$value" =~ ^/[A-Za-z0-9._/-]+$ && "$value" != / && "$value" != */ && "$value" != *'/../'* \
    && "$value" != */.. && "$value" != *'/./'* && "$value" != */. && "$value" != *'//'* ]] || \
    die "$label must be an absolute canonical non-root path with safe charset [A-Za-z0-9._/-]"
}

check_local_inputs() {
  [[ -f "$bundle_archive" && ! -L "$bundle_archive" ]] || die 'bundle archive must be an existing non-symlink regular file'
  [[ "$bundle_sha" =~ ^[0-9a-f]{64}$ ]] || die 'bundle sha256 must be 64 lowercase hex characters'
  [[ "$installer_sha" =~ ^[0-9a-f]{64}$ ]] || die 'installer sha256 must be 64 lowercase hex characters'
  [[ "$(sha256sum -- "$bundle_archive" | awk '{print $1}')" == "$bundle_sha" ]] || die 'bundle archive sha256 differs from pin'

  [[ "$hosts_csv" == a,b,c || ( "$hosts_csv" == a,b,c,d && "$allow_fourth" == 1 ) ]] || \
    die 'hosts must be a,b,c (SPEC-0052 scope) or a,b,c,d with --allow-supplemental-fourth'

  [[ -n "$evidence_dir" && "$evidence_dir" == /* ]] || die 'EA_EVIDENCE_DIR must be an absolute unused path'
  [[ ! -e "$evidence_dir" && ! -L "$evidence_dir" ]] || die 'EA_EVIDENCE_DIR already exists; choose a fresh unused directory'
  local parent
  parent="$(dirname -- "$evidence_dir")"
  [[ -d "$parent" && ! -L "$parent" ]] || die 'EA_EVIDENCE_DIR parent must be an existing non-symlink directory'

  validate_abs_path 'EA_TLS_SERVER_CERT' "$tls_server_cert"
  validate_abs_path 'EA_TLS_SERVER_KEY' "$tls_server_key"
  validate_abs_path 'EA_TLS_CLIENT_CA' "$tls_client_ca"
  validate_abs_path 'EA_COMPUTE_CONTROL_CA_REMOTE' "$compute_control_ca_remote"
  [[ -n "$https_ca_file" && -f "$https_ca_file" && ! -L "$https_ca_file" ]] || die 'EA_CONTROLLER_CA_FILE (local HTTPS listener CA PEM) must be a non-symlink regular file'
  openssl x509 -in "$https_ca_file" -noout >/dev/null 2>&1 || die 'EA_CONTROLLER_CA_FILE is not a valid PEM certificate'

  [[ "$require_spec_storage" == 0 || "$require_spec_storage" == 1 ]] || die 'EA_REQUIRE_SPEC_STORAGE must be 0 or 1'
  if [[ "$require_spec_storage" == 1 ]]; then
    [[ -n "$storage_device" && -n "$storage_vg" && -n "$storage_pool" ]] || \
      die '--require-spec-storage (EA_REQUIRE_SPEC_STORAGE=1) requires EA_CONTROLLER_STORAGE_DEVICE, EA_CONTROLLER_STORAGE_VG, and EA_CONTROLLER_STORAGE_POOL'
  fi
  if [[ -n "$storage_device" || -n "$storage_vg" || -n "$storage_pool" ]]; then
    [[ "$storage_device" == /dev/vdb && -n "$storage_vg" && -n "$storage_pool" ]] || die 'controller storage requires /dev/vdb and both VG and pool names'
    [[ "$storage_vg" =~ ^[A-Za-z0-9][A-Za-z0-9_.+-]*$ && "$storage_pool" =~ ^[A-Za-z0-9][A-Za-z0-9_.+-]*$ ]] || die 'invalid controller storage VG/pool selector'
  fi
}

# Validate URLs, ports, CIDR, bind address, and agent IDs with Python ipaddress.
url_eval="$(python3 - "$controller_endpoint" "$control_endpoint" "$mgmt_cidr" "$controller_bind_ip" "${EA_COMPUTE_SOURCE_IPS:-}" <<'PY'
import ipaddress, json, re, shlex, sys
from urllib.parse import urlsplit

boot_url, ctrl_url, cidr, bind_ip, sources = sys.argv[1:]

def url_parts(raw, label):
    if not raw or any(c.isspace() or ord(c) < 32 for c in raw) or '@' in raw:
        raise SystemExit(f"{label} invalid: must be canonical HTTPS without userinfo or whitespace")
    try:
        p = urlsplit(raw)
        port = p.port
    except ValueError:
        raise SystemExit(f"{label} invalid: malformed authority/port")
    if p.scheme != 'https' or p.username is not None or p.password is not None:
        raise SystemExit(f"{label} invalid: HTTPS without credentials required")
    if p.path != '' or p.query or p.fragment:
        raise SystemExit(f"{label} invalid: no path, query, fragment, or trailing slash allowed")
    if not p.netloc or p.netloc.endswith(':'):
        raise SystemExit(f"{label} invalid: incomplete authority")
    host = p.hostname or ''
    if not host or host.endswith('.'):
        raise SystemExit(f"{label} invalid: empty or trailing-dot host")
    try:
        ip = ipaddress.ip_address(host)
        is_ip = True
        canon_host = str(ip)
    except ValueError:
        labels = host.split('.')
        lre = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?')
        if len(host) > 253 or not all(lre.fullmatch(l) for l in labels) or not re.search(r'[A-Za-z]', labels[-1]) \
           or re.fullmatch(r'(?:0[xX][0-9A-Fa-f]*|[0-9]+)(?:\.(?:0[xX][0-9A-Fa-f]*|[0-9]+))*', host):
            raise SystemExit(f"{label} invalid: host must be canonical IP or DNS name without trailing dot")
        is_ip = False
        canon_host = host
    netloc = p.netloc
    tail = netloc.rsplit(':', 1)[-1]
    if ':' not in netloc or not tail.isascii() or not tail.isdigit() or port is None or not 1 <= port <= 65535:
        raise SystemExit(f"{label} invalid: explicit numeric port 1..65535 required")
    return host, canon_host, is_ip, port

b_host, b_canon, b_is_ip, b_port = url_parts(boot_url, 'controller endpoint')
c_host, c_canon, c_is_ip, c_port = url_parts(ctrl_url, 'compute control endpoint')
if b_port == c_port:
    raise SystemExit('bootstrap HTTPS port and gRPC control port must differ')

try:
    net = ipaddress.ip_network(cidr, strict=True)
except ValueError as e:
    raise SystemExit(f"management CIDR invalid: {e}")
if net.is_loopback or net.network_address.is_loopback:
    raise SystemExit('management CIDR must not be loopback-only')
try:
    bip = ipaddress.ip_address(bind_ip)
except ValueError:
    raise SystemExit('controller bind IP must be an IP literal')
if bip.is_loopback or bip.is_unspecified or bip.is_multicast:
    raise SystemExit('controller bind IP must be a non-loopback unicast IP literal')
if bip not in net or bip == net.network_address or (isinstance(net, ipaddress.IPv4Network) and bip == net.broadcast_address):
    raise SystemExit('management CIDR must contain the controller bind IP (assignable host address)')
if not c_is_ip or c_canon != str(bip):
    raise SystemExit('compute control endpoint host must be the controller bind IP literal reachable by computes')
if b_is_ip and b_canon != str(bip):
    raise SystemExit('IP-literal controller bootstrap endpoint host must equal controller bind IP')
if sources:
    for item in sources.split(','):
        try:
            sip = ipaddress.ip_address(item)
        except ValueError:
            raise SystemExit(f"invalid compute source IP: {item}")
        if sip not in net:
            raise SystemExit(f"compute source IP {sip} is outside management CIDR")

bind_addr = f"[{bip}]:{c_port}" if isinstance(bip, ipaddress.IPv6Address) else f"{bip}:{c_port}"
listen_addr = f"[{bip}]:{b_port}" if isinstance(bip, ipaddress.IPv6Address) else f"{bip}:{b_port}"
print('B_PORT=' + shlex.quote(str(b_port)))
print('C_PORT=' + shlex.quote(str(c_port)))
print('B_HOST=' + shlex.quote(b_host))
print('B_HOST_KIND=' + shlex.quote('ip' if b_is_ip else 'dns'))
print('BIND_ADDR=' + shlex.quote(bind_addr))
print('LISTEN_ADDR=' + shlex.quote(listen_addr))
PY
)" || die 'endpoint/CIDR preflight validation failed'
eval "$url_eval"

validate_server_name() {
  [[ "$compute_server_name" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || die 'compute server name must use safe DNS label characters [A-Za-z0-9.-]'
  python3 - "$compute_server_name" <<'PY' || die 'invalid compute server name'
import re, sys
n = sys.argv[1]
assert n and len(n) <= 253 and not n.endswith('.') and not any(c.isspace() for c in n)
lre = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?')
assert all(lre.fullmatch(l) for l in n.split('.'))
PY
}

agent_id_for() {
  local letter=$1 value
  case "$letter" in
    b) value=${EA_AGENT_ID_B:-o3k-ea-compute-b};;
    c) value=${EA_AGENT_ID_C:-o3k-ea-compute-c};;
    d) value=${EA_AGENT_ID_D:-o3k-ea-compute-d};;
  esac
  [[ "$value" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]] || die "invalid agent ID for $letter"
  printf '%s' "$value"
}

epoch_for() {
  local letter=$1 value=''
  case "$letter" in
    b) value=${EA_AGENT_EPOCH_B:-};;
    c) value=${EA_AGENT_EPOCH_C:-};;
    d) value=${EA_AGENT_EPOCH_D:-};;
  esac
  [[ -z "$value" || "$value" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$ ]] || die "invalid agent epoch for $letter"
  printf '%s' "$value"
}

agent_ids_csv=''
IFS=',' read -r -a host_letters <<<"$hosts_csv"
compute_letters=()
for letter in "${host_letters[@]}"; do
  [[ "$letter" == a ]] || compute_letters+=("$letter")
done
for letter in "${compute_letters[@]}"; do
  aid=$(agent_id_for "$letter")
  if [[ -n "$agent_ids_csv" ]]; then agent_ids_csv+=",$aid"; else agent_ids_csv=$aid; fi
done
IFS=',' read -r -a _agent_list <<<"$agent_ids_csv"
(( ${#_agent_list[@]} == $(printf '%s\n' "${_agent_list[@]}" | sort -u | wc -l) )) || die 'agent IDs must be distinct'

campaign_domain_prefix=${EA_DOMAIN_PREFIX:-}
if [[ -n "${EA_CONFIG_FILE:-}" ]]; then
  [[ -f "$EA_CONFIG_FILE" && ! -L "$EA_CONFIG_FILE" ]] || die 'EA_CONFIG_FILE must be a regular non-symlink file'
  # shellcheck source=tests/ea-qualification/ea-config.env
  source "$EA_CONFIG_FILE"
  campaign_domain_prefix=${EA_DOMAIN_PREFIX:-$campaign_domain_prefix}
  export EA_CONFIG_FILE
fi
[[ "$campaign_domain_prefix" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$ ]] || die 'EA_DOMAIN_PREFIX must match ^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$'

check_ownership_record() {
  [[ -n "${EA_POOL_ROOT:-}" ]] || die 'EA_CONFIG_FILE must define EA_POOL_ROOT (or set it in environment)'
  local state="${EA_POOL_ROOT}/.ea-owned"
  [[ -f "$state" && ! -L "$state" ]] || die 'campaign ownership record .ea-owned is missing or unsafe'
  local letter expected_role expected_domain line domain role uuid
  for letter in "${host_letters[@]}"; do
    line=$(sed -n "s/^host_${letter}=//p" "$state" | head -n 1)
    [[ -n "$line" ]] || die "ownership record is missing host $letter"
    IFS='|' read -r domain role uuid _disk _seed _lvmdisk <<<"$line"
    expected_role=compute; [[ "$letter" == a ]] && expected_role=controller
    expected_domain="${campaign_domain_prefix}${letter}"
    [[ "$role" == "$expected_role" ]] || die "ownership role mismatch for host $letter"
    [[ "$domain" == "$expected_domain" ]] || die "ownership domain $domain does not match EA_DOMAIN_PREFIX expectation $expected_domain"
  done
}

check_server_cert_san_local() {
  if [[ -n "$local_server_cert" ]]; then
    [[ -f "$local_server_cert" && ! -L "$local_server_cert" ]] || die 'EA_LOCAL_SERVER_CERT_FILE must be a non-symlink regular file'
    local flag=-checkhost san_out
    [[ "$B_HOST_KIND" == ip ]] && flag=-checkip
    san_out=$(openssl x509 -in "$local_server_cert" -noout "$flag" "$B_HOST" 2>/dev/null) || \
      die "local server certificate SAN check failed for $B_HOST"
    [[ "$san_out" == *"does match certificate"* && "$san_out" != *"does NOT match"* ]] || \
      die "local server certificate SAN does not cover controller endpoint host $B_HOST"
  fi
}

preflight_run() {
  controller_storage_enabled=0
  [[ -n "$storage_device" ]] && controller_storage_enabled=1
  check_local_inputs
  validate_server_name
  check_ownership_record
  check_server_cert_san_local
  [[ -f "$ea_testlab_bin" && ! -L "$ea_testlab_bin" ]] || die 'EA_TESTLAB_BIN is missing or unsafe'
}

controller_storage_enabled=0
compute_source_ips=${EA_COMPUTE_SOURCE_IPS:-}

plan_json() {
  python3 - "$SUBCOMMAND" "$hosts_csv" "$bundle_archive" "$bundle_sha" "$installer_sha" \
    "$controller_endpoint" "$control_endpoint" "$mgmt_cidr" "$controller_bind_ip" \
    "$BIND_ADDR" "$LISTEN_ADDR" "$tls_server_cert" "$tls_server_key" "$tls_client_ca" \
    "$evidence_dir" "$compute_server_name" "$agent_ids_csv" "$storage_device" \
    "$controller_storage_enabled" "$compute_source_ips" "$B_PORT" "$C_PORT" <<'PY'
import json, sys
keys = ['mode','hosts','bundle_archive','bundle_sha256','installer_sha256','controller_endpoint',
        'compute_control_endpoint','management_cidr','controller_bind_ip','compute_control_bind',
        'remote_listen_addr','tls_server_cert_path','tls_server_key_path','tls_client_ca_path',
        'evidence_dir','compute_server_name','compute_agent_ids','controller_storage_device']
vals = sys.argv[1:19]
out = dict(zip(keys, vals))
out['hosts'] = out['hosts'].split(',')
out['compute_agent_ids'] = out['compute_agent_ids'].split(',')
st_en = sys.argv[19] == '1'
src_ips = [x for x in sys.argv[20].split(',') if x]
bport, cport = sys.argv[21], sys.argv[22]
out['controller_storage_enabled'] = st_en
out['spec_0052_storage_checks_ready'] = st_en
out['compute_source_ips'] = src_ips
out['compute_source_ips_policy'] = 'consistency-only (not a firewall/ACL)'
out['compute_source_ips_declaration'] = 'operator-declared consistency inputs only; campaign DHCP lease cross-check not performed offline and firewall setup is a manual host step'
out['firewall_action_item'] = (
    f'Manually restrict inbound TCP {bport} (HTTPS bootstrap listener) and TCP {cport} '
    f'(gRPC ComputeAgent mTLS listener) to management subnet {out["management_cidr"]} '
    'and compute guest source IPs; this orchestrator does not configure firewall/ACL rules.'
)
out['redacted'] = True
out['mutation_confirmation_required'] = 'EA_ALLOW_MUTATION=1'
print(json.dumps(out, sort_keys=True, indent=2))
PY
}

if [[ "$SUBCOMMAND" == preflight ]]; then
  preflight_run
  plan_json
  exit 0
fi

preflight_run
[[ "${EA_ALLOW_MUTATION:-0}" == 1 ]] || die 'install requires EA_ALLOW_MUTATION=1 (before any guest contact or mutation)'
if (( controller_storage_enabled == 0 )); then
  echo 'WARNING: native storage is disabled; SPEC-0052 checks 5 and 8 cannot be executed or passed' >&2
fi

mkdir -m 0700 -- "$evidence_dir"

LOCAL_TMP="$(mktemp -d "${TMPDIR:-/tmp}/o3k-ea-remote.XXXXXX")"
chmod 700 "$LOCAL_TMP"
: >"$LOCAL_TMP/computes.jsonl"
declare -a MINTED_TOKEN_PATHS=()
current_letter='a'
stage_dir_remote='/var/lib/o3k/.campaign-remote'

guest_ssh() {
  local letter=$1
  shift
  "$ea_testlab_bin" ssh "$letter" "$@"
}

cleanup_controller_tokens() {
  ((${#MINTED_TOKEN_PATHS[@]})) || return 0
  local args=() p
  for p in "${MINTED_TOKEN_PATHS[@]}"; do args+=("$(printf '%q' "$p")"); done
  guest_ssh a "sudo -n bash -s -- ${args[*]}" <<'CLEAN' || true
set -u
for f in "$@"; do
  [[ -n "$f" && "$f" == /var/lib/o3k/.campaign-remote/* ]] || continue
  shred -u -- "$f" 2>/dev/null || rm -f -- "$f"
done
CLEAN
}

write_evidence() {
  local status=$1 failed_letter=${2:-}
  python3 - "$evidence_dir" "$LOCAL_TMP/computes.jsonl" "$status" "$failed_letter" \
    "$bundle_sha" "$installer_sha" "$controller_endpoint" "$control_endpoint" "$mgmt_cidr" \
    "$controller_storage_enabled" "$compute_source_ips" "$B_PORT" "$C_PORT" <<'PY'
import json, pathlib, sys
ev_dir, lines_path, status, failed_letter, bsha, isha, bep, cep, cidr = sys.argv[1:10]
st_en = sys.argv[10] == '1'
src_ips = [x for x in sys.argv[11].split(',') if x]
bport, cport = sys.argv[12], sys.argv[13]
computes = {}
if pathlib.Path(lines_path).exists():
    for line in pathlib.Path(lines_path).read_text().splitlines():
        if line.strip():
            rec = json.loads(line)
            computes[rec['letter']] = rec
gate_b = computes.get('b')
gate_c = computes.get('c')
providers = [computes[l]['provider_id'] for l in ('b', 'c') if l in computes]
expected_providers = ','.join(providers) if len(providers) == 2 and all(providers) else None
domains = {
    'a': {'letter': 'a', 'role': 'controller', 'endpoint': bep},
    'b': computes.get('b'),
    'c': computes.get('c'),
}
record = {
    'schema': 'o3k.ea.remote-campaign-install.v1',
    'status': status,
    'qualified': False,
    'spec_0052_qualified': False,
    'gate_topology': {'controller_letter': 'a', 'compute_letters': ['b', 'c'], 'domains': domains},
    'supplemental_fourth': computes.get('d'),
    'bundle_sha256': bsha,
    'installer_sha256': isha,
    'management_cidr': cidr,
    'controller': {'letter': 'a', 'endpoint': bep, 'compute_control_endpoint': cep},
    'failed_letter': failed_letter or None,
    'controller_storage_enabled': st_en,
    'spec_0052_storage_checks_ready': st_en,
    'compute_source_ips': src_ips,
    'compute_source_ips_policy': 'consistency-only (not a firewall/ACL)',
    'compute_source_ips_declaration': 'operator-declared consistency inputs only; campaign DHCP lease cross-check not performed offline and firewall setup is a manual host step',
    'firewall_action_item': (
        f'Manually restrict inbound TCP {bport} (HTTPS bootstrap listener) and TCP {cport} '
        f'(gRPC ComputeAgent mTLS listener) to management subnet {cidr} '
        'and compute guest source IPs; this orchestrator does not configure firewall/ACL rules.'
    ),
    'expected': {
        'EA_EXPECTED_PROVIDERS': expected_providers if status == 'completed' else None,
        'EA_EXPECTED_HOSTS': None,
        'EA_EXPECTED_HOSTS_note': (
            'EA_EXPECTED_HOSTS must be the canonical Placement/compute-service provider names '
            '(query OpenStack compute service list and Placement inventory on the controller); '
            'they are not fabricated from agent_id. Cross-check provider_id values against Placement.'
        ),
    },
}
tmp = pathlib.Path(ev_dir) / '.remote-campaign-install.json.tmp'
tmp.write_text(json.dumps(record, indent=2, sort_keys=True) + '\n')
tmp.replace(pathlib.Path(ev_dir) / 'remote-campaign-install.json')
PY
}

cleanup_trap() {
  local rc=$?
  trap - EXIT
  cleanup_controller_tokens
  if (( rc != 0 )) && [[ -d "${evidence_dir:-}" ]]; then
    write_evidence partial "${current_letter:-a}" || true
  fi
  [[ -z "${LOCAL_TMP:-}" ]] || rm -rf -- "$LOCAL_TMP"
  exit "$rc"
}
trap cleanup_trap EXIT

remote_archive_path="/var/tmp/o3k-ea-bundle-${bundle_sha}.tar.gz"

stage_remote_archive() {
  local letter=$1
  guest_ssh "$letter" "sudo -n install -d -m 0700 -o root -g root -- $(sq "$stage_dir_remote")" || die "cannot create root staging directory on $letter"
  guest_ssh "$letter" "sudo -n install -o root -g root -m 0600 /dev/stdin $(sq "$remote_archive_path")" <"$bundle_archive"
}

check_controller_tls_remote() {
  local flag=-checkhost
  [[ "$B_HOST_KIND" == ip ]] && flag=-checkip
  guest_ssh_root_script a "$tls_server_cert" "$tls_server_key" "$tls_client_ca" "$flag" "$B_HOST" <<'TLSCHK' || die 'controller TLS material or server SAN precheck failed before guest mutation'
set -Eeuo pipefail
cert=$1 key=$2 client_ca=$3 san_flag=$4 san_value=$5
for f in "$cert" "$key" "$client_ca"; do
  [[ -f "$f" && ! -L "$f" && -s "$f" && "$(readlink -f -- "$f")" == "$f" ]] || { echo "missing/unsafe TLS file: $f" >&2; exit 1; }
done
openssl x509 -in "$cert" -noout >/dev/null
openssl x509 -in "$client_ca" -noout >/dev/null
san_out=$(openssl x509 -in "$cert" -noout "$san_flag" "$san_value")
[[ "$san_out" == *"does match certificate"* && "$san_out" != *"does NOT match"* ]] || { echo "server cert SAN mismatch for $san_value" >&2; exit 1; }
a=$(openssl x509 -in "$cert" -pubkey -noout | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum)
b=$(openssl pkey -in "$key" -pubout -outform DER 2>/dev/null | sha256sum)
[[ "$a" == "$b" ]]
TLSCHK
}

current_letter=a
check_controller_tls_remote

# Controller storage precheck runs before controller archive staging/install.sh
# mutation so an unowned/unsafe disk fails before controller guest changes.
if (( controller_storage_enabled == 1 )); then
  [[ -x "$storage_verifier" || -f "$storage_verifier" ]] || die 'storage verifier missing'
  LIBVIRT_DEFAULT_URI=qemu:///system bash "$storage_verifier" "${campaign_domain_prefix}a" "$storage_device" >/dev/null || die 'controller campaign storage verifier failed'
fi

stage_remote_archive a

current_letter=a
guest_ssh_root_script a "$remote_archive_path" "$bundle_sha" "$installer_sha" "$LISTEN_ADDR" "$tls_server_cert" "$tls_server_key" "$tls_client_ca" "$mgmt_cidr" "$BIND_ADDR" "$compute_server_name" "$controller_storage_enabled" "$storage_device" "$storage_vg" "$storage_pool" <<'CTRL_INSTALL' || die 'controller install failed'
set -Eeuo pipefail
umask 077
archive=$1 archive_sha=$2 installer_sha=$3 listen_addr=$4 cert=$5 key=$6 client_ca=$7 cidrs=$8 control_addr=$9 server_name=${10} st_en=${11} st_dev=${12} st_vg=${13} st_pool=${14}
die(){ echo "controller guest install: $*" >&2; exit 1; }
if command -v cloud-init >/dev/null 2>&1; then timeout --foreground --signal=TERM --kill-after=30s 30m cloud-init status --wait; fi
[[ "$(sha256sum "$archive" | awk '{print $1}')" == "$archive_sha" ]] || die 'archive sha mismatch'
stage=$(mktemp -d /var/tmp/o3k-ea-ctrl.XXXXXX)
trap 'rm -rf -- "$stage"; rm -f -- "$archive"' EXIT
python3 - "$archive" <<'PY'
import pathlib, sys, tarfile
with tarfile.open(sys.argv[1], 'r:gz') as t:
    roots = set()
    for m in t.getmembers():
        p = pathlib.PurePosixPath(m.name)
        if not m.name.startswith('./') or '..' in p.parts or m.issym() or m.islnk() or not (m.isdir() or m.isfile()) or not p.parts[0].startswith('o3k-'):
            raise SystemExit('unsafe archive member')
        roots.add(p.parts[0])
    if len(roots) != 1:
        raise SystemExit('archive root mismatch')
PY
tar -xzf "$archive" -C "$stage" --no-same-owner --no-same-permissions
bundle=$(find "$stage" -mindepth 1 -maxdepth 1 -type d -name 'o3k-*' -print -quit)
[[ -n "$bundle" && -x "$bundle/packaging/install.sh" ]] || die 'installer missing in bundle'
bash "$bundle/packaging/verify-release-bundle.sh" "$bundle" --integrity-only >/dev/null
[[ "$(sha256sum "$bundle/packaging/install.sh" | awk '{print $1}')" == "$installer_sha" ]] || die 'installer digest mismatch'
bash "$bundle/packaging/ea-preflight.sh"
export DEBIAN_FRONTEND=noninteractive
apt-get update >/dev/null
apt-get install -y ca-certificates curl openssl openssh-client binutils coreutils time libvirt-daemon-system libvirt-clients qemu-utils qemu-kvm iproute2 dnsmasq-base polkitd genisoimage python3 postgresql-16 lvm2 >/dev/null
systemctl enable --now libvirtd postgresql >/dev/null 2>&1 || true
bash "$bundle/packaging/preflight.sh" --profile libvirt --data-dir /var/lib/o3k
bash "$bundle/packaging/verify-release-bundle.sh" "$bundle" >/dev/null
bash "$bundle/packaging/bootstrap-certs.sh" --output-dir /etc/o3k/tls --server-name "$server_name" --agent-id controller-agent
source "$bundle/packaging/ea-storage-admission.sh"
storage_env=()
if [[ "$st_en" == 1 ]]; then
  o3k_check_raw_storage_device "$st_dev" || die 'controller raw storage admission failed'
  storage_env=("O3K_STORAGE_DEVICE=$st_dev" "O3K_LVM_VOLUME_GROUP=$st_vg" "O3K_LVM_THIN_POOL=$st_pool")
else
  unset O3K_STORAGE_DEVICE O3K_LVM_VOLUME_GROUP O3K_LVM_THIN_POOL
fi
env O3K_RELEASE_ARTIFACT_SHA256="$archive_sha" \
  O3K_EA_REMOTE_ENROLLMENT=1 \
  O3K_REMOTE_ENROLLMENT_TLS_SERVER_CERTIFICATE="$cert" \
  O3K_REMOTE_ENROLLMENT_TLS_SERVER_PRIVATE_KEY="$key" \
  O3K_REMOTE_ENROLLMENT_TLS_CLIENT_CA="$client_ca" \
  O3K_REMOTE_ENROLLMENT_LISTEN_ADDR="$listen_addr" \
  O3K_REMOTE_ENROLLMENT_MANAGEMENT_CIDRS="$cidrs" \
  O3K_COMPUTE_CONTROL_ADDR="$control_addr" \
  O3K_EA_REMOTE_COMPUTE=1 \
  "${storage_env[@]}" \
  bash "$bundle/packaging/install.sh" \
    --role controller --profile libvirt --installation-security-profile early-access-v1 \
    --release-artifact-sha256 "$archive_sha" --defer-compute-start --noninteractive \
    --binary "$bundle/bin/o3kd" --compute-binary "$bundle/bin/o3k-compute" --o3k-binary "$bundle/bin/o3k"
for _ in $(seq 1 60); do curl -fsS http://127.0.0.1:18080/healthz >/dev/null && break; sleep 2; done
curl -fsS http://127.0.0.1:18080/healthz >/dev/null || die 'controller local health check failed'
CTRL_INSTALL

# Fetch gRPC server CA from controller in memory only (public certificate).
grpc_ca_pem="$(guest_ssh a "sudo -n cat -- $(sq "$compute_control_ca_remote")")" || die 'cannot read controller gRPC CA'
[[ -n "$grpc_ca_pem" ]] || die 'controller gRPC CA is empty'
printf '%s\n' "$grpc_ca_pem" | openssl x509 -noout >/dev/null 2>&1 || die 'controller gRPC CA is not valid PEM'
https_ca_pem="$(<"$https_ca_file")"

for letter in "${compute_letters[@]}"; do
  current_letter=$letter
  aid=$(agent_id_for "$letter")
  epoch=$(epoch_for "$letter")
  domain_name="${campaign_domain_prefix}${letter}"

  # Host-side exact campaign vdb ownership check (no host LVM mutation) against
  # the system libvirt daemon, never the caller's qemu:///session.
  [[ -f "$storage_verifier" ]] || die 'campaign storage verifier missing'
  LIBVIRT_DEFAULT_URI=qemu:///system bash "$storage_verifier" "$domain_name" /dev/vdb >/dev/null || die "campaign /dev/vdb verification failed for $domain_name"

  stage_remote_archive "$letter"

  token_path="$stage_dir_remote/bootstrap-${aid}.token"
  MINTED_TOKEN_PATHS+=("$token_path")
  guest_ssh_root_script a "$aid" "$token_path" "$epoch" <<'MINT' >/dev/null || die "credential mint failed for $aid"
set -Eeuo pipefail
umask 077
set -a
source /etc/o3k/o3kd.env
set +a
export O3K_BOOTSTRAP_SECRET
args=(--agent-id "$1" --out "$2")
if [[ -n "${3:-}" ]]; then args+=(--agent-epoch "$3"); fi
exec /usr/local/bin/o3k enrollment-credential create "${args[@]}"
MINT

  # Stream token from controller stdout directly into compute stdin; pipefail
  # catches either SSH leg failing. Token bytes never touch orchestrator disk.
  guest_ssh a "sudo -n cat -- $(sq "$token_path")" | \
    guest_ssh "$letter" "sudo -n install -o root -g root -m 0600 /dev/stdin $(sq "$token_path")" || die "token stream failed for $letter"
  [[ "$(guest_ssh "$letter" "sudo -n stat -c %a -- $(sq "$token_path")")" == 600 ]] || die 'compute token mode is not 0600'
  guest_ssh "$letter" "sudo -n test -s $(sq "$token_path")" || die 'compute token file is empty'

  printf '%s\n' "$https_ca_pem" | guest_ssh "$letter" "sudo -n install -o root -g root -m 0444 /dev/stdin $(sq "$stage_dir_remote/controller-https-ca.pem")" || die 'HTTPS CA staging failed'
  printf '%s\n' "$grpc_ca_pem" | guest_ssh "$letter" "sudo -n install -o root -g root -m 0444 /dev/stdin $(sq "$stage_dir_remote/controller-grpc-ca.pem")" || die 'gRPC CA staging failed'

  guest_ssh_root_script "$letter" "$remote_archive_path" "$bundle_sha" "$installer_sha" "$aid" "$token_path" "$stage_dir_remote/controller-https-ca.pem" "$stage_dir_remote/controller-grpc-ca.pem" "$controller_endpoint" "$control_endpoint" "$compute_server_name" "$epoch" "$domain_name" <<'COMP_INSTALL' || die "remote compute install failed on $letter"
set -Eeuo pipefail
umask 077
archive=$1 archive_sha=$2 installer_sha=$3 aid=$4 token=$5 ca_https=$6 ca_grpc=$7 bep=$8 cep=$9 sname=${10} epoch=${11} domain_name=${12}
die(){ echo "compute guest install: $*" >&2; exit 1; }
if command -v cloud-init >/dev/null 2>&1; then timeout --foreground --signal=TERM --kill-after=30s 30m cloud-init status --wait; fi
[[ "$(sha256sum "$archive" | awk '{print $1}')" == "$archive_sha" ]] || die 'archive sha mismatch'
stage=$(mktemp -d /var/tmp/o3k-ea-comp.XXXXXX)
trap 'rm -rf -- "$stage"; rm -f -- "$archive"' EXIT
python3 - "$archive" <<'PY'
import pathlib, sys, tarfile
with tarfile.open(sys.argv[1], 'r:gz') as t:
    roots = set()
    for m in t.getmembers():
        p = pathlib.PurePosixPath(m.name)
        if not m.name.startswith('./') or '..' in p.parts or m.issym() or m.islnk() or not (m.isdir() or m.isfile()) or not p.parts[0].startswith('o3k-'):
            raise SystemExit('unsafe archive member')
        roots.add(p.parts[0])
    if len(roots) != 1:
        raise SystemExit('archive root mismatch')
PY
tar -xzf "$archive" -C "$stage" --no-same-owner --no-same-permissions
bundle=$(find "$stage" -mindepth 1 -maxdepth 1 -type d -name 'o3k-*' -print -quit)
[[ -n "$bundle" && -x "$bundle/packaging/install.sh" ]] || die 'installer missing'
bash "$bundle/packaging/verify-release-bundle.sh" "$bundle" --integrity-only >/dev/null
[[ "$(sha256sum "$bundle/packaging/install.sh" | awk '{print $1}')" == "$installer_sha" ]] || die 'installer digest mismatch'
# Blank /dev/vdb admission on compute guest; compute role intentionally does
# NOT enable controller LVM storage (install.sh STORAGE_ENABLED is controller-only).
unset O3K_STORAGE_DEVICE O3K_LVM_VOLUME_GROUP O3K_LVM_THIN_POOL
source "$bundle/packaging/ea-storage-admission.sh"
o3k_check_raw_storage_device /dev/vdb || die 'compute /dev/vdb is not blank/admissible'
[[ -f "$ca_https" && ! -L "$ca_https" && "$(stat -c %a "$ca_https")" == 444 ]] || die 'controller-ca staging must be 0444'
openssl x509 -in "$ca_https" -noout >/dev/null
openssl x509 -in "$ca_grpc" -noout >/dev/null
[[ -f "$token" && ! -L "$token" && "$(stat -c %a "$token")" == 600 && -s "$token" ]] || die 'token staging must be 0600 non-empty'

extra_epoch=()
[[ -n "$epoch" ]] && extra_epoch=(--agent-epoch "$epoch")
O3K_RELEASE_ARTIFACT_SHA256="$archive_sha" bash "$bundle/packaging/install.sh" \
  --role compute --profile libvirt --noninteractive \
  --release-artifact-sha256 "$archive_sha" \
  --agent-id "$aid" "${extra_epoch[@]}" \
  --controller-endpoint "$bep" --controller-ca "$ca_https" \
  --enrollment-token-file "$token" \
  --compute-control-endpoint "$cep" --compute-control-ca "$ca_grpc" \
  --compute-server-name "$sname" \
  --binary "$bundle/bin/o3kd" --compute-binary "$bundle/bin/o3k-compute" --o3k-binary "$bundle/bin/o3k"
COMP_INSTALL

  result_json="$(guest_ssh "$letter" 'sudo -n cat /var/lib/o3k/remote-enrollment/result.json')" || die "missing remote enrollment result.json for $letter"
  record="$(python3 - "$letter" "$domain_name" "$aid" "$result_json" <<'PY'
import json, sys
letter, domain, aid, raw = sys.argv[1:]
try:
    data = json.loads(raw)
except ValueError:
    raise SystemExit('invalid result.json JSON')
if data.get('state') != 'completed' or data.get('agent_id') != aid:
    raise SystemExit('result.json state/agent_id mismatch')
pid = data.get('provider_id')
if pid is not None and (not isinstance(pid, str) or not pid):
    raise SystemExit('malformed provider_id')
print(json.dumps({
    'letter': letter, 'domain': domain, 'role': 'compute', 'agent_id': aid,
    'provider_id': pid, 'endpoint': data.get('controller_endpoint'),
    'compute_control_endpoint': data.get('compute_control_endpoint'),
    'certificate_sha256': data.get('certificate_sha256'),
}))
PY
)" || die "cannot parse result.json for $letter"
  printf '%s\n' "$record" >>"$LOCAL_TMP/computes.jsonl"
done

current_letter=''
write_evidence completed ''
trap - EXIT
cleanup_controller_tokens
rm -rf -- "$LOCAL_TMP"
echo "remote campaign install complete (installation evidence only; SPEC-0052 qualification not claimed): $evidence_dir"
