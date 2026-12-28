#!/usr/bin/env bash
# ADR-0194 remote --role compute admission and enrollment orchestration for
# packaging/install.sh. Sourced by install.sh and by tests/remote-compute-installer.sh.
# Never reads a credential into a command argument or prints/logs token bytes.
#
# Three distinct controller trust/endpoint inputs are bound on every attempt:
#   1. HTTPS bootstrap listener (enroll-remote init/issue/join):
#      --controller-endpoint + --controller-ca (pins bootstrap server cert).
#   2. gRPC ComputeAgent mTLS control listener:
#      --compute-control-endpoint + --compute-control-ca + --compute-server-name
#      (compute agent ca.pem and O3K_COMPUTE_SERVER_NAME / endpoint).
#   3. Per-attempt bootstrap credential file (--enrollment-token-file), erased by
#      the client only after a 2xx join result.

o3k_rc_fail() {
  echo "remote compute enrollment: $1" >&2
  return 2
}

o3k_rc_path_chain_safe() {
  local label="$1" path="$2" current=/ component
  [[ -n "$path" && "$path" == /* && "$path" != / ]] || {
    o3k_rc_fail "$label must be an absolute non-root path"
    return 2
  }
  [[ "$path" != *$'\n'* && "$path" != *$'\r'* ]] || {
    o3k_rc_fail "$label must not contain control characters"
    return 2
  }
  while IFS= read -r component; do
    [[ -n "$component" ]] || continue
    if [[ "$component" == . || "$component" == .. ]]; then
      o3k_rc_fail "$label must not contain dot components"
      return 2
    fi
    current="${current%/}/$component"
    if [[ -L "$current" ]]; then
      o3k_rc_fail "$label must not traverse symlinks: $current"
      return 2
    fi
  done < <(tr '/' '\n' <<< "${path#/}")
  return 0
}

o3k_rc_validate_url_authority() {
  local url="$1" require_port="$2" kind="$3"
  python3 - "$url" "$require_port" "$kind" <<'PY'
import ipaddress
import re
import sys
from urllib.parse import urlsplit

url, require_port, kind = sys.argv[1], sys.argv[2] == "1", sys.argv[3]
fail = lambda msg: (_ for _ in ()).throw(SystemExit(f"{kind} invalid: {msg}"))
if not url or any(ch.isspace() or ord(ch) < 32 for ch in url):
    fail("must not contain whitespace or control characters")
if "@" in url:
    fail("userinfo/credentials are not allowed")
try:
    parts = urlsplit(url)
    port = parts.port
except ValueError:
    fail("malformed URL authority or port")
if parts.scheme != "https":
    fail("scheme must be https (no plaintext fallback)")
if parts.username is not None or parts.password is not None:
    fail("credentials are not allowed")
if parts.path != "" or parts.query or parts.fragment:
    fail("must be a canonical https authority without path, query, or fragment")
netloc = parts.netloc
if not netloc or netloc.endswith(":"):
    fail("authority and port separator must be complete")
host = parts.hostname or ""
if not host or host.endswith("."):
    fail("host must be non-empty without a trailing dot")
try:
    ipaddress.ip_address(host)
except ValueError:
    labels = host.split(".")
    label_re = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
    hex_or_dec = r"(?:0[xX][0-9A-Fa-f]*|[0-9]+)"
    ipv4_lookalike = re.fullmatch(rf"{hex_or_dec}(?:\.{hex_or_dec})*", host) is not None
    has_hex_label = any(l.lower().startswith("0x") for l in labels)
    if len(host) > 253 or not all(label_re.fullmatch(label) for label in labels) \
        or ipv4_lookalike or has_hex_label or not re.search(r"[A-Za-z]", labels[-1]):
        fail("host must be a DNS name (non-numeric TLD, no hex/octal IPv4 lookalikes) or canonical IP literal")
if require_port:
    tail = netloc.rsplit(":", 1)[-1]
    if ":" not in netloc or not tail.isascii() or not tail.isdigit():
        fail("explicit numeric port is required (https://host:port)")
if port is None:
    if require_port:
        fail("explicit port is required")
elif not 1 <= port <= 65535:
    fail("port must be in 1..65535")
PY
}

# Cross-checked subset of remote_enrollment_cli::validate_remote_controller
# (which accepts scheme https, path "" or "/", and no credentials/query/fragment).
o3k_rc_validate_endpoint() {
  o3k_rc_validate_url_authority "$1" 0 "controller endpoint"
}

# gRPC ComputeAgent control endpoint: explicit https://host:port, no path.
o3k_rc_validate_control_endpoint() {
  o3k_rc_validate_url_authority "$1" 1 "compute control endpoint"
}

o3k_rc_validate_server_name() {
  local name="$1"
  python3 - "$name" <<'PY'
import ipaddress, re, sys
name = sys.argv[1]
ok = bool(name) and len(name) <= 253 and not name.endswith(".") and not any(c.isspace() for c in name)
if ok:
    try:
        ipaddress.ip_address(name)
    except ValueError:
        label_re = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
        ok = all(label_re.fullmatch(label) for label in name.split("."))
if not ok:
    raise SystemExit("compute server name must be a valid DNS SAN or IP literal without trailing dot")
PY
}

o3k_rc_validate_ca() {
  local path="$1" expected_uid="${2:-0}" meta uid mode size mode_val
  o3k_rc_path_chain_safe "controller CA" "$path" || return 2
  [[ -e "$path" && ! -L "$path" && -f "$path" ]] || {
    o3k_rc_fail "controller CA must be a regular non-symlink file"
    return 2
  }
  meta="$(stat -c '%u %a %s' -- "$path" 2>/dev/null || true)"
  read -r uid mode size <<< "$meta"
  [[ "$uid" =~ ^[0-9]+$ && "$mode" =~ ^[0-7]{3,4}$ && "$size" =~ ^[0-9]+$ ]] || {
    o3k_rc_fail "controller CA metadata is unreadable"
    return 2
  }
  mode_val=$((8#$mode))
  ((size > 0 && size <= 1048576 && uid == expected_uid && (mode_val & 8#7222) == 0)) || {
    o3k_rc_fail "controller CA must be owned by uid $expected_uid and read-only with no write or special permission bits (stage a 0444 copy for enroll-remote)"
    return 2
  }
  openssl x509 -in "$path" -noout >/dev/null 2>&1 || {
    o3k_rc_fail "controller CA is not a valid PEM certificate"
    return 2
  }
  O3K_RC_CA_SHA256="$(sha256sum -- "$path" | awk '{print $1}')"
  return 0
}

# Controller gRPC server CA (bootstrap-certs CA at /etc/o3k/tls/ca.pem on the
# controller, typically 0644 root:root). Non-group/world-writable, root-owned.
o3k_rc_validate_control_ca() {
  local path="$1" expected_uid="${2:-0}" meta uid mode size mode_val
  o3k_rc_path_chain_safe "compute control CA" "$path" || return 2
  [[ -e "$path" && ! -L "$path" && -f "$path" ]] || {
    o3k_rc_fail "compute control CA must be a regular non-symlink file"
    return 2
  }
  meta="$(stat -c '%u %a %s' -- "$path" 2>/dev/null || true)"
  read -r uid mode size <<< "$meta"
  [[ "$uid" =~ ^[0-9]+$ && "$mode" =~ ^[0-7]{3,4}$ && "$size" =~ ^[0-9]+$ ]] || {
    o3k_rc_fail "compute control CA metadata is unreadable"
    return 2
  }
  mode_val=$((8#$mode))
  ((size > 0 && size <= 1048576 && uid == expected_uid && (mode_val & 8#022) == 0)) || {
    o3k_rc_fail "compute control CA must be owned by uid $expected_uid and not group/world-writable"
    return 2
  }
  openssl x509 -in "$path" -noout >/dev/null 2>&1 || {
    o3k_rc_fail "compute control CA is not a valid PEM certificate"
    return 2
  }
  O3K_RC_COMPUTE_CA_SHA256="$(sha256sum -- "$path" | awk '{print $1}')"
  return 0
}

o3k_rc_validate_token_file() {
  local path="$1" expected_uid="${2:-0}" meta uid mode size mode_val
  o3k_rc_path_chain_safe "enrollment token file" "$path" || return 2
  [[ -e "$path" && ! -L "$path" && -f "$path" ]] || {
    o3k_rc_fail "enrollment token file must be a regular non-symlink file"
    return 2
  }
  meta="$(stat -c '%u %a %s' -- "$path" 2>/dev/null || true)"
  read -r uid mode size <<< "$meta"
  [[ "$uid" =~ ^[0-9]+$ && "$mode" =~ ^[0-7]{3,4}$ && "$size" =~ ^[0-9]+$ ]] || {
    o3k_rc_fail "enrollment token file metadata is unreadable"
    return 2
  }
  mode_val=$((8#$mode))
  ((uid == expected_uid && (mode_val & 8#7777) == 8#600)) || {
    o3k_rc_fail "enrollment token file must be owned by uid $expected_uid with exact mode 0600"
    return 2
  }
  ((size > 0 && size <= 4096)) || {
    o3k_rc_fail "enrollment token file must be non-empty and at most 4096 bytes"
    return 2
  }
  python3 - "$path" <<'PY' || { o3k_rc_fail "enrollment token file must not be blank or contain NUL"; return 2; }
import sys
with open(sys.argv[1], "rb") as stream:
    data = stream.read(4097)
if not data.strip() or b"\x00" in data:
    raise SystemExit(1)
PY
  return 0
}

o3k_rc_env_value() {
  local file="$1" key="$2"
  [[ -f "$file" && ! -L "$file" ]] || return 0
  awk -F= -v key="$key" '$1 == key {sub(/^[^=]*=/, ""); print; exit}' "$file" | tr -d "'\""
}

# Atomic same-directory rename with fsync of the file before rename and the
# parent directory after rename. Modes must be set on src before calling.
o3k_rc_fsyn_rename() {
  python3 - "$1" "$2" <<'PY'
import os, sys
src, dst = sys.argv[1], sys.argv[2]
fd = os.open(src, os.O_RDONLY)
try:
    os.fsync(fd)
finally:
    os.close(fd)
os.replace(src, dst)
dir_fd = os.open(os.path.dirname(dst), os.O_RDONLY)
try:
    os.fsync(dir_fd)
finally:
    os.close(dir_fd)
PY
}

o3k_rc_write_state_file() {
  local path="$1" content="$2" tmp
  tmp="$(mktemp "${path}.tmp-XXXXXX")" || return 1
  chmod 0600 "$tmp"
  printf '%s\n' "$content" >"$tmp"
  chmod 0600 "$tmp"
  o3k_rc_fsyn_rename "$tmp" "$path"
}

o3k_rc_check_consistency() {
  local config_dir="$1" state_dir="$2" endpoint="$3" control_ep="$4" control_ca="$5" server_name="$6" agent_id="$7" ca_sha="$8" requested_epoch="$9"
  local compute_env="$config_dir/o3k-compute.env" params="$state_dir/params"
  local existing_role existing_endpoint existing_ctl_ep
  O3K_RC_EPOCH=""
  if [[ -e "$compute_env" || -L "$compute_env" ]]; then
    [[ -f "$compute_env" && ! -L "$compute_env" ]] || {
      o3k_rc_fail "existing compute environment is not a safe regular file"
      return 2
    }
    existing_role="$(o3k_rc_env_value "$compute_env" O3K_INSTALL_ROLE)"
    existing_endpoint="$(o3k_rc_env_value "$compute_env" O3K_CONTROLLER_ENDPOINT)"
    existing_ctl_ep="$(o3k_rc_env_value "$compute_env" O3K_COMPUTE_CONTROL_ENDPOINT)"
    if [[ -n "$existing_role" && "$existing_role" != compute ]]; then
      o3k_rc_fail "existing compute configuration has divergent O3K_INSTALL_ROLE: $existing_role"
      return 2
    fi
    if [[ -n "$existing_endpoint" && "$existing_endpoint" != "$endpoint" ]]; then
      o3k_rc_fail "controller endpoint diverges from existing compute configuration"
      return 2
    fi
    if [[ -n "$existing_ctl_ep" && "$existing_ctl_ep" != "$control_ep" ]]; then
      o3k_rc_fail "compute control endpoint diverges from existing compute configuration"
      return 2
    fi
  fi
  if [[ -e "$params" || -L "$params" ]]; then
    [[ -f "$params" && ! -L "$params" ]] || {
      o3k_rc_fail "enrollment state params are not a safe regular file"
      return 2
    }
    local stored
    for key in agent_id agent_epoch controller_endpoint ca_sha256 compute_control_endpoint compute_control_ca_sha256 compute_server_name; do
      stored="$(awk -F= -v key="$key" '$1==key {sub(/^[^=]*=/,""); print; exit}' "$params")"
      case "$key" in
        agent_id) [[ "$stored" == "$agent_id" ]] ;;
        agent_epoch) [[ -z "$requested_epoch" || "$stored" == "$requested_epoch" ]] ;;
        controller_endpoint) [[ "$stored" == "$endpoint" ]] ;;
        ca_sha256) [[ "$stored" == "$ca_sha" ]] ;;
        compute_control_endpoint) [[ "$stored" == "$control_ep" ]] ;;
        compute_control_ca_sha256) [[ "$stored" == "$control_ca" ]] ;;
        compute_server_name) [[ "$stored" == "$server_name" ]] ;;
      esac || {
        o3k_rc_fail "durable enrollment identity diverges from requested parameter $key"
        return 2
      }
    done
    O3K_RC_EPOCH="$(awk -F= '$1=="agent_epoch"{sub(/^[^=]*=/,""); print; exit}' "$params")"
    [[ "$O3K_RC_EPOCH" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$ ]] || {
      o3k_rc_fail "persisted agent epoch is invalid"
      return 2
    }
  else
    O3K_RC_EPOCH="${requested_epoch:-$(openssl rand -hex 16)}"
  fi
  [[ "$O3K_RC_EPOCH" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$ ]] || {
    o3k_rc_fail "agent epoch is invalid"
    return 2
  }
  return 0
}

# True only when the fsync-persisted client stdout JSON from a completed
# enroll-remote exit-0 run is a safe regular file with a grant_id and a
# non-pending state. Local key/cert/CSR files alone never satisfy this check.
o3k_rc_valid_client_result() {
  local path="$1"
  [[ -f "$path" && ! -L "$path" ]] || return 1
  python3 - "$path" <<'PY' >/dev/null 2>&1
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    raise SystemExit(1)
ok = isinstance(data.get("grant_id"), str) and bool(data["grant_id"]) \
    and data.get("state") not in ("pending", "unknown", "provider_pending")
raise SystemExit(0 if ok else 1)
PY
}

o3k_rc_preflight() {
  local config_dir="$1" data_dir="$2" endpoint="$3" control_ep="$4" control_ca_file="$5" server_name="$6" agent_id="$7" ca_file="$8" token_file="$9" requested_epoch="${10}" expected_uid="${11:-0}"
  local state_dir="$data_dir/remote-enrollment"
  o3k_rc_validate_endpoint "$endpoint" || return 2
  o3k_rc_validate_control_endpoint "$control_ep" || return 2
  o3k_rc_validate_server_name "$server_name" || return 2
  [[ -n "$agent_id" && "$agent_id" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]] || {
    o3k_rc_fail "agent id is missing or invalid"
    return 2
  }
  o3k_rc_validate_ca "$ca_file" "$expected_uid" || return 2
  o3k_rc_validate_control_ca "$control_ca_file" "$expected_uid" || return 2
  o3k_rc_check_consistency "$config_dir" "$state_dir" "$endpoint" "$control_ep" "$O3K_RC_COMPUTE_CA_SHA256" "$server_name" "$agent_id" "$O3K_RC_CA_SHA256" "$requested_epoch" || return 2
  O3K_RC_RECOVER_ONLY=0
  local result="$state_dir/result.json"
  if [[ -e "$result" || -L "$result" ]]; then
    [[ -f "$result" && ! -L "$result" ]] || {
      o3k_rc_fail "enrollment completion record is not a safe regular file"
      return 2
    }
    if ! python3 - "$result" "$agent_id" "$O3K_RC_EPOCH" "$endpoint" "$O3K_RC_CA_SHA256" "$control_ep" "$O3K_RC_COMPUTE_CA_SHA256" "$server_name" <<'PY'
import json, sys
path, agent, epoch, endpoint, ca, cep, cca, sname = sys.argv[1:9]
try:
    rec = json.load(open(path, encoding="utf-8"))
except Exception:
    raise SystemExit(1)
ok = (
    rec.get("state") == "completed"
    and rec.get("agent_id") == agent
    and rec.get("agent_epoch") == epoch
    and rec.get("controller_endpoint") == endpoint
    and rec.get("ca_sha256") == ca
    and rec.get("compute_control_endpoint") == cep
    and rec.get("compute_control_ca_sha256") == cca
    and rec.get("compute_server_name") == sname
)
raise SystemExit(0 if ok else 1)
PY
    then
      o3k_rc_fail "existing enrollment completion record has divergent or malformed bindings"
      return 2
    fi
    local work="$state_dir/identity"
    [[ -f "$work/enrollment-cert.pem" && ! -L "$work/enrollment-cert.pem" && -f "$work/enrollment-key.pem" && ! -L "$work/enrollment-key.pem" ]] || {
      o3k_rc_fail "completed enrollment record exists but local identity files are missing"
      return 2
    }
    O3K_RC_ALREADY_DONE=1
  else
    O3K_RC_ALREADY_DONE=0
  fi
  if [[ "$O3K_RC_ALREADY_DONE" != 1 ]]; then
    local durable_proof=0
    if o3k_rc_valid_client_result "$state_dir/last-client-result.json"; then durable_proof=1; fi
    if [[ -n "$token_file" && ( -e "$token_file" || -L "$token_file" ) ]]; then
      o3k_rc_validate_token_file "$token_file" "$expected_uid" || return 2
      O3K_RC_RECOVER_ONLY=0
    elif [[ "$durable_proof" == 1 ]]; then
      # Tokenless recovery is permitted ONLY on durable exit-0 client proof
      # persisted before interpretation. Local cert/key alone is NEVER proof.
      O3K_RC_RECOVER_ONLY=1
    elif [[ -n "$token_file" ]]; then
      o3k_rc_fail "enrollment token file does not exist and durable join completion is unproven; re-present the original operator credential via a fresh mode-0600 token file (existing key/CSR/epoch preserved)"
      return 2
    else
      o3k_rc_fail "remote join completion is unproven (local certificate files alone are not join proof); re-present the original operator credential via a fresh mode-0600 --enrollment-token-file (existing key/CSR/epoch preserved)"
      return 2
    fi
  fi
  return 0
}

# Verifies issued cert chain, private key, and CSR cryptographic correspondence,
# validity window, and bound agent/epoch URI SANs. Never prints private material.
o3k_rc_verify_local_identity() {
  local work="$1" agent_id="$2" epoch="$3" key="$1/enrollment-key.pem" cert="$1/enrollment-cert.pem" csr="$1/enrollment-request.pem"
  local file mode kpub cpup rpub start_ts now_ts cert_sha san
  for file in "$key" "$cert" "$csr"; do
    [[ -f "$file" && ! -L "$file" && -s "$file" ]] || {
      o3k_rc_fail "recovery identity file is missing or unsafe: $file"
      return 2
    }
  done
  mode="$(stat -c '%a' -- "$key")"
  (( (8#$mode & 8#077) == 0 )) || {
    o3k_rc_fail "recovery enrollment private key is not owner-only"
    return 2
  }
  kpub="$(openssl pkey -in "$key" -pubout -outform DER 2>/dev/null | sha256sum | awk '{print $1}')"
  cpup="$(openssl x509 -in "$cert" -pubkey -noout 2>/dev/null | openssl pkey -pubin -pubout -outform DER 2>/dev/null | sha256sum | awk '{print $1}')"
  rpub="$(openssl req -in "$csr" -noout -pubkey 2>/dev/null | openssl pkey -pubin -pubout -outform DER 2>/dev/null | sha256sum | awk '{print $1}')"
  [[ "$kpub" =~ ^[0-9a-f]{64}$ && "$kpub" == "$cpup" && "$kpub" == "$rpub" ]] || {
    o3k_rc_fail "local enrollment certificate, key, and CSR public keys do not correspond"
    return 2
  }
  openssl x509 -in "$cert" -noout -checkend 0 >/dev/null 2>&1 || {
    o3k_rc_fail "local enrollment certificate is expired or malformed"
    return 2
  }
  start_ts="$(date -u -d "$(openssl x509 -in "$cert" -noout -startdate | cut -d= -f2-)" +%s 2>/dev/null || true)"
  now_ts="$(date -u +%s)"
  [[ "$start_ts" =~ ^[0-9]+$ ]] && ((start_ts <= now_ts + 60)) || {
    o3k_rc_fail "local enrollment certificate is not yet valid"
    return 2
  }
  san="$(openssl x509 -in "$cert" -noout -ext subjectAltName 2>/dev/null || true)"
  python3 - "$san" "$agent_id" "$epoch" <<'PY' || { o3k_rc_fail "local certificate SANs do not match bound agent/epoch"; return 2; }
import re, sys
san, agent, epoch = sys.argv[1:4]
entries = set(re.findall(r"URI:[^\s,]+", san))
expected_agent = f"URI:urn:o3k:compute:agent:{agent}"
expected_epoch = f"URI:urn:o3k:compute:epoch:{epoch}"
if not {expected_agent, expected_epoch}.issubset(entries):
    raise SystemExit(1)
PY
  cert_sha="$(openssl x509 -in "$cert" -outform DER 2>/dev/null | sha256sum | awk '{print $1}')"
  [[ "$cert_sha" =~ ^[0-9a-f]{64}$ ]] || { o3k_rc_fail "cannot fingerprint local enrollment certificate"; return 2; }
  O3K_RC_CERT_SHA256="$cert_sha"
  return 0
}

# Writes result.json atomically (fsync file + dir) from verified fields. Token
# and key bytes are never arguments.
o3k_rc_write_result() {
  local state_dir="$1" source_json="$2" recovery_tag="$3" agent_id="$4" epoch="$5" endpoint="$6" ca_sha="$7" control_ep="$8" control_ca="$9" server_name="${10}" cert_sha="${11}"
  local tmp
  tmp="$(mktemp "$state_dir/.result-summary.XXXXXX")" || return 1
  chmod 0600 "$tmp"
  if ! python3 - "$source_json" "$tmp" "$recovery_tag" "$agent_id" "$epoch" "$endpoint" "$ca_sha" "$control_ep" "$control_ca" "$server_name" "$cert_sha" <<'PY'
import json, sys
src = sys.argv[1]
rec_tag, agent_id, epoch, endpoint, ca_sha, cep, cca, sname, cert_sha = sys.argv[3:12]
grant_id, provider_id, operation_id = None, None, None
if src != "-":
    with open(src, encoding="utf-8") as stream:
        data = json.load(stream)
    if data.get("state") in ("pending", "unknown", "provider_pending"):
        raise SystemExit("join outcome is not completed")
    grant_id = data.get("grant_id")
    if not isinstance(grant_id, str) or not grant_id:
        raise SystemExit("missing grant_id")
    provider_id = data.get("provider_id")
    operation_id = data.get("operation_id")
    if data.get("certificate_sha256") and data["certificate_sha256"] != cert_sha:
        raise SystemExit("client certificate fingerprint differs from local identity")
record = {
    "state": "completed",
    "agent_id": agent_id,
    "agent_epoch": epoch,
    "controller_endpoint": endpoint,
    "ca_sha256": ca_sha,
    "compute_control_endpoint": cep,
    "compute_control_ca_sha256": cca,
    "compute_server_name": sname,
    "grant_id": grant_id,
    "provider_id": provider_id,
    "operation_id": operation_id,
    "certificate_sha256": cert_sha,
}
if rec_tag:
    record["recovery"] = rec_tag
with open(sys.argv[2], "w", encoding="utf-8") as stream:
    json.dump(record, stream, separators=(",", ":"), sort_keys=True)
    stream.write("\n")
PY
  then
    rm -f -- "$tmp"
    return 1
  fi
  o3k_rc_fsyn_rename "$tmp" "$state_dir/result.json"
}

o3k_rc_enroll() {
  local o3k_bin="" config_dir="" data_dir="" endpoint="" control_ep="" control_ca_file="" server_name="o3k-control-plane" ca_file="" token_file="" agent_id="" requested_epoch="" expected_uid=0
  local vcpus=1 memory_mb=1024 disk_gb=10
  while (($#)); do
    case "$1" in
      --o3k-binary) o3k_bin="$2"; shift 2;;
      --config-dir) config_dir="$2"; shift 2;;
      --data-dir) data_dir="$2"; shift 2;;
      --endpoint) endpoint="$2"; shift 2;;
      --control-endpoint) control_ep="$2"; shift 2;;
      --control-ca-file) control_ca_file="$2"; shift 2;;
      --server-name) server_name="$2"; shift 2;;
      --ca-file) ca_file="$2"; shift 2;;
      --token-file) token_file="$2"; shift 2;;
      --agent-id) agent_id="$2"; shift 2;;
      --agent-epoch) requested_epoch="$2"; shift 2;;
      --expected-uid) expected_uid="$2"; shift 2;;
      --vcpus) vcpus="$2"; shift 2;;
      --memory-mb) memory_mb="$2"; shift 2;;
      --disk-gb) disk_gb="$2"; shift 2;;
      *) o3k_rc_fail "unknown o3k_rc_enroll option: $1"; return 2;;
    esac
  done
  [[ -x "$o3k_bin" ]] || { o3k_rc_fail "o3k binary is not executable: $o3k_bin"; return 2; }
  o3k_rc_preflight "$config_dir" "$data_dir" "$endpoint" "$control_ep" "$control_ca_file" "$server_name" "$agent_id" "$ca_file" "$token_file" "$requested_epoch" "$expected_uid" || return 2
  local state_dir="$data_dir/remote-enrollment"
  local work_dir="$state_dir/identity" epoch="$O3K_RC_EPOCH" ca_sha="$O3K_RC_CA_SHA256" control_ca_sha="$O3K_RC_COMPUTE_CA_SHA256"
  O3K_RC_WORK_DIR="$work_dir"
  if [[ "$O3K_RC_ALREADY_DONE" == 1 ]]; then
    return 0
  fi
  install -d -m 0700 "$state_dir" "$work_dir" || {
    o3k_rc_fail "cannot create protected enrollment state directory"
    return 2
  }
  chmod 0700 "$state_dir" "$work_dir"
  if [[ "$O3K_RC_RECOVER_ONLY" == 1 ]]; then
    # Reached ONLY when last-client-result.json proved a durable exit-0 client
    # run (which erased the token after HTTP 2xx join). Cross-check local
    # identity consistency on top of that proof; never treat identity alone
    # as completion and never invent a token or re-run init unauthenticated.
    o3k_rc_verify_local_identity "$work_dir" "$agent_id" "$epoch" || return 2
    if ! o3k_rc_write_result "$state_dir" "$state_dir/last-client-result.json" \
        client-result-after-erased-credential "$agent_id" "$epoch" "$endpoint" "$ca_sha" \
        "$control_ep" "$control_ca_sha" "$server_name" "$O3K_RC_CERT_SHA256"; then
      o3k_rc_fail "durable client result did not match local identity; completion remains unproven and identity files are preserved"
      return 1
    fi
    rm -f -- "$state_dir/last-error.log"
    return 0
  fi
  o3k_rc_write_state_file "$state_dir/agent-epoch" "$epoch" || {
    o3k_rc_fail "cannot persist enrollment agent epoch"
    return 2
  }
  o3k_rc_write_state_file "$state_dir/params" "$(printf 'agent_id=%s\nagent_epoch=%s\ncontroller_endpoint=%s\nca_sha256=%s\ncompute_control_endpoint=%s\ncompute_control_ca_sha256=%s\ncompute_server_name=%s' \
    "$agent_id" "$epoch" "$endpoint" "$ca_sha" "$control_ep" "$control_ca_sha" "$server_name")" || {
    o3k_rc_fail "cannot persist enrollment attempt parameters"
    return 2
  }
  local out_tmp err_log="$state_dir/last-error.log"
  out_tmp="$(mktemp "$state_dir/.client-result.XXXXXX")" || {
    o3k_rc_fail "cannot allocate enrollment result temporary"
    return 2
  }
  chmod 0600 "$out_tmp"
  if ! ( umask 077 && exec "$o3k_bin" enroll-remote \
      --controller "$endpoint" \
      --credential-file "$token_file" \
      --agent-id "$agent_id" \
      --agent-epoch "$epoch" \
      --out-dir "$work_dir" \
      --server-ca-file "$ca_file" \
      --vcpus "$vcpus" --memory-mb "$memory_mb" --disk-gb "$disk_gb" \
      >"$out_tmp" 2>"$err_log" ); then
    chmod 0600 "$err_log" 2>/dev/null || true
    rm -f -- "$out_tmp"
    echo "remote compute enrollment: join/init/issue did not converge; durable key, CSR, and epoch retained for exact-tuple retry (details in protected $err_log)" >&2
    return 1
  fi
  # Persist the client's stdout verbatim with fsync+atomic rename BEFORE any
  # parsing so a crash in the erase->summary window can recover the exact
  # grant/provider/operation identifiers on retry.
  if ! o3k_rc_fsyn_rename "$out_tmp" "$state_dir/last-client-result.json"; then
    echo "remote compute enrollment: client succeeded but raw result persistence failed; retry will recover from local identity" >&2
    return 1
  fi
  chmod 0600 "$state_dir/last-client-result.json"
  rm -f -- "$err_log"
  # certificate_sha256 from the real cert on disk (not just client claim).
  local cert_sha
  cert_sha="$(openssl x509 -in "$work_dir/enrollment-cert.pem" -outform DER 2>/dev/null | sha256sum | awk '{print $1}')"
  if ! o3k_rc_write_result "$state_dir" "$state_dir/last-client-result.json" "" "$agent_id" "$epoch" "$endpoint" "$ca_sha" "$control_ep" "$control_ca_sha" "$server_name" "$cert_sha"; then
    rm -f -- "$state_dir/.result-summary."*
    echo "remote compute enrollment: client result could not be verified; durable raw result and identity retained" >&2
    return 1
  fi
  return 0
}

# Compute runtime directory posture mirroring controller install.sh:
# DATA_DIR 0711, COMPUTE_DATA_DIR o3k-compute:kvm 2710, image-cache chain 2770.
o3k_rc_prepare_runtime() {
  local data_dir="$1" apply_owners="${2:-0}" compute_dir="$1/compute"
  [[ ! -L "$data_dir" && ( ! -e "$data_dir" || -d "$data_dir" ) ]] || {
    o3k_rc_fail "unsafe data directory for compute runtime"
    return 2
  }
  [[ ! -L "$compute_dir" ]] || { o3k_rc_fail "unsafe symlink compute data directory"; return 2; }
  install -d -m 0755 "$data_dir"
  chmod 0711 "$data_dir"
  install -d -m 2710 "$compute_dir"
  if [[ "$apply_owners" == 1 ]]; then
    chown -R o3k-compute:kvm "$compute_dir"
    if [[ -f "$compute_dir/agent-id" ]]; then
      chown o3k-compute:o3k-compute "$compute_dir/agent-id"
    fi
    chmod 2710 "$compute_dir"
    install -d -o o3k-compute -g kvm -m 2770 "$compute_dir/image-cache" "$compute_dir/image-cache/overlays"
  else
    install -d -m 2770 "$compute_dir/image-cache" "$compute_dir/image-cache/overlays"
    chmod 2710 "$compute_dir"
    chmod 2770 "$compute_dir/image-cache" "$compute_dir/image-cache/overlays"
  fi
  return 0
}

o3k_rc_install_polkit_rule() {
  local source_rules="$1" dest="$2" tmp
  [[ -f "$source_rules" && ! -L "$source_rules" ]] || {
    o3k_rc_fail "polkit source rule is missing or unsafe"
    return 2
  }
  [[ ! -L "$dest" ]] || { o3k_rc_fail "refusing symlink polkit target"; return 2; }
  install -d -m 0755 "$(dirname "$dest")" || return 2
  tmp="$(mktemp "$(dirname "$dest")/.polkit.XXXXXX")" || return 2
  install -m 0644 "$source_rules" "$tmp" || { rm -f -- "$tmp"; return 2; }
  mv -fT -- "$tmp" "$dest"
}

# Writes the bounded CONFIG_FILE_LEDGER rows for compute-owned config/TLS
# files using the exact v1/v2 digest format verified by config-env.sh and
# uninstall.sh. Never records remote-enrollment private-key state here;
# that state lives in DATA_DIR and is preserved (never blindly purged).
o3k_rc_write_compute_ledger() {
  local config_dir="$1" ledger="$1/.o3k-config-files" tmp rel digest
  tmp="$(mktemp "$ledger.tmp-XXXXXX")" || return 1
  chmod 0600 "$tmp"
  {
    rel="o3k-compute.env"
    [[ -f "$config_dir/$rel" && ! -L "$config_dir/$rel" ]] || { rm -f -- "$tmp"; return 1; }
    digest="$(python3 - "$config_dir/$rel" <<'PY'
from hashlib import sha256
from pathlib import Path
import sys
key = b"O3K_COMPUTE_AGENT_EPOCH="
content = Path(sys.argv[1]).read_bytes()
lines = []
matches = 0
for line in content.splitlines(keepends=True):
    if line.rstrip(b"\r\n").startswith(key):
        matches += 1
        line = key + b"<epoch>\n"
    lines.append(line)
if matches == 0:
    lines.append(key + b"<epoch>\n")
elif matches != 1:
    raise SystemExit(1)
print(sha256(b"".join(lines)).hexdigest())
PY
)" || { rm -f -- "$tmp"; return 1; }
    printf 'o3k-config-file-v2\t%s\t%s\n' "$rel" "$digest"
    for rel in tls/ca.pem tls/agent.pem tls/agent-key.pem tls/agent-id tls/agent-fingerprint; do
      [[ -f "$config_dir/$rel" && ! -L "$config_dir/$rel" ]] || { rm -f -- "$tmp"; return 1; }
      digest="$(sha256sum "$config_dir/$rel" | awk '{print $1}')"
      printf 'o3k-config-file-v1\t%s\t%s\n' "$rel" "$digest"
    done
  } >"$tmp" || { rm -f -- "$tmp"; return 1; }
  chmod 0600 "$tmp"
  o3k_rc_fsyn_rename "$tmp" "$ledger" || { rm -f -- "$tmp"; return 1; }
}
