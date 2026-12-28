#!/usr/bin/env bash
# ADR-0194 remote --role compute admission and enrollment orchestration for
# packaging/install.sh. Sourced by install.sh and by tests/remote-compute-installer.sh.
# Never reads a credential into a command argument or prints/logs token bytes.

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

o3k_rc_validate_endpoint() {
  local endpoint="$1" port=""
  [[ "$endpoint" =~ ^https://([^/:]+|\[[0-9A-Fa-f:]+\])(:([0-9]{1,5}))?$ ]] || {
    o3k_rc_fail "controller endpoint must be a canonical https URL without path, credentials, query, or fragment"
    return 2
  }
  port="${BASH_REMATCH[3]:-}"
  if [[ -n "$port" ]] && { ((10#$port < 1)) || ((10#$port > 65535)); }; then
    o3k_rc_fail "controller endpoint port is out of range"
    return 2
  fi
  return 0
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
  ((size > 0 && size <= 1048576)) || {
    o3k_rc_fail "controller CA size is empty or exceeds 1 MiB"
    return 2
  }
  mode_val=$((8#$mode))
  ((uid == expected_uid && (mode_val & 8#7222) == 0)) || {
    o3k_rc_fail "controller CA must be root-owned (uid $expected_uid) and read-only with no write or special permission bits"
    return 2
  }
  openssl x509 -in "$path" -noout >/dev/null 2>&1 || {
    o3k_rc_fail "controller CA is not a valid PEM certificate"
    return 2
  }
  O3K_RC_CA_SHA256="$(sha256sum -- "$path" | awk '{print $1}')"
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
  python3 - "$path" <<'PY' || { o3k_rc_fail "enrollment token file must not be blank"; return 2; }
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

o3k_rc_write_state_file() {
  local path="$1" content="$2" tmp
  tmp="$(mktemp "${path}.tmp-XXXXXX")" || return 1
  chmod 0600 "$tmp"
  printf '%s\n' "$content" >"$tmp"
  chmod 0600 "$tmp"
  mv -fT -- "$tmp" "$path"
}

# Verifies stored/configured identity and returns the durable epoch in
# O3K_RC_EPOCH and (when already completed) 0 after O3K_RC_ALREADY_DONE=1.
o3k_rc_check_consistency() {
  local config_dir="$1" state_dir="$2" endpoint="$3" agent_id="$4" ca_sha="$5" requested_epoch="$6"
  local compute_env="$config_dir/o3k-compute.env" params="$state_dir/params"
  local existing_role existing_endpoint
  O3K_RC_ALREADY_DONE=0
  O3K_RC_EPOCH=""
  if [[ -e "$compute_env" || -L "$compute_env" ]]; then
    [[ -f "$compute_env" && ! -L "$compute_env" ]] || {
      o3k_rc_fail "existing compute environment is not a safe regular file"
      return 2
    }
    existing_role="$(o3k_rc_env_value "$compute_env" O3K_INSTALL_ROLE)"
    existing_endpoint="$(o3k_rc_env_value "$compute_env" O3K_CONTROLLER_ENDPOINT)"
    if [[ -n "$existing_role" && "$existing_role" != compute ]]; then
      o3k_rc_fail "existing compute configuration has divergent O3K_INSTALL_ROLE: $existing_role"
      return 2
    fi
    if [[ -n "$existing_endpoint" && "$existing_endpoint" != "$endpoint" ]]; then
      o3k_rc_fail "controller endpoint diverges from existing compute configuration"
      return 2
    fi
  fi
  if [[ -e "$params" || -L "$params" ]]; then
    [[ -f "$params" && ! -L "$params" ]] || {
      o3k_rc_fail "enrollment state params are not a safe regular file"
      return 2
    }
    local stored_agent stored_endpoint stored_ca stored_epoch
    stored_agent="$(awk -F= '$1=="agent_id"{sub(/^[^=]*=/,""); print; exit}' "$params")"
    stored_epoch="$(awk -F= '$1=="agent_epoch"{sub(/^[^=]*=/,""); print; exit}' "$params")"
    stored_endpoint="$(awk -F= '$1=="controller_endpoint"{sub(/^[^=]*=/,""); print; exit}' "$params")"
    stored_ca="$(awk -F= '$1=="ca_sha256"{sub(/^[^=]*=/,""); print; exit}' "$params")"
    if [[ "$stored_agent" != "$agent_id" || "$stored_endpoint" != "$endpoint" || "$stored_ca" != "$ca_sha" ]]; then
      o3k_rc_fail "durable enrollment identity diverges from requested agent, endpoint, or controller CA"
      return 2
    fi
    if [[ -n "$requested_epoch" && -n "$stored_epoch" && "$requested_epoch" != "$stored_epoch" ]]; then
      o3k_rc_fail "requested agent epoch diverges from the durable enrollment attempt"
      return 2
    fi
    [[ "$stored_epoch" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || {
      o3k_rc_fail "persisted agent epoch is invalid"
      return 2
    }
    O3K_RC_EPOCH="$stored_epoch"
  else
    O3K_RC_EPOCH="${requested_epoch:-$(openssl rand -hex 16)}"
  fi
  [[ "$O3K_RC_EPOCH" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || {
    o3k_rc_fail "agent epoch is invalid"
    return 2
  }
  return 0
}

# Common validation before any host mutation. Sets O3K_RC_CA_SHA256,
# O3K_RC_EPOCH, O3K_RC_ALREADY_DONE (1 only when a matching completed join is
# already recorded durably, in which case the erased token file is not needed).
o3k_rc_preflight() {
  local config_dir="$1" data_dir="$2" endpoint="$3" agent_id="$4" ca_file="$5" token_file="$6" requested_epoch="$7" expected_uid="${8:-0}"
  local state_dir="$data_dir/remote-enrollment"
  o3k_rc_validate_endpoint "$endpoint" || return 2
  [[ -n "$agent_id" && "$agent_id" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]] || {
    o3k_rc_fail "agent id is missing or invalid"
    return 2
  }
  o3k_rc_validate_ca "$ca_file" "$expected_uid" || return 2
  o3k_rc_check_consistency "$config_dir" "$state_dir" "$endpoint" "$agent_id" "$O3K_RC_CA_SHA256" "$requested_epoch" || return 2
  local result="$state_dir/result.json"
  if [[ -e "$result" || -L "$result" ]]; then
    [[ -f "$result" && ! -L "$result" ]] || {
      o3k_rc_fail "enrollment completion record is not a safe regular file"
      return 2
    }
    local rec_state rec_agent rec_epoch rec_endpoint rec_ca
    rec_state="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("state",""))' "$result" 2>/dev/null || true)"
    rec_agent="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("agent_id",""))' "$result" 2>/dev/null || true)"
    rec_epoch="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("agent_epoch",""))' "$result" 2>/dev/null || true)"
    rec_endpoint="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("controller_endpoint",""))' "$result" 2>/dev/null || true)"
    rec_ca="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("ca_sha256",""))' "$result" 2>/dev/null || true)"
    [[ "$rec_state" == completed && "$rec_agent" == "$agent_id" && "$rec_epoch" == "$O3K_RC_EPOCH" \
      && "$rec_endpoint" == "$endpoint" && "$rec_ca" == "$O3K_RC_CA_SHA256" ]] || {
      o3k_rc_fail "existing enrollment completion record has divergent bindings"
      return 2
    }
    O3K_RC_ALREADY_DONE=1
  fi
  if [[ "$O3K_RC_ALREADY_DONE" != 1 ]]; then
    [[ -n "$token_file" ]] || {
      o3k_rc_fail "--enrollment-token-file is required before remote join completes"
      return 2
    }
    o3k_rc_validate_token_file "$token_file" "$expected_uid" || return 2
  fi
  return 0
}

# Runs `o3k enroll-remote` (ADR-0194 init -> issue -> mTLS join) with durable
# tuple/epoch/CSR persistence and observe/replay convergence on retry.
# Never places token bytes in argv or environment and never prints them.
o3k_rc_enroll() {
  local o3k_bin="" config_dir="" data_dir="" endpoint="" ca_file="" token_file="" agent_id="" requested_epoch="" expected_uid=0
  local vcpus=1 memory_mb=1024 disk_gb=10
  while (($#)); do
    case "$1" in
      --o3k-binary) o3k_bin="$2"; shift 2;;
      --config-dir) config_dir="$2"; shift 2;;
      --data-dir) data_dir="$2"; shift 2;;
      --endpoint) endpoint="$2"; shift 2;;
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
  o3k_rc_preflight "$config_dir" "$data_dir" "$endpoint" "$agent_id" "$ca_file" "$token_file" "$requested_epoch" "$expected_uid" || return 2
  local state_dir="$data_dir/remote-enrollment"
  local work_dir="$state_dir/identity" epoch="$O3K_RC_EPOCH" ca_sha="$O3K_RC_CA_SHA256"
  O3K_RC_WORK_DIR="$work_dir"
  if [[ "$O3K_RC_ALREADY_DONE" == 1 ]]; then
    return 0
  fi
  install -d -m 0700 "$state_dir" "$work_dir" || {
    o3k_rc_fail "cannot create protected enrollment state directory"
    return 2
  }
  chmod 0700 "$state_dir" "$work_dir"
  o3k_rc_write_state_file "$state_dir/agent-epoch" "$epoch" || {
    o3k_rc_fail "cannot persist enrollment agent epoch"
    return 2
  }
  o3k_rc_write_state_file "$state_dir/params" "$(printf 'agent_id=%s\nagent_epoch=%s\ncontroller_endpoint=%s\nca_sha256=%s' "$agent_id" "$epoch" "$endpoint" "$ca_sha")" || {
    o3k_rc_fail "cannot persist enrollment attempt parameters"
    return 2
  }
  local out_tmp err_log="$state_dir/last-error.log"
  out_tmp="$(mktemp "$state_dir/.result.XXXXXX")" || {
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
  local summary_tmp
  summary_tmp="$(mktemp "$state_dir/.result-summary.XXXXXX")" || {
    rm -f -- "$out_tmp"
    o3k_rc_fail "cannot allocate enrollment summary temporary"
    return 2
  }
  if ! python3 - "$out_tmp" "$summary_tmp" "$agent_id" "$epoch" "$endpoint" "$ca_sha" <<'PY'
import json, sys
src, dst, agent_id, epoch, endpoint, ca_sha = sys.argv[1:7]
with open(src, encoding="utf-8") as stream:
    data = json.load(stream)
grant_id = data.get("grant_id")
if not isinstance(grant_id, str) or not grant_id:
    raise SystemExit("missing grant_id")
if data.get("state") in ("pending", "unknown", "provider_pending"):
    raise SystemExit("join outcome is not completed")
record = {
    "state": "completed",
    "agent_id": agent_id,
    "agent_epoch": epoch,
    "controller_endpoint": endpoint,
    "ca_sha256": ca_sha,
    "grant_id": grant_id,
    "provider_id": data.get("provider_id"),
    "operation_id": data.get("operation_id"),
    "certificate_sha256": data.get("certificate_sha256"),
}
with open(dst, "w", encoding="utf-8") as stream:
    json.dump(record, stream, separators=(",", ":"), sort_keys=True)
    stream.write("\n")
PY
  then
    rm -f -- "$out_tmp" "$summary_tmp"
    echo "remote compute enrollment: enrollment response could not be verified; retry observes durable grant state" >&2
    return 1
  fi
  chmod 0600 "$summary_tmp"
  mv -fT -- "$summary_tmp" "$state_dir/result.json"
  rm -f -- "$out_tmp" "$err_log"
  return 0
}
