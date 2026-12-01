#!/usr/bin/env bash

# EA installation transaction primitives. This file is sourced by install.sh
# and by the isolated fault-injection contract; it must not perform work when
# executed directly.
o3k_transaction_reject_publication_temps() {
  local final temporary found=0
  for final in "$@"; do
    [[ -n "$final" ]] || return 1
    for temporary in "$final".tmp-*; do
      [[ -e "$temporary" || -L "$temporary" ]] || continue
      echo "unpublished Early Access installation state blocks retry: $temporary" >&2
      found=1
    done
  done
  [[ "$found" == 0 ]]
}

o3k_transaction_validate() {
  [[ "$EA_INSTALL" == 1 ]] || return 0
  [[ -f "$INSTALL_TRANSACTION" && ! -L "$INSTALL_TRANSACTION" ]] || return 1
  local ownership
  ownership="$(stat -c '%u:%g:%a' "$INSTALL_TRANSACTION")"
  if [[ "${O3K_TRANSACTION_TESTING:-0}" == 1 ]]; then
    [[ "${ownership##*:}" == 600 ]] || return 1
  else
    [[ "$ownership" == "0:0:600" ]] || return 1
  fi
  grep -Fqx "o3k-install-transaction-v1 prefix=$PREFIX" "$INSTALL_TRANSACTION" || return 1
  grep -Fqx "artifact_sha256=$RELEASE_ARTIFACT_SHA256" "$INSTALL_TRANSACTION" || return 1
  [[ "$RELEASE_ARTIFACT_SHA256" =~ ^[0-9a-fA-F]{64}$ ]] || return 1
  grep -Fqx 'profile=o3k-early-access-v1 authority=installation-local' "$INSTALL_TRANSACTION" || return 1
  local line path header_count=0 artifact_count=0 profile_count=0 phase_count=0
  declare -A seen=()
  while IFS= read -r line; do
    case "$line" in
      'o3k-install-transaction-v1 prefix='*) header_count=$((header_count + 1)) ;;
      "artifact_sha256=$RELEASE_ARTIFACT_SHA256") artifact_count=$((artifact_count + 1)) ;;
      'profile=o3k-early-access-v1 authority=installation-local') profile_count=$((profile_count + 1)) ;;
      'phase=payload') phase_count=$((phase_count + 1)) ;;
      path=*)
        path="${line#path=}"
        [[ -n "$path" && -z "${seen[$path]:-}" ]] || return 1
        seen["$path"]=1
        ;;
      *) return 1 ;;
    esac
  done <"$INSTALL_TRANSACTION"
  [[ "$header_count" == 1 && "$artifact_count" == 1 && "$profile_count" == 1 && "$phase_count" == 1 ]]
}

o3k_transaction_begin() {
  [[ "$EA_INSTALL" == 1 ]] || return 0
  if [[ -e "$INSTALL_TRANSACTION" ]]; then
    o3k_transaction_validate || return 1
    return 0
  fi
  local temporary="$INSTALL_TRANSACTION.tmp-$$"
  {
    printf 'o3k-install-transaction-v1 prefix=%s\n' "$PREFIX"
    printf 'artifact_sha256=%s\n' "$RELEASE_ARTIFACT_SHA256"
    printf 'profile=o3k-early-access-v1 authority=installation-local\n'
    printf 'phase=payload\n'
  } >"$temporary"
  chmod 0600 "$temporary"
  mv -f -- "$temporary" "$INSTALL_TRANSACTION"
}

o3k_transaction_record_paths() {
  [[ "$EA_INSTALL" == 1 ]] || return 0
  local temporary="$INSTALL_TRANSACTION.tmp-$$"
  cp --no-preserve=mode,ownership "$INSTALL_TRANSACTION" "$temporary"
  chmod 0600 "$temporary"
  local path
  for path in "${O3K_TRANSACTION_ALLOWED_PATHS[@]}"; do
    grep -Fqx "path=$path" "$temporary" || printf 'path=%s\n' "$path" >>"$temporary"
  done
  mv -f -- "$temporary" "$INSTALL_TRANSACTION"
}

o3k_transaction_owns() {
  [[ "$EA_INSTALL" == 1 ]] || return 1
  local path="$1" allowed
  for allowed in "${O3K_TRANSACTION_ALLOWED_PATHS[@]}"; do
    [[ "$allowed" == "$path" ]] || continue
    grep -Fqx "path=$path" "$INSTALL_TRANSACTION"
    return
  done
  return 1
}

o3k_transaction_complete() {
  [[ "$EA_INSTALL" == 1 ]] || return 0
  rm -f -- "$INSTALL_TRANSACTION"
}

# Deterministic fault injection for the real installer contract harness. This
# is inert unless the caller explicitly opts into test mode; production
# invocations cannot select a boundary through an ambient variable alone.
o3k_transaction_fault_boundary() {
  local boundary="$1" selected="${O3K_INSTALL_TEST_FAULT_BOUNDARY:-}"
  [[ "$boundary" =~ ^(payload|identity|ownership|storage|manifest|activation|completion)$ ]] || return 2
  [[ "${O3K_INSTALL_TEST_SUPPORT:-0}" == 1 && "${O3K_INSTALL_TESTING:-0}" == 1 ]] || return 0
  [[ -z "$selected" || "$selected" == "$boundary" ]] || return 0
  [[ -n "${O3K_INSTALL_TEST_FAULT_FILE:-}" ]] || {
    echo "installer test fault boundary requires O3K_INSTALL_TEST_FAULT_FILE" >&2
    return 2
  }
  printf 'boundary=%s\ntransaction=%s\n' "$boundary" "${INSTALL_TRANSACTION:-}" \
    >"$O3K_INSTALL_TEST_FAULT_FILE"
  chmod 0600 "$O3K_INSTALL_TEST_FAULT_FILE"
  echo "deterministic installer test interruption at boundary=$boundary" >&2
  return 97
}
