#!/usr/bin/env bash
set -Eeuo pipefail

# Idempotently create O3K credentials.  The registry is deliberately small and
# explicit so new modules can add a named secret without copying generation
# logic into another installer.
OUTPUT_FILE="${O3K_PASSWORD_FILE:-/etc/o3k/o3kd.env}"
KOLLA_PASSWORD_FILE="${O3K_KOLLA_PASSWORD_FILE:-/etc/kolla/passwords.yml}"

usage() {
  printf 'usage: %s [--output PATH] [--kolla-password-file PATH]\n' "${0##*/}" >&2
}

while (($#)); do
  case "$1" in
    --output) (($# >= 2)) || { usage; exit 2; }; OUTPUT_FILE=$2; shift 2 ;;
    --kolla-password-file) (($# >= 2)) || { usage; exit 2; }; KOLLA_PASSWORD_FILE=$2; shift 2 ;;
    --help) usage; exit 0 ;;
    *) usage; exit 2 ;;
  esac
done

die() { printf 'password generation failed: %s\n' "$1" >&2; exit 2; }
[[ "$OUTPUT_FILE" = /* && "$KOLLA_PASSWORD_FILE" = /* ]] || die "paths must be absolute"

check_parent_dir() {
  local directory="$1" info parent_uid parent_mode
  [[ -d "$directory" && ! -L "$directory" ]] || die "output parent is missing or symlinked"
  info="$(stat -c '%u %a' -- "$directory" 2>/dev/null)" || die "cannot inspect output parent"
  read -r parent_uid parent_mode <<<"$info"
  [[ "$parent_uid" =~ ^[0-9]+$ && "$parent_mode" =~ ^[0-7]+$ ]] || die "invalid output parent metadata"
  [[ "$parent_uid" == "$EUID" || "$parent_uid" == 0 ]] || die "output parent has untrusted owner"
  if (( (8#$parent_mode & 8#022) != 0 && (8#$parent_mode & 8#1000) == 0 )); then
    die "output parent is group- or world-writable"
  fi
}

check_parent_chain() {
  local target="$1" remainder component current=""
  [[ -n "$target" && "$target" == /* && "$target" != / && "$target" != */ ]] || die "unsafe output target path"
  remainder="${target#/}"
  while [[ "$remainder" == */* ]]; do
    component="${remainder%%/*}"
    remainder="${remainder#*/}"
    [[ -n "$component" && "$component" != . && "$component" != .. ]] || die "output parent must not contain symlink or dot components"
    current="${current:-}/$component"
    check_parent_dir "$current"
  done
  [[ -n "$remainder" && "$remainder" != . && "$remainder" != .. ]] || die "unsafe output target path"
}

target_snapshot() {
  local target="$1"
  if [[ -L "$target" ]]; then
    return 1
  fi
  if [[ -e "$target" ]]; then
    stat -c '%d:%i:%u:%g:%f:%s:%.9Y:%.9Z' -- "$target"
  else
    printf 'absent'
  fi
}

check_target_posture() {
  local target="$1" info target_uid target_mode target_links
  [[ ! -L "$target" ]] || die "output is not a regular file"
  [[ -e "$target" ]] || return 0
  [[ -f "$target" ]] || die "output is not a regular file"
  info="$(stat -c '%u %a %h' -- "$target" 2>/dev/null)" || die "cannot inspect output file"
  read -r target_uid target_mode target_links <<<"$info"
  [[ "$target_uid" =~ ^[0-9]+$ && "$target_mode" =~ ^[0-7]+$ && "$target_links" =~ ^[0-9]+$ ]] \
    || die "invalid output metadata"
  [[ "$target_uid" == "$EUID" || "$target_uid" == 0 ]] || die "output is not owned by the invoking account"
  [[ "$target_links" == 1 ]] || die "output has multiple hard links"
  if (( (8#$target_mode & 8#022) != 0 )); then
    die "output is group- or world-writable"
  fi
}

check_staged_posture() {
  local path="$1" expected_mode="$2" info staged_uid staged_mode staged_links
  [[ ! -L "$path" ]] || die "staged output is a symlink"
  [[ -f "$path" ]] || die "staged output is not a regular file"
  info="$(stat -c '%u %a %h' -- "$path" 2>/dev/null)" || die "cannot inspect staged output"
  read -r staged_uid staged_mode staged_links <<<"$info"
  [[ "$staged_uid" =~ ^[0-9]+$ && "$staged_mode" =~ ^[0-7]+$ && "$staged_links" =~ ^[0-9]+$ ]] \
    || die "invalid staged output metadata"
  [[ "$staged_uid" == "$EUID" || "$staged_uid" == 0 ]] || die "staged output has untrusted owner"
  [[ "$staged_links" == 1 ]] || die "staged output has multiple hard links"
  [[ "$staged_mode" == "$expected_mode" ]] || die "staged output has unsafe posture"
}

check_parent_chain "$OUTPUT_FILE"
parent="${OUTPUT_FILE%/*}"
[[ -w "$parent" ]] || die "output parent is not writable"
check_target_posture "$OUTPUT_FILE"
target_before="$(target_snapshot "$OUTPUT_FILE")" || die "output is not a regular file"

lock_file="${OUTPUT_FILE}.lock"
if [[ -e "$lock_file" || -L "$lock_file" ]]; then
  [[ -f "$lock_file" && ! -L "$lock_file" ]] || die "output lock is not a regular file"
  lock_info="$(stat -c '%u %a %h' -- "$lock_file" 2>/dev/null)" || die "cannot inspect output lock"
  read -r lock_uid lock_mode lock_links <<<"$lock_info"
  [[ "$lock_uid" == "$EUID" || "$lock_uid" == 0 ]] || die "output lock has untrusted owner"
  [[ "$lock_links" == 1 ]] || die "output lock has multiple hard links"
  if (( (8#$lock_mode & 8#022) != 0 )); then
    die "output lock is group- or world-writable"
  fi
fi
umask 077
exec 9>"$lock_file"
flock -n 9 || die "another password generation is in progress"
check_parent_chain "$OUTPUT_FILE"
check_target_posture "$OUTPUT_FILE"
[[ "$(target_snapshot "$OUTPUT_FILE")" == "$target_before" ]] || die "output changed while acquiring lock"

normalize_scalar() {
  python3 -c '
import ast, json, shlex, sys
value = sys.stdin.read().rstrip("\r\n")
quote = None
escaped = False
for index, character in enumerate(value):
    if quote == chr(34) and escaped:
        escaped = False
    elif quote == chr(34) and character == chr(92):
        escaped = True
    elif character in (chr(34), chr(39)):
        quote = None if quote == character else character if quote is None else quote
    elif quote is None and character == chr(35) and index > 0 and value[index - 1].isspace():
        value = value[:index].rstrip()
        break
if len(value) >= 2 and value[0] == value[-1] == chr(34):
    value = json.loads(value)
elif len(value) >= 2 and value[0] == value[-1] == chr(39):
    value = ast.literal_eval(value)
elif chr(92) in value:
    parts = shlex.split(value, posix=True)
    if len(parts) == 1:
        value = parts[0]
print(value, end="")
'
}

read_env_value() {
  local key="$1"
  [[ -f "$OUTPUT_FILE" ]] || return 0
  awk -F= -v key="$key" '$1 == key {sub(/^[^=]*=/, ""); print; exit}' "$OUTPUT_FILE" | normalize_scalar
}

read_kolla_admin_password() {
  if [[ -e "$KOLLA_PASSWORD_FILE" || -L "$KOLLA_PASSWORD_FILE" ]]; then
    [[ -f "$KOLLA_PASSWORD_FILE" && ! -L "$KOLLA_PASSWORD_FILE" ]] || die "Kolla password file is not a regular file"
  else
    return 0
  fi
  [[ -r "$KOLLA_PASSWORD_FILE" ]] || return 0
  awk '$1 == "keystone_admin_password:" {sub(/^[^:]*:[[:space:]]*/, ""); print; exit}' \
    "$KOLLA_PASSWORD_FILE" | normalize_scalar
}

bootstrap="$(read_env_value O3K_BOOTSTRAP_PASSWORD)"
if [[ -z "$bootstrap" ]]; then bootstrap="$(read_kolla_admin_password)"; fi
if [[ -z "$bootstrap" ]]; then bootstrap="$(openssl rand -hex 32)"; fi
signing_key="$(read_env_value O3K_TOKEN_SIGNING_KEY)"
if [[ -z "$signing_key" ]]; then signing_key="$(openssl rand -hex 48)"; fi
# Canonical P15.6 bootstrap secret (contracts/installer-v1.yaml): o3kd rejects
# /bootstrap/init without it, so the installed control plane can never reach
# canonical readiness when it is missing. Generated once, preserved verbatim
# on every regeneration, never printed.
bootstrap_secret="$(read_env_value O3K_BOOTSTRAP_SECRET)"
if [[ -z "$bootstrap_secret" ]]; then bootstrap_secret="$(openssl rand -hex 32)"; fi

[[ "$bootstrap" != *$'\n'* && "$bootstrap" != *$'\r'* ]] || die "bootstrap password contains a newline"
[[ "$signing_key" =~ ^[[:xdigit:]]{64,}$ ]] || die "token signing key must be at least 32 bytes of hex"
[[ "$bootstrap_secret" =~ ^[[:xdigit:]]{64}$ ]] || die "bootstrap secret must be 32 bytes of hex"

tmp=""
cleanup_tmp() {
  if [[ -n "$tmp" && "$tmp" == "$OUTPUT_FILE".tmp-* ]]; then
    rm -rf -- "$tmp"
  fi
}
trap cleanup_tmp EXIT
# Revalidate the publication boundary immediately before creating a fresh,
# exclusive random temporary. mktemp never reuses or truncates a pre-existing
# path, and the staged temporary is checked before any secret is written.
check_parent_chain "$OUTPUT_FILE"
check_target_posture "$OUTPUT_FILE"
[[ "$(target_snapshot "$OUTPUT_FILE")" == "$target_before" ]] || die "output changed before staging"
tmp="$(mktemp "$OUTPUT_FILE.tmp-XXXXXX")" || die "cannot create staged output"
check_parent_chain "$OUTPUT_FILE"
check_target_posture "$OUTPUT_FILE"
[[ "$(target_snapshot "$OUTPUT_FILE")" == "$target_before" ]] || die "output changed during staging"
check_staged_posture "$tmp" 600
{
  # Preserve the original line order and every unrelated line byte-for-byte:
  # the two generated keys are replaced in place, so regeneration is
  # idempotent and the installer's configuration ledger (which hashes the
  # file after installation) keeps matching across reset+reinstall. Reordering
  # the keys here made every reinstall look like an operator modification and
  # fail closed.
  bootstrap_written=0
  signing_written=0
  bootstrap_secret_written=0
  if [[ -f "$OUTPUT_FILE" ]]; then
    while IFS= read -r line; do
      case "$line" in
        O3K_BOOTSTRAP_PASSWORD=*)
          printf 'O3K_BOOTSTRAP_PASSWORD=%q\n' "$bootstrap"
          bootstrap_written=1
          ;;
        O3K_TOKEN_SIGNING_KEY=*)
          printf 'O3K_TOKEN_SIGNING_KEY=%q\n' "$signing_key"
          signing_written=1
          ;;
        O3K_BOOTSTRAP_SECRET=*)
          printf 'O3K_BOOTSTRAP_SECRET=%q\n' "$bootstrap_secret"
          bootstrap_secret_written=1
          ;;
        *)
          printf '%s\n' "$line"
          ;;
      esac
    done <"$OUTPUT_FILE"
  fi
  [[ $bootstrap_written -eq 1 ]] || printf 'O3K_BOOTSTRAP_PASSWORD=%q\n' "$bootstrap"
  [[ $signing_written -eq 1 ]] || printf 'O3K_TOKEN_SIGNING_KEY=%q\n' "$signing_key"
  [[ $bootstrap_secret_written -eq 1 ]] || printf 'O3K_BOOTSTRAP_SECRET=%q\n' "$bootstrap_secret"
} >"$tmp"
chmod 0600 "$tmp"
check_staged_posture "$tmp" 600
check_parent_chain "$OUTPUT_FILE"
check_target_posture "$OUTPUT_FILE"
[[ "$(target_snapshot "$OUTPUT_FILE")" == "$target_before" ]] || die "output changed during staging"
mv -fT -- "$tmp" "$OUTPUT_FILE"
tmp=""
trap - EXIT
printf 'generated O3K credentials at %s\n' "$OUTPUT_FILE"
