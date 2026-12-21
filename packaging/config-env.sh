#!/usr/bin/env bash

o3k_verify_config_ledger() {
  local config_dir="$1"
  python3 - "$config_dir" <<'PY'
from pathlib import Path
import hashlib
import os
import re
import stat
import sys

root = Path(sys.argv[1])
ledger = root / ".o3k-config-files"
try:
    root_stat = os.lstat(root)
except FileNotFoundError:
    raise SystemExit(0)
except OSError as error:
    raise SystemExit(f"refusing invalid configuration directory: {root}: {error}")
if stat.S_ISLNK(root_stat.st_mode) or not stat.S_ISDIR(root_stat.st_mode):
    raise SystemExit(f"refusing invalid configuration directory: {root}")
try:
    ledger_stat = os.lstat(ledger)
except FileNotFoundError:
    raise SystemExit(0)
except OSError as error:
    raise SystemExit(f"refusing invalid configuration ownership ledger: {ledger}: {error}")
if not stat.S_ISREG(ledger_stat.st_mode):
    raise SystemExit(f"refusing invalid configuration ownership ledger: {ledger}")
try:
    ledger_text = ledger.read_text(encoding="utf-8")
except (OSError, UnicodeError) as error:
    raise SystemExit(f"refusing unreadable configuration ownership ledger: {ledger}: {error}")
seen = set()
volatile = {
    "storage/o3k-storage.env": "O3K_STORAGE_AGENT_EPOCH",
    "o3kd.env": "O3K_STORAGE_AGENT_EPOCH",
    "o3k-compute.env": "O3K_COMPUTE_AGENT_EPOCH",
}
for line in ledger_text.splitlines():
    fields = line.split("\t")
    if len(fields) != 3:
        raise SystemExit(f"refusing malformed configuration ownership ledger: {ledger}")
    marker, relative, digest = fields
    if marker not in ("o3k-config-file-v1", "o3k-config-file-v2"):
        raise SystemExit(f"refusing malformed configuration ownership ledger: {ledger}")
    if not relative or relative.startswith("/") or "\\" in relative or any(
            component in ("", ".", "..") for component in relative.split("/")):
        raise SystemExit(f"refusing malformed configuration ownership ledger: {ledger}")
    if not re.fullmatch(r"[A-Za-z0-9._@+/-]+", relative):
        raise SystemExit(f"refusing malformed configuration ownership ledger: {ledger}")
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise SystemExit(f"refusing malformed configuration ownership ledger: {ledger}")
    if marker == "o3k-config-file-v2" and relative not in volatile:
        raise SystemExit(f"refusing malformed configuration ownership ledger: {ledger}")
    if relative in seen:
        raise SystemExit(f"refusing duplicate configuration ownership ledger entry: {relative}")
    seen.add(relative)
    current = root
    components = relative.split("/")
    for index, component in enumerate(components):
        current = current / component
        try:
            target_stat = os.lstat(current)
        except FileNotFoundError:
            raise SystemExit(f"refusing missing configuration file recorded in ledger: {relative}")
        except OSError as error:
            raise SystemExit(f"refusing unreadable configuration file recorded in ledger: {relative}: {error}")
        if index < len(components) - 1:
            if stat.S_ISLNK(target_stat.st_mode) or not stat.S_ISDIR(target_stat.st_mode):
                raise SystemExit(f"refusing unsafe configuration path recorded in ledger: {relative}")
        elif stat.S_ISLNK(target_stat.st_mode) or not stat.S_ISREG(target_stat.st_mode):
            raise SystemExit(f"refusing missing configuration file recorded in ledger: {relative}")
    try:
        content = current.read_bytes()
    except OSError as error:
        raise SystemExit(f"refusing unreadable configuration file recorded in ledger: {relative}: {error}")
    if marker == "o3k-config-file-v2" and relative in volatile:
        key = volatile[relative].encode() + b"="
        lines = []
        matches = 0
        for line_bytes in content.splitlines(keepends=True):
            if line_bytes.rstrip(b"\r\n").startswith(key):
                matches += 1
                value = line_bytes.rstrip(b"\r\n")[len(key):].decode("ascii", "strict")
                if not re.fullmatch(r"[A-Za-z0-9_-]+", value):
                    raise SystemExit(f"refusing malformed epoch configuration: {relative}")
                line_bytes = key + b"<epoch>\n"
            lines.append(line_bytes)
        if matches == 0 and relative in ("o3k-compute.env", "o3kd.env"):
            lines.append(key + b"<epoch>\n")
        elif matches != 1:
            raise SystemExit(f"refusing malformed epoch configuration: {relative}")
        content = b"".join(lines)
    actual = hashlib.sha256(content).hexdigest()
    if actual != digest:
        raise SystemExit(f"refusing to overwrite operator-modified configuration file: {relative}")
PY
}

# Read-only existence check for a configuration-ledger row. Callers must run
# o3k_verify_config_ledger first; that validator has already rejected malformed,
# duplicate, non-contained, missing-target, and digest-divergent rows.
o3k_config_ledger_has_entry() {
  local config_dir="$1" relative="$2" ledger="$1/.o3k-config-files"
  [[ -n "$relative" && "$relative" != *$'\n'* && "$relative" != *$'\t'* ]] || return 1
  [[ -f "$ledger" && ! -L "$ledger" ]] || return 1
  awk -F '\t' -v relative="$relative" '$2 == relative { found = 1 } END { exit !found }' "$ledger"
}

# Shared publication-boundary validation. Targets must use an absolute path
# whose existing parent directories are not symlinks, are owned by root or the
# invoking account, and are not group- or world-writable (a trusted sticky
# directory such as /tmp is the narrow exception for isolated test fixtures).
o3k_publication_parent_directory_safe() {
  local directory="$1" info uid mode
  [[ -n "$directory" && -d "$directory" && ! -L "$directory" ]] || {
    echo "refusing unsafe publication parent directory: $directory" >&2
    return 1
  }
  info="$(stat -c '%u %a' -- "$directory" 2>/dev/null)" || {
    echo "refusing unreadable publication parent directory: $directory" >&2
    return 1
  }
  read -r uid mode <<<"$info"
  [[ "$uid" =~ ^[0-9]+$ && "$mode" =~ ^[0-7]+$ ]] || {
    echo "refusing malformed publication parent directory metadata: $directory" >&2
    return 1
  }
  if [[ "$uid" != 0 && "$uid" != "$EUID" ]]; then
    echo "refusing publication parent directory with untrusted owner: $directory" >&2
    return 1
  fi
  if (( (8#$mode & 8#022) != 0 && (8#$mode & 8#1000) == 0 )); then
    echo "refusing group- or world-writable publication parent directory: $directory" >&2
    return 1
  fi
  return 0
}

o3k_require_publication_parent_chain_safe() {
  local target="$1" remainder component current=""
  [[ -n "$target" && "$target" == /* && "$target" != / && "$target" != */ ]] || {
    echo "refusing unsafe publication target path: $target" >&2
    return 1
  }
  remainder="${target#/}"
  while [[ "$remainder" == */* ]]; do
    component="${remainder%%/*}"
    remainder="${remainder#*/}"
    [[ -n "$component" && "$component" != . && "$component" != .. ]] || {
      echo "refusing unsafe publication target path: $target" >&2
      return 1
    }
    if [[ -z "$current" ]]; then
      current="/$component"
    else
      current="$current/$component"
    fi
    o3k_publication_parent_directory_safe "$current" || return 1
  done
  [[ -n "$remainder" && "$remainder" != . && "$remainder" != .. ]] || {
    echo "refusing unsafe publication target path: $target" >&2
    return 1
  }
  return 0
}

o3k_publication_target_posture_safe() {
  local target="$1" info uid mode links allowed trusted
  shift
  [[ -n "$target" ]] || return 1
  if [[ -L "$target" ]]; then
    echo "refusing symlink publication target: $target" >&2
    return 1
  fi
  if [[ ! -e "$target" ]]; then
    return 0
  fi
  if [[ ! -f "$target" ]]; then
    echo "refusing non-regular publication target: $target" >&2
    return 1
  fi
  info="$(stat -c '%u %a %h' -- "$target" 2>/dev/null)" || {
    echo "refusing unreadable publication target: $target" >&2
    return 1
  }
  read -r uid mode links <<<"$info"
  [[ "$uid" =~ ^[0-9]+$ && "$mode" =~ ^[0-7]+$ && "$links" =~ ^[0-9]+$ ]] || {
    echo "refusing malformed publication target metadata: $target" >&2
    return 1
  }
  trusted=0
  if [[ "$uid" == 0 || "$uid" == "$EUID" ]]; then
    trusted=1
  else
    for allowed in "$@"; do
      if [[ -n "$allowed" && "$uid" == "$allowed" ]]; then
        trusted=1
        break
      fi
    done
  fi
  if [[ "$trusted" != 1 ]]; then
    echo "refusing publication target with untrusted owner: $target" >&2
    return 1
  fi
  if [[ "$links" != 1 ]]; then
    echo "refusing publication target with multiple links: $target" >&2
    return 1
  fi
  if (( (8#$mode & 8#022) != 0 )); then
    echo "refusing group- or world-writable publication target: $target" >&2
    return 1
  fi
  return 0
}

o3k_publication_target_snapshot() {
  local target="$1" info
  local dev ino uid gid mode size mtime_epoch mtime_human ctime_epoch ctime_human
  local mtime_fraction ctime_fraction
  if [[ -L "$target" ]]; then
    return 1
  fi
  if [[ ! -e "$target" ]]; then
    printf 'absent'
    return 0
  fi
  # Fractional epoch formats (%.9Y/%.9Z) are not nanosecond-exact on every
  # supported userland: uutils coreutils 0.10 (Ubuntu 26.04) emits only seven
  # meaningful fractional digits, while the installer's Python snapshot uses
  # all nine. Build the same epoch.nanoseconds token from integer seconds and
  # the exact fraction in the human-readable timestamp instead.
  info="$(LC_ALL=C stat -c '%d|%i|%u|%g|%f|%s|%Y|%y|%Z|%z' -- "$target")" || return 1
  IFS='|' read -r dev ino uid gid mode size mtime_epoch mtime_human \
    ctime_epoch ctime_human <<<"$info"
  [[ "$dev" =~ ^[0-9]+$ && "$ino" =~ ^[0-9]+$ && "$uid" =~ ^[0-9]+$ \
    && "$gid" =~ ^[0-9]+$ && "$mode" =~ ^[0-9a-fA-F]+$ \
    && "$size" =~ ^[0-9]+$ && "$mtime_epoch" =~ ^-?[0-9]+$ \
    && "$ctime_epoch" =~ ^-?[0-9]+$ ]] || return 1
  [[ "$mtime_human" == *.* && "$ctime_human" == *.* ]] || return 1
  mtime_fraction="${mtime_human#*.}"
  mtime_fraction="${mtime_fraction%% *}"
  ctime_fraction="${ctime_human#*.}"
  ctime_fraction="${ctime_fraction%% *}"
  [[ "$mtime_fraction" =~ ^[0-9]{9}$ && "$ctime_fraction" =~ ^[0-9]{9}$ ]] || return 1
  printf '%s:%s:%s:%s:%s:%s:%s.%s:%s.%s' \
    "$dev" "$ino" "$uid" "$gid" "$mode" "$size" \
    "$mtime_epoch" "$mtime_fraction" "$ctime_epoch" "$ctime_fraction"
}

o3k_revalidate_publication_target() {
  local target="$1" expected="$2" current
  shift 2
  current="$(o3k_publication_target_snapshot "$target")" || return 1
  if [[ "$current" != "$expected" ]]; then
    echo "refusing publication target changed during staging: $target" >&2
    return 1
  fi
  o3k_publication_target_posture_safe "$target" "$@"
}

# Atomically publish stdin as a regular, non-symlink file using a same-directory
# sibling temporary and rename. Existing non-regular or symlink targets fail
# closed before any temporary is created and the parent chain and target are
# re-checked after staging and immediately before rename.
o3k_publish_stdin_atomic() {
  local destination="$1" mode="$2" temporary target_before
  [[ -n "$destination" && "$destination" == /* && -n "$mode" ]] || {
    echo "invalid atomic publication target or mode: $destination" >&2
    return 2
  }
  o3k_require_publication_parent_chain_safe "$destination" || return 2
  o3k_publication_target_posture_safe "$destination" || return 2
  target_before="$(o3k_publication_target_snapshot "$destination")" || return 2
  temporary="$(mktemp "$destination.tmp-XXXXXX")" || return 1
  if ! cat >"$temporary"; then
    rm -f -- "$temporary"
    return 1
  fi
  if ! chmod "$mode" "$temporary"; then
    rm -f -- "$temporary"
    return 1
  fi
  if ! o3k_require_publication_parent_chain_safe "$destination"; then
    rm -f -- "$temporary"
    return 2
  fi
  if ! o3k_revalidate_publication_target "$destination" "$target_before"; then
    rm -f -- "$temporary"
    echo "refusing unsafe publication target: $destination" >&2
    return 2
  fi
  if ! mv -fT -- "$temporary" "$destination"; then
    rm -f -- "$temporary"
    return 1
  fi
}

o3k_upsert_env_setting() {
  local env_file="$1" setting="$2"
  python3 - "$env_file" "$setting" <<'PY'
from pathlib import Path
import os
import stat
import sys
import tempfile

path = Path(sys.argv[1])
setting = sys.argv[2]


def fail(message):
    raise SystemExit(message)


def directory_posture_ok(st):
    if not stat.S_ISDIR(st.st_mode):
        return False
    if st.st_uid != 0 and st.st_uid != os.geteuid():
        return False
    if (st.st_mode & 0o022) and not (st.st_mode & 0o1000):
        return False
    return True


O_DIR = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
O_FILE = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


def open_parent(path_text):
    if not path_text.startswith("/") or path_text == "/" or path_text.endswith("/"):
        fail(f"invalid atomic publication target: {path_text}")
    parts = path_text.split("/")[1:]
    if any(part in ("", ".", "..") for part in parts):
        fail(f"invalid atomic publication target: {path_text}")
    parent_parts, name = parts[:-1], parts[-1]
    fd = os.open("/", O_DIR)
    chain = []
    try:
        st = os.fstat(fd)
        if not directory_posture_ok(st):
            fail("refusing unsafe publication parent directory: /")
        chain.append((st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode))
        current = "/"
        for part in parent_parts:
            current = current.rstrip("/") + "/" + part
            try:
                nxt = os.open(part, O_DIR, dir_fd=fd)
            except OSError:
                fail(f"refusing unsafe publication parent directory: {current}")
            st = os.fstat(nxt)
            if not directory_posture_ok(st):
                os.close(nxt)
                fail(f"refusing unsafe publication parent directory: {current}")
            chain.append((st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode))
            os.close(fd)
            fd = nxt
        return fd, name, chain
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def snapshot(st):
    return (
        st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode,
        st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns,
    )


def target_posture(st):
    if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
        fail(f"refusing unsafe configuration file: {path}")
    if st.st_uid != 0 and st.st_uid != os.geteuid():
        fail(f"refusing configuration file with untrusted owner: {path}")
    if st.st_nlink != 1:
        fail(f"refusing configuration file with multiple links: {path}")
    if st.st_mode & 0o022:
        fail(f"refusing group- or world-writable configuration file: {path}")


if "\n" in setting or "\r" in setting or "=" not in setting:
    fail("invalid O3K environment setting")
key = setting.split("=", 1)[0]
if not key or any(not (ch.isascii() and (ch.isalnum() or ch == "_")) for ch in key):
    fail("invalid O3K environment setting key")

dir_fd, name, chain = open_parent(str(path))
temporary = None
temp_name = None
try:
    before = None
    try:
        path_before_st = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        path_before_st = None
    if path_before_st is not None:
        target_posture(path_before_st)
        before = snapshot(path_before_st)
        try:
            fd = os.open(name, O_FILE, dir_fd=dir_fd)
        except OSError:
            fail(f"refusing unsafe configuration file: {path}")
        try:
            if snapshot(os.fstat(fd)) != before:
                fail(f"refusing configuration file changed before read: {path}")
            chunks = []
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
            original = b"".join(chunks)
            if snapshot(os.lstat(name, dir_fd=dir_fd)) != before:
                fail(f"refusing configuration file changed during read: {path}")
        finally:
            os.close(fd)
    else:
        original = b""
    lines = original.splitlines(keepends=True)
    matches = [i for i, line in enumerate(lines) if line.rstrip(b"\r\n").startswith(key.encode() + b"=")]
    if len(matches) > 1:
        fail(f"duplicate O3K environment setting: {key}")
    new_line = setting.encode()
    if matches:
        index = matches[0]
        existing = lines[index]
        ending = b"\r\n" if existing.endswith(b"\r\n") else b"\n" if existing.endswith(b"\n") else b""
        if existing.rstrip(b"\r\n") == new_line:
            raise SystemExit(0)
        lines[index] = new_line + ending
    else:
        if lines and not lines[-1].endswith((b"\n", b"\r")):
            lines[-1] += b"\n"
        lines.append(new_line + b"\n")
    updated = b"".join(lines)
    mode = stat.S_IMODE(before[4]) if before is not None else 0o600
    fd, temporary = tempfile.mkstemp(prefix=f"{path.name}.tmp-", dir=str(path.parent))
    temp_name = os.path.basename(temporary)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(updated)
            handle.flush()
            os.fchmod(handle.fileno(), mode)
            os.fsync(handle.fileno())
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    try:
        temp_st = os.lstat(temp_name, dir_fd=dir_fd)
    except OSError:
        fail(f"staged publication temporary escaped the validated parent: {path}")
    if (
        not stat.S_ISREG(temp_st.st_mode)
        or stat.S_ISLNK(temp_st.st_mode)
        or temp_st.st_nlink != 1
        or (temp_st.st_uid != 0 and temp_st.st_uid != os.geteuid())
        or stat.S_IMODE(temp_st.st_mode) != mode
    ):
        fail(f"staged publication temporary has unsafe posture: {path}")
    reopened_fd, reopened_name, reopened_chain = open_parent(str(path))
    try:
        if reopened_name != name or reopened_chain != chain:
            fail(f"publication parent chain changed during staging: {path}")
    finally:
        os.close(reopened_fd)
    try:
        now_st = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        now_st = None
    if before is None:
        if now_st is not None:
            fail(f"publication target appeared during staging: {path}")
    else:
        if now_st is None or snapshot(now_st) != before:
            fail(f"publication target changed during staging: {path}")
        target_posture(now_st)
    os.rename(temp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    temporary = None
    os.fsync(dir_fd)
finally:
    if temporary is not None:
        try:
            os.unlink(temp_name, dir_fd=dir_fd)
        except OSError:
            try:
                os.unlink(temporary)
            except OSError:
                pass
    os.close(dir_fd)
PY
}
