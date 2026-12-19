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

# Atomically publish stdin as a regular, non-symlink file using a same-directory
# sibling temporary and rename. Existing non-regular or symlink targets fail
# closed before any temporary is created and are re-checked before rename.
o3k_publish_stdin_atomic() {
  local destination="$1" mode="$2" temporary
  [[ -n "$destination" && "$destination" == /* && -n "$mode" ]] || {
    echo "invalid atomic publication target or mode: $destination" >&2
    return 2
  }
  [[ ! -L "$destination" ]] || {
    echo "refusing symlink publication target: $destination" >&2
    return 2
  }
  if [[ -e "$destination" ]]; then
    [[ -f "$destination" && ! -L "$destination" ]] || {
      echo "refusing non-regular publication target: $destination" >&2
      return 2
    }
  fi
  temporary="$(mktemp "$destination.tmp-XXXXXX")" || return 1
  if ! cat >"$temporary"; then
    rm -f -- "$temporary"
    return 1
  fi
  if ! chmod "$mode" "$temporary"; then
    rm -f -- "$temporary"
    return 1
  fi
  if [[ -L "$destination" ]] || { [[ -e "$destination" ]] && [[ ! -f "$destination" || -L "$destination" ]]; }; then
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
if path.is_symlink() or (path.exists() and not path.is_file()):
    raise SystemExit(f"refusing unsafe configuration file: {path}")
if "\n" in setting or "\r" in setting or "=" not in setting:
    raise SystemExit("invalid O3K environment setting")
key = setting.split("=", 1)[0]
if not key or any(not (ch.isascii() and (ch.isalnum() or ch == "_")) for ch in key):
    raise SystemExit("invalid O3K environment setting key")
original = path.read_bytes() if path.exists() else b""
lines = original.splitlines(keepends=True)
matches = [i for i, line in enumerate(lines) if line.rstrip(b"\r\n").startswith(key.encode() + b"=")]
if len(matches) > 1:
    raise SystemExit(f"duplicate O3K environment setting: {key}")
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
mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o600
fd, temporary = tempfile.mkstemp(prefix=f"{path.name}.tmp-", dir=path.parent)
try:
    with os.fdopen(fd, "wb") as handle:
        handle.write(updated)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(temporary, mode)
    os.replace(temporary, path)
    directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
except BaseException:
    try:
        os.unlink(temporary)
    except FileNotFoundError:
        pass
    raise
PY
}
