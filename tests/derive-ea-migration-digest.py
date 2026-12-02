#!/usr/bin/env python3
"""Derive the expected PostgreSQL SQLx migration-row digest from source."""

from __future__ import annotations

import hashlib
import pathlib
import re
import sys


MIGRATION_NAME = re.compile(r"^(?P<version>[0-9]+)_(?P<description>.+)\.sql$")


def migration_rows(migrations_dir: pathlib.Path) -> list[str]:
    rows: list[str] = []
    seen_versions: set[int] = set()
    for path in sorted(migrations_dir.iterdir(), key=lambda item: item.name):
        if not path.is_file():
            continue
        match = MIGRATION_NAME.fullmatch(path.name)
        if match is None:
            continue
        version = int(match.group("version"))
        if version in seen_versions:
            raise ValueError(f"duplicate migration version {version}")
        seen_versions.add(version)
        description = match.group("description").replace("_", " ")
        # SQLx 0.8 reads these exact bytes as UTF-8, computes
        # Migration::checksum with SHA-384, then PostgreSQL stores them as hex.
        sql_bytes = path.read_bytes()
        sql_bytes.decode("utf-8")  # Match SQLx's UTF-8 validation without newline translation.
        checksum = hashlib.sha384(sql_bytes).hexdigest()
        rows.append(f"{version}|{description}|{checksum}|t")
    if not rows:
        raise ValueError("no SQLx PostgreSQL migrations found")
    return rows


def migration_digest(migrations_dir: pathlib.Path) -> str:
    canonical = "\n".join(sorted(migration_rows(migrations_dir))).encode()
    return hashlib.sha256(canonical).hexdigest()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} MIGRATIONS_DIR")
    try:
        print(migration_digest(pathlib.Path(sys.argv[1])))
    except (OSError, ValueError) as error:
        raise SystemExit(f"cannot derive expected migration digest: {error}") from error
