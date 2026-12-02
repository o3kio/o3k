#!/usr/bin/env python3
"""Fail unless the retained foreign-state snapshots are byte-identical."""
from __future__ import annotations

import hashlib
import pathlib
import sys


def digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


if len(sys.argv) != 3:
    raise SystemExit("usage: compare-foreign-state.py BEFORE AFTER")
before, after = map(pathlib.Path, sys.argv[1:])
if not before.is_file() or not after.is_file():
    raise SystemExit("foreign-state snapshot is missing")
if before.read_bytes() != after.read_bytes():
    raise SystemExit(f"foreign state changed: {digest(before)} != {digest(after)}")
print(f"foreign_state_sha256={digest(before)}")
