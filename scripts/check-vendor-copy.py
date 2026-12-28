#!/usr/bin/env python3.12
"""Fails when `vendor/openmls_traits` drifts from the file table in its `SCP-COPY.md`.

`vendor/openmls_traits/SCP-COPY.md` records SCP's copy of openmls_traits (ADR-073
decision 10 and Consequences): the upstream commit, the whole difference, and the
SHA-256 of every file of the copy but `SCP-COPY.md` itself, in the table under its
heading "Every file". This check walks the copy's directory and fails when a file
the table names is missing, when a file the table does not name is present, and
when a file's SHA-256 differs from its row. `cargo fmt` and clippy skip the copy
(the root `[workspace]` excludes `vendor/`), so without this check an edit to any
file of the copy would ship unrecorded.

Usage: python3.12 scripts/check-vendor-copy.py [--self-test]
"""

from __future__ import annotations

import hashlib
import re
import shutil
import sys
import tempfile
from pathlib import Path

COPY = Path("vendor/openmls_traits")
RECORD = "SCP-COPY.md"
HEADING = "## Every file"
ROW = re.compile(r"^\| `([^`]+)` \| `([0-9a-f]{64})` \|$")


def table(record: str) -> dict[str, str]:
    """The rows under the "Every file" heading: path to SHA-256."""
    lines = record.splitlines()
    try:
        start = lines.index(HEADING)
    except ValueError:
        return {}
    rows: dict[str, str] = {}
    for line in lines[start + 1 :]:
        if line.startswith("## "):
            break
        match = ROW.match(line)
        if match:
            rows[match.group(1)] = match.group(2)
    return rows


def problems(root: Path) -> list[str]:
    record_path = root / RECORD
    if not record_path.is_file():
        return [f"{record_path} is missing"]
    rows = table(record_path.read_text(encoding="utf-8"))
    if not rows:
        return [f"{record_path} has no `{HEADING}` table"]
    present = {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file() and path.name != RECORD
    }
    found = []
    for name in sorted(rows.keys() - present.keys()):
        found.append(f"{root / name} is in the table but missing")
    for name in sorted(present.keys() - rows.keys()):
        found.append(f"{root / name} is present but not in the table")
    for name in sorted(rows.keys() & present.keys()):
        if rows[name] != present[name]:
            found.append(f"{root / name} has SHA-256 {present[name]}, the table says {rows[name]}")
    return found


def self_test() -> int:
    if problems(COPY):
        print("self-test: the unmodified copy must pass first")
        for line in problems(COPY):
            print(f"  {line}")
        return 1
    cases = {
        "a changed file": lambda root: (root / "src/types.rs").write_bytes(
            (root / "src/types.rs").read_bytes() + b"\n"
        ),
        "an extra file": lambda root: (root / "src/extra.rs").write_text("", encoding="utf-8"),
        "a missing file": lambda root: (root / "LICENSE").unlink(),
        "a missing table": lambda root: (root / RECORD).write_text("# copy\n", encoding="utf-8"),
    }
    failed = 0
    for name, plant in cases.items():
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "openmls_traits"
            shutil.copytree(COPY, root)
            plant(root)
            if problems(root):
                print(f"  ok   — {name} FAILS")
            else:
                print(f"  FAIL — {name} passed")
                failed += 1
    return 1 if failed else 0


def main() -> int:
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    if sys.argv[1:]:
        print(__doc__)
        return 2
    found = problems(COPY)
    for line in found:
        print(line)
    if found:
        print(f"{len(found)} difference(s); update {COPY / RECORD} with the change it records")
        return 1
    print(f"{COPY} matches {COPY / RECORD}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
