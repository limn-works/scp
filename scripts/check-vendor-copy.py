#!/usr/bin/env python3.12
"""Fails when `vendor/openmls_traits` drifts from the file table in its `SCP-COPY.md`.

`vendor/openmls_traits/SCP-COPY.md` records SCP's copy of openmls_traits (ADR-073
decision 10 and Consequences): the upstream commit, the whole difference, and the
SHA-256 of every file of the copy but `SCP-COPY.md` itself, in the table under its
heading "Every file". This check walks the copy's directory and fails when a file
the table names is missing, when a file the table does not name is present, and
when a file's SHA-256 differs from its row. `cargo fmt` and clippy skip the copy
(the root `[workspace]` excludes `vendor/`), so without this check an edit to any
file of the copy would ship unrecorded. It also fails when a row of the
"Upstream checksums" table names a file of the copy whose SHA-256 differs from its
"Copy SHA-256" column, or names a file the copy lacks, so neither table can drift
from the files. Paths resolve from the repository root, wherever it is run.

Usage: python3.12 scripts/check-vendor-copy.py [--self-test]
"""

from __future__ import annotations

import hashlib
import re
import shutil
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
COPY = REPO / "vendor/openmls_traits"
RECORD = "SCP-COPY.md"
HEADING = "## Every file"
UPSTREAM_HEADING = "## Upstream checksums"
ROW = re.compile(r"^\| `([^`]+)` \| `([0-9a-f]{64})` \|$")
UPSTREAM_ROW = re.compile(r"^\| `([^`]+)` \| `([0-9a-f]{64})` \| `([0-9a-f]{64})` \|$")


def section_rows(record: str, heading: str, row: re.Pattern[str]) -> dict[str, str]:
    """The rows under `heading`: path to the SHA-256 in the row's last column."""
    lines = record.splitlines()
    try:
        start = lines.index(heading)
    except ValueError:
        return {}
    rows: dict[str, str] = {}
    for line in lines[start + 1 :]:
        if line.startswith("## "):
            break
        match = row.match(line)
        if match:
            rows[match.group(1)] = match.group(match.lastindex or 1)
    return rows


def table(record: str) -> dict[str, str]:
    """The rows under the "Every file" heading: path to SHA-256."""
    return section_rows(record, HEADING, ROW)


def problems(root: Path) -> list[str]:
    record_path = root / RECORD
    if not record_path.is_file():
        return [f"{record_path} is missing"]
    record = record_path.read_text(encoding="utf-8")
    rows = table(record)
    if not rows:
        return [f"{record_path} has no `{HEADING}` table"]
    upstream = section_rows(record, UPSTREAM_HEADING, UPSTREAM_ROW)
    if not upstream:
        return [f"{record_path} has no `{UPSTREAM_HEADING}` table"]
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
    for name in sorted(upstream):
        if name not in present:
            found.append(f"{root / name} is in the upstream table but missing")
        elif upstream[name] != present[name]:
            found.append(
                f"{root / name} has SHA-256 {present[name]}, the upstream table's copy column says {upstream[name]}"
            )
    return found


def stale_copy_column(record: str) -> str:
    """`record` with the copy column of its first upstream row replaced by zeros."""
    lines = record.splitlines(keepends=True)
    start = lines.index(UPSTREAM_HEADING + "\n")
    for index in range(start + 1, len(lines)):
        match = UPSTREAM_ROW.match(lines[index].rstrip("\n"))
        if match:
            lines[index] = lines[index].replace(match.group(3), "0" * 64)
            return "".join(lines)
    raise SystemExit("self-test: the upstream table has no row to plant in")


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
        "a stale upstream copy column": lambda root: (root / RECORD).write_text(
            stale_copy_column((root / RECORD).read_text(encoding="utf-8")), encoding="utf-8"
        ),
        "a missing upstream table": lambda root: (root / RECORD).write_text(
            (root / RECORD).read_text(encoding="utf-8").replace(UPSTREAM_HEADING, "## Upstream"),
            encoding="utf-8",
        ),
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
    print(f"{COPY.relative_to(REPO)} matches {(COPY / RECORD).relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
