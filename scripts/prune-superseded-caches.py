#!/usr/bin/env python3.12
"""Delete the Actions cache entries on `main` that a newer entry replaced.

Usage: python3.12 scripts/prune-superseded-caches.py [--delete]

Without `--delete` it prints what it would delete. It reads `$GITHUB_REPOSITORY` and
calls `gh api`, whose token needs `actions: write` to delete.

GitHub caps a repository's Actions cache at 10 GB and evicts the least recently used
entry over that. One generation of this repository's entries fills most of the cap, and
each change to Cargo.lock or cache-warm.yml writes another. A run that starts before the
new entries are all written restores old ones, which marks those as recently used, so
GitHub can evict a current entry that no job has read yet.

The script judges the entries .github/actions/rust-cache names, whose keys read
`v0-rust-<group>-<os>-<arch>-<digest>…`. Among entries that share everything before the
digest, and share the cache version GitHub computes from the saved paths, it keeps the
newest and deletes the rest. cache-warm.yml alone writes the groups, one run at a time,
so the newest entry is the one its last compile saved. One case differs: a push that
restores an earlier Cargo.lock before this script ran for the push between them finds
its old entry and saves nothing, and the script then deletes that entry. Until the next
push to `main`, jobs restore the kept entry through the action's fallback and compile
what differs.

It judges the `swift-build-v1-<package>-<os>-<arch>-…` entries of swift-build-cache.yml the
same way: ci.yml restores the newest one of a package, whatever the rest of its key. The
`job-start-<run>` entries of docs-checks-setup.yml, one a push, are judged the same way too.

The script leaves every other key alone, and every entry on a ref other than
`refs/heads/main`. That includes ci.yml's `bridge-artifact-v1-` entries: two pushes can
save those out of order, and a job that misses one has no fallback.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

MAIN = "refs/heads/main"
RUST_KEY = re.compile(r"(v0-rust-.+?-(?:Linux|macOS|Windows)-(?:X64|ARM64)-)[0-9a-f]{16}-")
JOB_START_KEY = re.compile(r"(job-start-)[0-9]+$")
SWIFT_KEY = re.compile(r"(swift-build-v1-.+?-macOS-(?:X64|ARM64)-)")


def group_of(entry: dict) -> tuple[str, str] | None:
    """What `entry` shares with the entries it replaces, or None to leave it alone."""
    match = next(filter(None, (key.match(entry["key"]) for key in (RUST_KEY, SWIFT_KEY, JOB_START_KEY))), None)
    if match is None or entry["ref"] != MAIN:
        return None
    return match.group(1), entry["version"]


def superseded(entries: list[dict]) -> list[dict]:
    """Every entry that a newer entry of its group replaced."""
    groups: dict[tuple[str, str], list[dict]] = {}
    for entry in entries:
        if (group := group_of(entry)) is not None:
            groups.setdefault(group, []).append(entry)
    old: list[dict] = []
    for members in groups.values():
        # Every timestamp is UTC in one format; the id breaks a tie.
        members.sort(key=lambda entry: (entry["created_at"], entry["id"]))
        old += members[:-1]
    return old


def gh(*args: str) -> str:
    return subprocess.run(["gh", "api", *args], check=True, stdout=subprocess.PIPE, text=True).stdout


def delete(repository: str, entry: dict) -> bool:
    """Delete `entry`. True when it is gone, by this call or by an earlier eviction."""
    path = f"repos/{repository}/actions/caches/{entry['id']}"
    done = subprocess.run(["gh", "api", "--method", "DELETE", path], capture_output=True, text=True)
    if done.returncode == 0 or "HTTP 404" in done.stderr:
        return True
    print(f"::error::could not delete cache entry {entry['id']}: {done.stderr.strip()}")
    return False


def list_entries(repository: str) -> list[dict]:
    entries: dict[int, dict] = {}
    page = 1
    while True:
        batch = json.loads(
            gh(
                f"repos/{repository}/actions/caches?per_page=100&page={page}"
                "&sort=created_at&direction=asc"
            )
        )["actions_caches"]
        entries |= {entry["id"]: entry for entry in batch}
        if len(batch) < 100:
            return list(entries.values())
        page += 1


def megabytes(entries: list[dict]) -> int:
    return round(sum(entry["size_in_bytes"] for entry in entries) / 1e6)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--delete", action="store_true")
    args = parser.parse_args()
    repository = os.environ["GITHUB_REPOSITORY"]

    entries = list_entries(repository)
    old = superseded(entries)
    print(f"{len(entries)} entries, {megabytes(entries)} MB; replaced: {len(old)}, {megabytes(old)} MB")
    failed = False
    for entry in old:
        print(f"{'delete' if args.delete else 'would delete'} {megabytes([entry]):>5} MB  {entry['key']}")
        if args.delete and not delete(repository, entry):
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
