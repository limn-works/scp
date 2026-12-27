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

Two families of entry are judged, by key:

  * `v0-rust-<group>-<os>-<arch>-<digest>…`, which .github/actions/rust-cache names;
  * `bridge-artifact-v1-<job>-<os>-<arch>-<digest>…`, which ci.yml's bridge producers name.

Entries of one family that share everything before the digest, and share the cache
version GitHub computes from the saved paths, replace each other: the script keeps the
newest and deletes the rest. A job whose exact entry is gone restores the newest rust
entry through the action's fallback. The script leaves every other key alone, and every
entry on a ref other than `refs/heads/main`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

MAIN = "refs/heads/main"
PLATFORM = r"-(?:Linux|macOS|Windows)-(?:X64|ARM64)-"
FAMILIES = (
    re.compile(rf"(v0-rust-.+?{PLATFORM})[0-9a-f]{{16}}-"),
    re.compile(rf"(bridge-artifact-v1-.+?{PLATFORM})[0-9a-f]{{64}}-"),
)


def group_of(entry: dict) -> tuple[str, str] | None:
    """What `entry` shares with the entries it replaces, or None to leave it alone."""
    if entry["ref"] != MAIN:
        return None
    for family in FAMILIES:
        if match := family.match(entry["key"]):
            return match.group(1), entry["version"]
    return None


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
    failed = 0
    for entry in old:
        print(f"{'delete' if args.delete else 'would delete'} {megabytes([entry]):>5} MB  {entry['key']}")
        if not args.delete:
            continue
        try:
            gh("--method", "DELETE", f"repos/{repository}/actions/caches/{entry['id']}")
        except subprocess.CalledProcessError:
            # GitHub may have evicted the entry since the listing; gh printed the reason.
            failed += 1
            print(f"::warning::could not delete cache entry {entry['id']}")
    # One entry can vanish between the listing and its delete. When every delete fails,
    # the token or the API is at fault.
    return 1 if old and failed == len(old) else 0


if __name__ == "__main__":
    sys.exit(main())
