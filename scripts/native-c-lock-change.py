#!/usr/bin/env python3
"""Decide whether a pull request changes a package that compiles C.

Usage: native-c-lock-change.py BASE_LOCK HEAD_LOCK

Reads two `Cargo.lock` files, the pull request's base and its head, and prints
every package entry that differs between them and compiles C or supplies the C
sources another package compiles. Exit 0 with `changed=true` or `changed=false`
on the last line of standard output; the `changes` job of ci.yml writes that
line to `$GITHUB_OUTPUT`, and the `native-c-*` jobs run only when it is true.

The criterion, applied to each entry, keyed on (name, version, source), that
one file holds and the other does not or holds with another checksum:

- the entry is `cc` or `cmake`, the crates a build script compiles C through,
  or a package either of them depends on, directly or transitively, in either
  file (`find-msvc-tools` and `shlex` today): a change there changes how
  every build script below finds and drives the C compiler;
- the entry lists `cc` or `cmake` among its dependencies in either file, which
  is how a build script that compiles C shows up in `Cargo.lock`
  (`libsqlite3-sys`, `openssl-src`, `ring` today); or
- the entry's name ends in `-src` and a package that the first two rules
  select depends on it in either file: a bundle of C sources such as
  `sqlcipher-src`, which compiles nothing itself.

The package names in that list are indicators of today's lockfile, not the
criterion. Every set above is computed from the two lockfiles; the script names
only `cc` and `cmake`. An absent or unparsable file exits 2: the job then fails
instead of skipping the native builds on a pull request that may need them.

Limit: a package that ships C and reaches `cc` or `cmake` only through a helper
package, depending on the helper and not on `cc` or `cmake` itself, is not
selected, and neither is a `-src` bundle reached only through such a package.
Today every package in this repository's Cargo.lock that compiles C lists `cc`
or `cmake` among its own dependencies. A lockfile cannot check that statement:
it records neither which packages ship C nor which dependencies are build
dependencies, so a helper-built C package and a Rust package that wraps a `-sys`
crate (`rusqlite` over `libsqlite3-sys`) read the same there.
"""

from __future__ import annotations

import sys

import tomllib

# Not read from `__doc__`, which is None when Python runs with -OO.
USAGE = "Usage: native-c-lock-change.py BASE_LOCK HEAD_LOCK"
C_DRIVERS = frozenset({"cc", "cmake"})


def load(path: str) -> list[dict]:
    with open(path, "rb") as handle:
        packages = tomllib.load(handle).get("package")
    if not isinstance(packages, list) or not all(
        isinstance(p, dict) and isinstance(p.get("name"), str) for p in packages
    ):
        raise ValueError(f"{path} holds no [[package]] array of named entries")
    return packages


def dependency_names(package: dict) -> set[str]:
    # A Cargo.lock dependency reads "name", "name version" or "name version (source)".
    return {entry.split(" ", 1)[0] for entry in package.get("dependencies", [])}


def entry_key(package: dict) -> tuple[str, str, str]:
    return (package["name"], package.get("version", ""), package.get("source", ""))


def driver_closure(packages: list[dict]) -> set[str]:
    """`cc`, `cmake`, and every package either reaches through its dependencies."""
    dependencies: dict[str, set[str]] = {}
    for package in packages:
        dependencies.setdefault(package["name"], set()).update(
            dependency_names(package)
        )
    closure: set[str] = set()
    pending = list(C_DRIVERS)
    while pending:
        name = pending.pop()
        if name not in closure:
            closure.add(name)
            pending.extend(dependencies.get(name, ()))
    return closure


def native_c_changes(base: list[dict], head: list[dict]) -> list[str]:
    compiling: set[str] = driver_closure(base + head)
    for package in base + head:
        if dependency_names(package) & C_DRIVERS:
            compiling.add(package["name"])
    sources: set[str] = set()
    for package in base + head:
        if package["name"] in compiling:
            sources |= {
                name for name in dependency_names(package) if name.endswith("-src")
            }
    selected = compiling | sources

    def entries(packages: list[dict]) -> dict[tuple[str, str, str], str]:
        return {entry_key(p): p.get("checksum", "") for p in packages}

    before, after = entries(base), entries(head)
    # `get` answers None for an absent entry and "" for a present one with no
    # checksum (a path package), so one comparison catches an added entry, a
    # removed one, and a changed checksum.
    changed = {
        key for key in before.keys() | after.keys() if before.get(key) != after.get(key)
    }
    return sorted(
        f"{name} {version} {source or '(path)'}".rstrip()
        for name, version, source in changed
        if name in selected
    )


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(USAGE, file=sys.stderr)
        return 2
    try:
        base, head = load(argv[1]), load(argv[2])
    except (OSError, ValueError, tomllib.TOMLDecodeError) as error:
        print(f"::error::cannot read a lockfile: {error}", file=sys.stderr)
        return 2
    changes = native_c_changes(base, head)
    for line in changes:
        print(f"native C package changed: {line}")
    print(f"changed={'true' if changes else 'false'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
