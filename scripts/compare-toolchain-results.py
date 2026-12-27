#!/usr/bin/env python3
"""Compares one Rust test run on the shipping compiler with one on the CI nightly.

Usage: compare-toolchain-results.py <results-dir> <leg>...

`<results-dir>` holds one directory per run, named `<toolchain>-<leg>`, where
`<toolchain>` is `shipping` or `nightly`. Each holds two files nextest wrote:

- `list.json`, from `cargo nextest list --message-format json`: every test the build
  holds, with whether it is ignored and whether the run's filter selects it;
- `junit.xml`, the outcome of every test the run executed.

The comparison covers the full list and not only the outcomes, so a test that one
compiler leaves out of the build, or that never reports an outcome, is a difference.
Exits 0 when every test has the same outcome on both compilers and none failed, 1 when
one does not, and 2 when a file is missing or is not what nextest writes.
"""

from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

TOOLCHAINS = ("shipping", "nightly")
# The outcomes a release may rest on. An ignored or excluded test ran on neither side.
CLEAN = {"passed", "ignored", "excluded"}
# How many differing tests to print before the count alone.
SHOWN = 200


class BadInput(Exception):
    """A results file is missing or is not what nextest writes."""


def listed_tests(path: Path) -> dict[tuple[str, str], str]:
    """`(binary, test)` to `selected`, `ignored` or `excluded`, from a nextest list."""
    try:
        suites = json.loads(path.read_text(encoding="utf-8"))["rust-suites"]
        tests = {}
        for binary, suite in suites.items():
            for name, case in suite["testcases"].items():
                if case["ignored"]:
                    state = "ignored"
                elif case["filter-match"]["status"] == "matches":
                    state = "selected"
                else:
                    state = "excluded"
                tests[binary, name] = state
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        raise BadInput(f"{path}: not a nextest list: {error!r}") from error
    return tests


def executed_tests(path: Path) -> dict[tuple[str, str], str]:
    """`(binary, test)` to `passed` or `failed`, from a nextest JUnit report."""
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError) as error:
        raise BadInput(f"{path}: not a JUnit report: {error!r}") from error
    outcomes: dict[tuple[str, str], str] = {}
    for suite in root.iter("testsuite"):
        for case in suite.iter("testcase"):
            key = (suite.get("name", ""), case.get("name", ""))
            failed = case.find("failure") is not None or case.find("error") is not None
            if key in outcomes:
                raise BadInput(f"{path}: {key[0]} {key[1]} is reported twice")
            outcomes[key] = "failed" if failed else "passed"
    return outcomes


def results(directory: Path) -> dict[tuple[str, str], str]:
    """`(binary, test)` to its outcome in the run `directory` holds."""
    listed = listed_tests(directory / "list.json")
    executed = executed_tests(directory / "junit.xml")
    if "selected" not in listed.values():
        raise BadInput(f"{directory}: the run selected no test")
    unlisted = sorted(executed.keys() - listed.keys())
    if unlisted:
        raise BadInput(f"{directory}: ran tests its list does not hold: {unlisted[:5]}")
    return {
        key: executed.get(key, "no outcome") if state == "selected" else state
        for key, state in listed.items()
    }


def problems(
    shipping: dict[tuple[str, str], str], nightly: dict[tuple[str, str], str]
) -> list[str]:
    """One line per test that differs between the runs or failed in both."""
    lines = []
    for key in sorted(shipping.keys() | nightly.keys()):
        on_shipping = shipping.get(key, "not in the build")
        on_nightly = nightly.get(key, "not in the build")
        if on_shipping != on_nightly or on_shipping not in CLEAN:
            lines.append(
                f"{key[0]} {key[1]}: shipping {on_shipping}, nightly {on_nightly}"
            )
    return lines


def main(argv: list[str]) -> int:
    """Compares every leg named on the command line."""
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    root, legs = Path(argv[0]), argv[1:]
    status = 0
    for leg in legs:
        try:
            shipping, nightly = (results(root / f"{name}-{leg}") for name in TOOLCHAINS)
        except BadInput as error:
            print(f"::error title=toolchain parity::{leg}: {error}")
            status = 2
            continue
        found = problems(shipping, nightly)
        for line in found[:SHOWN]:
            print(line)
        if found:
            print(
                f"::error title=toolchain parity::{leg}: {len(found)} of "
                f"{len(shipping.keys() | nightly.keys())} tests differ or fail"
            )
            status = max(status, 1)
        else:
            print(f"{leg}: {len(shipping)} tests, the same results on both compilers")
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
