#!/usr/bin/env python3
"""Run several shell commands at once and fail when any of them does.

Usage: python3 scripts/ci-parallel.py COMMAND [COMMAND ...]

ci.yml job docs-checks runs its checks through it. As one job each they took nine runners,
and a run waits for the last runner to start: 20 to 90 s when the organization's are busy.

Each argument is one `bash -euo pipefail -c` command. Its output appears whole when it
ends, in a log group named after it. Every command runs to its end whatever the others do,
and each one that fails is named in an annotation. Exits 1 when any failed, 2 without one.

A command may start with the prose files it reads, as `[FILE FILE] COMMAND`. It is then left
out of a change that edits only prose and none of those files. The entry `+` stands for the
names of the tracked files: a change that adds, deletes or renames a file runs the command. Everything it reads is as the
parent commit holds it, and the merge queue passed the same command there. Only a command
whose reads a test pins may carry the list: `test_ci_parallel.py` runs each one ci.yml gives
one and fails when it opens a prose file the list omits.
"""

from __future__ import annotations

import concurrent.futures
import importlib.util
import re
import subprocess
import sys
import time
from pathlib import Path
from types import ModuleType

NAMES = "+"
READS = re.compile(r"\[([^\]]*)\] (.+)", re.DOTALL)


def load_snapshot() -> ModuleType:
    path = Path(__file__).with_name("ci-crate-snapshot.py")
    spec = importlib.util.spec_from_file_location("ci_crate_snapshot", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def lists_differ() -> bool:
    """Whether HEAD tracks other paths than its first parent, or git cannot tell."""
    compared = ["git", "diff", "--quiet", "--no-renames", "--diff-filter=ADT", "HEAD^1", "HEAD"]
    return subprocess.run(compared, check=False).returncode != 0


def split_reads(argument: str) -> tuple[list[str] | None, str]:
    """The prose files an argument says its command reads, None when it says nothing, and the command."""
    stated = READS.fullmatch(argument)
    return (stated.group(1).split(), stated.group(2)) if stated else (None, argument)


def selected(arguments: list[str]) -> list[str]:
    """The commands this change can turn red."""
    split = [split_reads(argument) for argument in arguments]
    snapshot = load_snapshot()
    changed = snapshot.changed_paths(Path("."))
    everything = changed is None or not all(map(snapshot.is_prose, changed))
    edited = set(changed or ()) | ({NAMES} if not everything and lists_differ() else set())
    kept = []
    for reads, command in split:
        if everything or reads is None or not edited.isdisjoint(reads):
            kept.append(command)
        else:
            left = " and ".join("the list of files" if read == NAMES else read for read in reads)
            print(f"not run, because this change leaves {left} alone: {command}")
    return kept


def run(command: str) -> tuple[str, int, str, float]:
    started = time.monotonic()
    ended = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", command],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        check=False,
    )
    return command, ended.returncode, ended.stdout, time.monotonic() - started


def main(commands: list[str]) -> int:
    if not commands:
        print(__doc__, file=sys.stderr)
        return 2
    commands = selected(commands)
    failed = []
    with concurrent.futures.ThreadPoolExecutor(len(commands) or 1) as pool:
        for done in concurrent.futures.as_completed([pool.submit(run, command) for command in commands]):
            command, status, output, seconds = done.result()
            print(f"::group::{'FAILED' if status else 'passed'} in {seconds:.1f} s: {command}")
            print(output, end="" if output.endswith("\n") else "\n")
            print("::endgroup::", flush=True)
            if status:
                failed.append(f"::error::exit {status}: {command}")
    # Last, so the end of the log names what failed.
    print("\n".join(failed or [f"{len(commands)} commands passed"]))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
