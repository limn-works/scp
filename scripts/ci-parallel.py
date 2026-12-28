#!/usr/bin/env python3
"""Run several shell commands at once and fail when any of them does.

Usage: python3 scripts/ci-parallel.py COMMAND [COMMAND ...]

ci.yml job docs-checks runs its checks through it. As one job each they took nine runners,
and a run waits for the last runner to start: 20 to 90 s when the organization's are busy.

Each argument is one `bash -euo pipefail -c` command. Its output appears whole when it
ends, in a log group named after it. Every command runs to its end whatever the others do,
and each one that fails is named in an annotation. Exits 1 when any failed, 2 without one.
"""

from __future__ import annotations

import concurrent.futures
import subprocess
import sys
import time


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
    failed = []
    with concurrent.futures.ThreadPoolExecutor(len(commands)) as pool:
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
