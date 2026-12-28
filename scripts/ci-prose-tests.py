#!/usr/bin/env python3
"""Run the Rust tests that read prose from the test programs `main` already compiled.

A change that edits only prose leaves every file cargo compiles as `main` holds it, so
the test programs `main` built are the ones this change would build. Compiling them again
took 43 s of a docs-only run, and running every test beside the few that read a spec 29 s.

  save  crate-snapshot.yml runs it on each merge queue commit, for each ci.yml job
        rust-test-prose-*. It compiles that job's own commands, finds the tests that read
        prose, and archives the test programs with those tests' names.
  run   ci.yml job docs-checks runs it for all of those jobs at once. It finds each job's
        archive built from the same files and runs the named tests. It prints
        `passed=true` for `$GITHUB_OUTPUT` when every job's tests passed, and those jobs
        then skip. It exits 1 when one failed. It prints `passed=false` when a job has no
        archive or one cannot be fetched, and the jobs then compile and run their commands.
        A job whose tests read none of the files the change edits has nothing to run, by the
        filter that would select that job: `ci_gate_selftest.py` holds each filter to what
        the tests read.

SAME FILES. An archive's name holds a digest of the path, mode and git blob of every
tracked file outside prose, so a change to a source, a manifest, the compiler pin, a
workflow or this script finds no archive. `is_prose` of scripts/ci-crate-snapshot.py
states what prose is, and the `prose-route` check of scripts/tests/ci-gate/ci_gate_selftest.py
holds it to that check's own definition. Only an archive of a crate-snapshot.yml run on a merge queue commit counts.

WHICH TESTS. `save` runs every test with `.docs/` moved away, and the ones that fail read
it: each reads a spec at run time and panics or returns an error when it cannot. A
`should_panic` test would pass for the wrong reason, so all of those are kept. `save` then
runs the kept tests with `.docs/` back and fails unless every one passes. The same check of
the self-test rejects a prose file that Rust code includes at compile time, because a
compiled program would hold `main`'s text of it, and prose outside `.docs/`.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
from pathlib import Path
from types import ModuleType
from typing import NamedTuple

ARTIFACT_PREFIX = "prose-tests-"
MANIFEST = "ci-prose-tests.json"
PROSE_ROOT = ".docs"
SNAPSHOT_WORKFLOW = ".github/workflows/crate-snapshot.yml"
TEST_LINE = re.compile(r"^test (\S+)( - should panic)? \.\.\. (ok|FAILED|ignored)", re.MULTILINE)
RESULT_LINE = re.compile(r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed;", re.MULTILINE)


def load_snapshot() -> ModuleType:
    path = Path(__file__).with_name("ci-crate-snapshot.py")
    spec = importlib.util.spec_from_file_location("ci_crate_snapshot", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


snapshot = load_snapshot()
is_prose = snapshot.is_prose


class Program(NamedTuple):
    """A compiled test program, the package directory cargo starts it in, and the tests to run."""

    path: Path
    directory: str
    tests: list[str]


def artifact_name(root: Path, job: str) -> str:
    """The archive's name for the files this checkout's commit holds."""
    listed = snapshot.run("git", "ls-tree", "-r", "-z", "HEAD", cwd=root)
    digest = hashlib.sha256()
    for entry in listed.split("\0"):
        if entry and not is_prose(entry.partition("\t")[2]):
            digest.update(f"{entry}\0".encode())
    return f"{ARTIFACT_PREFIX}{job}-{digest.hexdigest()[:32]}"


def execute(root: Path, program: Program) -> subprocess.CompletedProcess[str]:
    selected = ["--exact", *program.tests] if program.tests else []
    return subprocess.run(
        [program.path.resolve(), *selected],
        cwd=root / program.directory,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        check=False,
    )


def readers(output: str) -> list[str]:
    """The tests that read prose, from the output of a run that had none to read."""
    if not RESULT_LINE.search(output):
        raise SystemExit(f"::error::a test program ended early without prose to read:\n{output[-4000:]}")
    return sorted(name for name, panics, status in TEST_LINE.findall(output) if panics or status == "FAILED")


def passed(root: Path, program: Program) -> bool:
    """Run a program's named tests, print what it printed, and say whether every one ran and passed."""
    ran = execute(root, program)
    print(ran.stdout, end="", file=sys.stderr)
    result = RESULT_LINE.search(ran.stdout)
    # libtest passes when a name matches no test, so the count has to match too.
    if ran.returncode or not result or int(result[2]) != len(program.tests):
        print(f"::error::{program.path.name}: {len(program.tests)} tests should pass", file=sys.stderr)
        return False
    return True


def compiled(root: Path, workflow: Path, job: str) -> list[Program]:
    """Compile the job's commands and list their test programs."""
    found = {}
    for command in snapshot.leg_commands(workflow, job).commands:
        argv = [*command.argv, "--message-format", "json-render-diagnostics"]
        print("+", *argv, flush=True, file=sys.stderr)
        built = subprocess.run(argv, cwd=root / command.directory, stdout=subprocess.PIPE, text=True, check=False)
        if built.returncode:
            raise SystemExit(f"::error::{argv[0]} exited {built.returncode}")
        for line in built.stdout.splitlines():
            message = json.loads(line) if line.startswith("{") else {}
            if message.get("executable") and message["profile"]["test"]:
                directory = Path(message["manifest_path"]).parent.relative_to(root).as_posix()
                found[message["executable"]] = Program(Path(message["executable"]), directory, [])
    return list(found.values())


def save(root: Path, workflow: Path, job: str, archive: Path) -> int:
    root = root.resolve()
    programs = compiled(root, workflow, job)
    if not programs:
        print(f"::error::the commands of {job} build no test program")
        return 1
    prose, hidden = root / PROSE_ROOT, root / f"{PROSE_ROOT}.hidden"
    prose.rename(hidden)
    try:
        programs = [program._replace(tests=readers(execute(root, program).stdout)) for program in programs]
    finally:
        hidden.rename(prose)
    for program in programs:
        print(f"{program.path.name}: {len(program.tests)} tests read prose")
        if not program.tests or not passed(root, program):
            print(f"::error::{program.path.name}: no test reads prose, or one that does fails")
            return 1
    with tempfile.TemporaryDirectory() as scratch:
        manifest = Path(scratch, MANIFEST)
        listed = [{"name": p.path.name, "directory": p.directory, "tests": p.tests} for p in programs]
        manifest.write_text(json.dumps(listed))
        plain = Path(scratch, "archive.tar")
        with tarfile.open(plain, "w") as out:
            out.add(manifest, MANIFEST)
            for program in programs:
                # The symbol tables are most of a program, and a failed test prints its own location.
                stripped = Path(scratch, program.path.name)
                subprocess.run(["strip", "-o", stripped, program.path], check=True)
                out.add(stripped, program.path.name)
        subprocess.run(["zstd", "-q", "-f", "-T0", "-12", "-o", archive, plain], check=True)
    print(f"{artifact_name(root, job)}: {archive.stat().st_size / 1e6:.0f} MB")
    return 0


def find(name: str) -> int | None:
    """The newest archive of that name that a crate-snapshot.yml merge queue run uploaded."""
    listed = snapshot.get(f"/actions/artifacts?per_page=10&name={urllib.parse.quote(name)}")["artifacts"]
    for artifact in sorted(listed, key=lambda one: one["created_at"], reverse=True):
        if artifact["name"] != name or artifact["expired"]:
            continue
        run = snapshot.get(f"/actions/runs/{artifact['workflow_run']['id']}")
        # The path can carry the ref after an `@`. A pull request's run never counts: whoever
        # writes an archive decides what this job reports.
        if run["event"] == "merge_group" and run["path"].partition("@")[0] == SNAPSHOT_WORKFLOW:
            return int(artifact["id"])
    return None


def fetch(name: str, into: Path) -> list[Program]:
    """The programs of the archive with that name, unpacked, or none when there is no such archive."""
    artifact = find(name)
    if artifact is None:
        print(f"no archive named {name}", file=sys.stderr)
        return []
    packed = snapshot.download(artifact, into)
    unpacked = into / "programs"
    unpacked.mkdir()
    subprocess.run(["zstd", "-q", "-d", packed, "-o", into / "archive.tar"], check=True)
    with tarfile.open(into / "archive.tar") as archive:
        archive.extractall(unpacked, filter="data")
    listed = json.loads((unpacked / MANIFEST).read_text())
    return [Program(unpacked / one["name"], one["directory"], one["tests"]) for one in listed]


def fetched(name: str, into: Path) -> list[Program]:
    """What `fetch` returns, or none when it fails, which costs a compile and must not fail the job."""
    try:
        into.mkdir()
        return fetch(name, into)
    except Exception as error:  # noqa: BLE001
        print(f"::warning::compiling the tests instead: {type(error).__name__}: {error}", file=sys.stderr)
        return []


def reads_a_change(workflow: Path, job: str, changed: list[str]) -> bool:
    """Whether the ci.yml filter that selects the job lists one of the changed paths."""
    import yaml  # noqa: PLC0415  `save` and `name` run where it is not installed

    # libyaml reads ci.yml in 0.07 s and the Python loader in 0.4 s.
    steps = yaml.load(workflow.read_text(), getattr(yaml, "CSafeLoader", yaml.SafeLoader))["jobs"]["changes"]["steps"]
    filters = yaml.safe_load(next(step for step in steps if step.get("id") == "filter")["with"]["filters"])
    for entry in filters[job.replace("rust-test-", "rust-", 1)]:
        directory = entry.removesuffix("**")
        if "*" in directory:
            raise SystemExit(f"::error::cannot read the filter entry {entry}")
        if any(path.startswith(directory) if entry != directory else path == entry for path in changed):
            return True
    return False


def run(root: Path, workflow: Path, jobs: list[str]) -> int:
    root = root.resolve()
    started = time.monotonic()
    changed = snapshot.changed_paths(root)
    # A change to anything else has no archive yet, and each lookup spends an API request.
    if changed is None or not all(map(is_prose, changed)):
        print("passed=false")
        return 0
    jobs = [job for job in jobs if reads_a_change(workflow, job, changed)]
    names = [artifact_name(root, job) for job in jobs]
    with tempfile.TemporaryDirectory() as scratch, concurrent.futures.ThreadPoolExecutor() as pool:
        archives = list(pool.map(fetched, names, [Path(scratch, job) for job in jobs]))
        programs = [program for archive in archives for program in archive]
        print(f"fetched {len(programs)} programs in {time.monotonic() - started:.1f} s", file=sys.stderr)
        if not all(list(pool.map(lambda program: passed(root, program), programs))):
            return 1
    print(f"passed={str(all(archives)).lower()}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    parser.add_argument("--root", type=Path, default=Path("."))
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("run")
    command.add_argument("--job", action="append", required=True, dest="jobs")
    command.add_argument("--workflow", type=Path, default=Path(".github/workflows/ci.yml"))
    for name in ("save", "name"):
        command = commands.add_parser(name)
        command.add_argument("--job", required=True)
        if name == "save":
            command.add_argument("--archive", type=Path, required=True)
            command.add_argument("--workflow", type=Path, default=Path(".github/workflows/ci.yml"))
    given = parser.parse_args()
    if given.command == "save":
        return save(given.root, given.workflow, given.job, given.archive)
    if given.command == "name":
        print(f"name={artifact_name(given.root, given.job)}")
        return 0
    return run(given.root, given.workflow, given.jobs)


if __name__ == "__main__":
    sys.exit(main())
