#!/usr/bin/env python3
"""Run the Rust tests that read prose from the test programs `main` already compiled.

A change that edits only prose leaves every file cargo compiles as `main` holds it, so
the test programs `main` built are the ones this change would build. Compiling them again
took 43 s of a docs-only run, and running every test beside the few that read a spec 29 s.

  save  crate-snapshot.yml runs it on each merge queue commit, for each ci.yml job
        rust-test-prose-*. It compiles that job's own commands, finds the tests that read
        prose, and archives the test programs with those tests' names.
  run   The job itself runs it first. It finds the archive built from the same files and
        runs the named tests. It prints `done=true` for `$GITHUB_OUTPUT` when they
        passed, and exits 1 when one failed. It prints `done=false` when no archive
        exists or one cannot be fetched, and the job then compiles and runs its commands.

SAME FILES. An archive's name holds a digest of the path, mode and git blob of every
tracked file outside prose, so a change to a source, a manifest, the compiler pin, a
workflow or this script finds no archive. `is_prose` states what prose is, and the
`prose-route` check of scripts/tests/ci-gate/ci_gate_selftest.py holds it to that check's
own definition. Only an archive of a crate-snapshot.yml run on a merge queue commit counts.

WHICH TESTS. `save` runs every test with `.docs/` moved away, and the ones that fail read
it: each reads a spec at run time and panics or returns an error when it cannot. A
`should_panic` test would pass for the wrong reason, so all of those are kept. `save` then
runs the kept tests with `.docs/` back and fails unless every one passes. The same check of
the self-test rejects a prose file that Rust code includes at compile time, because a
compiled program would hold `main`'s text of it, and prose outside `.docs/`.
"""

from __future__ import annotations

import argparse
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


class Program(NamedTuple):
    """A compiled test program, the package directory cargo starts it in, and the tests to run."""

    path: Path
    directory: str
    tests: list[str]


def is_prose(path: str) -> bool:
    """Whether a tracked path is prose, which cargo compiles nothing from."""
    if path.startswith(".docs/migration/"):
        return False
    if path.startswith((".docs/", ".claude/")):
        return True
    return path.endswith(".md") and ("/" not in path or path.startswith("docs/guides/"))


def artifact_name(root: Path, job: str) -> str:
    """The archive's name for the files this checkout's commit holds."""
    listed = snapshot.run("git", "ls-tree", "-r", "-z", "HEAD", cwd=root)
    digest = hashlib.sha256()
    for entry in listed.split("\0"):
        if entry and not is_prose(entry.partition("\t")[2]):
            digest.update(f"{entry}\0".encode())
    return f"{ARTIFACT_PREFIX}{job}-{digest.hexdigest()[:32]}"


def only_prose(root: Path, base: str) -> bool:
    """Whether every file that differs between commit `base` and this checkout is prose."""
    changed = snapshot.run("git", "diff", "--name-only", "--no-renames", "-z", base, "HEAD", cwd=root).split("\0")
    return all(is_prose(path) for path in changed if path)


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


def run(root: Path, job: str) -> int:
    root = root.resolve()
    started = time.monotonic()
    with tempfile.TemporaryDirectory() as scratch:
        # An archive that cannot be fetched costs the job its compile and must not fail it.
        try:
            programs = fetch(artifact_name(root, job), Path(scratch))
        except Exception as error:  # noqa: BLE001
            print(f"::warning::compiling the tests instead: {type(error).__name__}: {error}", file=sys.stderr)
            programs = []
        print(f"fetched {len(programs)} programs in {time.monotonic() - started:.1f} s", file=sys.stderr)
        if not all([passed(root, program) for program in programs]):
            return 1
    print(f"done={str(bool(programs)).lower()}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    parser.add_argument("--root", type=Path, default=Path("."))
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("save", "run", "name"):
        command = commands.add_parser(name)
        command.add_argument("--job", required=True)
        if name == "save":
            command.add_argument("--archive", type=Path, required=True)
            command.add_argument("--workflow", type=Path, default=Path(".github/workflows/ci.yml"))
    commands.add_parser("only-prose").add_argument("base")
    given = parser.parse_args()
    if given.command == "only-prose":
        print(str(only_prose(given.root, given.base)).lower())
        return 0
    if given.command == "save":
        return save(given.root, given.workflow, given.job, given.archive)
    if given.command == "name":
        print(f"name={artifact_name(given.root, given.job)}")
        return 0
    return run(given.root, given.job)


if __name__ == "__main__":
    sys.exit(main())
