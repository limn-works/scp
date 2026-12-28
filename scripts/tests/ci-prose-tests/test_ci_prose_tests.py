"""Cases for scripts/ci-prose-tests.py, run on a scratch repository, a stub test program and planted API answers."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]


def load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("ci_prose_tests", ROOT / "scripts" / "ci-prose-tests.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


script = load_script()
JOB = "rust-test-prose-protocol"
# Prints what libtest prints. `reads` needs the spec to say `right`, `guards` expects a panic,
# and `plain` reads nothing. It runs from its package's directory, as cargo runs one.
PROGRAM = """#!/usr/bin/env python3
import pathlib, sys
spec = pathlib.Path("../../.docs/spec.md")
tests = {
    "a::reads": lambda: spec.read_text() == "right",
    "a::plain": lambda: True,
    "a::guards - should panic": lambda: True,
}
wanted = sys.argv[2:] if sys.argv[1:2] == ["--exact"] else [name.split()[0] for name in tests]
ran = []
for name, holds in tests.items():
    if name.split()[0] in wanted:
        try:
            ran.append(holds())
        except OSError:
            ran.append(False)
        print(f"test {name} ... {'ok' if ran[-1] else 'FAILED'}")
print(f"test result: {'ok' if all(ran) else 'FAILED'}. {sum(ran)} passed; {ran.count(False)} failed; 0 ignored")
sys.exit(0 if all(ran) else 101)
"""


# A stand-in for ci.yml: the filter that selects each job, by the files its tests read.
WORKFLOW = """
jobs:
  changes:
    steps:
      - id: filter
        with:
          filters: |
            rust-prose-protocol: ['.docs/spec.md', '.docs/adrs/**']
            rust-prose-testing: ['.docs/spec.md']
"""


def git(root: Path, *arguments: str) -> None:
    identity = ("-c", "user.name=t", "-c", "user.email=t@example.com")
    subprocess.run(["git", "-C", root, *identity, *arguments], check=True, capture_output=True)


class ProseTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.scratch = Path(temporary.name)
        self.root = self.scratch / "repository"
        self.write("crates/a/src/lib.rs", "one")
        self.write(".docs/spec.md", "right")
        git(self.root, "init", "-q")
        self.commit()
        self.write(".docs/adrs/one.md", "a change to prose the tests read")
        self.commit()
        self.workflow = self.scratch / "ci.yml"
        self.workflow.write_text(WORKFLOW)
        self.program = self.scratch / "a-1234"
        self.program.write_text(PROGRAM)
        self.program.chmod(0o755)
        self.archive = self.scratch / "archive.tar.zst"
        self.artifacts = []
        self.origin = {"event": "merge_group", "path": f"{script.SNAPSHOT_WORKFLOW}@refs/heads/main"}

    def write(self, path: str, text: str) -> None:
        (self.root / path).parent.mkdir(parents=True, exist_ok=True)
        (self.root / path).write_text(text)

    def commit(self) -> None:
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "c")

    def quietly(self, function, *arguments):
        """The function's result, and what it printed to standard output and to standard error."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            result = function(*arguments)
        return result, out.getvalue(), err.getvalue()

    def save(self) -> int:
        real = subprocess.run

        # `strip` reads object files, and the stub is a script.
        def without_strip(command, *arguments, **options):
            if command[0] == "strip":
                return shutil.copy(command[3], command[2])
            return real(command, *arguments, **options)

        programs = [script.Program(self.program, "crates/a", [])]
        with (
            mock.patch.object(script, "compiled", return_value=programs),
            mock.patch.object(script.subprocess, "run", without_strip),
        ):
            status, self.saved, _ = self.quietly(script.save, self.root, Path("ci.yml"), JOB, self.archive)
        if not status:
            name = script.artifact_name(self.root, JOB)
            self.artifacts.append(
                {"id": 7, "name": name, "expired": False, "created_at": "1", "workflow_run": {"id": 5}}
            )
        return status

    def run_job(self, *others: str) -> tuple[int, str, str]:
        def get(path):
            return {"artifacts": self.artifacts} if path.startswith("/actions/artifacts") else self.origin

        def download(_, into):
            return Path(shutil.copy(self.archive, into / "packed"))

        with (
            mock.patch.object(script.snapshot, "get", get),
            mock.patch.object(script.snapshot, "download", download),
        ):
            return self.quietly(script.run, self.root, self.workflow, [JOB, *others])

    def test_a_prose_change_runs_only_the_tests_that_read_prose(self):
        self.assertEqual(self.save(), 0)
        self.assertIn("2 tests read prose", self.saved)
        self.assertEqual((self.root / ".docs/spec.md").read_text(), "right")
        self.write(".docs/adrs/one.md", "new")
        self.commit()
        status, out, err = self.run_job()
        self.assertEqual((status, out), (0, "passed=true\n"))
        self.assertIn("a::reads", err)
        self.assertNotIn("a::plain", err)

    def test_a_change_no_test_reads_runs_none_and_needs_no_archive(self):
        self.write(".docs/other.md", "new")
        self.commit()
        with mock.patch.object(script, "find", side_effect=AssertionError("spent an API request")):
            status, out, err = self.run_job("rust-test-prose-testing")
        self.assertEqual((status, out), (0, "passed=true\n"))
        self.assertNotIn("a::reads", err)
        self.assertNotIn("compiling the tests instead", err)

    def test_the_real_filter_of_each_job_can_be_read(self):
        workflow = ROOT / ".github/workflows/ci.yml"
        for job, path in ((JOB, ".docs/specs/25-test-vectors.md"), ("rust-test-prose-testing", ".docs/adrs/a.md")):
            self.assertTrue(script.reads_a_change(workflow, job, [path]))
            self.assertFalse(script.reads_a_change(workflow, job, [".docs/lessons/a.md"]))

    def test_one_job_without_an_archive_leaves_every_job_to_compile(self):
        self.save()
        # Two commits, so that the last one edits the file both jobs read and leaves it right.
        self.write(".docs/spec.md", "wrong")
        self.commit()
        self.write(".docs/spec.md", "right")
        self.commit()
        status, out, err = self.run_job("rust-test-prose-testing")
        self.assertEqual((status, out), (0, "passed=false\n"))
        self.assertIn("a::reads", err)

    def test_a_prose_change_that_breaks_a_test_fails_the_job(self):
        self.save()
        self.write(".docs/spec.md", "wrong")
        self.commit()
        status, out, _ = self.run_job()
        self.assertEqual((status, out), (1, ""))

    def test_a_change_outside_prose_compiles(self):
        self.save()
        for path in ("crates/a/src/lib.rs", ".docs/migration/a.md", "crates/a/README.md"):
            with self.subTest(path):
                self.write(path, "two")
                self.commit()
                self.assertEqual(self.run_job()[:2], (0, "passed=false\n"))
                # Nor does a prose change on top of it, whose files no archive holds.
                self.write(".docs/adrs/one.md", "new")
                self.commit()
                self.assertEqual(self.run_job()[:2], (0, "passed=false\n"))
                git(self.root, "reset", "-q", "--hard", "HEAD~2")
        self.assertEqual(self.run_job()[:2], (0, "passed=true\n"))

    def test_only_a_merge_queue_run_of_the_snapshot_workflow_counts(self):
        self.save()
        for changed in ({"event": "pull_request"}, {"path": ".github/workflows/ci.yml"}):
            with self.subTest(changed), mock.patch.dict(self.origin, changed):
                self.assertEqual(self.run_job()[:2], (0, "passed=false\n"))
        self.artifacts[0]["expired"] = True
        self.assertEqual(self.run_job()[:2], (0, "passed=false\n"))

    def test_an_archive_that_cannot_be_read_compiles(self):
        self.save()
        self.archive.write_bytes(b"cut short")
        status, out, err = self.run_job()
        self.assertEqual((status, out), (0, "passed=false\n"))
        self.assertIn("compiling the tests instead", err)

    def test_a_named_test_the_program_lacks_fails(self):
        program = script.Program(self.program, "crates/a", ["a::reads", "a::gone"])
        self.assertFalse(self.quietly(script.passed, self.root, program)[0])

    def test_save_refuses_a_failing_reader_and_a_program_that_reads_nothing(self):
        self.write(".docs/spec.md", "wrong")
        self.assertEqual(self.save(), 1)
        self.write(".docs/spec.md", "right")
        self.program.write_text(PROGRAM.replace("spec.read_text() ==", "'right' ==").replace(" - should panic", ""))
        self.assertEqual(self.save(), 1)

    def test_a_program_that_dies_without_prose_stops_save(self):
        self.program.write_text("#!/bin/sh\necho 'test a::reads ... FAILED'\nexit 134\n")
        with self.assertRaises(SystemExit):
            self.save()
        self.assertTrue((self.root / ".docs/spec.md").exists())


if __name__ == "__main__":
    unittest.main()
