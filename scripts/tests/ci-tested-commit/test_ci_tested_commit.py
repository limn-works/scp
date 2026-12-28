"""Cases for scripts/ci-tested-commit.py, run on planted answers of GitHub's API and a local remote."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import re
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("ci_tested_commit", ROOT / "scripts" / "ci-tested-commit.py")
script = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(script)

NOW = datetime(2026, 1, 2, 12, tzinfo=UTC)
HEAD, BASE, QUEUED = "a" * 40, "b" * 40, "f" * 40
REF = f"refs/heads/gh-readonly-queue/main/pr-7-{BASE}"


def git(directory: Path, *arguments: str) -> str:
    identity = ("-c", "user.name=t", "-c", "user.email=t@example.com")
    return subprocess.run(
        ["git", "-C", str(directory), *identity, *arguments], check=True, capture_output=True, text=True
    ).stdout.strip()


class TestedCommit(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        remote, clone = Path(temporary.name, "remote"), Path(temporary.name, "clone")
        for repository in (remote, clone):
            repository.mkdir()
            git(repository, "init", "-q")
        git(remote, "commit", "-q", "--allow-empty", "-m", "tested")
        self.commit = git(remote, "rev-parse", "HEAD")
        git(clone, "remote", "add", "origin", str(remote))
        self.clone = clone
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(clone)
        self.enterContext(mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": "o/r", "GH_TOKEN": "t", "GITHUB_REF": REF, "GITHUB_SHA": QUEUED}))
        run = {
            "id": 5,
            "event": "pull_request",
            "head_sha": HEAD,
            "conclusion": "success",
            "run_started_at": NOW.isoformat(),
            "created_at": (NOW - timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        }
        self.run_ = run
        self.jobs = [
            {"name": "other", "steps": [{"name": script.STEP_PREFIX + "c" * 40}]},
            {"name": "changes", "steps": [{"name": "Set up job"}, {"name": script.STEP_PREFIX + self.commit}]},
        ]
        self.answers = {
            "/pulls/7": {"head": {"sha": HEAD, "repo": {"full_name": "o/r"}}},
            f"/actions/workflows/ci.yml/runs?event=pull_request&head_sha={HEAD}&status=success&per_page=1": {
                "workflow_runs": [run]
            },
            "/actions/runs/5/jobs?per_page=10&page=1": {"jobs": self.jobs},
            f"/git/commits/{self.commit}": {
                "sha": self.commit,
                "tree": {"sha": "e" * 40},
                "parents": [{"sha": BASE}, {"sha": HEAD}],
            },
            f"/git/commits/{QUEUED}": {"sha": QUEUED, "tree": {"sha": "e" * 40}, "parents": [{"sha": BASE}]},
            f"/commits/{HEAD}/check-runs?check_name=ci": {
                "check_runs": [
                    {"conclusion": "skipped", "details_url": "https://github.com/o/r/actions/runs/5/job/1"},
                    {"conclusion": "success", "details_url": "https://github.com/o/r/actions/runs/55/job/2"},
                ]
            },
        }
        self.enterContext(mock.patch.object(script, "get", self.answers.__getitem__))

    def found(self) -> str | None:
        try:
            return script.tested_commit(os.environ["GITHUB_REF"], NOW)
        except script.Untested:
            return None

    def test_the_commit_of_the_green_run_is_returned_and_fetched(self):
        self.assertEqual(self.found(), self.commit)
        self.assertEqual(git(self.clone, "cat-file", "-t", self.commit), "commit")

    def test_the_commit_is_found_on_a_later_page_and_no_page_after_it_is_read(self):
        first = [{"name": f"job {number}"} for number in range(10)]
        self.answers["/actions/runs/5/jobs?per_page=10&page=1"] = {"jobs": first}
        self.answers["/actions/runs/5/jobs?per_page=10&page=2"] = {"jobs": self.jobs + first[2:]}
        self.assertEqual(self.found(), self.commit)

    def test_a_fork_a_red_run_and_another_heads_run_are_refused(self):
        self.answers["/pulls/7"]["head"]["repo"] = {"full_name": "fork/r"}
        self.assertIsNone(self.found())
        self.answers["/pulls/7"]["head"]["repo"] = None
        self.assertIsNone(self.found())
        self.answers["/pulls/7"]["head"]["repo"] = {"full_name": "o/r"}
        for key, value in (("conclusion", "failure"), ("head_sha", "d" * 40), ("event", "push")):
            with mock.patch.dict(self.run_, {key: value}):
                self.assertIsNone(self.found(), key)
        self.assertEqual(self.found(), self.commit)

    def test_an_old_run_is_refused(self):
        self.run_["created_at"] = (NOW - timedelta(hours=script.MAX_AGE_HOURS, seconds=1)).isoformat()
        self.assertIsNone(self.found())

    def test_a_run_that_names_no_commit_is_refused(self):
        self.jobs[1]["steps"].pop()
        self.assertIsNone(self.found())

    def test_a_commit_that_does_not_merge_the_head_is_refused(self):
        self.answers[f"/git/commits/{self.commit}"]["parents"].pop()
        self.assertIsNone(self.found())

    def test_a_branch_outside_the_queue_is_refused(self):
        os.environ["GITHUB_REF"] = "refs/heads/main"
        self.assertIsNone(self.found())

    def printed(self, *arguments: str) -> str:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(script.main(list(arguments)), 0)
        return out.getvalue()

    def test_a_failed_lookup_or_fetch_prints_no_commit_and_succeeds(self):
        self.run_["created_at"] = datetime.now(UTC).isoformat()
        self.assertEqual(self.printed(), f"commit={self.commit}\n")
        git(self.clone, "remote", "set-url", "origin", str(self.clone / "absent"))
        self.assertEqual(self.printed(), "commit=\n")
        del self.answers["/pulls/7"]
        self.assertEqual(self.printed(), "commit=\n")

    def test_docs_checks_that_passed_on_the_same_files_are_not_run_again(self):
        self.run_["created_at"] = datetime.now(UTC).isoformat()
        self.assertEqual(self.printed("--docs"), "passed=true\n")

    def test_docs_checks_run_again_on_other_files_or_after_a_run_of_more_than_prose(self):
        self.run_["created_at"] = datetime.now(UTC).isoformat()
        aggregate = self.answers[f"/commits/{HEAD}/check-runs?check_name=ci"]["check_runs"]
        for label, holder, key, value in (
            ("other files", self.answers[f"/git/commits/{QUEUED}"], "tree", {"sha": "0" * 40}),
            ("a run that needed `ci`", aggregate[0], "conclusion", "success"),
            ("no `ci` of that run", aggregate[0], "details_url", "https://github.com/o/r/actions/runs/6/job/1"),
            ("a red run", self.run_, "conclusion", "failure"),
            ("a commit of another head", self.answers[f"/git/commits/{self.commit}"], "parents", [{"sha": BASE}]),
        ):
            with self.subTest(label), mock.patch.dict(holder, {key: value}):
                self.assertEqual(self.printed("--docs"), "")
        self.assertEqual(self.printed("--docs"), "passed=true\n")


class Workflow(unittest.TestCase):
    def test_ci_yml_names_the_commit_where_the_script_looks(self):
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        job = text.partition(f"\n  {script.JOB}:\n")[2]
        job = re.split(r"\n  [a-z]", job)[0]
        self.assertIn(f'- name: "{script.STEP_PREFIX}${{{{ github.sha }}}}"\n', job)


if __name__ == "__main__":
    unittest.main()
