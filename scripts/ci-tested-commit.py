#!/usr/bin/env python3.12
"""Print the commit a pull request's last green CI run tested, for its merge-queue run.

Usage: python3.12 scripts/ci-tested-commit.py [--docs]

A merge-queue run tests `main` with the pull request merged into it, and so did the pull
request's own run. Job `changes` of ci.yml compares the two commits. When no file that any
of its path filters selects differs between them, only prose no guarded job reads does, so
each of those jobs has passed on the same files already and the queue skips them all.

Prints `commit=<sha>` for `$GITHUB_OUTPUT`, or `commit=` when there is no such run or it
cannot be read, and the queue then runs every job the change selects. The commit is one
that satisfies all of these:

  * a `pull_request` run of ci.yml on the pull request's current head tested it, and names
    it in a step of job `changes` (STEP_PREFIX);
  * that run succeeded, which means every job it started passed;
  * the run was created at most MAX_AGE_HOURS ago, whenever its jobs were re-run, because a runner image, an advisory database or a
    container image can change while the files do not;
  * one of the commit's parents is that head, so it is a merge of this pull request.

It returns nothing for a pull request from a fork.

With `--docs`, which job `docs-checks` runs in the queue, it prints `passed=true` when that
commit holds the same files as the queue's own (GITHUB_SHA) and the green run skipped its
job `ci`. That job skips only when the change is to prose and docs-checks passed, so
docs-checks has nothing left to find. It prints nothing otherwise, and the checks run. That
is most often because `main` moved in between, or because another entry waits ahead of this
one, which then waits longer than the checks take.

Environment: GITHUB_REF (`refs/heads/gh-readonly-queue/<base>/pr-<number>-<sha>`),
GITHUB_REPOSITORY and GH_TOKEN, which needs `actions: read` and `pull-requests: read`.
"""

from __future__ import annotations

import concurrent.futures
import itertools
import json
import os
import re
import subprocess
import sys
import urllib.request
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta

QUEUE_REF = re.compile(r"refs/heads/gh-readonly-queue/.+/pr-(\d+)-[0-9a-f]{40}")
JOB = "changes"
STEP_PREFIX = "Record the commit this run tests: "
MAX_AGE_HOURS = 24
JOBS_PER_PAGE = 10


def get(path: str) -> dict:
    base = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    request = urllib.request.Request(
        f"{base}/repos/{os.environ['GITHUB_REPOSITORY']}{path}",
        headers={"Accept": "application/vnd.github+json", "Authorization": f"Bearer {os.environ['GH_TOKEN']}"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)


def jobs_of(run: int) -> Iterator[dict]:
    """The jobs of a run, in the order it created them, which puts JOB among the first.

    Asked for 100 jobs with their steps, GitHub often took longer than the 10 s `get` allows.
    """
    for page in itertools.count(1):
        jobs = get(f"/actions/runs/{run}/jobs?per_page={JOBS_PER_PAGE}&page={page}")["jobs"]
        yield from jobs
        if len(jobs) < JOBS_PER_PAGE:
            return


def recorded_commit(jobs: Iterable[dict]) -> str | None:
    """The commit job `changes` of one run names in a step."""
    for job in jobs:
        for step in job.get("steps") or () if job["name"] == JOB else ():
            commit = step["name"].removeprefix(STEP_PREFIX)
            if commit != step["name"] and re.fullmatch(r"[0-9a-f]{40}", commit):
                return commit
    return None


class Untested(Exception):
    """No green run counts, and why."""


def green_run(ref: str, now: datetime) -> tuple[str, int]:
    """The head commit of the pull request a queue branch is for, and its green run."""
    queued = QUEUE_REF.fullmatch(ref)
    if not queued:
        raise Untested(f"{ref} is no merge-queue branch")
    head = get(f"/pulls/{queued[1]}")["head"]
    if (head["repo"] or {}).get("full_name") != os.environ["GITHUB_REPOSITORY"]:
        raise Untested("the pull request comes from a fork")
    runs = get(
        f"/actions/workflows/ci.yml/runs?event=pull_request&head_sha={head['sha']}&status=success&per_page=1"
    )["workflow_runs"]
    if not runs:
        raise Untested(f"no green pull_request run of {head['sha']}")
    run = runs[0]
    if (run["event"], run["head_sha"], run["conclusion"]) != ("pull_request", head["sha"], "success"):
        raise Untested(f"run {run['id']} is no green pull_request run of {head['sha']}")
    if now - datetime.fromisoformat(run["created_at"]) > timedelta(hours=MAX_AGE_HOURS):
        raise Untested(f"run {run['id']} is more than {MAX_AGE_HOURS} hours old")
    return head["sha"], run["id"]


def commit_of(run: int) -> str:
    commit = recorded_commit(jobs_of(run))
    if commit is None:
        raise Untested(f"run {run} records no commit")
    return commit


def tested_commit(ref: str, now: datetime) -> str:
    head, run = green_run(ref, now)
    commit = commit_of(run)
    # Every job waits for this script, so the fetch runs beside the check of the parents.
    # GitHub keeps a commit no branch holds, but promises no time for which it does.
    fetch = ["git", "fetch", "--quiet", "--no-tags", "--depth=1", "origin", commit]
    with concurrent.futures.ThreadPoolExecutor() as pool:
        fetched = pool.submit(subprocess.run, fetch, check=True, timeout=30)
        parents = [parent["sha"] for parent in get(f"/git/commits/{commit}")["parents"]]
    if head not in parents:
        raise Untested(f"{commit} is no merge of {head}")
    fetched.result()
    print(f"ci-tested-commit: run {run} passed on {commit}", file=sys.stderr)
    return commit


def docs_passed(ref: str, sha: str, now: datetime) -> None:
    """Return when docs-checks passed in the green run, on the files of commit `sha`."""
    head, run = green_run(ref, now)
    with concurrent.futures.ThreadPoolExecutor() as pool:
        ours = pool.submit(get, f"/git/commits/{sha}")
        # The run's jobs come ten to a page, with `ci` on the last.
        aggregates = pool.submit(get, f"/commits/{head}/check-runs?check_name=ci")
        tested = get(f"/git/commits/{commit_of(run)}")
    if head not in [parent["sha"] for parent in tested["parents"]]:
        raise Untested(f"{tested['sha']} is no merge of {head}")
    if tested["tree"]["sha"] != ours.result()["tree"]["sha"]:
        raise Untested(f"{tested['sha']} holds other files")
    of_run = [found for found in aggregates.result()["check_runs"] if f"/actions/runs/{run}/" in found["details_url"]]
    if [found["conclusion"] for found in of_run] != ["skipped"]:
        raise Untested(f"run {run} tested more than prose")
    print(f"ci-tested-commit: run {run} passed on the same files", file=sys.stderr)


def main(arguments: list[str]) -> int:
    docs = arguments == ["--docs"]
    ref, now = os.environ["GITHUB_REF"], datetime.now(UTC)
    # A lookup that fails costs the queue run time and must not fail it.
    try:
        if docs:
            docs_passed(ref, os.environ["GITHUB_SHA"], now)
            found = "passed=true"
        else:
            found = f"commit={tested_commit(ref, now)}"
    except (OSError, LookupError, TypeError, ValueError, subprocess.SubprocessError, Untested) as error:
        print(f"ci-tested-commit: {type(error).__name__}: {error}", file=sys.stderr)
        found = "" if docs else "commit="
    if found:
        print(found)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
