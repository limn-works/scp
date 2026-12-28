#!/usr/bin/env python3.12
"""Print the commit a pull request's last green CI run tested, for its merge-queue run.

Usage: python3.12 scripts/ci-tested-commit.py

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


def tested_commit(ref: str, now: datetime) -> tuple[str | None, str]:
    """The commit, or None, and why."""
    queued = QUEUE_REF.fullmatch(ref)
    if not queued:
        return None, f"{ref} is no merge-queue branch"
    head = get(f"/pulls/{queued[1]}")["head"]
    if (head["repo"] or {}).get("full_name") != os.environ["GITHUB_REPOSITORY"]:
        return None, "the pull request comes from a fork"
    runs = get(
        f"/actions/workflows/ci.yml/runs?event=pull_request&head_sha={head['sha']}&status=success&per_page=1"
    )["workflow_runs"]
    if not runs:
        return None, f"no green pull_request run of {head['sha']}"
    run = runs[0]
    if (run["event"], run["head_sha"], run["conclusion"]) != ("pull_request", head["sha"], "success"):
        return None, f"run {run['id']} is no green pull_request run of {head['sha']}"
    if now - datetime.fromisoformat(run["created_at"]) > timedelta(hours=MAX_AGE_HOURS):
        return None, f"run {run['id']} is more than {MAX_AGE_HOURS} hours old"
    commit = recorded_commit(jobs_of(run["id"]))
    if commit is None:
        return None, f"run {run['id']} records no commit"
    # Every job waits for this script, so the fetch runs beside the check of the parents.
    # GitHub keeps a commit no branch holds, but promises no time for which it does.
    fetch = ["git", "fetch", "--quiet", "--no-tags", "--depth=1", "origin", commit]
    with concurrent.futures.ThreadPoolExecutor() as pool:
        fetched = pool.submit(subprocess.run, fetch, check=True, timeout=30)
        parents = [parent["sha"] for parent in get(f"/git/commits/{commit}")["parents"]]
    if head["sha"] not in parents:
        return None, f"{commit} is no merge of {head['sha']}"
    fetched.result()
    return commit, f"run {run['id']} passed on {commit}"


def main() -> int:
    # A lookup that fails costs the queue run time and must not fail it.
    try:
        commit, reason = tested_commit(os.environ["GITHUB_REF"], datetime.now(UTC))
    except (OSError, LookupError, TypeError, ValueError, subprocess.SubprocessError) as error:
        commit, reason = None, f"{type(error).__name__}: {error}"
    print(f"ci-tested-commit: {reason}", file=sys.stderr)
    print(f"commit={commit or ''}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
