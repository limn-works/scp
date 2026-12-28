#!/usr/bin/env python3
"""Run a workflow run's failed jobs again when a hang is all that failed them.

Usage: ci-retry-hung-jobs.py [--in-queue] RUN_ID

GitHub annotates a job it stopped at `timeout-minutes`, and a job whose machine stopped
answering. This script reads the annotations of every job that did not succeed and asks
for one re-run when each of them is one of these:

  * a job with either annotation;
  * a job that scripts/ci-await-artifact.py failed because the job it waited for was
    cancelled, which is how GitHub records a job stopped at its time limit;
  * job `ci`, which only reports on the others.

Any other failure needs a new commit, and one cancelled job without an annotation means a
person or a newer push cancelled the run, so either ends the script with no re-run. So
does a branch that has moved on, whose newer run the re-run would cancel.

With `--in-queue` it is called by job `ci` of a merge-queue run, RUN_ID, that is still
open. GitHub refuses to re-run a job of an open run, and drops the pull request from the
queue once the run fails, so the script starts ci.yml again on the queue's branch, waits
for that run, and exits 0 only when it succeeded. It exits 1 when it starts none. That run
is a `workflow_dispatch` one, so a second hang fails it and nothing starts a third. It
also reads GITHUB_REF, GITHUB_SHA and BASE_SHA.

Reads GITHUB_REPOSITORY, and calls `gh api`, whose token needs `actions: write` and
`checks: read`.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time

HUNG = re.compile(
    r"exceeded the maximum execution time of"
    r"|lost communication with the server"
)
WAITED_ON_HUNG = re.compile(r"^job '.+' ended in cancelled, so artifact ")
AGGREGATE_JOB = "ci"
# GitHub answers 502 to larger pages of a run with about 130 jobs.
JOBS_PER_PAGE = 30
POLL_SECONDS = float(os.environ.get("CI_RETRY_POLL_SECONDS", "10"))
READ_ATTEMPTS = 4
READ_PAUSE_SECONDS = 6 * POLL_SECONDS
# A dispatched run appears within seconds; one that has not in this many polls will not.
POLLS_FOR_START = 12
# Job `ci` has 25 minutes in the merge queue.
POLLS_FOR_END = 132


def gh(*args: str) -> str:
    return subprocess.run(["gh", "api", *args], check=True, stdout=subprocess.PIPE, text=True).stdout


def read(path: str):
    """The JSON at `path`, read again after a pause when GitHub refuses it, as it does
    while the repository's workflows are over their shared rate limit."""
    for _ in range(READ_ATTEMPTS - 1):
        try:
            return json.loads(gh(path))
        except subprocess.CalledProcessError:
            time.sleep(READ_PAUSE_SECONDS)
    return json.loads(gh(path))


def jobs_of(run: str) -> list[dict]:
    jobs: list[dict] = []
    page = 1
    while True:
        batch = read(f"{run}/jobs?per_page={JOBS_PER_PAGE}&page={page}")["jobs"]
        jobs += batch
        if len(batch) < JOBS_PER_PAGE:
            return jobs
        page += 1


def only_hung(repository: str, run_path: str) -> bool:
    """Whether at least one job of the run hung and nothing else failed."""
    hung = 0
    for job in jobs_of(run_path):
        if job["conclusion"] in ("success", "skipped", "neutral") or job["name"] == AGGREGATE_JOB:
            continue
        annotations = read(f"{repository}/check-runs/{job['id']}/annotations")
        messages = [annotation["message"] for annotation in annotations]
        if any(HUNG.search(message) for message in messages):
            hung += 1
            print(f"hung: {job['name']}")
        elif not any(WAITED_ON_HUNG.search(message) for message in messages):
            print(f"no second run: {job['name']} ended in {job['conclusion']} for another reason")
            return False
    if not hung:
        print("no second run: no job hung")
    return hung > 0


def poll(path: str) -> dict:
    """The JSON at `path`, or {} when this read failed and a later one may not."""
    try:
        return json.loads(gh(path))
    except (subprocess.CalledProcessError, json.JSONDecodeError):
        return {}


def run_again_in_queue(repository: str) -> int:
    gh(
        "--method", "POST", f"{repository}/actions/workflows/ci.yml/dispatches",
        "-f", f"ref={os.environ['GITHUB_REF']}",
        "-f", f"inputs[base_sha]={os.environ['BASE_SHA']}",
    )
    search = (
        f"{repository}/actions/workflows/ci.yml/runs"
        f"?event=workflow_dispatch&head_sha={os.environ['GITHUB_SHA']}"
    )
    for _ in range(POLLS_FOR_START):
        time.sleep(POLL_SECONDS)
        if runs := poll(search).get("workflow_runs"):
            break
    else:
        print("::error::the second run never started")
        return 1
    print(f"::notice::a hang is all that failed this run, so it runs again: {runs[0]['html_url']}")
    path = f"{repository}/actions/runs/{runs[0]['id']}"
    for _ in range(POLLS_FOR_END):
        run = poll(path)
        if run.get("status") == "completed":
            print(f"the second run ended in {run['conclusion']}")
            return 0 if run["conclusion"] == "success" else 1
        time.sleep(POLL_SECONDS)
    print("::error::the second run did not end in time")
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    parser.add_argument("--in-queue", action="store_true")
    parser.add_argument("run_id")
    arguments = parser.parse_args()
    repository = f"repos/{os.environ['GITHUB_REPOSITORY']}"
    run_path = f"{repository}/actions/runs/{arguments.run_id}"
    if arguments.in_queue:
        return run_again_in_queue(repository) if only_hung(repository, run_path) else 1
    if not only_hung(repository, run_path):
        return 0

    run = read(run_path)
    head = f"repos/{run['head_repository']['full_name']}/git/ref/heads/{run['head_branch']}"
    if read(head)["object"]["sha"] != run["head_sha"]:
        print(f"no second run: {run['head_branch']} has a newer commit")
        return 0
    gh("--method", "POST", f"{run_path}/rerun-failed-jobs")
    print(f"::notice::a hang is all that failed this run, so its failed jobs run again: {run['html_url']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
