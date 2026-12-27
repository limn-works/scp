#!/usr/bin/env python3.12
"""Report how long recent CI runs took and which jobs decided it.

Usage: python3.12 scripts/ci-speed-report.py [--runs N] [--event merge_group|pull_request]
           [--caches]

Reads the newest N successful runs of `.github/workflows/ci.yml` for one event through
`gh api`, so `gh` must be signed in. For the set it prints:

  * the median and 90th-percentile wall time, from the run's start to its last job's
    end, against TARGET_SECONDS, the longest a run may take;
  * for each job, the median second at which it ended and how long it ran. The run ends
    when its last job does, so the job at the top of this list is the one to shorten;
  * each run and job that compiled with no cargo cache, when `--caches` is given. That
    reads the log of one job per cache group and is slower.

It changes nothing.
"""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

TARGET_SECONDS = 150
REPOSITORY = "limn-works/scp"
# A job every Rust change runs.
RUST_JOB = "Rust / test (network)"
# One job per cargo cache group that a slow merge-queue job restores.
CACHE_PROBE_JOBS = (
    RUST_JOB,
    "Rust / test (macos-latest, transport-local)",
    "Rust / test (optional features, transport-blob)",
    "Bridge artifact / Swift XCFramework (macOS)",
    "Bridge artifact / PyO3 module (macOS)",
    "Bridge artifact / PyO3 module (linux)",
    "Bridge artifact / UniFFI cdylib + Kotlin bindings (android x86_64)",
    "TypeScript-wasm / check + lint + test",
)


def api(path: str) -> str:
    return subprocess.run(
        ["gh", "api", f"repos/{REPOSITORY}/{path}"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def seconds(stamp: str) -> float:
    return datetime.fromisoformat(stamp).timestamp()


def jobs_of(run_id: int) -> list[dict]:
    jobs: list[dict] = []
    page = 1
    while True:
        batch = json.loads(api(f"actions/runs/{run_id}/jobs?per_page=100&page={page}"))["jobs"]
        jobs += batch
        if len(batch) < 100:
            return [job for job in jobs if job["conclusion"] == "success"]
        page += 1


def built_cold(job: dict) -> bool:
    """Whether rust-cache found no entry and .github/actions/rust-cache's fallback,
    which restores the group's newest entry under any digest, found none either."""
    log = api(f"actions/jobs/{job['id']}/logs")
    return "No cache found" in log and "Cache restored from key: v0-rust-" not in log


def clock(value: float) -> str:
    return f"{int(value) // 60}:{int(value) % 60:02d}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", type=int, default=20)
    parser.add_argument("--event", default="merge_group", choices=["merge_group", "pull_request"])
    parser.add_argument("--caches", action="store_true")
    args = parser.parse_args()

    listed = json.loads(
        api(f"actions/workflows/ci.yml/runs?event={args.event}&status=success&per_page={args.runs}")
    )["workflow_runs"]
    walls: list[float] = []
    ends: dict[str, list[float]] = {}
    durations: dict[str, list[float]] = {}
    probes: list[tuple[int, dict]] = []
    for run in listed:
        jobs = jobs_of(run["id"])
        # A run that skipped the Rust jobs is a prose change; it says nothing about speed.
        if not any(job["name"] == RUST_JOB for job in jobs):
            continue
        start = seconds(run["run_started_at"])
        walls.append(max(seconds(job["completed_at"]) for job in jobs) - start)
        for job in jobs:
            ends.setdefault(job["name"], []).append(seconds(job["completed_at"]) - start)
            durations.setdefault(job["name"], []).append(
                seconds(job["completed_at"]) - seconds(job["started_at"])
            )
        if args.caches:
            probes += [(run["id"], job) for job in jobs if job["name"] in CACHE_PROBE_JOBS]
    if not walls:
        print(f"no successful {args.event} run that built Rust among the newest {len(listed)}")
        return 1

    walls.sort()
    p90 = walls[min(len(walls) - 1, round(0.9 * (len(walls) - 1)))]
    print(
        f"{args.event}: {len(walls)} Rust runs, median {clock(statistics.median(walls))}, "
        f"p90 {clock(p90)}, fastest {clock(walls[0])}, target {clock(TARGET_SECONDS)}"
    )
    print("median end  median run  runs  job")
    ranked = sorted(ends, key=lambda name: -statistics.median(ends[name]))
    for name in ranked[:15]:
        print(
            f"{clock(statistics.median(ends[name])):>10}  "
            f"{clock(statistics.median(durations[name])):>10}  {len(ends[name]):>4}  {name}"
        )
    if args.caches:
        with ThreadPoolExecutor(8) as pool:
            verdicts = list(pool.map(built_cold, [job for _, job in probes]))
        cold = [(run_id, job["name"]) for (run_id, job), hit in zip(probes, verdicts) if hit]
        print(f"jobs that built with no cargo cache: {len(cold)} of {len(probes)} read")
        for run_id, name in cold:
            print(f"  run {run_id}: {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
