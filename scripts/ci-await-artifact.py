#!/usr/bin/env python3
"""Wait for an artifact another job of this workflow run uploads, then unpack it.

Usage: ci-await-artifact.py --name ARTIFACT --producer JOB_NAME --into DIRECTORY
                            [--exact SUBDIRECTORY]... [--timeout SECONDS]

A job that names its producer in `needs` starts only after the producer ends, so it
does its own checkout, setup and compile afterwards. A job that calls this script
starts with the producer, does that work first, and waits here only for the artifact.

The script asks for the artifact every 3 s with the ETag of the last answer. GitHub
answers 304 while nothing changed, and a 304 does not count against the token's hourly
request limit.

It exits 1 when job JOB_NAME ends in any conclusion but `success`, when that job
succeeded without uploading the artifact, or after the timeout, so a consumer never
outlives a failed producer.

A file whose content is already in DIRECTORY is left alone, modification time included,
so a build system that ran before this script recompiles only what the artifact changed.
A file in DIRECTORY that the artifact does not hold stays, except under a SUBDIRECTORY
that `--exact` names, where it is removed, so an earlier build's file cannot stand in for
one the producer failed to upload.

Reads GITHUB_API_URL, GITHUB_REPOSITORY, GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT and GH_TOKEN,
whose token needs `actions: read`. Runs on the standard library alone.
"""

import argparse
import hashlib
import io
import json
import os
import pathlib
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

ARTIFACT_POLL_SECONDS = float(os.environ.get("CI_AWAIT_POLL_SECONDS", "3"))
# The producer's status is read less often than the artifact: it only matters when the
# producer fails, and finding the job costs a page of the run's job list.
JOB_POLL_SECONDS = 5 * ARTIFACT_POLL_SECONDS
TRANSIENT_STATUSES = frozenset((429, 500, 502, 503, 504))


class NoCrossHostAuth(urllib.request.HTTPRedirectHandler):
    """Drop the token when GitHub redirects an artifact download to its blob store."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new and urllib.parse.urlsplit(newurl).netloc != urllib.parse.urlsplit(req.full_url).netloc:
            new.remove_header("Authorization")
        return new


class Api:
    """GitHub REST reads for one repository, each conditional on its last ETag."""

    def __init__(self, base: str, token: str) -> None:
        self._base = base.rstrip("/")
        self._token = token
        self._seen: dict[str, tuple[str, dict]] = {}
        self._opener = urllib.request.build_opener(NoCrossHostAuth)

    def _open(self, url: str, etag: str | None = None):
        headers = {"Accept": "application/vnd.github+json", "Authorization": f"Bearer {self._token}"}
        if etag:
            headers["If-None-Match"] = etag
        return self._opener.open(urllib.request.Request(url, headers=headers), timeout=60)

    def get(self, path: str) -> dict | None:
        """The JSON at `path`, or None when the server failed in a way a retry can fix."""
        etag, body = self._seen.get(path, (None, None))
        try:
            with self._open(self._base + path, etag) as response:
                answer = json.load(response)
                if response.headers.get("ETag"):
                    self._seen[path] = (response.headers["ETag"], answer)
                return answer
        except urllib.error.HTTPError as error:
            if error.code == 304:
                return body
            if error.code in TRANSIENT_STATUSES:
                return None
            raise SystemExit(f"::error::GET {path} answered {error.code} {error.reason}") from None
        except (urllib.error.URLError, TimeoutError, ConnectionError, json.JSONDecodeError):
            return None

    def download(self, url: str, digest: str) -> bytes:
        """The artifact archive, checked against the digest GitHub recorded at upload."""
        problem = ""
        for attempt in range(4):
            time.sleep(attempt * ARTIFACT_POLL_SECONDS)
            try:
                with self._open(url) as response:
                    data = response.read()
            except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
                problem = str(error)
                continue
            actual = "sha256:" + hashlib.sha256(data).hexdigest()
            if actual == digest:
                return data
            problem = f"its digest is {actual}, not {digest}"
        raise SystemExit(f"::error::cannot download the artifact: {problem}")


def newest_artifact(listing: dict | None, name: str) -> dict | None:
    """The newest unexpired artifact named exactly `name`."""
    found = [a for a in (listing or {}).get("artifacts", ()) if a["name"] == name and not a["expired"]]
    return max(found, key=lambda a: a["id"], default=None)


def find_job(api: Api, run_path: str, attempt: str, name: str) -> dict | None:
    """The job named `name` in this attempt of the run."""
    page = 1
    while True:
        listing = api.get(f"{run_path}/attempts/{attempt}/jobs?per_page=100&page={page}")
        jobs = (listing or {}).get("jobs", ())
        for job in jobs:
            if job["name"] == name:
                return job
        if len(jobs) < 100:
            return None
        page += 1


def unpack(data: bytes, into: pathlib.Path, exact: list[str]) -> tuple[int, int, int]:
    """Write each archived file that differs on disk; remove the others under `exact`."""
    written = kept = removed = 0
    archived = set()
    root = into.resolve()
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for entry in archive.infolist():
            if entry.is_dir():
                continue
            target = (root / entry.filename).resolve()
            if not target.is_relative_to(root):
                raise SystemExit(f"::error::the artifact names a path outside {into}: {entry.filename}")
            archived.add(target)
            content = archive.read(entry)
            if target.is_file() and target.read_bytes() == content:
                kept += 1
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
            written += 1
    if written + kept == 0:
        raise SystemExit("::error::the artifact holds no file")
    for directory in exact:
        for path in (root / directory).rglob("*"):
            if not path.is_dir() and path not in archived:
                path.unlink()
                removed += 1
    return written, kept, removed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    parser.add_argument("--name", required=True)
    parser.add_argument("--producer", required=True)
    parser.add_argument("--into", required=True, type=pathlib.Path)
    parser.add_argument("--exact", action="append", default=[], metavar="SUBDIRECTORY")
    parser.add_argument("--timeout", type=float, default=1800)
    arguments = parser.parse_args()

    environment = os.environ
    api = Api(environment.get("GITHUB_API_URL", "https://api.github.com"), environment["GH_TOKEN"])
    run_path = f"/repos/{environment['GITHUB_REPOSITORY']}/actions/runs/{environment['GITHUB_RUN_ID']}"
    query = urllib.parse.urlencode({"name": arguments.name})

    started = time.monotonic()
    next_job_poll = started
    job: dict | None = None
    while True:
        # Read before the artifact list: a producer seen as ended uploaded everything it
        # ever will, so an empty list read after that is final.
        if time.monotonic() >= next_job_poll:
            next_job_poll = time.monotonic() + JOB_POLL_SECONDS
            if job is None:
                job = find_job(api, run_path, environment.get("GITHUB_RUN_ATTEMPT", "1"), arguments.producer)
            else:
                job = api.get(f"/repos/{environment['GITHUB_REPOSITORY']}/actions/jobs/{job['id']}") or job
        ended = job is not None and job["status"] == "completed"
        if ended and job["conclusion"] != "success":
            print(f"::error::job '{arguments.producer}' ended in {job['conclusion']}, so artifact {arguments.name} will not come")
            return 1

        listing = api.get(f"{run_path}/artifacts?{query}")
        artifact = newest_artifact(listing, arguments.name)
        if artifact:
            break
        if ended and listing is not None:
            print(f"::error::job '{arguments.producer}' succeeded without uploading artifact {arguments.name}")
            return 1
        if time.monotonic() - started > arguments.timeout:
            print(f"::error::artifact {arguments.name} did not appear within {arguments.timeout:.0f} s")
            return 1
        time.sleep(ARTIFACT_POLL_SECONDS)

    waited = time.monotonic() - started
    data = api.download(artifact["archive_download_url"], artifact["digest"])
    written, kept, removed = unpack(data, arguments.into, arguments.exact)
    print(f"{arguments.name}: waited {waited:.0f} s, wrote {written} file(s), {kept} already up to date, removed {removed}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
