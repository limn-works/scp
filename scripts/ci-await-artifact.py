#!/usr/bin/env python3
"""Wait for an artifact another job of this workflow run uploads, then unpack it.

Usage: ci-await-artifact.py --name ARTIFACT --producer JOB_NAME --into DIRECTORY
                            [--exact SUBDIRECTORY]... [--timeout SECONDS]

A job that names its producer in `needs` starts only after the producer ends, so it
does its own checkout, setup and compile afterwards. A job that calls this script
starts with the producer, does that work first, and waits here only for the artifact.

The script looks for the artifact every 3 s. With ARTIFACT_SERVICE_URL and
ARTIFACT_SERVICE_TOKEN, which ./.github/actions/artifact-service outputs, it asks the
service that holds this run's artifacts, whose requests count against no hourly limit.
Without them, on a later attempt of the run, or once that service failed three times, it
asks the API with the ETag of the last answer. GitHub answers 304 while nothing changed, and a 304 does not count either.

It takes only an artifact created after job JOB_NAME last started, so when every job of a
run is run again it waits for the new build instead of taking the first attempt's. The
first attempt has no earlier artifact, so there it does not wait to learn that time. A
producer that a re-run of the failed jobs leaves alone keeps its start time and artifact.

It exits 1 when job JOB_NAME ends in any conclusion but `success`, when that job
succeeded without uploading the artifact, or after the timeout, so a consumer never
outlives a failed producer.

A file whose content is already in DIRECTORY is left alone, modification time included,
so a build system that ran before this script recompiles only what the artifact changed.
A file in DIRECTORY that the artifact does not hold stays, except under a SUBDIRECTORY
that `--exact` names, where it is removed, so an earlier build's file cannot stand in for
one the producer failed to upload.

When the artifact holds one file and its name ends in `.tar.zst`, the script unpacks that
archive, whose members are the files. Compressing the 345 MB library of the macOS bridge
takes zstd 0.4 s, and upload-artifact's own zip 10 s.

Reads GITHUB_API_URL, GITHUB_REPOSITORY, GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT and GH_TOKEN,
whose token needs `actions: read`. Runs on the standard library alone, and
`zstd` for such an archive.
"""

import argparse
import base64
import hashlib
import http.client
import io
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Iterator

ARTIFACT_POLL_SECONDS = float(os.environ.get("CI_AWAIT_POLL_SECONDS", "3"))
# Between retries of a failed request. Apart from the poll, so that a job that polls more
# often still outlasts an outage of the same length.
RETRY_SECONDS = float(os.environ.get("CI_AWAIT_RETRY_SECONDS", "3"))
# Once found, the producer is read less often than the artifact: its status only matters
# when it fails, and each of its steps changes the answer, which then counts against the
# request limit.
JOB_POLL_SECONDS = 10 * RETRY_SECONDS
# GitHub answered 502 to 80 or more jobs a page on the second attempt of a run with about
# 130 jobs, and took 4 s for 30.
JOBS_PER_PAGE = 30
TRANSIENT_STATUSES = frozenset((429, 500, 502, 503, 504))
CONNECTION_ERRORS = (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException)
# How many failures of the artifact service send a wait to the API.
SERVICE_FAILURES = 3
LONGEST_PAUSE_SECONDS = 20 * RETRY_SECONDS


def is_rate_limit(error: urllib.error.HTTPError) -> bool:
    """Whether a 403 is GitHub's rate limit rather than a permission the token lacks."""
    return error.code == 403 and (
        "Retry-After" in error.headers or error.headers.get("X-RateLimit-Remaining") == "0"
    )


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
        self._limited_until = 0.0
        self._opener = urllib.request.build_opener(NoCrossHostAuth)

    def _open(self, url: str, etag: str | None = None):
        headers = {}
        # A storage URL carries its own signature, and the token is for GitHub alone.
        if url.startswith(f"{self._base}/"):
            headers = {"Accept": "application/vnd.github+json", "Authorization": f"Bearer {self._token}"}
        if etag:
            headers["If-None-Match"] = etag
        return self._opener.open(urllib.request.Request(url, headers=headers), timeout=60)

    def get(self, path: str) -> dict | None:
        """The JSON at `path`, or None when the server failed in a way a retry can fix."""
        if time.monotonic() < self._limited_until:
            return None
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
            if is_rate_limit(error):
                self._limited_until = time.monotonic() + LONGEST_PAUSE_SECONDS
                return None
            if error.code in TRANSIENT_STATUSES:
                return None
            raise SystemExit(f"::error::GET {path} answered {error.code} {error.reason}") from None
        except (*CONNECTION_ERRORS, json.JSONDecodeError):
            return None

    def download(self, url: str, digest: str) -> bytes:
        """The artifact archive, checked against the digest GitHub recorded at upload."""
        problem = ""
        for attempt in range(4):
            time.sleep(attempt * RETRY_SECONDS)
            try:
                with self._open(url) as response:
                    data = response.read()
            except CONNECTION_ERRORS as error:
                problem = str(error)
                continue
            actual = "sha256:" + hashlib.sha256(data).hexdigest()
            if actual == digest:
                return data
            problem = f"its digest is {actual}, not {digest}"
        raise SystemExit(f"::error::cannot download the artifact: {problem}")


class ArtifactService:
    """The service that holds the artifacts of this workflow run, as actions/download-artifact asks it."""

    def __init__(self, url: str, token: str) -> None:
        self._url = f"{url.rstrip('/')}/twirp/github.actions.results.api.v1.ArtifactService/"
        self._token = token
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        scope = next(part for part in claims["scp"].split() if part.startswith("Actions.Results:"))
        _, self._run, self._job = scope.split(":")

    def _ask(self, method: str, **fields: str) -> dict:
        request = urllib.request.Request(
            self._url + method,
            data=json.dumps(fields).encode(),
            headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=60) as response:
            answer = json.load(response)
        # The service may spell a field either way, as protobuf's JSON form allows.
        return {key.replace("_", "").lower(): value for key, value in answer.items()}

    def artifacts(self, name: str) -> dict:
        """The run's artifacts named `name`, in the shape the API lists them."""
        answer = self._ask(
            "ListArtifacts", workflow_run_backend_id=self._run, workflow_job_run_backend_id=self._job, name_filter=name
        )
        listed = []
        for entry in answer.get("artifacts", ()):
            held = {key.replace("_", "").lower(): value for key, value in entry.items()}
            signed = self._ask(
                "GetSignedArtifactURL",
                workflow_run_backend_id=held["workflowrunbackendid"],
                workflow_job_run_backend_id=held["workflowjobrunbackendid"],
                name=held["name"],
            )
            listed.append({
                "name": held["name"],
                "expired": False,
                "created_at": held["createdat"][:19] + "Z",
                "archive_download_url": signed["signedurl"],
                "digest": held["digest"],
            })
        return {"artifacts": listed}


def newest_artifact(listing: dict | None, name: str, since: str) -> dict | None:
    """The newest unexpired artifact named exactly `name` and created at `since` or later.

    Both times are GitHub's `YYYY-MM-DDTHH:MM:SSZ`, which sorts as text. Artifact ids do
    not follow creation order.
    """
    found = [
        artifact
        for artifact in (listing or {}).get("artifacts", ())
        if artifact["name"] == name and not artifact["expired"] and artifact["created_at"] >= since
    ]
    return max(found, key=lambda artifact: artifact["created_at"], default=None)


def find_job(api: Api, run_path: str, attempt: str, name: str) -> dict | None:
    """The job named `name` in this attempt of the run, or None when no page read holds it."""
    page = 1
    while True:
        listing = api.get(f"{run_path}/attempts/{attempt}/jobs?per_page={JOBS_PER_PAGE}&page={page}")
        jobs = (listing or {}).get("jobs", ())
        for job in jobs:
            if job["name"] == name:
                return job
        if len(jobs) < JOBS_PER_PAGE:
            return None
        page += 1


def files_of(data: bytes) -> Iterator[tuple[str, bytes]]:
    """Each file of an artifact, or of the one `.tar.zst` archive it holds, with its content."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = [entry for entry in archive.infolist() if not entry.is_dir()]
        if len(entries) != 1 or not entries[0].filename.endswith(".tar.zst"):
            for entry in entries:
                yield entry.filename, archive.read(entry)
            return
        packed = archive.read(entries[0])
    unpacked = subprocess.run(["zstd", "-q", "-d", "-c"], input=packed, stdout=subprocess.PIPE, check=False)
    if unpacked.returncode:
        raise SystemExit(f"::error::zstd exited {unpacked.returncode} reading {entries[0].filename}")
    with tarfile.open(fileobj=io.BytesIO(unpacked.stdout)) as members:
        for member in members:
            if member.isdir():
                continue
            content = members.extractfile(member) if member.isfile() else None
            if content is None:
                raise SystemExit(f"::error::the archive holds {member.name}, which is not a regular file")
            yield member.name, content.read()


def unpack(data: bytes, into: pathlib.Path, exact: list[str]) -> tuple[int, int, int]:
    """Write each archived file that differs on disk; remove the others under `exact`."""
    written = kept = removed = 0
    archived = set()
    root = into.resolve()
    for name, content in files_of(data):
        target = (root / name).resolve()
        if not target.is_relative_to(root):
            raise SystemExit(f"::error::the artifact names a path outside {into}: {name}")
        archived.add(target)
        if target.is_file() and target.read_bytes() == content:
            kept += 1
            continue
        folder, _, _ = str(target).rpartition(os.sep)
        os.makedirs(folder, exist_ok=True)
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
    parser.add_argument("--timeout", type=float, default=2400)
    arguments = parser.parse_args()

    environment = os.environ
    api = Api(environment.get("GITHUB_API_URL", "https://api.github.com"), environment["GH_TOKEN"])
    run_path = f"/repos/{environment['GITHUB_REPOSITORY']}/actions/runs/{environment['GITHUB_RUN_ID']}"
    attempt = environment.get("GITHUB_RUN_ATTEMPT", "1")
    query = urllib.parse.urlencode({"name": arguments.name})
    service: ArtifactService | None = None
    service_failures = 0
    if attempt == "1" and environment.get("ARTIFACT_SERVICE_TOKEN"):
        try:
            service = ArtifactService(environment["ARTIFACT_SERVICE_URL"], environment["ARTIFACT_SERVICE_TOKEN"])
        except (KeyError, IndexError, StopIteration, ValueError) as error:
            print(f"::warning::cannot read the artifact service's token, so this asks the API: {error!r}")

    def list_artifacts() -> dict | None:
        nonlocal service, service_failures
        if service is not None:
            try:
                return service.artifacts(arguments.name)
            except (*CONNECTION_ERRORS, KeyError, TypeError, ValueError) as error:
                service_failures += 1
                if service_failures < SERVICE_FAILURES:
                    return None
                print(f"::warning::the artifact service failed, so this asks the API: {error!r}")
                service = None
        return api.get(f"{run_path}/artifacts?{query}")

    started = time.monotonic()
    next_job_poll = started + (JOB_POLL_SECONDS if service else 0)
    job: dict | None = None
    while True:
        # Read before the artifact list: a producer seen as ended uploaded everything it
        # ever will, so an empty list read after that is final.
        # Artifacts often exist already, and then the producer need not be read at all.
        if time.monotonic() >= next_job_poll or (job is None and service is None):
            next_job_poll = time.monotonic() + JOB_POLL_SECONDS
            if job is None:
                job = find_job(api, run_path, attempt, arguments.producer)
            else:
                job = api.get(f"/repos/{environment['GITHUB_REPOSITORY']}/actions/jobs/{job['id']}") or job
        ended = job is not None and job["status"] == "completed"
        if ended and job["conclusion"] != "success":
            print(f"::error::job '{arguments.producer}' ended in {job['conclusion']}, so artifact {arguments.name} will not come")
            return 1

        listing = list_artifacts()
        since = "" if attempt == "1" else job and job["started_at"]
        artifact = None if since is None else newest_artifact(listing, arguments.name, since)
        if artifact:
            break
        if ended and listing is not None:
            print(f"::error::job '{arguments.producer}' succeeded without uploading artifact {arguments.name}")
            return 1
        if time.monotonic() - started > arguments.timeout:
            print(f"::error::artifact {arguments.name} did not appear within {arguments.timeout:.0f} s")
            return 1
        time.sleep(ARTIFACT_POLL_SECONDS)

    found = time.monotonic()
    data = api.download(artifact["archive_download_url"], artifact["digest"])
    downloaded = time.monotonic()
    written, kept, removed = unpack(data, arguments.into, arguments.exact)
    print(f"{arguments.name}: waited {found - started:.0f} s, downloaded in {downloaded - found:.1f} s, unpacked in {time.monotonic() - downloaded:.1f} s, wrote {written} file(s), {kept} already up to date, removed {removed}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
