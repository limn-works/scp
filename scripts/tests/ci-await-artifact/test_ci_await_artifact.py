"""Cases for scripts/ci-await-artifact.py, run against a local stand-in for GitHub's API."""

import base64
import hashlib
import http.server
import io
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
import urllib.parse
import zipfile

SCRIPT = pathlib.Path(__file__).resolve().parents[2] / "ci-await-artifact.py"
RUN = "/repos/o/r/actions/runs/7"
PRODUCER = "Build (macOS)"
SERVICE = "/twirp/github.actions.results.api.v1.ArtifactService/"
CLAIMS = base64.urlsafe_b64encode(json.dumps({"scp": "Actions.Other:x Actions.Results:run-a:job-b"}).encode()).decode()
SERVICE_TOKEN = f"h.{CLAIMS.rstrip('=')}.s"


def archive(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as out:
        for name, content in files.items():
            out.writestr(name, content)
    return buffer.getvalue()


def packed(files: dict[str, bytes], *, link: str = "") -> bytes:
    """An artifact that holds one `.tar.zst` archive of `files`, and a symbolic link when named."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as out:
        for name, content in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(content)
            out.addfile(member, io.BytesIO(content))
        if link:
            member = tarfile.TarInfo(link)
            member.type, member.linkname = tarfile.SYMTYPE, "/etc/passwd"
            out.addfile(member)
    done = subprocess.run(["zstd", "-q", "-c"], input=buffer.getvalue(), stdout=subprocess.PIPE, check=True)
    return archive({"bridge.tar.zst": done.stdout})


class GitHub(http.server.ThreadingHTTPServer):
    """Serves one run whose artifact appears on list request number `ready_after`."""

    def __init__(self, *, data=b"", ready_after=1, status="in_progress", conclusion=None, digest=None, list_failures=0, other_jobs=0, limited=0, truncated=0, earlier=None, service_failures=0, service_ready_after=1):
        super().__init__(("127.0.0.1", 0), Handler)
        self.data = data
        self.ready_after = ready_after
        self.status = status
        self.conclusion = conclusion
        self.digest = digest or "sha256:" + hashlib.sha256(data).hexdigest()
        self.list_failures = list_failures
        self.other_jobs = other_jobs
        self.limited = limited
        self.truncated = truncated
        self.earlier = earlier
        self.service_failures = service_failures
        self.service_ready_after = service_ready_after
        self.service_requests = []
        self.api_requests = 0
        self.list_requests = 0
        self.not_modified = 0
        self.blob_authorization = "unset"
        self.host = f"127.0.0.1:{self.server_port}"

    def job(self) -> dict:
        return {"id": 5, "name": PRODUCER, "started_at": "2026-01-02T00:00:00Z", "status": self.status, "conclusion": self.conclusion}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def answer(self, body: bytes, code=200, headers=()):
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def answer_json(self, value):
        body = json.dumps(value).encode()
        etag = '"' + hashlib.sha256(body).hexdigest() + '"'
        if self.headers.get("If-None-Match") == etag:
            self.server.not_modified += 1
            self.answer(b"", 304)
            return
        self.answer(body, headers=[("ETag", etag)])

    def do_POST(self):
        gh = self.server
        fields = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method = self.path.removeprefix(SERVICE)
        gh.service_requests.append((method, fields))
        if gh.service_failures:
            gh.service_failures -= 1
            self.answer(b"", 500)
        elif self.headers["Authorization"] != f"Bearer {SERVICE_TOKEN}":
            self.answer(b"", 401)
        elif method == "ListArtifacts":
            held = {"workflowRunBackendId": "run-a", "workflowJobRunBackendId": "job-of-lib", "name": "lib", "createdAt": "2026-01-02T00:05:00.5Z", "digest": gh.digest}
            listed = [held] if gh.service_ready_after and len(gh.service_requests) >= gh.service_ready_after else []
            self.answer(json.dumps({"artifacts": listed}).encode())
        else:
            self.answer(json.dumps({"signedUrl": f"http://localhost:{gh.server_port}/blob"}).encode())

    def do_GET(self):
        gh = self.server
        url = urllib.parse.urlsplit(self.path)
        gh.api_requests += url.path.startswith("/repos/")
        query = urllib.parse.parse_qs(url.query)
        if url.path == RUN + "/artifacts":
            gh.list_requests += 1
            if gh.list_requests <= gh.list_failures:
                self.answer(b"", 502)
                return
            if gh.list_requests <= gh.limited:
                self.answer(b"", 403, [("X-RateLimit-Remaining", "0")])
                return
            found = []
            if gh.earlier is not None:
                link = f"http://{gh.host}/earlier"
                # The higher id: ids do not follow creation order.
                found.append({"id": 99, "name": query["name"][0], "expired": False, "created_at": "2026-01-01T00:00:00Z", "archive_download_url": link, "digest": "sha256:" + hashlib.sha256(gh.earlier).hexdigest()})
            if gh.ready_after and gh.list_requests >= gh.ready_after:
                link = f"http://{gh.host}/archive"
                found.append({"id": 9, "name": query["name"][0], "expired": False, "created_at": "2026-01-02T00:05:00Z", "archive_download_url": link, "digest": gh.digest})
            self.answer_json({"artifacts": found})
        elif url.path in (RUN + "/attempts/1/jobs", RUN + "/attempts/2/jobs"):
            jobs = [{"id": 100 + n, "name": f"other {n}", "status": "queued", "conclusion": None} for n in range(gh.other_jobs)]
            jobs.append(gh.job())
            size = int(query["per_page"][0])
            if size > 70:  # as GitHub answers for a long run's second attempt
                self.answer(b"", 502)
                return
            start = (int(query["page"][0]) - 1) * size
            self.answer_json({"jobs": jobs[start : start + size]})
        elif url.path == "/repos/o/r/actions/jobs/5":
            self.answer_json(gh.job())
        elif url.path == "/archive":
            # `localhost` is another host name for this server, as the blob store is for GitHub.
            self.answer(b"", 302, [("Location", f"http://localhost:{gh.server_port}/blob")])
        elif url.path == "/earlier":
            self.answer(gh.earlier)
        elif url.path == "/blob" and gh.truncated:
            gh.truncated -= 1
            self.send_response(200)
            self.send_header("Content-Length", str(len(gh.data)))
            self.end_headers()
            self.wfile.write(gh.data[:10])
            self.close_connection = True
        elif url.path == "/blob":
            gh.blob_authorization = self.headers.get("Authorization")
            self.answer(gh.data)
        else:
            self.answer(b"", 404)


class AwaitArtifact(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.into = pathlib.Path(scratch.name) / "into"

    def run_script(self, gh: GitHub, *extra: str, attempt: str = "1", service: str = "") -> subprocess.CompletedProcess:
        thread = threading.Thread(target=gh.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(gh.server_close)
        self.addCleanup(gh.shutdown)
        environment = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
        environment |= {
            "GITHUB_API_URL": f"http://{gh.host}",
            "GITHUB_REPOSITORY": "o/r",
            "GITHUB_RUN_ID": "7",
            "GITHUB_RUN_ATTEMPT": attempt,
            "ARTIFACT_SERVICE_URL": f"http://{gh.host}/",
            "ARTIFACT_SERVICE_TOKEN": service,
            "GH_TOKEN": "secret",
            "CI_AWAIT_POLL_SECONDS": "0.02",
            "CI_AWAIT_RETRY_SECONDS": "0.02",
        }
        command = [sys.executable, str(SCRIPT), "--name", "lib", "--producer", PRODUCER, "--into", str(self.into), *extra]
        return subprocess.run(command, env=environment, capture_output=True, text=True, timeout=30, check=False)

    def test_waits_until_the_artifact_appears(self):
        gh = GitHub(data=archive({"a/lib.a": b"new"}), ready_after=4)
        result = self.run_script(gh)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.into / "a/lib.a").read_bytes(), b"new")
        self.assertGreater(gh.not_modified, 0, "an unchanged answer must cost a 304, not a full request")

    def test_leaves_an_unchanged_file_and_its_time_alone(self):
        for name, content in (("same", b"1"), ("changed", b"old"), ("absent", b"mine")):
            self.into.mkdir(exist_ok=True)
            (self.into / name).write_bytes(content)
            os.utime(self.into / name, (1000, 1000))
        gh = GitHub(data=archive({"same": b"1", "changed": b"new"}))
        result = self.run_script(gh)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.into / "same").stat().st_mtime, 1000)
        self.assertEqual((self.into / "changed").read_bytes(), b"new")
        self.assertGreater((self.into / "changed").stat().st_mtime, 1000)
        self.assertEqual((self.into / "absent").read_bytes(), b"mine")

    def test_removes_a_stale_file_under_an_exact_directory_alone(self):
        for name in ("lib/slice/stale", "lib/kept", "other/stale"):
            (self.into / name).parent.mkdir(parents=True, exist_ok=True)
            (self.into / name).write_bytes(b"1")
        gh = GitHub(data=archive({"lib/kept": b"1", "lib/new": b"2"}))
        result = self.run_script(gh, "--exact", "lib")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        files = {str(p.relative_to(self.into)) for p in self.into.rglob("*") if p.is_file()}
        self.assertEqual(files, {"lib/kept", "lib/new", "other/stale"})

    def test_fails_when_the_producer_fails(self):
        for conclusion in ("failure", "cancelled", "skipped"):
            with self.subTest(conclusion):
                result = self.run_script(GitHub(ready_after=0, status="completed", conclusion=conclusion))
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"ended in {conclusion}", result.stdout)

    def test_finds_a_failed_producer_on_a_later_page_of_jobs(self):
        result = self.run_script(GitHub(ready_after=0, status="completed", conclusion="failure", other_jobs=120))
        self.assertEqual(result.returncode, 1)
        self.assertIn("ended in failure", result.stdout)

    def test_fails_when_the_producer_uploaded_nothing(self):
        result = self.run_script(GitHub(ready_after=0, status="completed", conclusion="success"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("without uploading", result.stdout)

    def test_fails_after_the_timeout(self):
        result = self.run_script(GitHub(ready_after=0), "--timeout", "0.2")
        self.assertEqual(result.returncode, 1)
        self.assertIn("did not appear", result.stdout)

    def test_retries_a_server_error(self):
        gh = GitHub(data=archive({"f": b"1"}), list_failures=2, status="completed", conclusion="success")
        result = self.run_script(gh)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_waits_out_a_rate_limit(self):
        result = self.run_script(GitHub(data=archive({"f": b"1"}), limited=1))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_downloads_again_after_a_truncated_body(self):
        result = self.run_script(GitHub(data=archive({"f": b"1"}), truncated=1))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.into / "f").read_bytes(), b"1")

    def test_ignores_an_artifact_older_than_the_producers_start(self):
        gh = GitHub(data=archive({"f": b"new"}), ready_after=3, earlier=archive({"f": b"old"}))
        result = self.run_script(gh, attempt="2", service=SERVICE_TOKEN)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.into / "f").read_bytes(), b"new")

    def test_rejects_an_archive_whose_digest_differs(self):
        result = self.run_script(GitHub(data=archive({"f": b"1"}), digest="sha256:0"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("digest", result.stderr)
        self.assertFalse((self.into / "f").exists())

    def test_rejects_a_path_outside_the_directory(self):
        result = self.run_script(GitHub(data=archive({"../escaped": b"1"})))
        self.assertEqual(result.returncode, 1)
        self.assertFalse((self.into.parent / "escaped").exists())

    def test_unpacks_an_archive_packed_with_zstd(self):
        self.into.mkdir()
        (self.into / "lib").mkdir()
        (self.into / "lib/stale").write_bytes(b"1")
        (self.into / "same").write_bytes(b"1")
        os.utime(self.into / "same", (1000, 1000))
        gh = GitHub(data=packed({"same": b"1", "lib/slice/new.a": b"2"}))
        result = self.run_script(gh, "--exact", "lib")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        files = {str(p.relative_to(self.into)): p.read_bytes() for p in self.into.rglob("*") if p.is_file()}
        self.assertEqual(files, {"same": b"1", "lib/slice/new.a": b"2"})
        self.assertEqual((self.into / "same").stat().st_mtime, 1000)

    def test_rejects_what_an_archive_packed_with_zstd_must_not_hold(self):
        cases = {
            "a path outside": packed({"../escaped": b"1"}),
            "a symbolic link": packed({}, link="link"),
            "bytes zstd cannot read": archive({"bridge.tar.zst": b"not zstd"}),
        }
        for name, data in cases.items():
            with self.subTest(name):
                self.assertEqual(self.run_script(GitHub(data=data)).returncode, 1)
                self.assertFalse((self.into.parent / "escaped").exists())
                self.assertFalse((self.into / "link").is_symlink())

    def test_rejects_an_empty_archive(self):
        result = self.run_script(GitHub(data=archive({})))
        self.assertEqual(result.returncode, 1)

    def test_the_artifact_service_answers_without_the_api(self):
        gh = GitHub(data=archive({"f": b"1"}), service_ready_after=3)
        result = self.run_script(gh, service=SERVICE_TOKEN)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.into / "f").read_bytes(), b"1")
        self.assertEqual(gh.api_requests, 0)
        self.assertIsNone(gh.blob_authorization)
        mine = {"workflow_run_backend_id": "run-a", "workflow_job_run_backend_id": "job-b", "name_filter": "lib"}
        self.assertEqual(gh.service_requests[0], ("ListArtifacts", mine))
        signed = {"workflow_run_backend_id": "run-a", "workflow_job_run_backend_id": "job-of-lib", "name": "lib"}
        self.assertEqual(gh.service_requests[-1], ("GetSignedArtifactURL", signed))

    def test_one_failure_of_the_service_is_retried_and_three_leave_it(self):
        for failures, asks_api in ((2, False), (100, True)):
            with self.subTest(failures):
                gh = GitHub(data=archive({"f": b"1"}), service_failures=failures)
                result = self.run_script(gh, service=SERVICE_TOKEN)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(gh.api_requests > 0, asks_api)

    def test_a_service_token_it_cannot_read_leaves_the_api(self):
        result = self.run_script(GitHub(data=archive({"f": b"1"})), service="opaque")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("::warning::", result.stdout)

    def test_fails_when_the_producer_fails_while_it_asks_the_service(self):
        gh = GitHub(ready_after=0, status="completed", conclusion="failure", service_ready_after=0)
        result = self.run_script(gh, service=SERVICE_TOKEN)
        self.assertEqual(result.returncode, 1)
        self.assertIn("ended in failure", result.stdout)

    def test_sends_the_token_to_github_alone(self):
        gh = GitHub(data=archive({"f": b"1"}))
        self.run_script(gh)
        self.assertIsNone(gh.blob_authorization)


if __name__ == "__main__":
    unittest.main()
