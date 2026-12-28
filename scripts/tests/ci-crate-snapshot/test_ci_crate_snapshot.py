"""Cases for scripts/ci-crate-snapshot.py, run on a small cargo workspace and a stand-in for GitHub's API."""

import ast
import datetime
import hashlib
import http.server
import importlib.util
import io
import itertools
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock
import urllib.error
import zipfile

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts" / "ci-crate-snapshot.py"
CI = ROOT / ".github" / "workflows" / "ci.yml"
WRITER = ROOT / ".github" / "workflows" / "crate-snapshot.yml"

spec = importlib.util.spec_from_file_location("ci_crate_snapshot", SCRIPT)
snapshot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(snapshot)

WORKFLOW = """
jobs:
  test:
    strategy:
      matrix:
        leg: ["app", "none"]
    steps:
      - uses: ./.github/actions/crate-snapshot
      - if: matrix.leg == 'app'
        run: |
          echo ready
          cargo nextest run --no-tests=fail -p app \\
            -E 'test(one)'
      - if: matrix.leg == 'none'
        run: echo nothing compiles here
"""
# `app` depends on `middle`, which depends on `base`; `scripted` has a build script.
SOURCES = {
    "Cargo.toml": '[workspace]\nresolver = "2"\nmembers = ["base", "middle", "app", "scripted"]\n',
    ".gitignore": "/target\n",
    "notes.txt": "one",
    "extra.txt": "one",
    "base/Cargo.toml": '[package]\nname = "base"\nversion = "0.1.0"\nedition = "2021"\n',
    "base/src/lib.rs": 'pub const LINK: &str = include_str!("../../link.txt");\npub fn value() -> u32 { 1 }\n',
    "middle/Cargo.toml": '[package]\nname = "middle"\nversion = "0.1.0"\nedition = "2021"\n'
    '[dependencies]\nbase = { path = "../base" }\n',
    "middle/src/lib.rs": 'pub const NOTES: &str = include_str!("../../extra.txt");\npub fn value() -> u32 { base::value() }\n',
    "scripted/Cargo.toml": '[package]\nname = "scripted"\nversion = "0.1.0"\nedition = "2021"\n',
    "scripted/build.rs": "fn main() {}\n",
    "scripted/src/lib.rs": "",
    "app/Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n'
    '[dependencies]\nmiddle = { path = "../middle" }\nscripted = { path = "../scripted" }\n',
    "app/src/lib.rs": "#[test]\nfn one() { assert_eq!(middle::value(), 1); }\n",
    "ci.yml": WORKFLOW,
}
# No archive holds `scripted`, so each run compiles it, its build script, and `app` above it.
ALWAYS_BUILT = {"scripted", "build-script-build", "app"}


# After a commit, git starts its automatic maintenance as a detached process, which creates
# and deletes `.git/objects/maintenance.lock` while a case copies or archives the repository;
# the copy then fails on the vanished file. Every git command of this file goes through `git`.
GIT_SETTINGS = (
    *("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"),
    *("-c", "maintenance.auto=false", "-c", "gc.auto=0"),
)


def git(root: pathlib.Path, *arguments: str | os.PathLike) -> None:
    subprocess.run(["git", *GIT_SETTINGS, *arguments], cwd=root, check=True, capture_output=True)


class GitHelper(unittest.TestCase):
    def test_the_helper_turns_off_background_maintenance(self):
        with unittest.mock.patch.object(subprocess, "run") as run:
            git(ROOT, "status")
        command = run.call_args.args[0]
        pairs = set(itertools.pairwise(command))
        self.assertLessEqual({("-c", "maintenance.auto=false"), ("-c", "gc.auto=0")}, pairs)
        self.assertEqual(command[-1], "status")

    def test_no_git_command_bypasses_the_helper(self):
        tree = ast.parse(pathlib.Path(__file__).read_text())
        helper = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "git")
        inside = {id(node) for node in ast.walk(helper)}
        # A command list that starts with "git", wherever it is built or run.
        bypasses = [
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.List)
            and node.elts
            and isinstance(node.elts[0], ast.Constant)
            and node.elts[0].value == "git"
            and id(node) not in inside
        ]
        self.assertEqual(bypasses, [])


class CompileOnly(unittest.TestCase):
    def test_each_command_form(self):
        for line, expected in {
            "cargo nextest run --no-tests=fail -p a --lib -E 'test(x) | test(y)'": ["cargo", "test", "-p", "a", "--lib", "--no-run"],
            "cargo nextest run -p a --partition count:1/2": ["cargo", "test", "-p", "a", "--no-run"],
            "cargo nextest run -p a --partition=count:1/2": ["cargo", "test", "-p", "a", "--no-run"],
            "  cargo test -p a --features b": ["cargo", "test", "-p", "a", "--features", "b", "--no-run"],
            "cargo nextest run -p a --test b &": ["cargo", "test", "-p", "a", "--test", "b", "--no-run"],
            "cargo test -p a -- --ignored": ["cargo", "test", "-p", "a", "--no-run"],
            "cargo test -p a --doc": ["cargo", "test", "-p", "a", "--doc", "--", "--list"],
            "cargo clippy -p a -- -D warnings": ["cargo", "clippy", "-p", "a", "--", "-D", "warnings"],
            "cargo build -p a": ["cargo", "build", "-p", "a"],
            "cargo rustc -p a --lib --crate-type cdylib": ["cargo", "rustc", "-p", "a", "--lib", "--crate-type", "cdylib"],
            "bash scripts/macos-tests.sh -p a --features b": ["bash", "scripts/macos-tests.sh", "-p", "a", "--features", "b"],
            "bash scripts/macos-python-module.sh compile": ["bash", "scripts/macos-python-module.sh", "compile"],
            "cargo doc --workspace --no-deps": ["cargo", "doc", "--workspace", "--no-deps"],
            "cargo metadata": None,
            "maturin build --release": ["maturin", "build", "--release"],
            "maturin develop --features a": ["maturin", "develop", "--features", "a"],
            "./scripts/uniffi-bindgen.sh --version > /dev/null 2>&1 &": ["scripts/uniffi-bindgen.sh", "--version"],
            "  ./scripts/uniffi-bindgen.sh generate --language kotlin": ["scripts/uniffi-bindgen.sh", "--version"],
            "bun run build:wasm:test": ["bun", "run", "build:wasm:test"],
            "bun run build": ["bun", "run", "build:wasm"],
            "bun run build:bundle": None,
            "bash scripts/check-standalone-crates.sh --only lint": [
                "bash",
                "scripts/check-standalone-crates.sh",
                "--only",
                "lint",
            ],
            "bash scripts/check-examples-compile.sh": ["bash", "scripts/check-examples-compile.sh"],
            "bash scripts/tests/standalone-crates/run-tests.sh": None,
            "echo cargo test": None,
            "cargo-deny check": None,
        }.items():
            with self.subTest(line=line):
                self.assertEqual(snapshot.compile_only(line), expected)

    def test_an_unresolved_variable_is_refused(self):
        with self.assertRaises(SystemExit):
            snapshot.compile_only('cargo build --features "${FEATURES}"')
        with self.assertRaises(SystemExit):
            snapshot.compile_only("maturin build -i python${{ matrix.python }}")


class Unchanged(unittest.TestCase):
    DIRECTORIES = ("a/nested", "a", "b", ".")

    def differing(self, recorded, current):
        same, changed = snapshot.unchanged_files(recorded, current, list(self.DIRECTORIES))
        return sorted(same), changed

    def test_one_edited_file_holds_back_its_whole_package(self):
        recorded = {"a/src/lib.rs": "1", "a/src/m.rs": "2", "b/src/lib.rs": "3", "top.txt": "4"}
        self.assertEqual(
            self.differing(recorded, recorded | {"a/src/m.rs": "9"}), (["b/src/lib.rs", "top.txt"], {"a"})
        )

    def test_an_added_and_a_removed_file_hold_back_their_packages(self):
        recorded = {"a/src/lib.rs": "1", "b/src/lib.rs": "2", "b/src/old.rs": "3"}
        current = {"a/src/lib.rs": "1", "a/src/new.rs": "4", "b/src/lib.rs": "2"}
        self.assertEqual(self.differing(recorded, current), ([], {"a", "b"}))

    def test_a_file_outside_every_package_moves_on_its_own(self):
        self.assertEqual(
            self.differing({"x.txt": "1", "y.txt": "2"}, {"x.txt": "1", "y.txt": "3"}), (["x.txt"], set())
        )

    def test_a_nested_package_does_not_hold_back_the_one_around_it(self):
        recorded = {"a/src/lib.rs": "1", "a/nested/src/lib.rs": "2"}
        self.assertEqual(
            self.differing(recorded, recorded | {"a/nested/src/lib.rs": "3"}), (["a/src/lib.rs"], {"a/nested"})
        )

    def test_an_uncommitted_edit_counts_as_a_difference(self):
        self.assertEqual(self.differing({"a/src/lib.rs": ""}, {"a/src/lib.rs": ""}), ([], {"a"}))


class GitHub(http.server.ThreadingHTTPServer):
    """Serves the run and artifact listings, and the artifact through a redirect."""

    def __init__(self, archive: pathlib.Path | None) -> None:
        super().__init__(("127.0.0.1", 0), Handler)
        self.zips = {}
        self.head = {"ref": "topic/x", "repo": {"full_name": "o/r"}}
        self.tokens_at_storage = []
        self.requests = []
        self.ranges = True
        self.parts = []
        self.on_main = ["abc"]
        self.unreadable = "/none"
        self.failures = 100
        self.newest = "crate-snapshot-test-app"
        self.shared = []
        if archive:
            self.hold(5, archive)
        threading.Thread(target=self.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server_address[1]}"

    def hold(self, artifact: int, archive: pathlib.Path) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as out:
            out.write(archive, archive.name)
        self.zips[artifact] = buffer.getvalue()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def answer(self, status, body=b"", **headers):
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.server.requests.append(self.path)
        if self.path.startswith(self.server.unreadable) and self.server.failures:
            self.server.failures -= 1
            self.answer(500)
        elif self.path.startswith("/storage/"):
            self.server.tokens_at_storage.append(self.headers.get("Authorization"))
            held = self.server.zips[int(self.path.partition("?")[0].removeprefix("/storage/"))]
            asked = re.fullmatch(r"bytes=(\d+)-(\d+)", self.headers.get("Range", ""))
            if asked is None or not self.server.ranges:
                self.answer(200, held)
                return
            first, last = int(asked[1]), min(int(asked[2]), len(held) - 1)
            self.server.parts.append((first, last))
            self.answer(206, held[first : last + 1], **{"Content-Range": f"bytes {first}-{last}/{len(held)}"})
        elif match := re.fullmatch(r"/repos/o/r/actions/artifacts/(\d+)/zip", self.path):
            self.answer(302, Location=f"{self.server.url}/storage/{match[1]}")
        elif self.path.startswith("/repos/o/r/actions/artifacts?name=crate-archive-links&"):
            self.answer(200, json.dumps({"artifacts": self.server.shared}).encode())
        elif self.path == "/repos/o/r/pulls/12":
            self.answer(200, json.dumps({"head": self.server.head}).encode())
        elif self.path.startswith("/repos/o/r/actions/workflows/ci.yml/runs?branch=topic%2Fx&event=pull_request&"):
            runs = [
                {"id": run, "head_sha": "abc", "conclusion": conclusion, "head_repository": {"full_name": owner}, "created_at": f"2026-01-{run}"}
                for run, conclusion, owner in ((23, None, "fork/r"), (22, "success", "o/r"), (21, "failure", "o/r"))
            ]
            self.answer(200, json.dumps({"workflow_runs": runs}).encode())
        elif self.path.startswith("/repos/o/r/actions/workflows/crate-snapshot.yml/runs?branch=topic%2Fx&event=pull_request&"):
            own = {"id": 24, "head_sha": "abc", "conclusion": "success", "head_repository": {"full_name": "o/r"}}
            self.answer(200, json.dumps({"workflow_runs": [own | {"created_at": "2026-01-24"}]}).encode())
        elif match := re.match(r"/repos/o/r/actions/runs/(2[1234])/artifacts\?", self.path):
            legs = {"21": {"test-app": 211, "slow": 212}, "22": {"test-app": 221}, "23": {"test-app": 231}, "24": {"mac": 241}}[match[1]]
            uploaded = [{"name": f"crate-snapshot-{leg}", "id": id_, "expired": False, "digest": "sha256:0"} for leg, id_ in legs.items()]
            self.answer(200, json.dumps({"artifacts": uploaded}).encode())
        elif self.path.startswith("/repos/o/r/actions/workflows/crate-snapshot.yml/runs?event=merge_group&"):
            runs = [
                {"id": 5, "head_sha": "def", "conclusion": "cancelled"},
                {"id": 4, "head_sha": "abc", "conclusion": None},
                {"id": 6, "head_sha": "abc", "conclusion": "success"},
                {"id": 3, "head_sha": "abc", "conclusion": "success"},
                *({"id": older, "head_sha": "abc", "conclusion": "success"} for older in (2, *range(100, 110))),
            ]
            self.answer(200, json.dumps({"workflow_runs": runs}).encode())
        elif self.path.startswith("/repos/o/r/commits?sha=refs/heads/main&"):
            self.answer(200, json.dumps([{"sha": commit} for commit in self.server.on_main]).encode())
        elif self.path.startswith("/repos/o/r/actions/runs/5/artifacts?"):
            self.answer(200, json.dumps({"artifacts": []}).encode())
        elif self.path.startswith("/repos/o/r/actions/runs/4/artifacts?"):
            uploaded = {"name": self.server.newest, "id": 5, "expired": False, "digest": "sha256:0"}
            self.answer(200, json.dumps({"artifacts": [uploaded]}).encode())
        elif self.path.startswith("/repos/o/r/actions/runs/6/artifacts?"):
            uploaded = {"name": "crate-snapshot-image", "id": 10, "expired": False, "digest": "sha256:0"}
            self.answer(200, json.dumps({"artifacts": [uploaded]}).encode())
        elif self.path.startswith("/repos/o/r/actions/runs/2/artifacts?"):
            uploaded = {"name": "crate-snapshot-retired", "id": 2, "expired": False, "digest": "sha256:0"}
            self.answer(200, json.dumps({"artifacts": [uploaded]}).encode())
        elif self.path.startswith("/repos/o/r/actions/runs/3/artifacts?"):
            artifacts = [
                {"name": "crate-snapshot-test-app", "id": 8, "expired": False, "digest": "sha256:0"},
                {"name": "crate-snapshot-slow", "id": 9, "expired": False, "digest": "sha256:0"},
                {"name": "crate-snapshot-old", "id": 6, "expired": True, "digest": "sha256:0"},
                {"name": "other", "id": 7, "expired": False, "digest": "sha256:0"},
                {"name": "crate-snapshot-toolchain-old", "id": 11, "expired": False, "digest": "sha256:0"},
            ]
            self.answer(200, json.dumps({"artifacts": artifacts}).encode())
        else:
            self.answer(404)


def run_script(server: GitHub, root: pathlib.Path, *arguments: str, ref: str = "refs/heads/main") -> subprocess.CompletedProcess:
    environment = os.environ | {"GITHUB_API_URL": server.url, "GITHUB_REPOSITORY": "o/r", "GH_TOKEN": "secret", "GITHUB_JOB": "test", "GITHUB_REF": ref}
    return subprocess.run(
        [sys.executable, SCRIPT, *arguments], cwd=root, env=environment, capture_output=True, text=True, check=False
    )


# What `restore --background` tells ./.github/actions/rust-toolchain.
STARTED = "TOOLCHAIN_RESTORE_STARTED=rust-toolchain.toml\n"
EMPTY_MAP = {"legs": {}, "toolchains": {}}


def ids(answer: subprocess.CompletedProcess, source: str = "main") -> dict[str, int]:
    """The artifact id `locate` printed for each leg with an archive of `source`."""
    legs = json.loads(answer.stdout)["legs"]
    return {name: archives[source]["id"] for name, archives in legs.items() if source in archives}


class Transfer(unittest.TestCase):
    def setUp(self):
        self.enterContext(unittest.mock.patch.object(snapshot, "DOWNLOAD_PART", 100))
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.packed = pathlib.Path(scratch.name, "artifact.zip")
        self.server = GitHub(None)
        self.location = f"{self.server.url}/storage/5"

    def test_parts_of_any_size_make_the_whole_file(self):
        for size in (1, 99, 100, 101, 2050):
            with self.subTest(size=size):
                self.server.parts.clear()
                self.server.zips[5] = os.urandom(size)
                snapshot.transfer(self.location, self.packed)
                self.assertEqual(self.packed.read_bytes(), self.server.zips[5])
                self.assertEqual(len(self.server.parts), -(-size // 100))

    def test_a_server_without_ranges_sends_the_whole_file_once(self):
        self.server.ranges = False
        self.server.zips[5] = os.urandom(2050)
        snapshot.transfer(self.location, self.packed)
        self.assertEqual(self.packed.read_bytes(), self.server.zips[5])
        self.assertEqual(self.server.requests, ["/storage/5"])

    def test_a_part_that_fails_fails_the_download(self):
        self.server.zips[5] = os.urandom(2050)
        whole = snapshot.ranged

        def one_missing(location, first, last):
            return whole(location.replace("/storage/5", "/absent") if first == 1000 else location, first, last)

        with unittest.mock.patch.object(snapshot, "ranged", one_missing), self.assertRaises(urllib.error.HTTPError):
            snapshot.transfer(self.location, self.packed)


class Locate(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = pathlib.Path(scratch.name)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.enterContext(unittest.mock.patch.dict(os.environ, {"RUNNER_TEMP": temporary.name}))
        git(self.root, "init", "-q")
        self.commit("crates/a/src/lib.rs")
        self.commit("crates/a/src/lib.rs", ".docs/specs/a.md")

    def commit(self, *paths: str) -> None:
        for path in paths:
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            with (self.root / path).open("a") as out:
                out.write("line\n")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "c")

    def test_a_change_to_prose_alone_leaves_the_lookup_to_the_job_that_needs_it(self):
        self.commit(".docs/specs/a.md", "AGENTS.md")
        server = GitHub(None)
        answer = run_script(server, self.root, "locate")
        self.assertEqual((json.loads(answer.stdout), server.requests), (None, []))
        restored = run_script(server, self.root, "restore", "--name", "absent", "--archives", "look up")
        self.assertIn("no archive named absent exists", restored.stdout)
        self.assertTrue([path for path in server.requests if "event=merge_group" in path])

    def test_it_maps_each_leg_to_its_newest_live_archive(self):
        server = GitHub(None)
        answer = run_script(server, self.root, "locate")
        self.assertEqual(ids(answer), {"test-app": 5, "image": 10, "slow": 9})
        # Run 6, of a change to prose, ends no search. Run 3 uploaded every leg, so run 2 beside it gives nothing and no later batch is read.
        self.assertIn("/repos/o/r/actions/runs/2/artifacts?per_page=100", server.requests)
        self.assertFalse([path for path in server.requests if "/runs/109/" in path])
        self.assertTrue([path for path in server.requests if "event=merge_group" in path])

    def test_a_run_of_a_commit_outside_main_is_refused(self):
        server = GitHub(None)
        server.on_main = ["other"]
        answer = run_script(server, self.root, "locate")
        self.assertEqual(json.loads(answer.stdout), EMPTY_MAP)
        self.assertFalse([path for path in server.requests if re.search("/runs/.*/artifacts", path)])

    def test_a_failed_lookup_prints_an_empty_map(self):
        server = GitHub(None)
        server.shutdown()
        server.server_close()
        answer = run_script(server, self.root, "locate")
        self.assertEqual((answer.returncode, json.loads(answer.stdout)), (0, EMPTY_MAP))
        self.assertIn("::warning::", answer.stderr)

    def test_a_background_lookup_hands_over_the_same_map(self):
        server = GitHub(None)
        outputs = pathlib.Path(os.environ["RUNNER_TEMP"], "outputs")
        with unittest.mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(outputs)}):
            for ends in ("answered", "with the server gone", "after a change to prose"):
                with self.subTest(ends):
                    outputs.unlink(missing_ok=True)
                    if ends == "with the server gone":
                        server.shutdown()
                        server.server_close()
                    elif ends == "after a change to prose":
                        self.commit("AGENTS.md")
                    want = run_script(server, self.root, "locate")
                    run_script(server, self.root, "locate", "--background")
                    finished = run_script(server, self.root, "finish-locate")
                    self.assertEqual(finished.returncode, 0, finished.stderr)
                    found = outputs.read_text().partition("\n")[0].removeprefix("found=")
                    self.assertEqual(json.loads(found), json.loads(want.stdout))
                    if ends == "with the server gone":
                        self.assertIn("::warning::cannot list", finished.stdout)

    def test_a_lookup_that_never_ends_hands_over_nothing(self):
        temporary = pathlib.Path(os.environ["RUNNER_TEMP"])
        sleeper = subprocess.Popen(["sleep", "60"], start_new_session=True)
        (temporary / "ci-crate-snapshot-locate.pid").write_text(str(sleeper.pid))
        (temporary / "ci-crate-snapshot-locate.log").write_text("{}\n")
        with unittest.mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(temporary / "outputs")}):
            run_script(GitHub(None), self.root, "finish-locate", "--limit", "0.2")
        self.assertEqual((temporary / "outputs").read_text(), "found=\n")
        self.assertEqual(sleeper.wait(timeout=10), -signal.SIGKILL)

    def test_a_run_that_cannot_be_read_costs_only_its_own_legs(self):
        server = GitHub(None)
        server.unreadable = "/repos/o/r/actions/runs/3/artifacts?"
        answer = run_script(server, self.root, "locate")
        self.assertEqual(ids(answer), {"test-app": 5, "image": 10, "retired": 2})

    def test_a_request_that_fails_once_costs_nothing(self):
        server = GitHub(None)
        server.unreadable, server.failures = "/repos/o/r/commits?", 1
        answer = run_script(server, self.root, "locate")
        self.assertEqual(ids(answer), {"test-app": 5, "image": 10, "slow": 9})

    def test_a_pull_request_and_its_queue_run_find_its_own_runs_archives(self):
        for ref in ("refs/pull/12/merge", "refs/heads/gh-readonly-queue/main/pr-12-0123abcd"):
            with self.subTest(ref=ref):
                server = GitHub(None)
                answer = run_script(server, self.root, "locate", ref=ref)
                self.assertEqual(ids(answer, "pull request"), {"test-app": 221, "slow": 212, "mac": 241})
                self.assertFalse([path for path in server.requests if "/runs/23/" in path])

    def test_each_archive_of_main_comes_with_its_storage_url(self):
        server = GitHub(None)
        server.newest = "crate-snapshot-toolchain-1.2.3-Linux-X64"
        answer = json.loads(run_script(server, self.root, "locate", ref="refs/pull/12/merge").stdout)
        located = {"id": 5, "digest": "sha256:0", "link": f"{server.url}/storage/5"}
        self.assertEqual(answer["toolchains"]["toolchain-1.2.3-Linux-X64"], located)
        self.assertEqual(answer["legs"]["test-app"]["main"]["link"], f"{server.url}/storage/8")
        self.assertEqual(answer["legs"]["test-app"]["pull request"], {"id": 221, "digest": "sha256:0"})

    def test_a_later_run_takes_the_storage_urls_an_earlier_one_asked_for(self):
        with tempfile.TemporaryDirectory() as scratch:
            left = pathlib.Path(scratch, "crate-archive-links.json")
            for minutes, asked in ((9, {5: False, 9: True}), (3, {5: True, 9: True}), (60, {5: True, 9: True})):
                with self.subTest(minutes=minutes), unittest.mock.patch.dict(os.environ, RUNNER_TEMP=scratch):
                    left.unlink(missing_ok=True)
                    server = GitHub(None)
                    expiry = datetime.datetime.now(datetime.UTC) + datetime.timedelta(minutes=minutes)
                    link = f"{server.url}/storage/5?se={expiry:%Y-%m-%dT%H%%3A%M%%3A%SZ}"
                    shared = pathlib.Path(scratch, "shared.json")
                    shared.write_text(json.dumps({"5": link, "77": link}))
                    server.hold(50, shared)
                    server.shared = [
                        {"id": 51, "expired": False, "workflow_run": {"repository_id": 1, "head_repository_id": 2}},
                        {"id": 50, "expired": False, "workflow_run": {"repository_id": 1, "head_repository_id": 1}},
                    ]
                    run_script(server, self.root, "locate")
                    for artifact, wanted in asked.items():
                        self.assertEqual(f"/repos/o/r/actions/artifacts/{artifact}/zip" in server.requests, wanted)
                    self.assertNotIn("/repos/o/r/actions/artifacts/51/zip", server.requests)
                    self.assertEqual(json.loads(left.read_text()).keys(), {"5", "9", "10", "11"})

    def test_storage_urls_that_cannot_be_read_cost_only_themselves(self):
        with tempfile.TemporaryDirectory() as scratch:
            for content in ('{"5": {"link": "u"}}', '{"5": 5}', "[]", '{"five": "u"}'):
                with self.subTest(content=content):
                    server = GitHub(None)
                    shared = pathlib.Path(scratch, "shared.json")
                    shared.write_text(content)
                    server.hold(50, shared)
                    server.shared = [
                        {"id": 50, "expired": False, "workflow_run": {"repository_id": 1, "head_repository_id": 1}}
                    ]
                    answer = run_script(server, self.root, "locate")
                    self.assertEqual(ids(answer), {"test-app": 5, "image": 10, "slow": 9})
                    self.assertIn("/repos/o/r/actions/artifacts/5/zip", server.requests)

    def test_a_run_that_asks_for_no_storage_url_leaves_none(self):
        with tempfile.TemporaryDirectory() as scratch, unittest.mock.patch.dict(os.environ, RUNNER_TEMP=scratch):
            server = GitHub(None)
            server.on_main = ["other"]
            run_script(server, self.root, "locate")
            self.assertEqual(list(pathlib.Path(scratch).iterdir()), [])

    def test_a_forks_pull_request_finds_only_mains(self):
        for repository in ({"full_name": "fork/r"}, None):
            server = GitHub(None)
            server.head = {"ref": "topic/x", "repo": repository}
            answer = run_script(server, self.root, "locate", ref="refs/pull/12/merge")
            self.assertEqual(ids(answer), {"test-app": 5, "image": 10, "slow": 9})


class SaveAndRestore(unittest.TestCase):
    """One archive of the sample workspace, restored into a fresh clone per case."""

    @classmethod
    def setUpClass(cls):
        cls.scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.scratch.cleanup)
        base = pathlib.Path(cls.scratch.name)
        cls.origin = base / "origin"
        for name, content in SOURCES.items():
            path = cls.origin / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        (cls.origin / "link.txt").symlink_to("notes.txt")
        subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=cls.origin, check=True, capture_output=True)
        git(cls.origin, "init", "-q")
        git(cls.origin, "add", "-A")
        git(cls.origin, "commit", "-qm", "one")
        # Each case checks out at this path, because a cargo unit names its absolute path.
        cls.checkout = base / "checkout"
        cls.archive = cls.save(base / "test-app.tar.zst")
        cls.server = GitHub(cls.archive)
        cls.tree_server = GitHub(cls.save(base / "tree.tar.zst", "--tree", "target"))

    @classmethod
    def save(cls, archive, *options):
        shutil.rmtree(cls.checkout, ignore_errors=True)
        shutil.copytree(cls.origin, cls.checkout, symlinks=True)
        saved = subprocess.run(
            [sys.executable, SCRIPT, "save", "--workflow", "ci.yml", "--name", "test-app", "--archive", archive, *options],
            cwd=cls.checkout,
            capture_output=True,
            text=True,
            check=False,
        )
        assert saved.returncode == 0, saved.stdout + saved.stderr
        return archive

    def setUp(self):
        shutil.rmtree(self.checkout)
        git(self.origin, "clone", "-q", self.origin, self.checkout)

    def restore(self, archives='{"main": {"id": 5}}', server=None):
        answer = run_script(server or self.server, self.checkout, "restore", "--name", "test-app", "--archives", archives)
        self.assertEqual(answer.returncode, 0, answer.stderr)
        return answer.stdout

    def rebuilt(self) -> set[str]:
        """The libraries cargo compiles for the leg's command, after proving its test passes."""
        built = subprocess.run(
            ["cargo", "test", "--offline", "-p", "app", "--message-format=json"],
            cwd=self.checkout,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(built.returncode, 0, built.stderr)
        messages = [json.loads(line) for line in built.stdout.splitlines() if line.startswith("{")]
        return {
            message["target"]["name"]
            for message in messages
            if message["reason"] == "compiler-artifact" and not message["fresh"] and not message["profile"]["test"]
        }

    def test_an_unchanged_checkout_compiles_only_what_the_archive_leaves_out(self):
        self.assertIn("0 package(s) differ", self.restore())
        self.assertEqual(self.rebuilt(), ALWAYS_BUILT)

    def test_an_archive_of_a_whole_target_directory_restores_the_same_way(self):
        self.restore(server=self.tree_server)
        self.assertEqual(self.rebuilt(), ALWAYS_BUILT)
        self.setUp()
        (self.checkout / "middle/src/lib.rs").write_text("pub fn value() -> u32 { base::value() + 0 }\n")
        self.restore(server=self.tree_server)
        self.assertEqual(self.rebuilt() - ALWAYS_BUILT, {"middle"})

    def test_a_whole_target_directory_stays_packed_under_another_job_definition(self):
        workflow = self.checkout / "ci.yml"
        workflow.write_text(workflow.read_text().replace("echo ready", "echo changed"))
        self.assertIn("the archive of main stays packed, because its build had another job", self.restore(server=self.tree_server))
        self.assertEqual(self.rebuilt() - ALWAYS_BUILT, {"base", "middle"})

    def test_a_line_that_no_c_compiler_can_see_leaves_a_whole_target_directory_usable(self):
        workflow = self.checkout / "ci.yml"
        added = "    # Why.\n    timeout-minutes: 7\n    needs: changes\n    if: github.event_name != 'push'\n    name: Other\n"
        workflow.write_text(workflow.read_text().replace("    steps:", f"{added}    steps:"))
        self.assertIn("package(s) differ", self.restore(server=self.tree_server))

    def test_a_step_counts_with_its_condition_and_without_its_name(self):
        lines = ["    steps:", "      - name: Build", "        if: matrix.leg == 'one'", "        run: make"]
        self.assertEqual(snapshot.deciding_lines(lines), [lines[0], "      - name:", *lines[2:]])

    def test_a_whole_target_directory_can_come_from_an_earlier_step(self):
        def compiled(archive):
            with snapshot.opened(archive, whole=True) as (manifest, source):
                return manifest, sorted(source.getnames())

        first = compiled(self.save(pathlib.Path(self.scratch.name) / "ran.tar.zst", "--tree", "target"))
        archive = pathlib.Path(self.scratch.name) / "compiled.tar.zst"
        command = ["save", "--compiled", "--workflow", "ci.yml", "--name", "test", "--archive", archive, "--tree", "target"]
        saved = subprocess.run([sys.executable, SCRIPT, *command], cwd=self.checkout, capture_output=True, text=True, check=False)
        self.assertEqual(saved.returncode, 0, saved.stderr)
        self.assertEqual(compiled(archive), first)

    def test_only_an_action_that_can_change_a_c_build_counts(self):
        steps = "".join(f"      - uses: ./.github/actions/{name}\n" for name in ("rust-toolchain", "cargo-fetch", "pinned-tool"))
        workflow = self.checkout / "job.yml"
        workflow.write_text(f"jobs:\n  test:\n    steps:\n{steps}")
        blobs = {f".github/actions/{name}/action.yml": name for name in ("rust-toolchain", "cargo-fetch", "pinned-tool", "unused")}
        self.assertEqual(set(snapshot.surroundings(workflow, "test", blobs)["actions"].values()), {"pinned-tool"})

    def test_an_edit_to_another_job_leaves_a_whole_target_directory_usable(self):
        with (self.checkout / "ci.yml").open("a") as workflow:
            workflow.write("  other:\n    steps: []\n")
        self.restore(server=self.tree_server)
        self.assertEqual(self.rebuilt(), ALWAYS_BUILT)

    def test_an_edited_crate_and_the_crates_above_it_compile(self):
        (self.checkout / "middle/src/lib.rs").write_text("pub fn value() -> u32 { base::value() + 0 }\n")
        self.assertIn("1 package(s) differ from the build of main: middle", self.restore())
        self.assertEqual(self.rebuilt() - ALWAYS_BUILT, {"middle"})

    def test_an_edit_at_the_bottom_compiles_everything(self):
        (self.checkout / "base/src/lib.rs").write_text("pub fn value() -> u32 { 2 - 1 }\n")
        self.restore()
        self.assertEqual(self.rebuilt() - ALWAYS_BUILT, {"base", "middle"})

    def test_an_edited_file_a_crate_includes_compiles_that_crate(self):
        (self.checkout / "extra.txt").write_text("two")
        self.restore()
        self.assertEqual(self.rebuilt() - ALWAYS_BUILT, {"middle"})

    def test_an_added_clippy_configuration_compiles_everything(self):
        (self.checkout / "clippy.toml").write_text("")
        git(self.checkout, "add", "clippy.toml")
        self.assertIn("every crate compiles", self.restore())
        self.assertEqual(self.rebuilt() - ALWAYS_BUILT, {"base", "middle"})

    def test_a_third_party_unit_from_an_older_cache_leaves_ours_compiled(self):
        # A cache group restored after the archive, whose entry is newer than the archive.
        written = self.archive.stat().st_mtime + 0.01
        self.restore()
        units = [path for path in (self.checkout / "target").rglob("*base*") if path.is_file()]
        self.assertTrue(units)
        self.assertEqual([path for path in units if path.stat().st_mtime <= written], [])

    def test_a_retargeted_link_a_crate_includes_compiles_that_crate(self):
        (self.checkout / "link.txt").unlink()
        (self.checkout / "link.txt").symlink_to("Cargo.toml")
        self.assertIn("every crate compiles", self.restore())
        self.assertEqual(self.rebuilt() - ALWAYS_BUILT, {"base", "middle"})

    def test_an_absent_snapshot_compiles_everything(self):
        self.assertIn("no archive named test-app exists", self.restore("{}"))
        self.assertIn("no archive named test-app exists", self.restore(""))
        self.assertEqual(self.rebuilt() - ALWAYS_BUILT, {"base", "middle"})

    def test_a_damaged_artifact_only_warns(self):
        server = GitHub(self.archive)
        whole = server.zips[5]
        middle = len(whole) // 2
        server.zips[5] = whole[:middle] + bytes([whole[middle] ^ 255]) + whole[middle + 1 :]
        self.assertIn("::warning::cannot read the archive of main", self.restore(server=server))
        self.assertEqual(self.rebuilt() - ALWAYS_BUILT, {"base", "middle"})

    def test_the_token_stays_with_github(self):
        self.restore()
        self.assertEqual(set(self.server.tokens_at_storage), {None})

    def test_save_archives_each_library_without_a_build_script(self):
        listing = subprocess.run(
            ["tar", "--zstd", "-tf", self.archive], check=True, capture_output=True, text=True
        ).stdout
        built = {name for name in ("base", "middle", "app", "scripted") if f"lib{name}-" in listing}
        self.assertEqual(built, {"base", "middle", "app"})

    def test_save_refuses_an_unknown_leg_and_one_that_compiles_nothing(self):
        for name in ("test-missing", "test-none"):
            with self.subTest(name=name), self.assertRaises(SystemExit):
                snapshot.leg_commands(self.checkout / "ci.yml", name)


class CompiledArchive(unittest.TestCase):
    """What a container build left under `target/`, cargo's home included, restored into a fresh clone."""

    @classmethod
    def setUpClass(cls):
        cls.scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.scratch.cleanup)
        base = pathlib.Path(cls.scratch.name)
        cls.origin, cls.checkout = base / "origin", base / "checkout"
        for name, content in (SOURCES | {"Dockerfile": "FROM one\n"}).items():
            path = cls.origin / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        # The toolchain this machine runs, because this repository's own pin may not be installed.
        active = subprocess.run(["rustup", "show", "active-toolchain"], cwd=base, check=True, capture_output=True, text=True)
        (cls.origin / "rust-toolchain.toml").write_text(f'[toolchain]\nchannel = "{active.stdout.split()[0]}"\n')
        (cls.origin / "link.txt").symlink_to("notes.txt")
        subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=cls.origin, check=True, capture_output=True)
        git(cls.origin, "init", "-q")
        git(cls.origin, "add", "-A")
        git(cls.origin, "commit", "-qm", "one")
        git(base, "clone", "-q", "origin", "checkout")
        cls.build()
        crate = cls.checkout / "target/cargo-home/registry/cache/index/outside-1.0.0.crate"
        crate.parent.mkdir(parents=True)
        crate.write_text("downloaded")
        cls.whole, cls.ours = base / "whole.tar.zst", base / "ours.tar.zst"
        for archive, options in ((cls.whole, []), (cls.ours, ["--ours-only"])):
            command = ["save", "--compiled", *options, "--name", "image", "--archive", archive]
            saved = subprocess.run(
                [sys.executable, SCRIPT, *command], cwd=cls.checkout, env=cls.home(), capture_output=True, text=True, check=False
            )
            assert saved.returncode == 0, saved.stdout + saved.stderr

    @classmethod
    def home(cls):
        return os.environ | {"CARGO_HOME": str(cls.checkout / "target/cargo-home")}

    @classmethod
    def build(cls) -> set[str]:
        """The targets cargo compiles for `app`."""
        built = subprocess.run(
            ["cargo", "build", "--release", "--offline", "-p", "app", "--message-format=json"],
            cwd=cls.checkout,
            capture_output=True,
            text=True,
            check=True,
        )
        messages = [json.loads(line) for line in built.stdout.splitlines() if '"compiler-artifact"' in line]
        return {message["target"]["name"] for message in messages if not message["fresh"]}

    def setUp(self):
        shutil.rmtree(self.checkout)
        git(self.checkout.parent, "clone", "-q", "origin", "checkout")

    def restore(self, archive) -> str:
        with unittest.mock.patch.dict(os.environ, self.home()):
            answer = run_script(
                GitHub(archive), self.checkout, "restore", "--name", "image", "--archives", '{"main": {"id": 5}}'
            )
        self.assertEqual(answer.returncode, 0, answer.stderr)
        return answer.stdout

    def test_an_unchanged_checkout_compiles_only_the_scripted_crate_and_what_uses_it(self):
        self.assertIn("restored-complete=True", self.restore(self.whole))
        self.assertTrue((self.checkout / "target/cargo-home/registry/cache/index/outside-1.0.0.crate").is_file())
        self.assertEqual(self.build(), ALWAYS_BUILT)

    def test_an_edited_crate_and_the_crates_above_it_compile(self):
        (self.checkout / "middle/src/lib.rs").write_text("pub fn value() -> u32 { base::value() + 0 }\n")
        self.restore(self.whole)
        self.assertEqual(self.build() - ALWAYS_BUILT, {"middle"})

    def test_a_pull_requests_archive_holds_our_crates_alone(self):
        self.assertIn("restored-complete=False", self.restore(self.ours))
        self.assertFalse((self.checkout / "target/cargo-home/registry").exists())
        self.assertEqual(self.build(), ALWAYS_BUILT)

    def test_it_stays_packed_under_another_dockerfile(self):
        (self.checkout / "Dockerfile").write_text("FROM two\n")
        self.assertIn("because its build had another Dockerfile", self.restore(self.whole))
        self.assertEqual(self.build() - ALWAYS_BUILT, {"base", "middle"})


EDITED = 'pub const EDITED: &str = "edited text";\n#[test]\nfn two() { assert_ne!(outside::text(), "2"); }\n'
# With it set, crate-snapshot-save uploads nothing.
MAIN_HAS_ALL = "CRATE_SNAPSHOT_CURRENT=true\n"
TRAITS = '[package]\nname = "traits"\nversion = "0.1.0"\nedition = "2021"\n'
FRESH = {"app", "outside", "traits", "build-script-build"}


class CompleteArchive(unittest.TestCase):
    """An archive of a leg whose commands are all cargo's also carries its third-party crates."""

    @classmethod
    def setUpClass(cls):
        cls.scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.scratch.cleanup)
        base = pathlib.Path(cls.scratch.name)
        cls.home, cls.checkout = base / "home", base / "checkout"
        for repository, files in {
            "outside": {
                "Cargo.toml": '[package]\nname = "outside"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\ntraits = { path = "traits" }\n',
                "traits/Cargo.toml": TRAITS,
                "traits/src/lib.rs": "",
                "build.rs": 'fn main() { std::fs::write(std::env::var("OUT_DIR").unwrap() + "/n", "1").unwrap(); }\n',
                "src/lib.rs": 'pub fn text() -> &\'static str { include_str!(concat!(env!("OUT_DIR"), "/n")) }\n',
            },
            "origin": {
                "Cargo.toml": '[workspace]\nresolver = "2"\nmembers = ["app"]\nexclude = ["copy"]\n'
                f'[patch."{(base / "outside").as_uri()}"]\ntraits = {{ path = "copy/traits" }}\n',
                "copy/traits/Cargo.toml": TRAITS,
                "copy/traits/src/lib.rs": 'pub const COPY: &str = "first";\n',
                ".gitignore": "/target\n",
                "ci.yml": WORKFLOW.replace("crate-snapshot\n", 'crate-snapshot\n        with: {background: "true"}\n'),
                "app/Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n'
                f'[dependencies]\noutside = {{ git = "{(base / "outside").as_uri()}" }}\n',
                "app/src/lib.rs": '#[test]\nfn one() { assert_eq!(outside::text(), "1"); }\n',
            },
        }.items():
            for name, content in files.items():
                path = base / repository / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            if repository == "origin":
                cls.cargo("generate-lockfile", cwd=base / "origin")
            git(base / repository, "init", "-q")
            git(base / repository, "add", "-A")
            git(base / repository, "commit", "-qm", "one")
        shutil.copytree(base / "origin", cls.checkout)
        # Another leg's third-party unit, which a shared cache group restores too.
        stray = cls.checkout / "target/debug/deps/libstray-0123456789abcdef.rlib"
        stray.parent.mkdir(parents=True)
        stray.touch()
        archive = base / "test-app.tar.zst"
        command = [sys.executable, SCRIPT, "save", "--workflow", "ci.yml", "--name", "test-app", "--archive", archive]
        environment = os.environ | {"CARGO_HOME": str(cls.home)}
        subprocess.run(command, cwd=cls.checkout, env=environment, check=True, capture_output=True)
        cls.listing = subprocess.run(["tar", "--zstd", "-tf", archive], check=True, capture_output=True, text=True).stdout
        cls.server = GitHub(archive)
        # The same leg after an edit, as a pull request's own run leaves it: main's units, and
        # one of an earlier build that cargo no longer uses.
        (cls.checkout / "app/src/lib.rs").write_text(EDITED)
        git(cls.checkout, "commit", "-qam", "two")
        cls.cargo("test", "-p", "app", cwd=cls.checkout)
        stale = cls.checkout / "target/debug/.fingerprint/app-0123456789abcdef/lib"
        stale.parent.mkdir(parents=True)
        for path in (stale, cls.checkout / "target/debug/deps/libapp-0123456789abcdef.rmeta"):
            path.touch()
        archive = base / "own.tar.zst"
        subprocess.run([*command[:-1], archive, "--ours-only"], cwd=cls.checkout, env=environment, check=True, capture_output=True)
        cls.own_listing = subprocess.run(["tar", "--zstd", "-tf", archive], check=True, capture_output=True, text=True).stdout
        cls.server.hold(6, archive)
        # Main's leg again, with its third-party crate compiled after the pull request's units.
        git(cls.checkout, "checkout", "-q", "HEAD~1")
        shutil.rmtree(cls.checkout / "target")
        archive = base / "later.tar.zst"
        subprocess.run([*command[:-1], archive], cwd=cls.checkout, env=environment, check=True, capture_output=True)
        cls.server.hold(7, archive)
        # Only the archive can supply `outside` from here on.
        shutil.rmtree(base / "outside")

    @classmethod
    def cargo(cls, *arguments, cwd):
        environment = os.environ | {"CARGO_HOME": str(cls.home)}
        return subprocess.run(["cargo", *arguments], cwd=cwd, env=environment, check=True, capture_output=True, text=True)

    def setUp(self):
        shutil.rmtree(self.checkout)
        shutil.rmtree(self.home, ignore_errors=True)
        git(self.checkout.parent, "clone", "-q", "origin", "checkout")
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.variables = pathlib.Path(temporary.name) / "variables"
        for name, value in {
            "RUNNER_TEMP": temporary.name,
            "GITHUB_ENV": str(self.variables),
            "CARGO_HOME": str(self.home),
        }.items():
            patched = unittest.mock.patch.dict(os.environ, {name: value})
            patched.start()
            self.addCleanup(patched.stop)

    def script(self, *arguments, server=None):
        answer = run_script(server or self.server, self.checkout, *arguments)
        self.assertEqual(answer.returncode, 0, answer.stderr)
        return answer.stdout

    def test_a_background_restore_leaves_no_third_party_crate_to_compile(self):
        self.script("restore", "--background", "--name", "test-app", "--archives", '{"main": {"id": 5}}')
        self.assertIn("0 package(s) differ", self.script("finish"))
        self.assertEqual(self.variables.read_text(), f"{STARTED}CRATE_SNAPSHOT_COMPLETE=true\n{MAIN_HAS_ALL}")
        messages = self.cargo("test", "--offline", "-p", "app", "--message-format=json", cwd=self.checkout).stdout
        artifacts = [json.loads(line) for line in messages.splitlines() if '"compiler-artifact"' in line]
        self.assertEqual({a["target"]["name"] for a in artifacts if not a["fresh"]}, {"app"})
        self.assertIn("outside", {a["target"]["name"] for a in artifacts})

    def test_only_this_legs_third_party_units_are_archived(self):
        self.assertIn("liboutside-", self.listing)
        self.assertIn("libtraits-", self.listing)
        self.assertNotIn("stray", self.listing)

    def test_a_pull_requests_archive_holds_only_our_units_its_leg_used(self):
        self.assertIn("libapp-", self.own_listing)
        self.assertNotIn("outside", self.own_listing)
        self.assertNotIn("traits", self.own_listing)
        self.assertNotIn("0123456789abcdef", self.own_listing)
        self.assertNotIn("cargo-home", self.own_listing)

    def fresh_after(self, text: str, expected: str, main: int = 5) -> set[str]:
        """The libraries that stay compiled when `app` reads `text` and both archives exist."""
        (self.checkout / "app/src/lib.rs").write_text(text)
        git(self.checkout, "commit", "-qam", "two", "--allow-empty")
        both = json.dumps({"main": {"id": main}, "pull request": {"id": 6}})
        self.script("restore", "--background", "--name", "test-app", "--archives", both)
        self.assertIn(expected, self.script("finish"))
        self.assertIn("CRATE_SNAPSHOT_COMPLETE=true\n", self.variables.read_text())
        messages = self.cargo("test", "--offline", "-p", "app", "--message-format=json", cwd=self.checkout).stdout
        artifacts = [json.loads(line) for line in messages.splitlines() if '"compiler-artifact"' in line]
        return {a["target"]["name"] for a in artifacts if a["fresh"] and not a["profile"]["test"]}

    def test_the_pull_requests_units_join_mains_third_party_ones(self):
        self.assertEqual(self.fresh_after(EDITED, "0 package(s) differ from the build of pull request"), FRESH)
        self.assertNotIn(MAIN_HAS_ALL, self.variables.read_text())
        self.assertEqual(self.edited_library(), [True])

    def test_a_patched_crate_that_differs_from_mains_compiles_with_what_uses_it(self):
        """Also when the pull request's own archive, which holds no unit of it, records the same text."""
        (self.checkout / "copy/traits/src/lib.rs").write_text('pub const COPY: &str = "second";\n')
        self.assertEqual(self.fresh_after(EDITED, "of pull request"), {"build-script-build"})
        recorded = {"copy/traits/src/lib.rs": "1", "app/src/lib.rs": "2"}
        with unittest.mock.patch.object(snapshot, "tracked_blobs", return_value=dict(recorded)):
            past = snapshot.PAST
            for path in recorded:
                os.utime(self.checkout / path, (past, past))
            snapshot.date_patched(self.checkout, recorded)
            self.assertEqual({(self.checkout / path).stat().st_mtime for path in recorded}, {past})
            snapshot.date_patched(self.checkout, {"copy/traits/src/lib.rs": "0", "app/src/lib.rs": "0"})
        self.assertGreater((self.checkout / "copy/traits/src/lib.rs").stat().st_mtime, past)
        self.assertEqual((self.checkout / "app/src/lib.rs").stat().st_mtime, past)

    def test_the_pull_requests_units_serve_over_newer_third_party_ones(self):
        self.assertEqual(self.fresh_after(EDITED, "of pull request", main=7), FRESH)
        self.assertEqual(self.edited_library(), [True])

    def test_mains_units_serve_when_they_are_nearer(self):
        original = (self.checkout / "app/src/lib.rs").read_text()
        self.assertEqual(self.fresh_after(original, "0 package(s) differ from the build of main"), FRESH)
        self.assertIn(MAIN_HAS_ALL, self.variables.read_text())
        self.assertEqual(self.edited_library(), [False])

    def test_a_changed_lockfile_is_not_what_main_compiled(self):
        lock = self.checkout / "Cargo.lock"
        lock.write_text(lock.read_text() + "\n")
        self.fresh_after((self.checkout / "app/src/lib.rs").read_text(), "0 package(s) differ from the build of main")
        self.assertNotIn(MAIN_HAS_ALL, self.variables.read_text())

    def edited_library(self) -> list[bool]:
        """Whether each compiled library of `app` holds the text only the edit has."""
        return [b"edited text" in path.read_bytes() for path in (self.checkout / "target").rglob("libapp-*.rmeta")]

    def test_an_absent_snapshot_is_not_complete(self):
        self.script("restore", "--background", "--name", "test-app", "--archives", "null")
        self.assertIn("no archive named test-app exists", self.script("finish"))
        self.assertEqual(self.variables.read_text(), STARTED)

    def test_a_restore_that_never_ends_is_stopped(self):
        sleeper = subprocess.Popen(["sleep", "60"], start_new_session=True)
        temporary = pathlib.Path(os.environ["RUNNER_TEMP"])
        (temporary / "ci-crate-snapshot.pid").write_text(str(sleeper.pid))
        (temporary / "ci-crate-snapshot.log").write_text("")
        self.assertIn("::warning::", self.script("finish", "--limit", "0.2"))
        self.assertFalse(self.variables.exists())
        self.assertEqual(sleeper.wait(timeout=10), -signal.SIGKILL)


class ScriptedLeg(unittest.TestCase):
    """A leg whose cargo commands a script starts, one of them for the bindings generator's own workspace."""

    def test_its_archive_holds_the_units_of_both_workspaces(self):
        with tempfile.TemporaryDirectory() as scratch:
            base = pathlib.Path(scratch).resolve()
            package = '[package]\nname = "{}"\nversion = "0.1.0"\nedition = "2021"\n[workspace]\n'
            for name, content in {
                ".gitignore": "target\n",
                "Cargo.toml": package.format("app"),
                # `save` compiles the library and runs no doctest, so this one cannot fail it.
                "src/lib.rs": "/// ```\n/// panic!();\n/// ```\npub fn documented() {}\n",
                "src/main.rs": 'fn main() { println!("printed by the program"); }\n',
                "tools/uniffi-bindgen/Cargo.toml": package.format("generator"),
                "tools/uniffi-bindgen/src/lib.rs": "",
                "tools/uniffi-bindgen/src/main.rs": "fn main() {}\n",
                "scripts/check-examples-compile.sh": "set -e\ncargo run --offline > printed\n"
                "cargo build --offline --message-format=json > messages\n"
                "cargo --version > version\n"
                "wasm-opt version -o copied -O3\nwasm-opt version -o version -O1\n",
                "scripts/uniffi-bindgen.sh": "#!/bin/sh\nset -e\ncd tools/uniffi-bindgen\ncargo build --offline --quiet\n",
                "ci.yml": WORKFLOW.replace("crate-snapshot\n", 'crate-snapshot\n        with: {background: "true"}\n').replace(
                    "echo ready", "cargo test --doc --offline\n          bash scripts/check-examples-compile.sh\n          ./scripts/uniffi-bindgen.sh --version"
                ),
            }.items():
                path = base / "origin" / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            (base / "origin/scripts/uniffi-bindgen.sh").chmod(0o755)
            git(base / "origin", "init", "-q")
            git(base / "origin", "add", "-A")
            git(base / "origin", "commit", "-qm", "one")
            checkout, archive = base / "checkout", base / "one.tar.zst"
            git(base, "clone", "-q", "origin", "checkout")
            command = [sys.executable, SCRIPT, "save", "--workflow", "ci.yml", "--name", "test-app", "--archive", archive]
            saved = subprocess.run(command, cwd=checkout, capture_output=True, text=True, check=False)
            self.assertEqual(saved.returncode, 0, saved.stderr)
            # The script reads what its program prints, and the messages only where it asked.
            self.assertEqual((checkout / "printed").read_text(), "printed by the program\n")
            self.assertIn('"compiler-artifact"', (checkout / "messages").read_text())
            self.assertTrue((checkout / "version").read_text().startswith("cargo "))
            self.assertEqual((checkout / "copied").read_text(), (checkout / "version").read_text())

            shutil.rmtree(checkout)
            git(base, "clone", "-q", "origin", "checkout")
            restored = run_script(GitHub(archive), checkout, "restore", "--name", "test-app", "--archives", '{"main": {"id": 5}}')
            self.assertIn("0 package(s) differ", restored.stdout)
            built = subprocess.run(
                ["cargo", "build", "--offline", "--message-format=json"],
                cwd=checkout / "tools/uniffi-bindgen",
                check=True,
                capture_output=True,
                text=True,
            )
            messages = [json.loads(line) for line in built.stdout.splitlines() if '"compiler-artifact"' in line]
            # The generator's program links again; cargo's message gives its path without a hash.
            fresh = {message["target"]["kind"][0]: message["fresh"] for message in messages}
            self.assertEqual(fresh, {"lib": True, "bin": False})


class Toolchain(unittest.TestCase):
    """A toolchain of one file, archived by a runner and restored by another."""

    NAME = "1.2.3-x86_64-unknown-linux-gnu"
    PIN = "toolchain-1.2.3-Linux-X64"

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.base = pathlib.Path(scratch.name).resolve()
        (self.base / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.2.3"\n')
        built = self.base / "builder/toolchains" / self.NAME
        (built / "bin").mkdir(parents=True)
        (built / "bin/rustc").write_text(f"#!/bin/sh\necho {built}\n")
        (built / "bin/rustc").chmod(0o755)
        self.home = self.base / "home"
        self.archive = self.base / "toolchain.tar.zst"
        self.variables = self.base / "github_env"
        self.variables.touch()
        environment = {
            "PATH": f"{built / 'bin'}:{os.environ['PATH']}",
            "RUSTUP_HOME": str(self.home),
            "RUNNER_OS": "Linux",
            "RUNNER_ARCH": "X64",
            "RUNNER_TEMP": str(self.base),
            "GITHUB_ENV": str(self.variables),
        }
        self.enterContext(unittest.mock.patch.dict(os.environ, environment))
        saved = run_script(GitHub(None), self.base, "save-toolchain", "--archive", str(self.archive))
        self.assertEqual(saved.returncode, 0, saved.stderr)
        self.server = GitHub(self.archive)

    def restore(self, toolchains: str) -> str:
        run_script(self.server, self.base, "restore", "--background", "--name", "leg", "--archives", "null", "--toolchains", toolchains)
        return run_script(self.server, self.base, "finish-toolchain").stdout

    def installed(self) -> list[str]:
        return sorted(path.relative_to(self.home).as_posix() for path in self.home.rglob("*") if path.is_file())

    def test_the_archive_of_the_pin_becomes_an_installed_toolchain(self):
        self.assertIn(f"{self.NAME}: downloaded in", self.restore('{"toolchain-1.2.3-Linux-X64": {"id": 5}}'))
        self.assertEqual(self.installed(), [f"toolchains/{self.NAME}/bin/rustc"])
        self.assertTrue(os.access(self.home / self.installed()[0], os.X_OK))
        self.assertIn(STARTED, self.variables.read_text())

    def test_no_archive_but_mains_own_of_the_same_pin_and_system_is_used(self):
        for toolchains in (
            '{"toolchain-1.2.4-Linux-X64": {"id": 5}}',
            '{"toolchain-1.2.3-macOS-ARM64": {"id": 5}}',
            "null",
        ):
            with self.subTest(toolchains=toolchains):
                self.assertIn("no archive named toolchain-1.2.3-Linux-X64", self.restore(toolchains))
                self.assertFalse(self.home.exists())

    def located(self, link: str) -> str:
        digest = hashlib.sha256(self.server.zips[5]).hexdigest()
        return json.dumps({self.PIN: {"id": 5, "digest": f"sha256:{digest}", "link": link}})

    def test_a_storage_url_in_the_map_spares_the_api_request(self):
        restored = self.restore(self.located(f"{self.server.url}/storage/5"))
        self.assertIn(f"{self.NAME}: downloaded in", restored)
        self.assertFalse([path for path in self.server.requests if path.startswith("/repos/")])

    def test_a_storage_url_that_expired_or_serves_another_file_is_asked_for_again(self):
        self.server.zips[6] = b"another file"
        for path in ("/expired", "/storage/6"):
            with self.subTest(path=path):
                shutil.rmtree(self.home, ignore_errors=True)
                restored = self.restore(self.located(f"{self.server.url}{path}"))
                self.assertIn("asking GitHub for the artifact again", restored)
                self.assertIn(f"{self.NAME}: downloaded in", restored)

    def test_a_job_on_another_toolchain_waits_for_that_ones_archive(self):
        (self.base / "nightly.toml").write_text('[toolchain]\nchannel = "nightly-2000-01-01"\n')
        toolchains = '{"toolchain-1.2.3-Linux-X64": {"id": 5}}'
        run_script(
            self.server,
            self.base,
            *("restore", "--background", "--name", "leg", "--archives", "null", "--toolchains", toolchains, "--toolchain-file", "nightly.toml"),
        )
        finished = run_script(self.server, self.base, "finish-toolchain").stdout
        self.assertIn("no archive named toolchain-nightly-2000-01-01-Linux-X64", finished)
        self.assertIn("TOOLCHAIN_RESTORE_STARTED=nightly.toml\n", self.variables.read_text())

    def test_a_cut_archive_leaves_no_toolchain(self):
        whole = self.archive.read_bytes()
        self.archive.write_bytes(whole[: len(whole) // 2])
        self.server.hold(5, self.archive)
        self.assertIn("::warning::rustup installs", self.restore('{"toolchain-1.2.3-Linux-X64": {"id": 5}}'))
        self.assertEqual(self.installed(), [])


# Its commands run inside `docker build`, so no plain cargo line names them.
IMAGE_JOB = "docker-image"
# It compiles in a container too, but as a job of one leg on the pinned toolchain.
CONTAINER_JOB = "native-c-manylinux-aarch64"


class Workflows(unittest.TestCase):
    """crate-snapshot.yml names legs that ci.yml has, on the runner and cache group each uses."""

    @classmethod
    def setUpClass(cls):
        cls.ci = yaml.safe_load(CI.read_text(encoding="utf-8"))
        cls.writer = yaml.safe_load(WRITER.read_text(encoding="utf-8"))
        cls.rows = [
            {"os": job["runs-on"], "group": None, "name": job_id} | row
            for job_id, job in cls.writer["jobs"].items()
            if job_id not in {"changes", "toolchain", IMAGE_JOB}
            for row in job.get("strategy", {"matrix": {"include": [{}]}})["matrix"]["include"]
        ]

    def test_both_workflows_compile_under_one_environment(self):
        # crate-snapshot.yml runs no Gradle, and cargo reads no variable of Gradle's.
        env = {key: value for key, value in self.ci["env"].items() if key != "GRADLE_OPTS"}
        self.assertEqual(self.writer["env"], env)

    def test_every_leg_exists_and_compiles_through_plain_cargo_lines(self):
        for row in self.rows:
            if row["name"] == CONTAINER_JOB:
                continue
            with self.subTest(name=row["name"]):
                self.assertTrue(snapshot.leg_commands(CI, row["name"]).commands)

    def test_the_container_job_builds_its_archive_the_way_it_uses_it(self):
        def job(workflow):
            job = workflow["jobs"][CONTAINER_JOB]
            steps = {step["name"]: step for step in job["steps"] if "name" in step}
            return job["env"], [steps[name] for name in ("Pull the manylinux image", "Build wheel")]

        self.assertEqual(job(self.writer), job(self.ci))

    def test_a_command_names_the_matrix_value_of_its_leg(self):
        (command,) = snapshot.leg_commands(CI, "python-wheel-build-3.10").commands
        self.assertEqual(command.argv, ["maturin", "build", "--out", "dist", "-i", "python3.10", "--locked"])

    def test_a_package_without_the_wasm_script_adds_no_command(self):
        commands = snapshot.leg_commands(CI, "scaffold-typescript-web-check").commands
        self.assertEqual(
            [(command.argv, command.directory) for command in commands],
            [(["bun", "run", "build:wasm"], "bindings/typescript-wasm")],
        )

    def test_every_leg_runs_where_and_from_the_cache_its_snapshot_does(self):
        checker = sys.modules["check_workflow_compile_steps"]
        found = {}
        for job_id, job in self.ci["jobs"].items():
            steps = job.get("steps", ())
            restores = any(step.get("uses") == snapshot.ACTION for step in steps)
            for leg in checker.matrix_legs(job)[0] if restores else ():
                context = {f"matrix.{axis}": value for axis, value in leg.items()}
                groups = [
                    step["with"]["shared-key"]
                    for step in steps
                    if step.get("uses") == "./.github/actions/rust-cache" and checker.may_run(step.get("if"), context)
                ]
                found["-".join([job_id, *map(str, leg.values())])] = (job["runs-on"], groups)
        for row in self.rows:
            with self.subTest(name=row["name"]):
                # No cache entry holds what a compiler other than the pinned one built.
                groups = [row["group"]] if row["group"] and "toolchain-file" not in row else []
                self.assertEqual(found[row["name"]], (row["os"], groups))

    def test_every_leg_compiles_on_the_toolchain_its_snapshot_does(self):
        def pinned_by(steps, action="./.github/actions/rust-toolchain"):
            return next(step for step in steps if step.get("uses") == action).get("with", {}).get("toolchain-file")

        found = {}
        for job_id, job in self.ci["jobs"].items():
            # The image installs its own toolchain, and `Dockerfile` asserts which.
            if job_id != IMAGE_JOB and any(step.get("uses") == snapshot.ACTION for step in job.get("steps", ())):
                found[job_id] = pinned_by(job["steps"])
                with self.subTest(job=job_id):
                    self.assertEqual(found[job_id], pinned_by(job["steps"], snapshot.ACTION))
        expression = pinned_by(self.writer["jobs"]["snapshot"]["steps"])
        self.assertEqual(expression, "${{ matrix.toolchain-file || 'rust-toolchain.toml' }}")
        for row in self.writer["jobs"]["snapshot"]["strategy"]["matrix"]["include"]:
            with self.subTest(name=row["name"]):
                job_id = snapshot.leg_commands(CI, row["name"]).job
                self.assertEqual(row.get("toolchain-file"), found[job_id])

    def test_the_second_half_of_a_pair_restores_an_archive_of_what_it_compiles(self):
        steps = self.ci["jobs"]["rust-test"]["steps"]
        restorer = next(step for step in steps if step.get("uses") == snapshot.ACTION)
        pairs = json.loads(restorer["with"]["pairs"])
        legs = self.ci["jobs"]["rust-test"]["strategy"]["matrix"]["leg"]
        self.assertEqual(set(pairs), {name for name in legs if name.endswith("-2")})
        may_run = sys.modules["check_workflow_compile_steps"].may_run
        kept = {name for name in legs if may_run(steps[-1]["if"], {"matrix.leg": name})}
        self.assertEqual(kept, set(legs) - set(pairs))
        written = {row["name"] for row in self.rows}
        for second, first in pairs.items():
            with self.subTest(leg=second):
                self.assertIn(f"rust-test-{first}", written)
                self.assertEqual(*(snapshot.leg_commands(CI, f"rust-test-{name}") for name in (second, first)))

    def test_a_background_restore_comes_before_the_fetch_and_any_other_after(self):
        for job_id, job in self.ci["jobs"].items():
            uses = [step.get("uses") for step in job.get("steps", ())]
            if snapshot.ACTION not in uses or job_id == IMAGE_JOB:
                continue
            with self.subTest(job=job_id):
                restorer = job["steps"][uses.index(snapshot.ACTION)]
                order = [use for use in uses if use and use.startswith("./.github/actions/")]
                before = order.index(snapshot.ACTION) < order.index("./.github/actions/cargo-fetch")
                self.assertEqual(before, restorer["with"].get("background") == "true")
                self.assertEqual(before, f"{snapshot.ACTION}-finish" in order)
                # Last, because a unit it archives must come from commands that all passed.
                self.assertEqual(before, uses[-1] == f"{snapshot.ACTION}-save")

    def test_the_image_leg_builds_each_archive_the_way_it_uses_it(self):
        def step(workflow, prefix):
            return next(s["with"] for s in workflow["jobs"][IMAGE_JOB]["steps"] if str(s.get("uses")).startswith(prefix))

        reader, writer = (step(workflow, "docker/build-push-action@") for workflow in (self.ci, self.writer))
        ci_legs, writer_legs = (w["jobs"][IMAGE_JOB]["strategy"]["matrix"]["include"] for w in (self.ci, self.writer))
        self.assertEqual({leg["binary"] for leg in ci_legs}, {leg["binary"] for leg in writer_legs})
        self.assertEqual(step(self.ci, snapshot.ACTION)["leg"], "${{ matrix.binary }}")
        # scp-relay's build never reaches the stage NODE_BUILDER_BASE names.
        base = next(leg["node-builder-base"] for leg in ci_legs if leg["binary"] == "scp-node")
        self.assertEqual(
            writer["build-args"], reader["build-args"].replace("${{ matrix.node-builder-base }}", base)
        )
        # Each leg compiles the one stage that ci.yml's leg does not replace.
        replaced = {leg["binary"]: leg["replaced"] for leg in ci_legs}
        for leg in writer_legs:
            other = next(stage for binary, stage in replaced.items() if binary != leg["binary"])
            self.assertEqual(leg["stage"], other)

    def test_every_restoring_job_may_download_and_gets_the_map(self):
        for job_id, job in self.ci["jobs"].items():
            for step in job.get("steps", ()):
                if step.get("uses") == snapshot.ACTION:
                    with self.subTest(job=job_id):
                        self.assertEqual(job["permissions"].get("actions"), "read")
                        self.assertIn("changes", job["needs"])
                        self.assertEqual(step["with"]["artifacts"], "${{ needs.changes.outputs.found }}")


if __name__ == "__main__":
    unittest.main()
