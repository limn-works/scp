#!/usr/bin/env python3
"""Carry the workspace's own compiled crates from a build of `main` into a later CI job.

rust-cache keeps third-party dependencies and drops every workspace crate, so each CI job
compiled all of them again, whatever its change touched. Compiling scp-testing's tests on
four cores took 93 s that way and 21 s with the other crates' libraries already built.

  save     Each job of .github/workflows/crate-snapshot.yml runs it for one ci.yml job leg.
           It compiles that leg's own cargo commands and writes the units of our crates,
           with the git blob of every tracked file those were built from, to an archive.
  locate   ci.yml's crate-snapshots job runs it once per run. It prints the artifact id of each
           leg's newest archive from crate-snapshot.yml on `main`, as JSON.
  restore  ./.github/actions/crate-snapshot runs it. It unpacks the leg's archive into the
           target directory and dates the checkout's files so that cargo rebuilds what
           changed. Any failure prints a warning and leaves the job to compile everything.

Cargo rebuilds a workspace crate when a source file is newer than the crate's last build.
A checkout dates every file now, so `restore` moves a file into the past only when the
file cannot have changed:
  - a file of a package moves only when every tracked file of that package has the blob
    the archive records, and none was added or removed;
  - any other tracked file moves when its own blob is the recorded one.
Two changes move nothing, because cargo would not notice them: a clippy configuration file
added or removed anywhere, which clippy finds by searching upward from each crate, and a
symbolic link that names another target, whose own date cargo never reads.
Every other file keeps a date later than the archive's build, so its crate and each crate
above it compile again. Cargo itself still compares features, profile, compiler, flags and
dependency versions, and rebuilds a unit whose inputs differ in any of them.

`save` leaves out every workspace package with a build script, because what a script reads
is not always declared, and every linked test, example and binary, which are large and
which a job links itself. A leg that only checks its crates links none, so its snapshot
holds its tests and examples too. rust-cache restored no unit of a workspace crate, so each
one `save` finds was compiled by the leg's own commands. It takes each leg's commands from ci.yml, so an edited
command changes the archive without a second edit.

When a leg restores in the background and every command of it is a cargo command, its
archive is complete: it also holds the
third-party units those commands use, which cargo's JSON messages name, and the registry
files the lockfile needs. The leg then restores no rust-cache group, whose entry holds the
units of every other leg that shares it: 1.2 GB where one leg needs a fraction of it. A
complete archive downloads and unpacks in the background while the job installs its
compiler (`restore --background`, then `finish`).

With `--tree`, `save` keeps every library under one target directory, third-party ones
and their build scripts' output included. That is for a leg that restores no rust-cache
group, whose entry would not fit under the 10 GB GitHub allows the repository's caches.
Such an archive also records the leg's job in ci.yml, the local actions and the runner's
image, and `restore` leaves it packed when any of them differs. Cargo does not notice a
change to the shell, assembler or C compiler a third-party build script starts, and the
native-c jobs exist to run those build scripts.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from itertools import pairwise
from pathlib import Path, PurePosixPath
from typing import NamedTuple

ACTION = "./.github/actions/crate-snapshot"
ARTIFACT_PREFIX = "crate-snapshot-"
MANIFEST = "ci-crate-snapshot.json"
# How many runs `locate` reads before it settles for what it found.
RUNS_SEARCHED = 10
# Archive members under this name belong in cargo's home, and every other in the target directory.
CARGO_HOME = "cargo-home"
# Starts the last line a restore prints; what follows says whether the archive was complete.
RESTORED = "restored-complete="
# Any date before the archive's build serves; this one is recognizable in a listing.
PAST = 978307200
CLIPPY_CONFIGURATIONS = {"clippy.toml", ".clippy.toml"}
UNIT_PARENTS = {".fingerprint", "build"}
# Cargo 1.98 and 1.100 name the directory of a unit's fingerprint so.
UNIT_FINGERPRINTS = {".fingerprint", "fingerprint"}


def run(*command: str, cwd: Path) -> str:
    return subprocess.run(command, cwd=cwd, check=True, capture_output=True, text=True).stdout


def tracked_blobs(root: Path) -> dict[str, str]:
    """Each tracked path whose file matches the index, with its blob; others map to ''."""
    blobs = {}
    for entry in run("git", "ls-files", "-s", "-z", cwd=root).split("\0"):
        if entry:
            meta, path = entry.split("\t", 1)
            blobs[path] = meta.split()[1]
    for path in run("git", "diff", "--name-only", "-z", cwd=root).split("\0"):
        if path:
            blobs[path] = ""
    return blobs


def package_directories(root: Path) -> list[str]:
    """Every directory that holds a tracked Cargo.toml, deepest first."""
    listing = run("git", "ls-files", "-z", "--", "Cargo.toml", "**/Cargo.toml", cwd=root)
    parents = {PurePosixPath(path).parent.as_posix() for path in listing.split("\0") if path}
    return sorted(parents, key=lambda parent: -len(PurePosixPath(parent).parts))


class Command(NamedTuple):
    """One command `save` runs, in the directory and environment its ci.yml step gives it."""

    argv: list[str]
    directory: str = "."
    environment: tuple[tuple[str, str], ...] = ()


def compile_only(line: str) -> list[str] | None:
    """The command that compiles what one ci.yml command line compiles.

    None for a line that is no compile. `cargo nextest run` compiles through
    `cargo test --no-run`, so that is what stands in for it here.
    """
    if match := re.match(r"\s*maturin develop(\s.*)", line):
        # `develop` installs into a virtual environment, which a snapshot has none of. Both
        # compile the same units of our libraries. `skip` leaves unrepaired a wheel that
        # nobody installs.
        return ["maturin", "build", "--compatibility", "linux", "--auditwheel", "skip", *shlex.split(match[1], comments=True)]
    if match := re.match(r"\s*bun run build(:wasm:test)?\s*$", line):
        # `build` also bundles, which needs the package's dependencies.
        return ["bun", "run", match[1] and "build:wasm:test" or "build:wasm"]
    if re.match(r"\s*(maturin build|bash scripts/(check-standalone-crates|check-examples-compile)\.sh|bindings/swift/build-xcframework\.sh)(\s|$)", line):
        return shlex.split(line, comments=True)
    if not re.match(r"\s*cargo\s", line):
        return None
    words = shlex.split(line, comments=True)[1:]
    if words[:2] == ["nextest", "run"]:
        kept = ["test"]
        rest = iter(words[2:])
        for word in rest:
            if word in ("-E", "--filterset"):
                next(rest, None)
            elif not word.startswith("--no-tests"):
                kept.append(word)
        words = kept
    if not words or words[0] not in ("build", "check", "clippy", "test"):
        return None
    split = words.index("--") if "--" in words else len(words)
    before, after = words[:split], words[split:]
    if before[0] == "test":
        # `cargo test --doc` refuses `--no-run`; listing its tests runs none.
        if "--doc" in before:
            after = ["--", "--list"]
        else:
            before, after = [*before, "--no-run"], []
    if any("$" in word for word in before):
        raise SystemExit(f"::error::cannot resolve the shell variable in `{line.strip()}`")
    return ["cargo", *before, *after]


class Leg(NamedTuple):
    """The ci.yml job of one leg, whether it restores in the background, and its compiles."""

    job: str
    background: bool
    commands: list[Command]


def leg_commands(workflow: Path, name: str) -> Leg:
    """The one leg that restores the snapshot `name`."""
    checker = Path(__file__).with_name("check-workflow-compile-steps.py")
    spec = importlib.util.spec_from_file_location("check_workflow_compile_steps", checker)
    assert spec is not None and spec.loader is not None
    reader = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = reader
    spec.loader.exec_module(reader)

    found = []
    with workflow.open(encoding="utf-8") as handle:
        jobs = reader.load_yaml(handle)["jobs"]
    for job_id, job in jobs.items():
        restorer = next((step for step in job.get("steps", ()) if step.get("uses") == ACTION), None)
        if restorer is None:
            continue
        legs, problem = reader.matrix_legs(job)
        if problem:
            raise SystemExit(f"::error::job {job_id}: {problem}")
        for leg in legs:
            # ./.github/actions/crate-snapshot names a leg the same way.
            if name != "-".join([job_id, *map(str, leg.values())]):
                continue
            context = {f"matrix.{axis}": value for axis, value in leg.items()}
            commands = []
            for step in job["steps"]:
                if "run" not in step or not reader.may_run(step.get("if"), context):
                    continue
                variables = {**(job.get("env") or {}), **(step.get("env") or {})}
                # A value GitHub computes cannot be known here, and no compile command reads one.
                environment = tuple((key, str(value)) for key, value in variables.items() if "${{" not in str(value))
                for line in reader.join_continuations(str(step["run"])).splitlines():
                    words = compile_only(line)
                    if words and words[:2] == ["bun", "run"]:
                        # Another package's `build` compiles no wasm and has no such script.
                        package = workflow.resolve().parents[2] / step.get("working-directory", ".") / "package.json"
                        if words[2] not in json.loads(package.read_text(encoding="utf-8"))["scripts"]:
                            continue
                    if words:
                        commands.append(Command(words, step.get("working-directory", "."), environment))
            background = str((restorer.get("with") or {}).get("background", "")).lower() == "true"
            found.append(Leg(job_id, background, commands))
    if len(found) != 1 or not found[0].commands:
        raise SystemExit(
            f"::error::{len(found)} leg(s) of {workflow} restore snapshot {name}, and `save` needs one that "
            "compiles through lines `compile_only` reads"
        )
    return found[0]


def surroundings(workflow: Path, job: str, blobs: dict[str, str]) -> dict[str, object]:
    """What decides how a job's third-party C code compiles, beyond what cargo compares."""
    text = workflow.read_text(encoding="utf-8")
    block = re.search(rf"^  {re.escape(job)}:\n(?:(?:   .*)?\n)*", text, re.MULTILINE)
    if not block:
        raise ValueError(f"{workflow} defines no job {job}")
    # The restoring action compiles nothing, and an edit to it is no reason to compile everything.
    used = set(re.findall(r"uses: \./(\.github/actions/[^/\s]+)", block[0])) - {ACTION.removeprefix("./")}
    return {
        "job": block[0],
        "actions": {
            path: blob
            for path, blob in blobs.items()
            if path.startswith(".github/actions/lib/") or "/".join(path.split("/")[:3]) in used
        },
        "image": [os.environ.get("ImageOS"), os.environ.get("ImageVersion")],
    }


def is_program(path: Path) -> bool:
    """Whether a unit's output is an executable or its debugging symbols."""
    return path.suffix in (".exe", ".pdb") or (not path.suffix and bool(path.stat().st_mode & 0o111))


def unit_files(target: Path, member: str) -> list[Path]:
    """The fingerprint and outputs of each unit of one package that is not a linked program.

    Cargo 1.98 writes a unit's outputs to `<profile>/deps/` and its fingerprint to
    `<profile>/.fingerprint/<package>-<hash>/`; 1.100 writes both under one directory,
    `<profile>/build/<package>/<hash>/`. A profile directory sits in the target directory
    or in one named after a target triple.
    """
    files = []
    digits = "[0-9a-f]" * 16
    for depth in ("*", "*/*"):
        for fingerprint in sorted(target.glob(f"{depth}/.fingerprint/{member}-{digits}")):
            digest = fingerprint.name[-16:]
            outputs = [
                path for path in (fingerprint.parents[1] / "deps").glob(f"*-{digest}*") if not is_program(path)
            ]
            if any(path.suffix == ".rmeta" for path in outputs):
                files += [*fingerprint.iterdir(), *outputs]
        for unit in sorted(target.glob(f"{depth}/build/{member}/{digits}")):
            found = [path for path in unit.rglob("*") if path.is_file() and not is_program(path)]
            if any(path.suffix == ".rmeta" for path in found):
                files += found
    return files


def cargo_home() -> Path:
    return Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo").resolve()


def dependency_hashes(messages: str) -> set[str]:
    """The hash cargo gave each third-party unit that its JSON messages name."""
    found = set()
    for line in messages.splitlines():
        if not line.startswith("{"):
            continue
        message = json.loads(line)
        # A workspace member's id is a path, and a dependency's names a registry or a repository.
        if str(message.get("package_id", "path+")).startswith("path+"):
            continue
        for path in [*message.get("filenames", ()), message.get("out_dir", "")]:
            # `libserde-<hash>.rlib` and `build/ring-<hash>/out`, or `build/ring/<hash>/out`.
            found |= set(re.findall(r"(?<![0-9a-f])[0-9a-f]{16}(?![0-9a-f])", path))
    return found


def dependency_files(target: Path, hashes: set[str]) -> list[Path]:
    """Each file under a target directory whose own name or a directory above it holds one of `hashes`."""
    kept = []
    for path in sorted(target.rglob("*")):
        words = re.findall(r"(?<![0-9a-f])[0-9a-f]{16}(?![0-9a-f])", path.relative_to(target).as_posix())
        if not hashes.isdisjoint(words) and path.is_file() and not path.is_symlink():
            kept.append(path)
    return kept


def registry_files(home: Path) -> list[Path]:
    """What `cargo fetch` downloaded, without the sources cargo unpacks from it."""
    parts = (home / "registry" / "index", home / "registry" / "cache", home / "git" / "db")
    return [path for part in parts for path in sorted(part.rglob("*")) if path.is_file() and not path.is_symlink()]


def write_archive(archive: Path, manifest: bytes, target: Path, files: list[Path], home_files: list[Path]) -> None:
    pack = ["zstd", "-q", "-T0", "-3", "-f", "-o", str(archive)]
    with subprocess.Popen(pack, stdin=subprocess.PIPE) as packer, tarfile.open(fileobj=packer.stdin, mode="w|") as out:
        info = tarfile.TarInfo(MANIFEST)
        info.size = len(manifest)
        out.addfile(info, io.BytesIO(manifest))
        for path in files:
            out.add(path, arcname=path.relative_to(target).as_posix(), recursive=False)
        for path in home_files:
            out.add(path, arcname=f"{CARGO_HOME}/{path.relative_to(cargo_home()).as_posix()}", recursive=False)
    if packer.returncode:
        raise SystemExit(f"::error::zstd exited {packer.returncode} writing {archive}")


def tree_files(tree: Path, scripted: set[str]) -> list[Path]:
    """Every file under a target directory but incremental state, programs, and the units
    of the workspace packages in `scripted`."""
    kept = []
    for path in sorted(tree.rglob("*")):
        parts = path.relative_to(tree).parts
        # Cargo 1.98 names a unit's directories `.fingerprint/<package>-<hash>` and
        # `build/<package>-<hash>`; 1.100 names its one directory `build/<package>`.
        owners = {re.sub(r"-[0-9a-f]{16}$", "", after) for before, after in pairwise(parts) if before in UNIT_PARENTS}
        if "incremental" in parts or owners & scripted or path.is_symlink() or not path.is_file():
            continue
        # A build script's own `out` directory has no `fingerprint` beside it in either.
        linked = path.parent.name == "deps" or (path.parent.name == "out" and (path.parents[1] / "fingerprint").is_dir())
        if linked and is_program(path):
            continue
        kept.append(path)
    return kept


def save(root: Path, workflow: Path, name: str, archive: Path, tree: Path | None) -> int:
    job, background, commands = leg_commands(workflow, name)
    target = root.resolve() / "target"
    metadata = json.loads(run("cargo", "metadata", "--no-deps", "--format-version", "1", cwd=root))
    scripted = {
        package["name"]
        for package in metadata["packages"]
        if any("custom-build" in built["kind"] for built in package["targets"])
    }
    members = sorted({package["name"] for package in metadata["packages"]} - scripted)
    blobs = tracked_blobs(root)
    recorded = {"files": blobs}
    if tree:
        recorded |= {"workflow": workflow.as_posix(), "surroundings": surroundings(workflow, job, blobs)}
    # Only a leg that restores before `cargo fetch` may take the registry index from an
    # archive: afterwards, main's index would replace the one that lists a new version.
    complete = background and not tree and all(command.argv[0] == "cargo" for command in commands)
    recorded["complete"] = complete
    manifest = json.dumps(recorded).encode()
    hashes = set()
    for command in commands:
        argv = list(command.argv)
        if complete:
            argv.insert(2, "--message-format=json-render-diagnostics")
        print("+", shlex.join(argv), flush=True)
        built = subprocess.run(
            argv,
            cwd=root / command.directory,
            env=os.environ | dict(command.environment),
            check=False,
            stdout=subprocess.PIPE if complete else None,
            text=True,
        )
        hashes |= dependency_hashes(built.stdout or "")
        if built.returncode:
            print(f"::error::{command.argv[0]} exited {built.returncode}")
            return 1
    if tree:
        files = tree_files((root / tree).resolve(), scripted)
    else:
        files = [path for member in members for path in unit_files(target, member)]
    if not files:
        print(f"::error::the commands of {name} build no library `save` keeps")
        return 1
    if complete:
        files += dependency_files(target, hashes)
    write_archive(archive, manifest, target, files, registry_files(cargo_home()) if complete else [])
    print(f"{name}: {len(files)} files, {archive.stat().st_size / 1e6:.0f} MB")
    return 0


def api_request(path: str) -> urllib.request.Request:
    base = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    return urllib.request.Request(
        f"{base}/repos/{os.environ['GITHUB_REPOSITORY']}{path}",
        headers={"Accept": "application/vnd.github+json", "Authorization": f"Bearer {os.environ['GH_TOKEN']}"},
    )


def locate() -> dict[str, int]:
    """Each leg's newest archive among the recent push runs of crate-snapshot.yml.

    One leg takes over ten minutes and the rest about two, so a run counts while it is still
    going, and a leg it has not uploaded yet comes from an older run. The search ends at a
    run whose every leg succeeded, or after RUNS_SEARCHED runs. An archive records the
    commit's files itself, so legs may come from different commits.
    `event=push` excludes a fork, whose runs reach this repository as pull_request events.
    `branch=main` also matches a tag named `main`, so each run's commit must be on the branch.
    """

    left = None

    def get(path: str) -> dict:
        nonlocal left
        with urllib.request.urlopen(api_request(path), timeout=15) as response:
            left = response.headers.get("X-RateLimit-Remaining")
            return json.load(response)

    listing = get(f"/actions/workflows/crate-snapshot.yml/runs?branch=main&event=push&per_page={RUNS_SEARCHED}")
    found = {}
    for run in listing["workflow_runs"]:
        # One failed request costs the legs of one run and not those already found.
        try:
            artifacts = {
                artifact["name"].removeprefix(ARTIFACT_PREFIX): artifact["id"]
                for artifact in get(f"/actions/runs/{run['id']}/artifacts?per_page=100")["artifacts"]
                if artifact["name"].startswith(ARTIFACT_PREFIX) and not artifact["expired"]
            }
            if artifacts:
                compared = get(f"/compare/{run['head_sha']}...refs/heads/main?per_page=1")["status"]
                if compared not in ("ahead", "identical"):
                    raise ValueError(f"it built {run['head_sha']}, which is not on main")
        except (OSError, ValueError, KeyError) as error:
            print(f"::warning::skipped crate-snapshot.yml run {run['id']}: {error}", file=sys.stderr)
            continue
        found = artifacts | found
        if run["conclusion"] == "success":
            break
    # Every job of every run shares these, and each restore takes one.
    print(f"{left} API requests left this hour for this repository's workflows", file=sys.stderr)
    return found


def unchanged_files(
    recorded: dict[str, str], current: dict[str, str], directories: list[str]
) -> tuple[list[str], set[str]]:
    """The tracked files that cannot have changed, and the package directories that did."""

    def owner(path: str) -> str | None:
        parents = {parent.as_posix() for parent in PurePosixPath(path).parents}
        return next((d for d in directories if d in parents and d != "."), None)

    differing = {path for path in recorded.keys() | current.keys() if recorded.get(path) != current.get(path)}
    differing |= {path for path, blob in current.items() if not blob}
    changed = {directory for path in differing if (directory := owner(path)) is not None}
    same = [path for path in current if path not in differing and owner(path) not in changed]
    return same, changed


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


def download(artifact: int, into: Path) -> Path:
    """Fetch an artifact and extract the one archive it holds.

    GitHub redirects to a storage URL that needs no token, so the token stays with GitHub.
    zipfile compares the extracted bytes with the checksum the artifact records and raises
    on a mismatch, so a cut transfer never reaches the target directory.
    """
    try:
        urllib.request.build_opener(NoRedirect).open(api_request(f"/actions/artifacts/{artifact}/zip"), timeout=30)
        raise OSError("GitHub answered an artifact download without a redirect")
    except urllib.error.HTTPError as answer:
        if answer.code != 302:
            raise
        location = answer.headers["Location"]
    packed = into / "artifact.zip"
    with urllib.request.urlopen(location, timeout=30) as response, packed.open("wb") as out:
        shutil.copyfileobj(response, out, 1024 * 1024)
    with zipfile.ZipFile(packed) as listing:
        (entry,) = listing.namelist()
        return Path(listing.extract(entry, into))


def unpack(archive: Path, root: Path) -> dict | None:
    """Extract an archive into the target directory and cargo's home, and return its manifest.

    None when the archive was built in other surroundings and stays packed. The files are
    moved into place only once all of them are extracted, because cargo would take a
    third-party library cut short by a full disk for a finished one.
    """
    target = root / "target"
    target.mkdir(parents=True, exist_ok=True)
    unpack_command = ["zstd", "-q", "-d", "-c", str(archive)]
    with tempfile.TemporaryDirectory(dir=target) as staging:
        with (
            subprocess.Popen(unpack_command, stdout=subprocess.PIPE) as unpacker,
            tarfile.open(fileobj=unpacker.stdout, mode="r|") as source,
        ):
            first = source.next()
            reader = source.extractfile(first) if first is not None and first.name == MANIFEST else None
            if reader is None:
                raise ValueError(f"{archive.name} does not start with {MANIFEST}")
            manifest = json.load(reader)
            if "surroundings" in manifest:
                here = surroundings(root / manifest["workflow"], os.environ["GITHUB_JOB"], tracked_blobs(root))
                differing = [key for key, value in here.items() if manifest["surroundings"].get(key) != value]
                if differing:
                    print(f"every crate compiles, because main's build had another {', '.join(differing)}")
                    unpacker.terminate()
                    return None
            # `data` refuses a member that would land outside the staging directory.
            while member := source.next():
                source.extract(member, staging, filter="data")
        if unpacker.returncode:
            raise OSError(f"zstd exited {unpacker.returncode} reading {archive.name}")
        # A unit without its fingerprint compiles again, so fingerprints go last: a move cut
        # short leaves no unit that cargo takes for finished.
        unpacked = [path for path in Path(staging).rglob("*") if path.is_file()]
        for path in sorted(unpacked, key=lambda path: not UNIT_FINGERPRINTS.isdisjoint(path.parts)):
            member = path.relative_to(staging)
            at_home = member.parts[0] == CARGO_HOME
            destination = cargo_home() / Path(*member.parts[1:]) if at_home else target / member
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(path, destination)
    return manifest


def date_files(root: Path, recorded: dict[str, str]) -> set[str]:
    """Date the checkout's files against the recorded blobs; the package directories that differ."""
    current = tracked_blobs(root)
    same, changed = unchanged_files(recorded, current, package_directories(root))
    moved_configurations = [
        path for path in recorded.keys() ^ current.keys() if PurePosixPath(path).name in CLIPPY_CONFIGURATIONS
    ]
    moved_links = [
        path
        for path, blob in current.items()
        if (root / path).is_symlink() and (not blob or recorded.get(path) != blob)
    ]
    if moved_configurations or moved_links:
        print(f"every crate compiles, because these changed: {', '.join(moved_configurations + moved_links)}")
        same = []
    now = time.time()
    dates = dict.fromkeys(current, now) | dict.fromkeys(same, PAST)
    for path, date in dates.items():
        if (root / path).is_file() and not (root / path).is_symlink():
            os.utime(root / path, (date, date))
    return changed


def restore(root: Path, artifacts: str, name: str) -> bool:
    """Restore one archive, and whether it holds the leg's third-party units too."""
    started = time.monotonic()
    try:
        artifact = json.loads(artifacts or "{}").get(name)
        if artifact is None:
            print(f"main holds no snapshot named {name}")
            return False
        with tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP")) as scratch:
            archive = download(int(artifact), Path(scratch))
            downloaded = time.monotonic()
            manifest = unpack(archive, root)
            if manifest is None:
                return False
            changed = date_files(root, manifest["files"])
    # Every file keeps its checkout date until `date_files`, so a failure at any point
    # before it leaves cargo to rebuild each crate, and the job is only slower.
    except Exception as error:  # noqa: BLE001
        print(f"::warning::no compiled crates restored for {name}: {type(error).__name__}: {error}")
        return False
    print(
        f"downloaded in {downloaded - started:.1f} s, unpacked in {time.monotonic() - downloaded:.1f} s; "
        f"{len(changed)} package(s) differ from main's build: {', '.join(sorted(changed)) or 'none'}"
    )
    return bool(manifest.get("complete"))


def background_log() -> Path:
    return Path(os.environ["RUNNER_TEMP"]) / "ci-crate-snapshot.log"


def start(root: Path, artifacts: str, name: str) -> int:
    """Run `restore` in a process that outlives this step; `finish` waits for it."""
    command = [sys.executable, __file__, "--root", str(root), "restore", "--name", name, "--artifacts", artifacts]
    with background_log().open("w") as log:
        process = subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, start_new_session=True
        )
    background_log().with_suffix(".pid").write_text(str(process.pid))
    return 0


def finish(limit: float) -> int:
    """Wait for the background restore, print what it printed, and say whether its archive was complete.

    A restore that runs past the limit is stopped before anything compiles, because a file
    it dated or unpacked later could belong to a crate cargo already looked at.
    """
    pid = int(background_log().with_suffix(".pid").read_text())
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline and RESTORED not in background_log().read_text():
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    text = background_log().read_text()
    ended = RESTORED in text
    if not ended:
        print(f"::warning::the background restore did not finish within {limit:.0f} s, or died")
        with contextlib.suppress(ProcessLookupError):
            os.killpg(pid, signal.SIGKILL)
    print(text.replace(RESTORED, "complete archive: "), end="")
    if f"{RESTORED}True" in text:
        with Path(os.environ["GITHUB_ENV"]).open("a") as variables:
            variables.write("CRATE_SNAPSHOT_COMPLETE=true\n")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    parser.add_argument("--root", type=Path, default=Path("."))
    commands = parser.add_subparsers(dest="command", required=True)
    saver = commands.add_parser("save")
    saver.add_argument("--name", required=True)
    saver.add_argument("--archive", type=Path, required=True)
    saver.add_argument("--tree", type=Path, help="keep every library under this directory")
    saver.add_argument("--workflow", type=Path, default=Path(".github/workflows/ci.yml"))
    commands.add_parser("locate")
    restorer = commands.add_parser("restore")
    restorer.add_argument("--artifacts", required=True, help="the JSON `locate` printed")
    restorer.add_argument("--name", required=True)
    restorer.add_argument("--background", action="store_true", help="return at once; `finish` waits")
    finisher = commands.add_parser("finish")
    finisher.add_argument("--limit", type=float, default=90, help="seconds to wait for a background restore")
    args = parser.parse_args()
    if args.command == "save":
        return save(args.root, args.workflow, args.name, args.archive, args.tree)
    if args.command == "restore":
        if args.background:
            return start(args.root, args.artifacts, args.name)
        print(f"{RESTORED}{restore(args.root, args.artifacts, args.name)}")
        return 0
    if args.command == "finish":
        return finish(args.limit)
    try:
        found = locate()
    except (OSError, ValueError, KeyError) as error:
        print(f"::warning::cannot list main's compiled crates: {error}", file=sys.stderr)
        found = {}
    print(json.dumps(found))
    return 0


if __name__ == "__main__":
    sys.exit(main())
