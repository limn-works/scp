#!/usr/bin/env python3
"""Carry the workspace's own compiled crates from a build of `main` into a later CI job.

rust-cache keeps third-party dependencies and drops every workspace crate, so each CI job
compiled all of them again, whatever its change touched. Compiling scp-testing's tests on
four cores took 93 s that way and 21 s with the other crates' libraries already built.

  save     Each job of .github/workflows/crate-snapshot.yml runs it for one ci.yml job leg.
           It compiles that leg's own cargo commands and writes the units of our crates,
           with the git blob of every tracked file those were built from, to an archive.
           That workflow runs on merge queue commits, each of which becomes `main` by merging.
           ./.github/actions/crate-snapshot-save runs it at the end of a pull request's own
           leg, so that the next push and the merge queue start from what that leg compiled.
  locate   ci.yml's `changes` job runs it once per run. It prints each leg's newest archive
           from crate-snapshot.yml on `main`, and from ci.yml on the pull request being tested,
           as JSON: its artifact id and, for one of `main`, its storage URL and digest.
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

When a leg restores in the background, its archive is complete: it also holds the
third-party units its commands use, which cargo's JSON messages name, and the registry
files the lockfile needs. A leg that compiles through maturin, wasm-pack or a script runs
under a `cargo` that logs those messages. The leg then restores no rust-cache group, whose entry holds the
units of every other leg that shares it: 1.2 GB where one leg needs a fraction of it. A
complete archive downloads and unpacks in the background while the job installs its
compiler (`restore --background`, then `finish`).

  save-toolchain, finish-toolchain
           rustup spends 8 to 10 s of each job on the pinned toolchain, nearly all of it
           unpacking xz on one core. crate-snapshot.yml archives the installed toolchain with
           zstd, which unpacks in a second. `restore --background` fetches that archive too,
           and ./.github/actions/rust-toolchain waits for it before it runs rustup, which then
           finds the toolchain in place and adds only what it lacks.

With `--tree`, `save` keeps every library under one target directory, third-party ones
and their build scripts' output included. That is for a leg that restores no rust-cache
group, whose entry would not fit under the 10 GB GitHub allows the repository's caches.
Such an archive also records the leg's job in ci.yml, the local actions and the runner's
image, and `restore` leaves it packed when any of them differs. Cargo does not notice a
change to the shell, assembler or C compiler a third-party build script starts, and the
native-c jobs exist to run those build scripts. One of them compiles inside a container,
so `save --compiled --tree` archives what that container left.

The container image compiles inside `docker build`, where neither command reaches cargo. For
it, `save --compiled` archives a target directory one clean build of the image left, with
cargo's home inside it, and `restore` puts both back under the checkout's `target/`, which
ci.yml's docker-image job passes to the build as the context `build-seed`. The archive
records the files that decide the image a leg compiles in, and `restore` leaves it packed
when one differs.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import hashlib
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
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable, Iterator
from datetime import datetime
from itertools import pairwise
from pathlib import Path, PurePosixPath
from typing import Any, NamedTuple

import tomllib

ACTION = "./.github/actions/crate-snapshot"
ARTIFACT_PREFIX = "crate-snapshot-"
MANIFEST = "ci-crate-snapshot.json"
# How many runs `locate` reads before it settles for what it found.
# Up to five queue entries build at once, and each failure starts the later ones again.
# The run of a prose-only commit uploads nothing and counts too.
RUNS_SEARCHED = 24
PULL_REQUEST_RUNS_SEARCHED = 4
# Runs whose archives `locate` lists side by side. The first batch usually holds a complete one.
RUNS_AT_ONCE = 6
DOWNLOAD_CONNECTIONS = 8
DOWNLOAD_PART = 8 * 1024 * 1024
# The two sources of an archive, as `locate` names them.
MAIN = "main"
PULL_REQUEST = "pull request"
# The artifact that hands the storage URLs one run asked for to the runs after it.
SHARED_LINKS = "crate-archive-links"
# How much of a URL's ten minutes must be left for a run to take it from another. The jobs
# that use it start up to a few minutes later when runners are short.
LINK_SECONDS = 240
# GitHub signs a URL for ten minutes. One that claims much longer was not signed by GitHub.
LONGEST_LINK_SECONDS = 900
LINK_REQUESTS_AT_ONCE = 30
# What a job is given for its archives when job `changes` left the lookup to it.
LOOK_UP = "look up"
TOOLCHAIN_PREFIX = "toolchain-"
# Archive members under this name belong in cargo's home, and every other in the target directory.
CARGO_HOME = "cargo-home"
# Members under this name belong in the repository, outside its target directory.
REPOSITORY = "repository"
# The Kotlin bindings generator is a workspace of its own, and scripts/uniffi-bindgen.sh builds it here.
TOOL_TARGET = "tools/uniffi-bindgen/target"
# Starts the last line a restore prints; what follows says whether the archive was complete.
RESTORED = "restored-complete="
# The line that ends the log of a toolchain restore.
TOOLCHAIN_ENDED = "toolchain restore ended"
# The last line of a background lookup, after the map and any warning.
LOOKUP_ENDED = "lookup ended"
# A restore prints this line when no package differs from main's build, so a pull request's job
# compiles nothing that is worth keeping for its next run.
CURRENT = "main compiled every crate of this checkout"
# Any date before the archive's build serves; this one is recognizable in a listing.
PAST = 978307200
ROOT_INPUTS = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/config.toml")
# Actions that neither compile C nor choose a program or variable a C build reads. rustc's
# version and each crate's checksum are in cargo's own fingerprints. An edit to one of these
# made the Windows wheel compile OpenSSL again, 5 to 7 minutes.
NO_PART_IN_C = {f".github/actions/{name}" for name in ("crate-snapshot", "rust-toolchain", "cargo-fetch")}
CLIPPY_CONFIGURATIONS = {"clippy.toml", ".clippy.toml"}
# The cargo subcommands that compile and take `--message-format`.
COMPILING = {"build", "b", "check", "c", "clippy", "doc", "run", "r", "rustc", "test", "t"}
# What decides which compiler, C compiler and system libraries the container image builds with.
IMAGE_INPUTS = ("Dockerfile", "rust-toolchain.toml")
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
    if re.match(r"\s*(\./)?scripts/uniffi-bindgen\.sh\s", line):
        # Every form of it compiles the generator, and this one reads no library.
        return ["scripts/uniffi-bindgen.sh", "--version"]
    if match := re.match(r"\s*bun run build(:wasm:test)?\s*$", line):
        # `build` also bundles, which needs the package's dependencies.
        return ["bun", "run", match[1] and "build:wasm:test" or "build:wasm"]
    if re.match(r"\s*(maturin (build|develop)|bash scripts/(check-standalone-crates|check-examples-compile|macos-python-module|macos-tests)\.sh|bindings/swift/build-xcframework\.sh)(\s|$)", line):
        if "${{" in line:
            raise SystemExit(f"::error::cannot resolve the expression in `{line.strip()}`")
        return shlex.split(line, comments=True)
    if not re.match(r"\s*cargo\s", line):
        return None
    # ci.yml runs a few commands in the shell's background, and a compile here waits.
    words = shlex.split(re.sub(r"\s&\s*$", "", line), comments=True)[1:]
    if words[:2] == ["nextest", "run"]:
        kept = ["test"]
        rest = iter(words[2:])
        for word in rest:
            # `--partition` picks which tests run, and `cargo test` refuses it.
            if word in ("-E", "--filterset", "--partition"):
                next(rest, None)
            elif not word.startswith(("--no-tests", "--partition=")):
                kept.append(word)
        words = kept
    if not words or words[0] not in ("build", "check", "clippy", "doc", "rustc", "test"):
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
                for line in reader.join_continuations(reader.substitute_matrix(str(step["run"]), leg)).splitlines():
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


def deciding_lines(job: list[str]) -> list[str]:
    """The lines of a job in ci.yml that can change what its C compilers do.

    A step's `if:` can, and the job's own says only whether the job runs. A step's name goes
    and its dash stays, because the dash separates its keys from the step before.
    """
    ignored = r"\s*(#|timeout-minutes:|artifacts:|$)|    (needs|if|name|permissions):|      (actions|contents): "
    return [re.sub(r"^(\s*- name:).*", r"\1", line) for line in job if not re.match(ignored, line)]


def surroundings(workflow: Path, job: str, blobs: dict[str, str]) -> dict[str, object]:
    """What decides how a job's third-party C code compiles, beyond what cargo compares."""
    text = workflow.read_text(encoding="utf-8")
    block = re.search(rf"^  {re.escape(job)}:\n(?:(?:   .*)?\n)*", text, re.MULTILINE)
    if not block:
        raise ValueError(f"{workflow} defines no job {job}")
    used = set(re.findall(r"uses: \./(\.github/actions/[^/\s]+)", block[0])) - NO_PART_IN_C
    return {
        "job": deciding_lines(block[0].splitlines()),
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


def patched_directories(root: Path) -> list[str]:
    """The directories of this checkout that a `[patch]` in the root manifest puts in place of a third-party crate."""
    tables = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8")).get("patch", {}).values()
    entries = [entry for table in tables for entry in table.values() if isinstance(entry, dict)]
    return sorted({PurePosixPath(entry["path"]).as_posix() for entry in entries if "path" in entry})


def unit_hashes(messages: str, patched: tuple[str, ...] = ()) -> tuple[set[str], set[str]]:
    """The hash cargo gave each unit its JSON messages name: the workspace's, and third parties'.

    A crate in one of the `patched` directories counts as third-party. Crates of a registry
    or a repository build on it, so it belongs in the archive that holds them, dated as they are.
    """
    ours, theirs = set(), set()
    for line in messages.splitlines():
        if not line.startswith("{"):
            continue
        message = json.loads(line)
        # A workspace member's id is a path, and a dependency's names a registry or a repository.
        package = str(message.get("package_id", "path+"))
        found = ours if package.startswith("path+") and not package.startswith(patched) else theirs
        for path in [*message.get("filenames", ()), message.get("out_dir", "")]:
            # `libserde-<hash>.rlib` and `build/ring-<hash>/out`, or `build/ring/<hash>/out`.
            found |= set(re.findall(r"(?<![0-9a-f])[0-9a-f]{16}(?![0-9a-f])", path))
    return ours, theirs


def files_of(target: Path, hashes: set[str]) -> list[Path]:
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


def member_name(root: Path, path: Path) -> str:
    """The name a file has in an archive; `destination` is the inverse."""
    if path.is_relative_to(cargo_home()):
        return f"{CARGO_HOME}/{path.relative_to(cargo_home()).as_posix()}"
    if path.is_relative_to(root / "target"):
        return path.relative_to(root / "target").as_posix()
    return f"{REPOSITORY}/{path.relative_to(root).as_posix()}"


def destination(root: Path, member: str) -> Path:
    top, _, rest = member.partition("/")
    if top == CARGO_HOME:
        return cargo_home() / rest
    return root / rest if top == REPOSITORY else root / "target" / member


def write_archive(archive: Path, manifest: bytes, root: Path, files: list[Path]) -> None:
    pack = ["zstd", "-q", "-T0", "-3", "-f", "-o", str(archive)]
    with subprocess.Popen(pack, stdin=subprocess.PIPE) as packer, tarfile.open(fileobj=packer.stdin, mode="w|") as out:
        info = tarfile.TarInfo(MANIFEST)
        info.size = len(manifest)
        out.addfile(info, io.BytesIO(manifest))
        for path in files:
            out.add(path, arcname=member_name(root, path), recursive=False)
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


def recording_cargo(directory: Path) -> tuple[dict[str, str], Path]:
    """The environment in which every cargo a command starts logs its JSON messages, and the log.

    maturin, wasm-pack and the shell scripts start cargo themselves, so a `cargo` that comes
    first on PATH adds the option.
    """
    program, messages = directory / "bin" / "cargo", directory / "messages"
    program.parent.mkdir()
    program.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{Path(__file__).resolve()}" cargo "$@"\n')
    program.chmod(0o755)
    # A wasm build runs it after cargo, for 40 s on a hosted runner, and no archive holds what
    # it writes. build-wasm.ts names one file as input and output, which cp refuses.
    optimizer = program.with_name("wasm-opt")
    optimizer.write_text('#!/bin/sh\ninput=$1\nwhile [ "$1" != -o ]; do shift; done\n[ "$input" -ef "$2" ] || exec cp "$input" "$2"\n')
    optimizer.chmod(0o755)
    messages.touch()
    return {
        "PATH": f"{program.parent}{os.pathsep}{os.environ['PATH']}",
        "SNAPSHOT_CARGO": shutil.which("cargo") or "cargo",
        "SNAPSHOT_MESSAGES": str(messages),
    }, messages


def record_cargo(arguments: list[str]) -> int:
    """Run the real cargo and log the messages it prints about the units it compiled or found compiled."""
    cargo = os.environ["SNAPSHOT_CARGO"]
    verb = next((at for at, word in enumerate(arguments) if not word.startswith("+")), 0)
    if arguments[verb : verb + 1] == [] or arguments[verb] not in COMPILING:
        os.execv(cargo, ["cargo", *arguments])
    ends = arguments.index("--") if "--" in arguments else len(arguments)
    asked = any(word.startswith("--message-format") for word in arguments[:ends])
    if not asked:
        arguments = [*arguments[: verb + 1], "--message-format=json-render-diagnostics", *arguments[verb + 1 :]]
    with (
        subprocess.Popen([cargo, *arguments], stdout=subprocess.PIPE) as built,
        # Unbuffered, because a script can run two cargos at once, and each line is then one append.
        Path(os.environ["SNAPSHOT_MESSAGES"]).open("ab", buffering=0) as log,
    ):
        assert built.stdout is not None
        for line in built.stdout:
            message = line.startswith(b'{"reason":')
            if message:
                log.write(line)
            # The caller reads the output of a program it runs, and the messages it asked for.
            if asked or not message:
                sys.stdout.buffer.write(line)
                sys.stdout.buffer.flush()
    return built.returncode


def workspace_packages(root: Path) -> tuple[list[str], set[str]]:
    """The names of the workspace's packages without a build script, and of those with one."""
    metadata = json.loads(run("cargo", "metadata", "--no-deps", "--format-version", "1", cwd=root))
    scripted = {
        package["name"]
        for package in metadata["packages"]
        if any("custom-build" in built["kind"] for built in package["targets"])
    }
    return sorted({package["name"] for package in metadata["packages"]} - scripted), scripted


def save_compiled(root: Path, name: str, archive: Path, *, ours_only: bool) -> int:
    """Archive what one clean build of the container image left under `target/`, cargo's home included.

    The build started from nothing, so every unit there is one the leg uses. With `ours_only`
    the archive holds our crates alone, and `restore` takes the rest from main's.
    """
    root = root.resolve()
    target, home = root / "target", cargo_home()
    if not home.is_relative_to(target):
        raise SystemExit(f"::error::CARGO_HOME is {home}, and the image keeps it under {target}")
    members, scripted = workspace_packages(root)
    blobs = tracked_blobs(root)
    # A unit of ours that no archive carries, a procedural macro's among them, is built again.
    ours = [path for member in members for path in unit_files(target, member)]
    # A file directly in a profile directory is a program cargo links again, or a list of its sources.
    theirs = [
        path
        for path in tree_files(target, scripted | set(members))
        if not path.is_relative_to(home) and len(path.relative_to(target).parts) > 2
    ]
    if not ours:
        print(f"::error::the build of {name} left no library of ours under {target}")
        return 1
    recorded = {
        "files": blobs,
        "complete": not ours_only,
        "image": {path: blobs[path] for path in IMAGE_INPUTS},
        "ours": [member_name(root, path) for path in ours],
    }
    files = ours if ours_only else [*ours, *theirs, *registry_files(home)]
    write_archive(archive, json.dumps(recorded).encode(), root, files)
    print(f"{name}: {len(files)} files, {archive.stat().st_size / 1e6:.0f} MB")
    return 0


def save(
    root: Path,
    workflow: Path,
    name: str,
    archive: Path,
    tree: Path | None,
    *,
    ours_only: bool = False,
    compiled: bool = False,
) -> int:
    """Run a leg's compiles and archive what they use.

    With `compiled` an earlier step ran them, in a container, and the leg is the job `name`.

    With `ours_only` the job has just run the leg itself, so cargo compiles nothing and
    names the units the leg used. The target directory can also hold a unit of `main` that this
    change made cargo stop using, built from other sources, and only the names tell.
    """
    job, background, commands = Leg(name, False, []) if compiled else leg_commands(workflow, name)
    root = root.resolve()
    target = root / "target"
    members, scripted = workspace_packages(root)
    blobs = tracked_blobs(root)
    recorded = {"files": blobs}
    if tree:
        recorded |= {"workflow": workflow.as_posix(), "surroundings": surroundings(workflow, job, blobs)}
    # Only a leg that restores before `cargo fetch` may take the registry index from an
    # archive: afterwards, main's index would replace the one that lists a new version.
    complete = background and not tree
    recorded["complete"] = complete and not ours_only
    with tempfile.TemporaryDirectory() as scratch:
        recording, messages = recording_cargo(Path(scratch)) if complete else ({}, None)
        # `maturin develop` installs into the job's virtual environment and tells pyo3's build
        # script to read that environment's Python, so another one would compile other units.
        environment = root / ".venv"
        if environment.is_dir():
            path = recording.get("PATH", os.environ["PATH"])
            recording |= {"VIRTUAL_ENV": str(environment), "PATH": f"{environment / 'bin'}{os.pathsep}{path}"}
        for command in commands:
            print("+", shlex.join(command.argv), flush=True)
            # Cargo then compiles or checks the libraries, and rustdoc writes no page and runs no doctest.
            rustdoc = {"RUSTDOC": shutil.which("true") or "true"} if {"doc", "--doc"} & set(command.argv) else {}
            built = subprocess.run(
                command.argv,
                cwd=root / command.directory,
                env=os.environ | dict(command.environment) | recording | rustdoc,
                check=False,
            )
            if built.returncode:
                print(f"::error::{command.argv[0]} exited {built.returncode}")
                return 1
        patched = tuple(f"path+{(root / directory).as_uri()}#" for directory in patched_directories(root))
        ours, theirs = unit_hashes(messages.read_text(encoding="utf-8"), patched) if messages else (set(), set())
    if tree:
        files = tree_files((root / tree).resolve(), scripted)
    else:
        files = [path for member in members for path in unit_files(target, member)]
        if ours_only:
            used = set(files_of(target, ours))
            files = [path for path in files if path in used]
        files += files_of(root / TOOL_TARGET, ours)
        # `restore` leaves these packed when a newer archive holds the workspace's units.
        recorded["ours"] = [member_name(root, path) for path in files]
    if not files:
        print(f"::error::the commands of {name} build no library `save` keeps")
        return 1
    if recorded["complete"]:
        files += [*files_of(target, theirs), *files_of(root / TOOL_TARGET, theirs - ours), *registry_files(cargo_home())]
    write_archive(archive, json.dumps(recorded).encode(), root, files)
    print(f"{name}: {len(files)} files, {archive.stat().st_size / 1e6:.0f} MB")
    return 0


def api_request(path: str) -> urllib.request.Request:
    base = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    return urllib.request.Request(
        f"{base}/repos/{os.environ['GITHUB_REPOSITORY']}{path}",
        headers={"Accept": "application/vnd.github+json", "Authorization": f"Bearer {os.environ['GH_TOKEN']}"},
    )


def get(path: str) -> Any:
    """GitHub's answer, asked for a second time after a failure that is not a refusal."""
    try:
        return get_once(path)
    except OSError as error:
        if isinstance(error, urllib.error.HTTPError) and error.code < 500:
            raise
        return get_once(path)


def get_once(path: str) -> Any:
    with urllib.request.urlopen(api_request(path), timeout=15) as response:
        remaining = response.headers.get("X-RateLimit-Remaining")
        # Every job of every run shares these, and each restored archive takes one.
        print(f"{path.partition('?')[0]}: {remaining} API requests left this hour", file=sys.stderr)
        return json.load(response)


class Archive(NamedTuple):
    """An artifact, and the digest of its zip file, which GitHub records at upload."""

    id: int
    digest: str


def newest_archives(runs: list[dict]) -> dict[str, Archive]:
    """Each leg's newest archive among some workflow runs, which are listed newest first.

    The search ends at a run whose every leg uploaded: a crate-snapshot.yml run that succeeded
    and archived the toolchain. Such a run also succeeds on a change to prose, for which it
    compiles the container images alone, and a ci.yml run uploads for the legs its change reached.
    """

    def archives(run: dict) -> dict[str, Archive]:
        # One failed request costs the legs of one run and not those already found.
        try:
            return {
                artifact["name"].removeprefix(ARTIFACT_PREFIX): Archive(artifact["id"], artifact["digest"])
                for artifact in get(f"/actions/runs/{run['id']}/artifacts?per_page=100")["artifacts"]
                if artifact["name"].startswith(ARTIFACT_PREFIX) and not artifact["expired"]
            }
        except (OSError, ValueError, KeyError) as error:
            print(f"::warning::skipped workflow run {run['id']}: {error}", file=sys.stderr)
            return {}

    found: dict[str, Archive] = {}
    with concurrent.futures.ThreadPoolExecutor(RUNS_AT_ONCE) as pool:
        for first in range(0, len(runs), RUNS_AT_ONCE):
            batch = runs[first : first + RUNS_AT_ONCE]
            for run, artifacts in zip(batch, pool.map(archives, batch), strict=True):
                found = artifacts | found
                if run["conclusion"] == "success" and any(name.startswith(TOOLCHAIN_PREFIX) for name in artifacts):
                    return found
    return found


def main_archives() -> dict[str, Archive]:
    """Each leg's newest archive among the recent merge queue runs of crate-snapshot.yml.

    One leg takes over ten minutes and the rest about two, so a run counts while it is still
    going, and a leg it has not uploaded yet comes from an older run. An archive records the
    commit's files itself, so legs may come from different commits.
    A queue commit is `main`'s own once it merges, and one that never merged is refused, so
    each run's commit must be on the branch. `event=merge_group` excludes a pull request's runs.
    """

    path = f"/actions/workflows/crate-snapshot.yml/runs?event=merge_group&per_page={RUNS_SEARCHED}"
    with concurrent.futures.ThreadPoolExecutor() as pool:
        listed = pool.submit(get, path)
        # One request for every run searched. A commit older than these counts as not on main.
        merged = {commit["sha"] for commit in get("/commits?sha=refs/heads/main&per_page=100")}
    return newest_archives([run for run in listed.result()["workflow_runs"] if run["head_sha"] in merged])


def pull_request_archives() -> dict[str, Archive]:
    """Each leg's newest archive among the runs of the pull request this run tests.

    A merge queue run's ref names the last pull request of its group. A run counts only when
    its commit came from a branch of this repository, never from a fork.
    """
    repository, ref = os.environ["GITHUB_REPOSITORY"], os.environ.get("GITHUB_REF", "")
    if match := re.match(r"refs/pull/(\d+)/merge$|refs/heads/gh-readonly-queue/main/pr-(\d+)-[0-9a-f]+$", ref):
        head = get(f"/pulls/{match[1] or match[2]}")["head"]
    else:
        return {}
    if (head["repo"] or {}).get("full_name") != repository:
        return {}
    branch = urllib.parse.quote(head["ref"], safe="")
    query = f"runs?branch={branch}&event=pull_request&per_page={PULL_REQUEST_RUNS_SEARCHED}"
    # crate-snapshot.yml may run on a pull request too, for a leg ci.yml does not archive.
    paths = [f"/actions/workflows/{workflow}/{query}" for workflow in ("ci.yml", "crate-snapshot.yml")]
    with concurrent.futures.ThreadPoolExecutor() as pool:
        runs = [
            run
            for listed in pool.map(get, paths)
            for run in listed["workflow_runs"]
            if (run["head_repository"] or {}).get("full_name") == repository
        ]
    return newest_archives(sorted(runs, key=lambda run: run["created_at"], reverse=True))


def is_prose(path: str) -> bool:
    """Whether a tracked path is prose, which cargo compiles nothing from."""
    if path.startswith(".docs/migration/"):
        return False
    if path.startswith((".docs/", ".claude/")):
        return True
    return path.endswith(".md") and ("/" not in path or path.startswith("docs/guides/"))


def changed_paths(root: Path) -> list[str] | None:
    """The paths HEAD changes from its first parent, or None when git cannot tell."""
    try:
        changed = run("git", "diff", "--name-only", "--no-renames", "-z", "HEAD^1", "HEAD", cwd=root).split("\0")
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"::warning::cannot compare HEAD with its parent: {error}", file=sys.stderr)
        return None
    return [path for path in changed if path]


def prose_only(root: Path) -> bool:
    """Whether HEAD differs from its first parent in prose alone."""
    changed = changed_paths(root)
    return changed is not None and all(map(is_prose, changed))


def seconds_left(link: str) -> float:
    """How long a storage URL still serves its file, which its `se` parameter says."""
    expiry = urllib.parse.parse_qs(urllib.parse.urlsplit(link).query).get("se")
    return datetime.fromisoformat(expiry[0]).timestamp() - time.time() if expiry else 0


def shared_links() -> dict[int, str]:
    """The storage URLs another run asked for and that still serve long enough, by artifact id.

    Any run of the repository may have written them, a pull request's own code included, so
    `download` compares what a URL serves with the digest GitHub gave this run.
    """
    listed = get(f"/actions/artifacts?name={SHARED_LINKS}&per_page=5")["artifacts"]
    ours = (
        artifact["id"]
        for artifact in listed
        if not artifact["expired"]
        and artifact["workflow_run"]["head_repository_id"] == artifact["workflow_run"]["repository_id"]
    )
    newest = next(ours, None)
    if newest is None:
        return {}
    with tempfile.TemporaryDirectory() as scratch:
        links = json.loads(download(newest, Path(scratch)).read_text(encoding="utf-8"))
    return {
        int(artifact): link
        for artifact, link in links.items()
        if LINK_SECONDS <= seconds_left(link) <= LONGEST_LINK_SECONDS
    }


def links_of(archives: dict[str, Archive], known: dict[int, str]) -> dict[int, str]:
    """The storage URL of each of main's archives, by artifact id.

    GitHub limits the repository's API requests per hour across all its runs, and each URL
    costs one. Every run of ten minutes restores the same archives of `main`, so one run asks
    and leaves the URLs in a file for its job to upload as SHARED_LINKS. A job whose archive
    has no URL here, or one that expired, asks for its own.
    """
    wanted = {archive.id for archive in archives.values()}
    links = {artifact: link for artifact, link in known.items() if artifact in wanted}
    missing = sorted(wanted - links.keys())
    failures = []

    def ask(artifact: int) -> str | None:
        try:
            return storage_url(artifact)
        except OSError as error:
            failures.append(error)
            return None

    with concurrent.futures.ThreadPoolExecutor(LINK_REQUESTS_AT_ONCE) as pool:
        asked = {artifact: link for artifact, link in zip(missing, pool.map(ask, missing), strict=True) if link}
    if failures:
        print(f"::warning::{len(failures)} archive(s) have no storage URL: {failures[0]}", file=sys.stderr)
    print(f"storage URLs: {len(links)} from another run, {len(asked)} asked for", file=sys.stderr)
    links |= asked
    if asked and (scratch := os.environ.get("RUNNER_TEMP")):
        Path(scratch, f"{SHARED_LINKS}.json").write_text(json.dumps(links), encoding="utf-8")
    return links


def locate(*, links: bool = True) -> dict[str, dict]:
    """Each leg's archives by where they were built, and main's toolchain archives by name.

    Main's come with their storage URLs, unless one job looks up its own archive alone.
    """

    def search(source: str, archives: Callable[[], dict]) -> dict:
        try:
            return archives()
        # Another branch's run may have written what this reads, in any shape. An error here
        # would leave every job of every run without an archive until that artifact expired.
        except Exception as error:  # noqa: BLE001
            print(f"::warning::cannot list the {source}: {error}", file=sys.stderr)
            return {}

    # Every job that compiles waits for this. One request at a time took 12 to 23 s.
    with concurrent.futures.ThreadPoolExecutor() as pool:
        main = pool.submit(search, "compiled crates of main", main_archives)
        pull_request = pool.submit(search, "compiled crates of the pull request", pull_request_archives)
        known = pool.submit(search, "storage URLs of other runs", shared_links) if links else None
    urls = links_of(main.result(), known.result()) if known else {}
    legs: dict[str, dict] = {}
    toolchains = {}
    for name, archive in main.result().items():
        described = {"id": archive.id, "digest": archive.digest}
        if archive.id in urls:
            described["link"] = urls[archive.id]
        if name.startswith(TOOLCHAIN_PREFIX):
            toolchains[name] = described
        else:
            legs[name] = {MAIN: described}
    for name, archive in pull_request.result().items():
        legs.setdefault(name, {})[PULL_REQUEST] = {"id": archive.id, "digest": archive.digest}
    return {"legs": legs, "toolchains": toolchains}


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


def ranged(location: str, first: int, last: int) -> urllib.request.Request:
    return urllib.request.Request(location, headers={"Range": f"bytes={first}-{last}"})


def transfer(location: str, packed: Path) -> None:
    """Write what a storage URL holds to `packed`, over DOWNLOAD_CONNECTIONS connections at once.

    One connection carried 11 to 100 MB/s in the merge queue, and a leg waited up to 36 s for
    its archives while the runner's network was mostly idle. A server that ignores the range
    answers 200 with the whole file, and the first connection then writes it all.
    """
    with urllib.request.urlopen(ranged(location, 0, DOWNLOAD_PART - 1), timeout=30) as response, packed.open("wb") as out:
        shutil.copyfileobj(response, out, 1024 * 1024)
        if response.status != 206:
            return
        size = int(response.headers["Content-Range"].rpartition("/")[2])
        out.truncate(size)

    def part(first: int) -> None:
        last = min(first + DOWNLOAD_PART, size) - 1
        with urllib.request.urlopen(ranged(location, first, last), timeout=30) as response, packed.open("r+b") as out:
            if response.status != 206:
                raise OSError("the storage server answered a range with the whole file")
            out.seek(first)
            shutil.copyfileobj(response, out, 1024 * 1024)

    with concurrent.futures.ThreadPoolExecutor(DOWNLOAD_CONNECTIONS) as pool:
        # Reading the results raises what a part raised.
        list(pool.map(part, range(DOWNLOAD_PART, size, DOWNLOAD_PART)))


def storage_url(artifact: int) -> str:
    """Where GitHub redirects an artifact's download, a URL that needs no token."""
    try:
        urllib.request.build_opener(NoRedirect).open(api_request(f"/actions/artifacts/{artifact}/zip"), timeout=30)
        raise OSError("GitHub answered an artifact download without a redirect")
    except urllib.error.HTTPError as answer:
        if answer.code != 302:
            raise
        return answer.headers["Location"]


def download(artifact: int, into: Path, link: str | None = None, digest: str | None = None) -> Path:
    """Fetch an artifact, from `link` while that still serves it, and extract the one archive it holds.

    zipfile compares the extracted bytes with the checksum the artifact records and raises
    on a mismatch, so a cut transfer never reaches the target directory. A link may come from
    another run, so what it serves must also have the digest GitHub recorded.
    """
    packed = into / "artifact.zip"
    try:
        transfer(link or storage_url(artifact), packed)
        if link is not None:
            with packed.open("rb") as content:
                served = f"sha256:{hashlib.file_digest(content, 'sha256').hexdigest()}"
            if served != digest:
                raise OSError(f"its URL served a file with digest {served}, not {digest}")
    # urllib raises ValueError for a link that is no URL.
    except (OSError, ValueError) as error:
        if link is None:
            raise
        print(f"asking GitHub for the artifact again: {error}")
        packed.unlink(missing_ok=True)
        transfer(storage_url(artifact), packed)
    with zipfile.ZipFile(packed) as listing:
        (entry,) = listing.namelist()
        return Path(listing.extract(entry, into))


@contextlib.contextmanager
def opened(archive: Path, *, whole: bool) -> Iterator[tuple[dict, tarfile.TarFile]]:
    """An archive's manifest, and the tar stream of the files after it, which `whole` says the caller reads.

    A caller that leaves files unread closes the pipe under zstd, whose failure then means nothing.
    """
    command = ["zstd", "-q", "-d", "-c", str(archive)]
    with (
        subprocess.Popen(command, stdout=subprocess.PIPE) as unpacker,
        tarfile.open(fileobj=unpacker.stdout, mode="r|") as source,
    ):
        first = source.next()
        reader = source.extractfile(first) if first is not None and first.name == MANIFEST else None
        if reader is None:
            raise ValueError(f"{archive.name} does not start with {MANIFEST}")
        yield json.load(reader), source
    if whole and unpacker.returncode:
        raise OSError(f"zstd exited {unpacker.returncode} reading {archive.name}")


def built_elsewhere(root: Path, manifest: dict) -> list[str]:
    """What an archive records of the surroundings its third-party C code compiled in that differs here."""
    if "image" in manifest:
        blobs = tracked_blobs(root)
        return [path for path, blob in manifest["image"].items() if blobs.get(path) != blob]
    if "surroundings" not in manifest:
        return []
    here = surroundings(root / manifest["workflow"], os.environ["GITHUB_JOB"], tracked_blobs(root))
    # An archive written before `deciding_lines` last changed can hold lines it now leaves out.
    there = manifest["surroundings"] | {"job": deciding_lines(manifest["surroundings"].get("job", []))}
    return [key for key, value in here.items() if there.get(key) != value]


def unpack(archive: Path, root: Path, *, without: frozenset[str] = frozenset()) -> None:
    """Extract an archive's files, but those named in `without`, into the target directory and cargo's home.

    They are moved into place only once all of them are extracted, because cargo would take a
    third-party library cut short by a full disk for a finished one.
    """
    target = root / "target"
    target.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target) as staging:
        # `data` refuses a member that would land outside the staging directory.
        with opened(archive, whole=True) as (_, source):
            while member := source.next():
                if member.name not in without:
                    source.extract(member, staging, filter="data")
        # A unit without its fingerprint compiles again, so fingerprints go last: a move cut
        # short leaves no unit that cargo takes for finished.
        unpacked = [path for path in Path(staging).rglob("*") if path.is_file()]
        for path in sorted(unpacked, key=lambda path: not UNIT_FINGERPRINTS.isdisjoint(path.parts)):
            place = destination(root, path.relative_to(staging).as_posix())
            place.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(path, place)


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


def date_patched(root: Path, recorded: dict[str, str]) -> None:
    """Date each patched crate now when it differs from the one the third-party units were built with.

    `date_files` compared it with the pull request's archive, which holds no unit of it.
    """
    current, directories = tracked_blobs(root), patched_directories(root)
    now = time.time()
    for directory in unchanged_files(recorded, current, directories)[1]:
        for path in current:
            if path.startswith(f"{directory}/") and (root / path).is_file() and not (root / path).is_symlink():
                os.utime(root / path, (now, now))


def dependents(root: Path, changed: set[str]) -> set[str]:
    """The package directories in `changed`, and each whose library or binary builds on one of them."""
    tables = ("dependencies", "build-dependencies")
    names, needs = {}, {}
    for directory in package_directories(root):
        manifest = tomllib.loads((root / directory / "Cargo.toml").read_text(encoding="utf-8"))
        if "package" not in manifest:
            continue
        names[manifest["package"]["name"]] = directory
        parts = [manifest, *manifest.get("target", {}).values()]
        needs[directory] = {name for part in parts for table in tables for name in part.get(table, {})}
    reached, waiting = set(changed), list(changed)
    while waiting:
        lower = waiting.pop()
        for directory, wanted in needs.items():
            if directory not in reached and any(names.get(name) == lower for name in wanted):
                reached.add(directory)
                waiting.append(directory)
    return reached


def nearest(root: Path, manifests: dict[str, dict]) -> str:
    """The archive whose units leave the fewest packages to compile; the pull request's when equal.

    Main's is nearer when a change that merged after the pull request's run reached more
    packages than the pull request does.
    """
    current, directories = tracked_blobs(root), package_directories(root)
    stale = {
        source: len(dependents(root, unchanged_files(manifest["files"], current, directories)[1]))
        for source, manifest in manifests.items()
    }
    print("packages to compile again, by archive: " + ", ".join(f"{key} {count}" for key, count in stale.items()))
    return min(stale, key=lambda source: (stale[source], source != PULL_REQUEST))


def fetch(source: str, located: dict, root: Path, into: Path) -> tuple[Path, dict] | None:
    """One archive and its manifest; None, with the reason printed, when it cannot serve here."""
    try:
        into.mkdir()
        archive = download(located["id"], into, located.get("link"), located.get("digest"))
        with opened(archive, whole=False) as (manifest, _):
            pass
        if differing := built_elsewhere(root, manifest):
            print(f"the archive of {source} stays packed, because its build had another {', '.join(differing)}")
            return None
        return archive, manifest
    except Exception as error:  # noqa: BLE001
        print(f"::warning::cannot read the archive of {source}: {type(error).__name__}: {error}")
        return None


def date_units(root: Path, ours: list[str]) -> None:
    """Date our units now, because cargo rebuilds a unit older than one it depends on.

    A third-party crate from main's archive, or from the rust-cache group a job restores
    after this, may have been compiled later than ours were. Cargo compares the two crates'
    fingerprints as well, so a different build of one still counts.
    """
    now = time.time()
    for member in ours:
        os.utime(destination(root, member), (now, now))


def restore(root: Path, archives: str, name: str) -> bool:
    """Restore a leg's units, and whether that includes the third-party ones.

    Our crates come from one archive, whose manifest then dates the checkout: the pull
    request's own last run's when that is nearest, and main's otherwise. Third-party units
    are main's either way.
    """
    started = time.monotonic()
    try:
        if archives == LOOK_UP:
            wanted = locate(links=False)["legs"].get(name)
        else:
            wanted = json.loads(archives or "null")
        if not wanted:
            print(f"no archive named {name} exists")
            return False
        with tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP")) as scratch:
            with concurrent.futures.ThreadPoolExecutor() as pool:
                loads = {
                    source: pool.submit(fetch, source, located, root, Path(scratch, str(located["id"])))
                    for source, located in wanted.items()
                }
            fetched = {source: load.result() for source, load in loads.items() if load.result()}
            downloaded = time.monotonic()
            if not fetched:
                return False
            chosen = nearest(root, {source: manifest for source, (_, manifest) in fetched.items()})
            archive, manifest = fetched[chosen]
            complete = manifest.get("complete")
            unpack(archive, root)
            third_party = manifest
            if chosen == PULL_REQUEST and MAIN in fetched:
                archive, below = fetched[MAIN]
                # An archive that does not list our units could bring back one built from other sources.
                if below.get("complete") and "ours" in below:
                    unpack(archive, root, without=frozenset(below["ours"]))
                    complete = True
                    third_party = below
            date_units(root, manifest.get("ours", []))
            changed = date_files(root, manifest["files"])
            date_patched(root, third_party["files"])
    # Every file keeps its checkout date until `date_files`, so a failure at any point
    # before it leaves cargo to rebuild each crate, and the job is only slower.
    except Exception as error:  # noqa: BLE001
        print(f"::warning::no compiled crates restored for {name}: {type(error).__name__}: {error}")
        return False
    print(
        f"downloaded in {downloaded - started:.1f} s, unpacked in {time.monotonic() - downloaded:.1f} s; "
        f"{len(changed)} package(s) differ from the build of {chosen}: {', '.join(sorted(changed)) or 'none'}"
    )
    # No package holds these, and a change to one can recompile any crate.
    current = tracked_blobs(root)
    if chosen == MAIN and not changed and all(manifest["files"].get(path) == current.get(path) for path in ROOT_INPUTS):
        print(CURRENT)
    return bool(complete)


def toolchain_name(root: Path, pinned_by: str) -> str:
    """The archive of the toolchain the file `pinned_by` names, for this runner's system."""
    pin = tomllib.loads((root / pinned_by).read_text(encoding="utf-8"))["toolchain"]["channel"]
    return f"{TOOLCHAIN_PREFIX}{pin}-{os.environ['RUNNER_OS']}-{os.environ['RUNNER_ARCH']}"


def save_toolchain(root: Path, archive: Path) -> int:
    """Archive the directory rustup installed the pinned toolchain into."""
    installed = Path(run("rustc", "--print", "sysroot", cwd=root).strip())
    with archive.open("wb") as out:
        tar = subprocess.Popen(["tar", "-C", installed.parent, "-cf", "-", installed.name], stdout=subprocess.PIPE)
        subprocess.run(["zstd", "-q", "-T0", "-12", "-c"], stdin=tar.stdout, stdout=out, check=True)
        if tar.wait():
            raise OSError(f"tar exited {tar.returncode} reading {installed}")
    return 0


def restore_toolchain(root: Path, toolchains: str, pinned_by: str) -> None:
    """Put main's archive of the pinned toolchain where rustup looks for it.

    rustup installs whatever is missing afterwards, so any failure here costs only time. The
    directory is renamed into place whole, because rustup takes one cut short for installed.
    """
    started = time.monotonic()
    try:
        name = toolchain_name(root, pinned_by)
        located = (json.loads(toolchains or "null") or {}).get(name)
        if located is None:
            print(f"no archive named {name} exists")
            return
        home = Path(os.environ.get("RUSTUP_HOME") or Path.home() / ".rustup")
        (home / "toolchains").mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=home) as scratch:
            archive = download(located["id"], Path(scratch), located.get("link"), located.get("digest"))
            downloaded = time.monotonic()
            unpacked = Path(scratch, "unpacked")
            unpacked.mkdir()
            with subprocess.Popen(["zstd", "-q", "-d", "-c", archive], stdout=subprocess.PIPE) as reader:
                subprocess.run(["tar", "-C", unpacked, "-xf", "-"], stdin=reader.stdout, check=True)
            if reader.returncode:
                raise OSError(f"zstd exited {reader.returncode}")
            (toolchain,) = unpacked.iterdir()
            place = home / "toolchains" / toolchain.name
            if place.exists():
                print(f"{toolchain.name} is already installed")
                return
            toolchain.rename(place)
    except Exception as error:  # noqa: BLE001
        print(f"::warning::rustup installs the toolchain itself: {type(error).__name__}: {error}")
        return
    print(
        f"{toolchain.name}: downloaded in {downloaded - started:.1f} s, unpacked in {time.monotonic() - downloaded:.1f} s"
    )


def background_log(task: str = "") -> Path:
    return Path(os.environ["RUNNER_TEMP"]) / f"ci-crate-snapshot{task}.log"


def detach(log: Path, *arguments: str) -> None:
    """Run this script in a process that outlives the step; `wait_for` waits for it."""
    with log.open("w") as out:
        process = subprocess.Popen(
            [sys.executable, __file__, *arguments],
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    log.with_suffix(".pid").write_text(str(process.pid))


def start(root: Path, archives: str, toolchains: str, name: str, pinned_by: str) -> int:
    """Restore the leg's archive in the background, and the toolchain `pinned_by` names if it names one."""
    detach(background_log(), "--root", str(root), "restore", "--name", name, "--archives", archives)
    if not pinned_by:
        return 0
    detach(
        background_log("-toolchain"),
        *("--root", str(root), "restore-toolchain", "--toolchains", toolchains, "--toolchain-file", pinned_by),
    )
    with Path(os.environ["GITHUB_ENV"]).open("a") as variables:
        variables.write(f"TOOLCHAIN_RESTORE_STARTED={pinned_by}\n")
    return 0


def wait_for(log: Path, marker: str, limit: float) -> tuple[str, bool]:
    """What a background process printed, and whether it got as far as `marker`; stops one that did not."""
    pid = int(log.with_suffix(".pid").read_text())
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline and marker not in log.read_text():
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    text = log.read_text()
    ended = marker in text
    if not ended:
        print(f"::warning::the background process did not finish within {limit:.0f} s, or died")
        with contextlib.suppress(ProcessLookupError):
            os.killpg(pid, signal.SIGKILL)
    return text, ended


def finish_toolchain(limit: float) -> int:
    text, _ = wait_for(background_log("-toolchain"), TOOLCHAIN_ENDED, limit)
    print(text, end="")
    return 0


def finish(limit: float) -> int:
    """Wait for the background restore, print what it printed, and say whether its archive was complete.

    A restore that runs past the limit is stopped before anything compiles, because a file
    it dated or unpacked later could belong to a crate cargo already looked at.
    """
    text, ended = wait_for(background_log(), RESTORED, limit)
    print(text.replace(RESTORED, "complete archive: "), end="")
    for name, holds in {"COMPLETE": f"{RESTORED}True" in text, "CURRENT": ended and CURRENT in text}.items():
        if holds:
            with Path(os.environ["GITHUB_ENV"]).open("a") as variables:
                variables.write(f"CRATE_SNAPSHOT_{name}=true\n")
    return 0


def finish_locate(limit: float) -> int:
    """Wait for the background lookup, and hand what it printed to the jobs that need it."""
    text, ended = wait_for(background_log("-locate"), LOOKUP_ENDED, limit)
    lines = text.splitlines()
    found = lines.pop(-2) if ended else ""
    print("\n".join(lines))
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as outputs:
        outputs.write(f"found={found}\n")
        if Path(os.environ["RUNNER_TEMP"], f"{SHARED_LINKS}.json").exists():
            outputs.write("asked=true\n")
    return 0


def main() -> int:
    if sys.argv[1:2] == ["cargo"]:
        return record_cargo(sys.argv[2:])
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    parser.add_argument("--root", type=Path, default=Path("."))
    commands = parser.add_subparsers(dest="command", required=True)
    saver = commands.add_parser("save")
    saver.add_argument("--name", required=True)
    saver.add_argument("--archive", type=Path, required=True)
    saver.add_argument("--tree", type=Path, help="keep every library under this directory")
    saver.add_argument(
        "--ours-only", action="store_true", help="after the leg itself ran: archive only our crates' units it used"
    )
    saver.add_argument(
        "--compiled", action="store_true", help="run nothing: archive the build a container left, the image's under target/ unless `--tree` names one"
    )
    saver.add_argument("--workflow", type=Path, default=Path(".github/workflows/ci.yml"))
    locator = commands.add_parser("locate")
    locator.add_argument("--background", action="store_true", help="return at once; `finish-locate` waits")
    locator.add_argument("--marked", action="store_true", help="say when the lookup ended")
    locate_finisher = commands.add_parser("finish-locate")
    locate_finisher.add_argument("--limit", type=float, default=60, help="seconds to wait for a background lookup")
    restorer = commands.add_parser("restore")
    restorer.add_argument("--archives", required=True, help=f"what `locate` printed for this leg, null or `{LOOK_UP}`")
    restorer.add_argument("--name", required=True)
    restorer.add_argument("--background", action="store_true", help="return at once; `finish` waits")
    finisher = commands.add_parser("finish")
    finisher.add_argument("--limit", type=float, default=90, help="seconds to wait for a background restore")
    toolchain_saver = commands.add_parser("save-toolchain")
    toolchain_saver.add_argument("--archive", type=Path, required=True)
    toolchain_namer = commands.add_parser("toolchain-name")
    toolchain_restorer = commands.add_parser("restore-toolchain")
    for reader in (restorer, toolchain_restorer):
        reader.add_argument("--toolchains", default="", help="the JSON `locate` printed for the toolchains")
    for reader in (restorer, toolchain_namer, toolchain_restorer):
        reader.add_argument("--toolchain-file", default="rust-toolchain.toml", help="names the toolchain")
    # rustup's own install takes about 10 s, so a slower restore is not worth waiting for.
    toolchain_finisher = commands.add_parser("finish-toolchain")
    toolchain_finisher.add_argument("--limit", type=float, default=15)
    args = parser.parse_args()
    if args.command == "save" and args.compiled and not args.tree:
        return save_compiled(args.root, args.name, args.archive, ours_only=args.ours_only)
    if args.command == "save-toolchain":
        return save_toolchain(args.root, args.archive)
    if args.command == "toolchain-name":
        print(toolchain_name(args.root, args.toolchain_file))
        return 0
    if args.command == "restore-toolchain":
        restore_toolchain(args.root, args.toolchains, args.toolchain_file)
        print(TOOLCHAIN_ENDED)
        return 0
    if args.command == "finish-toolchain":
        return finish_toolchain(args.limit)
    if args.command == "save":
        return save(
            args.root,
            args.workflow,
            args.name,
            args.archive,
            args.tree,
            ours_only=args.ours_only,
            compiled=args.compiled,
        )
    if args.command == "restore":
        if args.background:
            return start(args.root, args.archives, args.toolchains, args.name, args.toolchain_file)
        print(f"{RESTORED}{restore(args.root, args.archives, args.name)}")
        return 0
    if args.command == "finish":
        return finish(args.limit)
    if args.command == "finish-locate":
        return finish_locate(args.limit)
    if args.background:
        detach(background_log("-locate"), "--root", str(args.root), "locate", "--marked")
        return 0
    print(json.dumps(None if prose_only(args.root) else locate()))
    if args.marked:
        print(LOOKUP_ENDED)
    return 0


if __name__ == "__main__":
    sys.exit(main())
