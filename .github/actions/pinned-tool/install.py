#!/usr/bin/env python3
"""Install a pinned tool from an archive checked against a pinned digest.

`action.yml` beside this file is the one caller in CI. The argument names a tool in
PINS; the script picks the archive for the runner's OS and CPU, downloads it through
`.github/actions/lib/verified_download.py` (size and SHA-256 must match, a mismatch is
retried, and the step fails naming the tool and URL when every attempt mismatches), and
only then unpacks it.

WHY NOT THE UPSTREAM SETUP ACTIONS. oven-sh/setup-bun@v2 (src/action.ts:182-183),
ilammy/setup-nasm@v1 (index.js:65-76), wasm-pack 0.15.2 (src/install/mod.rs:121-163
fetches wasm-opt and, at a version PATH lacks, wasm-bindgen), PyO3/maturin-action@v1 (src/index.ts:550-556),
actions/setup-python@v5 (src/install-python.ts:133-139) and github/codeql-action/init
(src/tools-download.ts:117 at v4) each unpack what `@actions/tool-cache`'s downloadTool
returned, with no digest comparison. `cargo install <crate>` checks the crate only
against the checksum the crates.io index serves beside it, which pins nothing.

THREE KINDS OF PIN.
  PINS     an executable archive: the members are unpacked into a bin directory that
           goes on PATH, or a python-versions package installs itself into the tool
           cache.
  BUNDLES  a file handed to the next step as published: the step output `path` names
           the checked file. github/codeql-action/init takes the CodeQL bundle through
           its `tools:` input this way, so it downloads nothing itself.
  CRATES   a crate's source: the checked `.crate` is unpacked and `path` names its
           directory, for `cargo install --locked --path`. The crate ships its
           Cargo.lock, whose checksums cargo checks every dependency against, so the
           pin covers the crate and everything it builds.

WHERE EACH DIGEST COMES FROM.
  bun      SHASUMS256.txt in the oven-sh/bun release the version names, which agrees
           with the digest GitHub records for each asset.
  nasm     www.nasm.us publishes no checksum; the digest is the SHA-256 of the archive
           as fetched from www.nasm.us and from setup-nasm's GitHub mirror on
           2026-11-02, which agreed.
  wasm-opt the `.sha256` file WebAssembly/binaryen publishes beside each release asset,
           which the archive fetched on 2026-11-03 matched.
  maturin  the SHA-256 GitHub records for each PyO3/maturin release asset
           (`gh api repos/PyO3/maturin/releases/tags/<tag>`, field `digest`).
  swiftformat, swiftlint
           the same GitHub-recorded digest for the nicklockwood/SwiftFormat and
           realm/SwiftLint release assets, which the archives fetched on 2026-12-19
           matched.
  cargo-shear
           the SHA-256 of the Boshen/cargo-shear release asset as fetched on 2026-12-27.
  codeql   the same GitHub-recorded digest for each asset of the bundle release the
           pinned init action links (codeql-bundle-v2.27.4 for init v4.39.2).
  crates   the checksum crates.io records for the version, which the downloaded
           `.crate` matched on 2026-11-03.
  python   the same GitHub-recorded digest for the actions/python-versions asset where
           GitHub records one (3.10.22 for Linux); the 3.10.11 macOS and Windows
           assets predate GitHub's digests, so theirs is the SHA-256 of the asset as
           fetched on 2026-11-02. The pip and certifi wheels carry the SHA-256 PyPI
           publishes for them.

PYTHON 3.10. No runner image caches CPython 3.10 (actions/runner-images
images/*/toolsets/toolset-*.json list 3.11 and later), so actions/setup-python
downloads it on every run. This script installs the same actions/python-versions
package setup-python would, by running the setup.sh or setup.ps1 inside it, into
$RUNNER_TOOL_CACHE/Python; `.github/actions/toolcache-setup` then finds it there.
Each setup script ends with `pip install --upgrade --force-reinstall pip`, and the
macOS one runs "Install Certificates.command", which installs certifi; both would fetch
from PyPI unchecked, so the script runs with PIP_NO_INDEX=1 and PIP_FIND_LINKS naming a
directory holding only the pinned, checked pip and certifi wheels.

maturin goes into $RUNNER_TEMP/maturin. Job python-wheels-linux in build-matrix.yml
mounts the binary from there into its manylinux container.
"""

from __future__ import annotations

import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from verified_download import InstallError, download_verified


class Archive(NamedTuple):
    url: str
    size: int
    sha256: str
    # Paths inside the archive of the executables to install, each placed flat in the
    # tool's bin directory. Empty for a python-versions package, which installs itself.
    members: tuple[str, ...] = ()


# Bun 1.3.9's wasm interpreter corrupts a running module on Linux x64 about once in 350
# runs of the browser client's exchange and smoke tests: a trap the module cannot raise,
# or a segfault (oven-sh/bun#17841). 1.5.0 failed none of 1688 such runs. `.mise.toml`
# names the same version.
BUN_VERSION = "1.5.0"
NASM_VERSION = "2.16.01"
MATURIN_VERSION = "1.16.0"
MATURIN_URL = f"https://github.com/PyO3/maturin/releases/download/v{MATURIN_VERSION}/"
PYTHON_VERSIONS_URL = "https://github.com/actions/python-versions/releases/download/"
# wasm-pack runs this wasm-opt in place of the binaryen version_130 it would download
# (src/install/mod.rs:218 at 0.15.2).
BINARYEN_VERSION = "version_133"
CODEQL_URL = "https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.4/"
# The `Swift / lint + format` job in ci.yml lints with these. A formatter or linter
# release can add a rule that fails unchanged code, so the job runs the pinned
# versions, not whatever Homebrew or the runner image has.
SWIFTFORMAT_VERSION = "0.64.8"
SWIFTLINT_VERSION = "0.65.1"

# (tool, runner OS, CPU) -> archive.
PINS: dict[tuple[str, str, str], Archive] = {
    ("bun", "Linux", "X64"): Archive(
        f"https://github.com/oven-sh/bun/releases/download/bun-v{BUN_VERSION}/bun-linux-x64.zip",
        79855488,
        "a88270d43012c3dd0bf41f1977af753851c383b179c889ae1dba822c43533b8e",
        ("bun-linux-x64/bun",),
    ),
    # The build for x64 CPUs without AVX2; select() picks it the way setup-bun did
    # (src/utils.ts:106-111 at v2: no `avx2` in /proc/cpuinfo).
    ("bun", "Linux", "X64-baseline"): Archive(
        f"https://github.com/oven-sh/bun/releases/download/bun-v{BUN_VERSION}/bun-linux-x64-baseline.zip",
        79855524,
        "95e57eecbe15d4570b0353bad0e9eee33656c8a4e533aee867781adbe2da701d",
        ("bun-linux-x64-baseline/bun",),
    ),
    ("nasm", "Windows", "X64"): Archive(
        f"https://www.nasm.us/pub/nasm/releasebuilds/{NASM_VERSION}/win64/nasm-{NASM_VERSION}-win64.zip",
        506056,
        "029eed31faf0d2c5f95783294432cbea6c15bf633430f254bb3c1f195c67ca3a",
        (f"nasm-{NASM_VERSION}/nasm.exe", f"nasm-{NASM_VERSION}/ndisasm.exe"),
    ),
    ("maturin", "Linux", "X64"): Archive(
        MATURIN_URL + "maturin-x86_64-unknown-linux-musl.tar.gz",
        10440643,
        "804add817bf3b8a3760324ace2e2c39c345f7a99b3ace1296aeed1abc3a1d8c4",
        ("maturin",),
    ),
    # build-matrix.yml job python-wheels-linux mounts this static binary into the
    # manylinux image of an arm64 runner.
    ("maturin", "Linux", "ARM64"): Archive(
        MATURIN_URL + "maturin-aarch64-unknown-linux-musl.tar.gz",
        9863420,
        "7b7321340805f90d65f138ba8831c789b706086153f1cfb97d915c5ac6ad6c4d",
        ("maturin",),
    ),
    ("maturin", "macOS", "ARM64"): Archive(
        MATURIN_URL + "maturin-aarch64-apple-darwin.tar.gz",
        9194641,
        "1abe6c9d188b674103a4c3d9bbaa6817cc45c4b7e2ecd5908643624ff5cbf657",
        ("maturin",),
    ),
    ("maturin", "macOS", "X64"): Archive(
        MATURIN_URL + "maturin-x86_64-apple-darwin.tar.gz",
        9969248,
        "ef7dd01584717c0ebf49b9a2aedf49a6586d17543adb2e8f08577af7d987a525",
        ("maturin",),
    ),
    ("maturin", "Windows", "X64"): Archive(
        MATURIN_URL + "maturin-x86_64-pc-windows-msvc.zip",
        9794754,
        "ca9fa03d2b37bbfc2851a62a787f1b6948b33ebd9cc6856376244a340377961b",
        ("maturin.exe",),
    ),
    # wasm-pack runs the first wasm-opt on PATH (src/wasm_opt.rs at 0.15.2), so with this
    # one there it downloads none. The Linux binary is static.
    ("wasm-opt", "Linux", "X64"): Archive(
        f"https://github.com/WebAssembly/binaryen/releases/download/{BINARYEN_VERSION}/"
        f"binaryen-{BINARYEN_VERSION}-x86_64-linux.tar.gz",
        111200018,
        "2dc9c7813f5375db93d96ead4b78222fcc3e2677bbb832297af4797782a37489",
        (f"binaryen-{BINARYEN_VERSION}/bin/wasm-opt",),
    ),
    ("cargo-shear", "Linux", "X64"): Archive(
        "https://github.com/Boshen/cargo-shear/releases/download/v1.14.1/cargo-shear-x86_64-unknown-linux-gnu.tar.gz",
        1527599,
        "282df08ba38e7fb2156d4e40bfd70bb9269c9c0563431d7865594ffcd422bb91",
        ("cargo-shear",),
    ),
    # Universal macOS binaries.
    ("swiftformat", "macOS", "ARM64"): Archive(
        "https://github.com/nicklockwood/SwiftFormat/releases/download/"
        f"{SWIFTFORMAT_VERSION}/swiftformat.zip",
        3129802,
        "0e72c4bbd35c795723fcb1d9baf672eecac1a9569fed1bd8afc2f79f0c0ce67b",
        ("swiftformat",),
    ),
    ("swiftlint", "macOS", "ARM64"): Archive(
        "https://github.com/realm/SwiftLint/releases/download/"
        f"{SWIFTLINT_VERSION}/portable_swiftlint.zip",
        11952647,
        "c1e429b0599cf1b516f369a2d9ec04eaf0e436f3c12b637df8851fa52ff694d0",
        ("swiftlint",),
    ),
    ("python3.10", "Linux", "X64"): Archive(
        PYTHON_VERSIONS_URL
        + "3.10.22-36876129702/python-3.10.22-linux-24.04-x64.tar.gz",
        64577634,
        "4c96c0e9380150d436c38be322bafa04a5632db7eb2def147b7553ed7e88fd16",
    ),
    ("python3.10", "macOS", "ARM64"): Archive(
        PYTHON_VERSIONS_URL + "3.10.11-11114431484/python-3.10.11-darwin-arm64.tar.gz",
        40749885,
        "ee7efaad2965fa5076c9686899f5b599a8b0131d1404035b76b31de0dd9d35fb",
    ),
    ("python3.10", "Windows", "X64"): Archive(
        PYTHON_VERSIONS_URL + "3.10.11-11114431484/python-3.10.11-win32-x64.zip",
        28756669,
        "c7c029492644331f01facb97382d1f145882b162d920f6b58b297af22bf459c4",
    ),
}

# The only distributions the python-versions setup scripts may install from PyPI.
WHEELS = (
    Archive(
        "https://files.pythonhosted.org/packages/07/25/"
        "ee8c38ae72d66b844ce8eb9711ba905dba21ca1a8a0c960057c41cd23337/"
        "pip-26.3-py3-none-any.whl",
        1950951,
        "f3b60b20ffaadd4415ed7957212a38ac63fa4c5fa375bd0f4a797777940fad13",
    ),
    Archive(
        "https://files.pythonhosted.org/packages/32/d1/"
        "a3652fe2c19134d0d15922177821d863cbd7e842d53a21bbe7e8e3a1b5ac/"
        "certifi-2026.10.23-py3-none-any.whl",
        135082,
        "e9b54de76e530bb6cf0ccd036787103acb58fd42ba930ea8bf948ddbaa2f61d1",
    ),
)

# (tool, runner OS, CPU) -> a file the next step reads. Each CodeQL tool is the bundle
# for one `languages:` value of .github/workflows/codeql.yml.
BUNDLES: dict[tuple[str, str, str], Archive] = {
    ("codeql-javascript-typescript", "Linux", "X64"): Archive(
        CODEQL_URL + "codeql-bundle-javascript-linux64.tar.zst",
        136296871,
        "082e798c97831283a2a5f69e9198c51270e5767013d5333daeeab6520af9ce72",
    ),
    ("codeql-python", "Linux", "X64"): Archive(
        CODEQL_URL + "codeql-bundle-python-linux64.tar.zst",
        111263054,
        "d862cb11aff035988f178703b69751be072f2aa7e76616f16bb725a207b50b7d",
    ),
    ("codeql-rust", "Linux", "X64"): Archive(
        CODEQL_URL + "codeql-bundle-rust-linux64.tar.zst",
        98269325,
        "1c2f867094b80e43c9a0e511090e57e0ea3bf107600b4b3763c52b9020b4ec4b",
    ),
}

# tool -> its crate's source, on every runner.
CRATES: dict[str, Archive] = {
    "cargo-fuzz": Archive(
        "https://static.crates.io/crates/cargo-fuzz/cargo-fuzz-0.13.2.crate",
        42552,
        "5acfd01930e49823e58c30dd8012d3338a620377d7c7d4cc140ca4b2169400e2",
    ),
    "cargo-llvm-lines": Archive(
        "https://static.crates.io/crates/cargo-llvm-lines/cargo-llvm-lines-0.4.48.crate",
        17472,
        "9e55b5486943f5842313e04e3a22ee51c301784dec1101087a88cc5c145930eb",
    ),
}


def extract(archive: Path, members: tuple[str, ...], bin_dir: Path) -> None:
    """Copy each member out of archive into bin_dir, executable."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    for member in members:
        target = bin_dir / Path(member).name
        if zipfile.is_zipfile(archive):
            with zipfile.ZipFile(archive) as z, z.open(member) as src:
                target.write_bytes(src.read())
        else:
            with tarfile.open(archive) as t:
                src = t.extractfile(member)
                if src is None:
                    raise InstallError(f"{archive.name} has no file {member}")
                target.write_bytes(src.read())
        target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def append(variable: str, line: str) -> None:
    with open(os.environ[variable], "a") as out:
        out.write(line + "\n")


def bin_dir_for(tool: str) -> Path:
    if tool == "bun":
        # Where oven-sh/setup-bun put it.
        return Path.home() / ".bun" / "bin"
    return Path(os.environ["RUNNER_TEMP"], tool)


def file_name(url: str) -> str:
    return url.rsplit("/", 1)[1]


def install_python_package(archive: Path, downloads: Path) -> None:
    """Unpack a python-versions package and run its setup script against pinned wheels."""
    wheelhouse = downloads / "wheelhouse"
    wheelhouse.mkdir()
    for wheel in WHEELS:
        name = file_name(wheel.url)
        download_verified(name, wheel.url, wheel.size, wheel.sha256, wheelhouse / name)
    package = downloads / "package"
    package.mkdir()
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as z:
            z.extractall(package)
        command = ["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive"]
        command += ["-ExecutionPolicy", "Unrestricted", "-File", "setup.ps1"]
    else:
        with tarfile.open(archive) as t:
            t.extractall(package, filter="data")
        command = ["bash", "./setup.sh"]
    env = dict(os.environ, PIP_NO_INDEX="1", PIP_FIND_LINKS=str(wheelhouse))
    subprocess.run(command, cwd=package, env=env, check=True)


def runner_platform(tool: str) -> tuple[str, str]:
    """The (runner OS, CPU) key of PINS for tool on this runner."""
    system, cpu = os.environ.get("RUNNER_OS", ""), os.environ.get("RUNNER_ARCH", "")
    if tool == "bun" and (system, cpu) == ("Linux", "X64"):
        cpuinfo = Path("/proc/cpuinfo")
        if not (cpuinfo.is_file() and "avx2" in cpuinfo.read_text()):
            cpu = "X64-baseline"
    return system, cpu


def hand_over(tool: str, archive: Archive, unpack: bool) -> int:
    """Download a BUNDLES or CRATES pin and name it in the step output `path`."""
    target = Path(os.environ["RUNNER_TEMP"], "pinned-tool", tool)
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    path = target / file_name(archive.url)
    download_verified(tool, archive.url, archive.size, archive.sha256, path)
    if unpack:
        with tarfile.open(path) as t:
            t.extractall(target, filter="data")
        path.unlink()
        path = target / file_name(archive.url).removesuffix(".crate")
        if not (path / "Cargo.lock").is_file():
            raise InstallError(f"{file_name(archive.url)} carries no Cargo.lock")
    append("GITHUB_OUTPUT", f"path={path}")
    print(f"{tool}: checked {file_name(archive.url)}, at {path}")
    return 0


def main(tool: str) -> int:
    if tool in CRATES:
        return hand_over(tool, CRATES[tool], unpack=True)
    runner = runner_platform(tool)
    if (tool, *runner) in BUNDLES:
        return hand_over(tool, BUNDLES[(tool, *runner)], unpack=False)
    archive = PINS.get((tool, *runner))
    if archive is None:
        raise InstallError(
            f"no pin in {__file__} for {tool} on {runner[0]} {runner[1]} "
            f"(machine {platform.machine()})"
        )
    with tempfile.TemporaryDirectory() as temp:
        downloads = Path(temp)
        path = downloads / file_name(archive.url)
        download_verified(tool, archive.url, archive.size, archive.sha256, path)
        if not archive.members:
            install_python_package(path, downloads)
            print(f"{tool}: installed {file_name(archive.url)} into the tool cache")
            return 0
        bin_dir = bin_dir_for(tool)
        if bin_dir.exists():
            shutil.rmtree(bin_dir)
        extract(path, archive.members, bin_dir)
    if tool == "bun":
        (bin_dir / "bunx").symlink_to(bin_dir / "bun")
    append("GITHUB_PATH", str(bin_dir))
    print(f"{tool}: installed {', '.join(archive.members)} to {bin_dir}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1]))
    except (InstallError, subprocess.CalledProcessError) as error:
        print(f"::error::{sys.argv[1]}: {error}")
        sys.exit(1)
