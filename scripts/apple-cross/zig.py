#!/usr/bin/env python3
"""Compile a C file for Apple silicon on a Linux x64 machine: `cc` and `ar` for cargo build scripts.

bindings/swift/build-xcframework.sh points CC, AR and the linker for aarch64-apple-darwin at
the scripts beside this file, which pass their own name as the first argument. They are
files and not symbolic links, because scripts/ci-crate-snapshot.py compiles every crate of
every job again when a link in the checkout is new or changed. The C code of `ring` and
SQLCipher is all they compile, and only in a job that restored neither, so the first call
fetches zig and no other job pays for it.
zig carries the open-source headers of macOS. The `include` directory beside this file
holds the two SQLCipher also reads that zig lacks.

Nothing here links, so no Apple library or SDK is needed: the Mac that runs the Swift tests
links the archive with Apple's own linker. Two dependencies, z-base-32 and redb, also declare
a dylib that nothing loads, and `no-linker` writes a line of text in place of each. The
XCFramework a release ships is compiled on a Mac from start to finish and never reaches
this file.
"""

from __future__ import annotations

import fcntl
import os
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / ".github/actions/lib"))
from verified_download import InstallError, download_verified  # noqa: E402

VERSION = "0.17.1"
# The wheel the zig project publishes on PyPI, with the size and SHA-256 PyPI records.
WHEEL = (
    "https://files.pythonhosted.org/packages/59/e3/2a34676370a11c36b7cd04ffb2439c1089c0530cf4b01408c77cf7f8d9c3/"
    f"ziglang-{VERSION}-py3-none-manylinux_2_12_x86_64.manylinux2010_x86_64.musllinux_1_1_x86_64.whl"
)
SIZE = 101083562
SHA256 = "ea6cc5d87b033cf0aedfbc8f9549a908cae6c50ac31f1698188fa48a74524b54"


def zig() -> Path:
    """The zig program, fetched by the first of the build scripts that run at once."""
    base = Path(os.environ.get("RUNNER_TEMP") or Path.home() / ".cache")
    home = base / f"scp-zig-{VERSION}"
    program = home / "ziglang/zig"
    if program.exists():
        return program
    base.mkdir(parents=True, exist_ok=True)
    with (base / f"scp-zig-{VERSION}.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not program.exists():
            wheel, unpacked = base / f"scp-zig-{VERSION}.whl", base / f"scp-zig-{VERSION}.{os.getpid()}"
            # The build script that calls this reads its standard output.
            stdout, sys.stdout = sys.stdout, sys.stderr
            try:
                download_verified("zig", WHEEL, SIZE, SHA256, wheel)
            finally:
                sys.stdout = stdout
            with zipfile.ZipFile(wheel) as archive:
                archive.extractall(unpacked)
            wheel.unlink()
            (unpacked / "ziglang/zig").chmod(0o755)
            unpacked.rename(home)
    return program


def command(tool: str, arguments: list[str]) -> list[str]:
    """zig's arguments for one call of `tool`."""
    if tool == "ar":
        return ["ar", *arguments]
    # zig names the target its own way, and stops a program at undefined behaviour unless
    # told otherwise, which Apple's compiler does not.
    kept = [word for word in arguments if not word.startswith(("--target=", "-mmacosx-version-min="))]
    return ["cc", "-target", "aarch64-macos.11.0", "-fno-sanitize=all", *kept, "-idirafter", str(HERE / "include")]


def main() -> int:
    tool, arguments = sys.argv[1], sys.argv[2:]
    if tool == "no-linker":
        output = Path(arguments[arguments.index("-o") + 1])
        output.write_text("scripts/apple-cross/zig.py links nothing, so this is no library.\n")
        return 0
    try:
        program = zig()
    except InstallError as problem:
        print(f"::error::{problem}", file=sys.stderr)
        return 1
    os.execv(program, [str(program), *command(tool, arguments)])


if __name__ == "__main__":
    sys.exit(main())
