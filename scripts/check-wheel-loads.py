#!/usr/bin/env python3
"""Loads the native extension of each wheel given, under the running interpreter.

THE CRITERION: exit 0 when every wheel's `scp_sdk/_scp_core` extension loads and
initializes in this process, and exit 1, naming the wheel and the loader's error, when
one does not load or a wheel holds no such extension.

CI runs it inside the pypa manylinux_2_28 image with each wheel's own interpreter, so a
wheel whose extension needs a glibc symbol newer than 2.28 fails here: the dynamic
loader refuses the extension before its init function runs (persistence spec §17.6, the
exit handler's thread token). It loads the extension alone, from a temporary
directory, so the check needs none of the package's Python dependencies.

Usage: python check-wheel-loads.py WHEEL...
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import sys
import tempfile
import zipfile
from pathlib import Path

MODULE = "scp_sdk._scp_core"


def load(wheel: Path) -> str | None:
    """Loads `wheel`'s extension; returns why it did not load, or None."""
    with zipfile.ZipFile(wheel) as archive:
        members = [
            name
            for name in archive.namelist()
            if name.startswith("scp_sdk/_scp_core") and name.endswith((".so", ".pyd"))
        ]
        if len(members) != 1:
            return f"expected one scp_sdk/_scp_core extension, found {members}"
        with tempfile.TemporaryDirectory() as scratch:
            path = archive.extract(members[0], scratch)
            loader = importlib.machinery.ExtensionFileLoader(MODULE, path)
            spec = importlib.util.spec_from_file_location(MODULE, path, loader=loader)
            if spec is None:
                return "no module spec for the extension"
            try:
                module = importlib.util.module_from_spec(spec)
                loader.exec_module(module)
            except ImportError as error:
                return str(error)
    return None


def main(wheels: list[str]) -> int:
    if not wheels:
        print("FAIL: no wheel given")
        return 1
    failed = 0
    for wheel in wheels:
        try:
            reason = load(Path(wheel))
        except (OSError, zipfile.BadZipFile) as error:
            reason = f"cannot read the wheel: {error}"
        if reason is None:
            print(f"OK: {wheel} loads under Python {sys.version.split()[0]}")
        else:
            print(f"FAIL: {wheel}: {reason}")
            failed = 1
    return failed


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
