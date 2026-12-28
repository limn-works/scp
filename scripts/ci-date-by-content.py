#!/usr/bin/env python3
"""Date every file under the given paths by its content, so that a restored Swift build is reused.

Usage: ci-date-by-content.py PATH...

A checkout dates every file now, and the Swift compiler skips a source file only when the
file's modification time is the one its last build recorded. This script derives the time
from the file's SHA-256, so the run that saved a build and the run that restores it give
one content one time, and a file whose content differs gets another time and compiles again.

A time lies between 2001 and 2009, with 58 bits of the digest in it. The compiler treats a
header or module newer than the last build as changed, whatever its recorded time was, so
name only Swift sources and manifests here and never a generated header.
"""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

EPOCH = 978307200
SECONDS = 1 << 28
NANOSECONDS = 1_000_000_000


def content_time(content: bytes) -> int:
    """The modification time, in nanoseconds, that stands for `content`."""
    digest = int.from_bytes(hashlib.sha256(content).digest(), "big")
    seconds, rest = digest % SECONDS, digest // SECONDS
    return (EPOCH + seconds) * NANOSECONDS + rest % NANOSECONDS


def main(arguments: list[str]) -> int:
    if not arguments:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    dated = 0
    for argument in arguments:
        root = Path(argument)
        if not root.exists():
            print(f"::error::{argument} does not exist", file=sys.stderr)
            return 1
        for path in [root] if root.is_file() else root.rglob("*"):
            if path.is_file() and not path.is_symlink():
                stamp = content_time(path.read_bytes())
                os.utime(path, ns=(stamp, stamp))
                dated += 1
    print(f"dated {dated} file(s) by content")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
