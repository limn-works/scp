#!/usr/bin/env python3
"""Date every file under the given paths by its content, so that a restored Swift build is reused.

Usage: ci-date-by-content.py PATH...
       ci-date-by-content.py --save RECORD HEADER_PATH...
       ci-date-by-content.py --match RECORD HEADER_PATH...

A checkout dates every file now, and the Swift compiler skips a source file only when the
file's modification time is the one its last build recorded. This script derives the time
from the file's SHA-256, so the run that saved a build and the run that restores it give
one content one time, and a file whose content differs gets another time and compiles again.

A time lies between 2001 and 2009, with 58 bits of the digest in it. The compiler treats a
header or module newer than the last build as changed, whatever its recorded time was, and one
that is older as unchanged. The first form is therefore for Swift sources and manifests alone.

The other two forms date the headers of the bridge library, which each run generates again.
The run that saves a build writes the digest of each header to RECORD, inside the build, with
`--save`. The run that restores it passes `--match`: a header with the recorded digest gets
the time of its content, and every other one is dated now, so what imports it compiles again.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path

EPOCH = 978307200
SECONDS = 1 << 28
NANOSECONDS = 1_000_000_000


def content_time(content: bytes) -> int:
    """The modification time, in nanoseconds, that stands for `content`."""
    digest = int.from_bytes(hashlib.sha256(content).digest(), "big")
    seconds, rest = digest % SECONDS, digest // SECONDS
    return (EPOCH + seconds) * NANOSECONDS + rest % NANOSECONDS


def files_under(paths: list[Path]) -> list[Path]:
    found = [path for root in paths for path in ([root] if root.is_file() else sorted(root.rglob("*")))]
    return [path for path in found if path.is_file() and not path.is_symlink()]


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    form = parser.add_mutually_exclusive_group()
    form.add_argument("--save", type=Path, metavar="RECORD")
    form.add_argument("--match", type=Path, metavar="RECORD")
    parser.add_argument("paths", nargs="+", type=Path)
    options = parser.parse_args(arguments)
    if missing := [path for path in options.paths if not path.exists()]:
        print(f"::error::{missing[0]} does not exist", file=sys.stderr)
        return 1
    contents = {path: path.read_bytes() for path in files_under(options.paths)}
    digests = {path.as_posix(): hashlib.sha256(content).hexdigest() for path, content in contents.items()}
    recorded = digests
    if options.save:
        options.save.parent.mkdir(parents=True, exist_ok=True)
        options.save.write_text(json.dumps(digests))
    if options.match:
        recorded = json.loads(options.match.read_text()) if options.match.is_file() else {}
    now = time.time_ns()
    dated = 0
    for path, content in contents.items():
        same = recorded.get(path.as_posix()) == digests[path.as_posix()]
        stamp = content_time(content) if same else now
        os.utime(path, ns=(stamp, stamp))
        dated += same
    print(f"dated {dated} file(s) by content and {len(contents) - dated} now")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
