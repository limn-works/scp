"""Cases for scripts/ci-date-by-content.py."""

import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[2] / "ci-date-by-content.py"


class DateByContent(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = pathlib.Path(scratch.name)

    def date(self, *paths: str) -> int:
        command = [sys.executable, str(SCRIPT), *(str(self.root / path) for path in paths)]
        return subprocess.run(command, capture_output=True, check=False).returncode

    def write(self, name: str, content: bytes) -> pathlib.Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path

    def test_one_content_has_one_time_and_another_content_another(self):
        first = self.write("checkout/deep/A.swift", b"let a = 1")
        self.assertEqual(self.date("checkout"), 0)
        recorded = first.stat().st_mtime_ns
        self.assertLess(recorded, (time.time() - 86400) * 1e9)

        again = self.write("later/A.swift", b"let a = 1")
        edited = self.write("later/B.swift", b"let a = 2")
        os.utime(edited, ns=(recorded, recorded))
        self.assertEqual(self.date("later"), 0)
        self.assertEqual(again.stat().st_mtime_ns, recorded)
        self.assertNotEqual(edited.stat().st_mtime_ns, recorded)

    def test_dates_a_file_named_itself_and_no_other(self):
        named, other = self.write("Package.swift", b"1"), self.write("Headers/ScpFFI.h", b"1")
        os.utime(other, (1000, 1000))
        self.assertEqual(self.date("Package.swift"), 0)
        self.assertLess(named.stat().st_mtime, time.time() - 86400)
        self.assertEqual(other.stat().st_mtime, 1000)

    def test_fails_on_a_path_that_does_not_exist(self):
        self.assertEqual(self.date("missing"), 1)
        self.assertEqual(self.date(), 2)


if __name__ == "__main__":
    unittest.main()
