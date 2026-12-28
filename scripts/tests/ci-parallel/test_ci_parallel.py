"""Cases for scripts/ci-parallel.py."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "ci-parallel.py"


def run(*commands: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, SCRIPT, *commands], capture_output=True, text=True, check=False, timeout=60)


class Parallel(unittest.TestCase):
    def test_every_command_passing_passes(self):
        ended = run("echo one", "echo two >&2")
        self.assertEqual(ended.returncode, 0)
        for line in ("one", "two", "2 commands passed"):
            self.assertIn(line, ended.stdout.splitlines())

    def test_one_failure_fails_and_the_others_still_run(self):
        ended = run("exit 3", "sleep 0.2; echo late")
        self.assertEqual(ended.returncode, 1)
        self.assertIn("late", ended.stdout.splitlines())
        self.assertEqual(ended.stdout.splitlines()[-1], "::error::exit 3: exit 3")

    def test_a_failure_inside_a_command_fails_it(self):
        for command in ("false; true", "false | true", 'echo "$absent_variable"'):
            with self.subTest(command):
                self.assertEqual(run(command, "true").returncode, 1)

    def test_the_commands_run_at_once(self):
        with tempfile.TemporaryDirectory() as scratch:
            # Each waits for the file the other writes, so one after the other never ends.
            wait = "touch {0}; until [ -e {1} ]; do sleep 0.01; done"
            ended = run(wait.format(f"{scratch}/a", f"{scratch}/b"), wait.format(f"{scratch}/b", f"{scratch}/a"))
        self.assertEqual(ended.returncode, 0)

    def test_no_command_is_an_error(self):
        self.assertEqual(run().returncode, 2)


if __name__ == "__main__":
    unittest.main()
