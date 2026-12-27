"""Cases for scripts/compare-toolchain-results.py, run by run-tests.sh beside this file."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from xml.sax.saxutils import quoteattr

SCRIPT = Path(__file__).resolve().parents[3] / "scripts/compare-toolchain-results.py"
BASE = {"a::one": "passed", "a::two": "passed", "a::skip": "ignored"}


def write_run(
    root: Path, toolchain: str, tests: dict[str, str], leg: str = "leg"
) -> Path:
    """Writes one run's two files. `unreported` lists a selected test with no outcome."""
    directory = root / f"{toolchain}-{leg}"
    directory.mkdir()
    cases = {
        name: {
            "ignored": outcome == "ignored",
            "filter-match": {
                "status": "mismatch" if outcome in ("ignored", "excluded") else "matches"
            },
        }
        for name, outcome in tests.items()
    }
    listing = {"rust-suites": {"krate": {"testcases": cases}}}
    (directory / "list.json").write_text(json.dumps(listing))
    body = "".join(
        f"<testcase name={quoteattr(name)}>"
        + ("<failure/>" if outcome == "failed" else "")
        + "</testcase>"
        for name, outcome in tests.items()
        if outcome in ("passed", "failed")
    )
    (directory / "junit.xml").write_text(
        f'<testsuites><testsuite name="krate">{body}</testsuite></testsuites>'
    )
    return directory


class Compare(unittest.TestCase):
    """Each case writes two runs and reads the script's exit status and output."""

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def compare(self, *legs: str) -> tuple[int, str]:
        """Runs the script over `legs`, or over `leg` when none is named."""
        done = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.root), *(legs or ("leg",))],
            capture_output=True,
            text=True,
            check=False,
        )
        return done.returncode, done.stdout

    def differs(self, nightly: dict[str, str], expected: str) -> None:
        """Asserts that `nightly` against BASE fails with `expected` in the output."""
        write_run(self.root, "shipping", BASE)
        write_run(self.root, "nightly", nightly)
        status, output = self.compare()
        self.assertEqual(status, 1, output)
        self.assertIn(expected, output)

    def test_equal_runs_pass(self) -> None:
        write_run(self.root, "shipping", BASE)
        write_run(self.root, "nightly", BASE)
        self.assertEqual(
            self.compare(), (0, "leg: 3 tests, the same results on both compilers\n")
        )

    def test_a_failure_on_one_side_is_a_difference(self) -> None:
        self.differs({**BASE, "a::two": "failed"}, "shipping passed, nightly failed")

    def test_a_test_missing_from_one_build_is_a_difference(self) -> None:
        nightly = {k: v for k, v in BASE.items() if k != "a::two"}
        self.differs(nightly, "a::two: shipping passed, nightly not in the build")

    def test_a_test_only_the_nightly_builds_is_a_difference(self) -> None:
        self.differs(
            {**BASE, "a::new": "passed"}, "shipping not in the build, nightly passed"
        )

    def test_a_test_ignored_on_one_side_is_a_difference(self) -> None:
        self.differs({**BASE, "a::two": "ignored"}, "nightly ignored")

    def test_a_test_with_no_outcome_is_a_difference(self) -> None:
        self.differs({**BASE, "a::two": "unreported"}, "nightly no outcome")

    def test_the_same_failure_on_both_sides_fails(self) -> None:
        both = {**BASE, "a::two": "failed"}
        write_run(self.root, "shipping", both)
        write_run(self.root, "nightly", both)
        status, output = self.compare()
        self.assertEqual(status, 1, output)
        self.assertIn("shipping failed, nightly failed", output)

    def test_a_missing_run_is_bad_input(self) -> None:
        write_run(self.root, "shipping", BASE)
        self.assertEqual(self.compare()[0], 2)

    def test_a_missing_report_is_bad_input(self) -> None:
        write_run(self.root, "shipping", BASE)
        (write_run(self.root, "nightly", BASE) / "junit.xml").unlink()
        self.assertEqual(self.compare()[0], 2)

    def test_two_runs_of_no_test_are_bad_input(self) -> None:
        write_run(self.root, "shipping", {"a::skip": "ignored"})
        write_run(self.root, "nightly", {"a::skip": "ignored"})
        self.assertEqual(self.compare()[0], 2)

    def test_one_bad_leg_fails_the_whole_comparison(self) -> None:
        for toolchain in ("shipping", "nightly"):
            write_run(self.root, toolchain, BASE)
        write_run(self.root, "shipping", BASE, leg="other")
        status, output = self.compare("other", "leg")
        self.assertEqual(status, 2, output)
        self.assertIn("leg: 3 tests, the same results", output)

    def test_no_leg_is_a_usage_error(self) -> None:
        done = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.root)],
            capture_output=True,
            check=False,
        )
        self.assertEqual(done.returncode, 2)


if __name__ == "__main__":
    unittest.main()
