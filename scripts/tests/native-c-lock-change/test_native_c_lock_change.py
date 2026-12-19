"""Cases for scripts/native-c-lock-change.py, the criterion that decides whether
ci.yml's native-c-* jobs compile the bundled C sources for a pull request.

Each case writes a base and a head lockfile, runs the script as the `changes`
job does, and reads its exit status and its `changed=` line.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "native-c-lock-change.py"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def package(
    name: str, version: str, deps: tuple[str, ...] = (), checksum: str = "00"
) -> str:
    lines = [
        "[[package]]",
        f'name = "{name}"',
        f'version = "{version}"',
        f'source = "{REGISTRY}"',
    ]
    lines.append(f'checksum = "{checksum}"')
    if deps:
        lines.append("dependencies = [" + ", ".join(f'"{d}"' for d in deps) + "]")
    return "\n".join(lines) + "\n"


BASE = (
    "version = 4\n\n"
    + package("cc", "1.2.0", ("find-msvc-tools", "shlex"))
    + package("find-msvc-tools", "0.1.9", ("msvc-probe",))
    + package("msvc-probe", "0.3.0")
    + package("shlex", "1.3.0")
    + package("sqlcipher-src", "419.0.0")
    + package("libsqlite3-sys", "0.39.0", ("cc", "sqlcipher-src"))
    + package("serde", "1.0.200")
    + package("hyper", "1.8.1", ("serde",))
)


class NativeCLockChange(unittest.TestCase):
    def run_script(self, base: str, head: str) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as directory:
            base_path, head_path = (
                Path(directory, "base.lock"),
                Path(directory, "head.lock"),
            )
            base_path.write_text(base)
            head_path.write_text(head)
            return subprocess.run(
                [sys.executable, str(SCRIPT), str(base_path), str(head_path)],
                capture_output=True,
                text=True,
                check=False,
            )

    def assert_changed(self, head: str, expected: str) -> None:
        result = self.run_script(BASE, head)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.splitlines()[-1], f"changed={expected}", result.stdout
        )

    def test_identical_lockfiles_change_nothing(self) -> None:
        self.assert_changed(BASE, "false")

    def test_a_pure_rust_bump_changes_nothing(self) -> None:
        self.assert_changed(BASE.replace('"1.8.1"', '"1.9.0"'), "false")

    def test_a_build_script_that_compiles_c_is_selected(self) -> None:
        self.assert_changed(BASE.replace('"0.39.0"', '"0.40.0"'), "true")

    def test_a_c_source_bundle_is_selected(self) -> None:
        self.assert_changed(BASE.replace('"419.0.0"', '"420.0.0"'), "true")

    def test_the_c_driver_itself_is_selected(self) -> None:
        self.assert_changed(BASE.replace('"1.2.0"', '"1.2.1"'), "true")

    def test_a_package_the_c_driver_depends_on_is_selected(self) -> None:
        self.assert_changed(BASE.replace('"0.1.9"', '"0.1.10"'), "true")

    def test_a_package_the_c_driver_reaches_transitively_is_selected(self) -> None:
        self.assert_changed(BASE.replace('"0.3.0"', '"0.3.1"'), "true")

    def test_a_package_depending_on_a_driver_dependency_is_not_selected(self) -> None:
        # A package that uses `shlex` for its own purposes compiles no C.
        base = BASE + package("argv-tool", "2.0.0", ("shlex",))
        result = self.run_script(base, base.replace('"2.0.0"', '"2.0.1"'))
        self.assertEqual(result.stdout.splitlines()[-1], "changed=false", result.stdout)

    def test_a_checksum_change_alone_is_selected(self) -> None:
        head = BASE.replace(
            package("sqlcipher-src", "419.0.0"),
            package("sqlcipher-src", "419.0.0", checksum="ff"),
        )
        self.assertNotEqual(head, BASE)
        self.assert_changed(head, "true")

    def test_a_new_package_that_compiles_c_is_selected(self) -> None:
        self.assert_changed(BASE + package("openssl-src", "300.5.0", ("cc",)), "true")

    def test_a_removed_package_that_compiled_c_is_selected(self) -> None:
        head = BASE.replace(
            package("libsqlite3-sys", "0.39.0", ("cc", "sqlcipher-src")), ""
        )
        self.assert_changed(head, "true")

    def test_a_src_package_no_c_compiler_reads_is_not_selected(self) -> None:
        base = BASE + package("assets-src", "1.0.0")
        result = self.run_script(base, base.replace('"1.0.0"', '"1.0.1"'))
        self.assertEqual(result.stdout.splitlines()[-1], "changed=false", result.stdout)

    def test_an_unreadable_lockfile_fails_instead_of_skipping(self) -> None:
        result = self.run_script(BASE, "this is not toml [")
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("changed=", result.stdout)

    def test_a_lockfile_without_packages_fails(self) -> None:
        result = self.run_script(BASE, "version = 4\n")
        self.assertEqual(result.returncode, 2)

    def test_a_missing_argument_prints_usage_even_without_docstrings(self) -> None:
        # -OO strips `__doc__`, so a usage line read from it would crash.
        result = subprocess.run(
            [sys.executable, "-OO", str(SCRIPT), "only-one.lock"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("Usage: native-c-lock-change.py", result.stderr)
        self.assertNotIn("changed=", result.stdout)


if __name__ == "__main__":
    unittest.main()
