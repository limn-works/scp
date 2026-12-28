"""Cases for scripts/ci-parallel.py."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts" / "ci-parallel.py"
SPEC = importlib.util.spec_from_file_location("ci_parallel", SCRIPT)
ci_parallel = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ci_parallel)

# Programs a stated command may start. None opens a prose file, and the second one names
# every tracked file, which ci.yml has to state with `+`.
CHILDREN = (
    ["git", "ls-files", "-z", "--", "*.rs"],
    ["git", "-C", str(ROOT), "ls-files", "-z"],
    [sys.executable, str(ROOT / "scripts/gen-test-vectors-p256.py")],
)

# Runs a Python program as `python PROGRAM ARGUMENT …` does and writes down each file it opens
# and each program it starts, whose own reads the hook does not see. A process the program
# forks keeps the hook, and each line is one write, so its reads land in the same file.
RECORDER = """
import json, os, runpy, sys
log = os.open(os.environ["OPENED"], os.O_WRONLY | os.O_APPEND | os.O_CREAT)
def write(kind, what):
    os.write(log, (json.dumps([kind, what]) + "\\n").encode())
def record(event, args):
    if event == "open" and isinstance(args[0], (str, bytes, os.PathLike)):
        write("opened", os.fsdecode(args[0]))
    elif event == "subprocess.Popen":
        write("started", [os.fsdecode(word) for word in args[1]])
    elif event in ("os.system", "os.exec", "os.posix_spawn"):
        write("started", [event])
sys.addaudithook(record)
sys.argv = sys.argv[2:]
sys.path.insert(0, os.path.dirname(os.path.abspath(sys.argv[0])))
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def stated_commands() -> list[tuple[list[str], str]]:
    """Each command ci.yml gives ci-parallel.py with the prose it reads, and that prose."""
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    steps = [step for job in workflow["jobs"].values() for step in job["steps"]]
    scripts = [step["run"] for step in steps if "scripts/ci-parallel.py" in str(step.get("run"))]
    arguments = [word for script in scripts for word in shlex.split(script)]
    return [(reads, command) for reads, command in map(ci_parallel.split_reads, arguments) if reads is not None]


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

    def test_a_prose_change_leaves_out_a_command_that_reads_none_of_it(self):
        cases = (
            ("a prose file the command reads", [".docs/a.md"], True),
            ("another prose file", [".docs/b.md"], False),
            ("code beside prose", [".docs/b.md", "src/x.rs"], True),
        )
        for label, edited, runs in cases:
            with self.subTest(label), tempfile.TemporaryDirectory() as scratch:
                root = Path(scratch)
                git = ["git", "-C", scratch, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
                subprocess.run([*git, "init", "-q"], check=True)
                subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "base"], check=True)
                for name in edited:
                    (root / name).parent.mkdir(parents=True, exist_ok=True)
                    (root / name).write_text("text")
                subprocess.run([*git, "add", "-A"], check=True)
                subprocess.run([*git, "commit", "-q", "-m", "change"], check=True)
                ended = subprocess.run(
                    [sys.executable, SCRIPT, "[.docs/a.md .docs/c.md] echo stated", "echo always"],
                    cwd=root, capture_output=True, text=True, check=False, timeout=60,
                )  # fmt: skip
                self.assertEqual(ended.returncode, 0)
                self.assertEqual("stated" in ended.stdout.splitlines(), runs)
                self.assertIn("always", ended.stdout.splitlines())

    def test_a_command_that_lists_the_files_runs_when_a_prose_change_adds_or_deletes_one(self):
        for label, edit, runs in (
            ("an edit", lambda docs: (docs / "a.md").write_text("two"), False),
            ("an added file", lambda docs: (docs / "b.md").write_text("one"), True),
            ("a deleted file", lambda docs: (docs / "a.md").unlink(), True),
            ("a renamed file", lambda docs: (docs / "a.md").rename(docs / "b.md"), True),
        ):
            with self.subTest(label), tempfile.TemporaryDirectory() as scratch:
                git = ["git", "-C", scratch, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
                docs = Path(scratch, ".docs")
                docs.mkdir()
                (docs / "a.md").write_text("one")
                (docs / "kept.md").write_text("one")
                subprocess.run([*git, "init", "-q"], check=True)
                for message in ("base", "change"):
                    subprocess.run([*git, "add", "-A"], check=True)
                    subprocess.run([*git, "commit", "-q", "-m", message], check=True)
                    if message == "base":
                        edit(docs)
                ended = subprocess.run(
                    [sys.executable, SCRIPT, "[+] echo listed"],
                    cwd=scratch, capture_output=True, text=True, check=False, timeout=60,
                )  # fmt: skip
                self.assertEqual(ended.returncode, 0)
                self.assertEqual("listed" in ended.stdout.splitlines(), runs)

    def test_a_directory_git_cannot_read_runs_every_command(self):
        with tempfile.TemporaryDirectory() as scratch:
            ended = subprocess.run(
                [sys.executable, SCRIPT, "[.docs/a.md] echo stated"],
                cwd=scratch, capture_output=True, text=True, check=False, timeout=60,
            )  # fmt: skip
        self.assertIn("stated", ended.stdout.splitlines())

    def test_a_command_opens_no_prose_beyond_what_ci_yml_states(self):
        commands = stated_commands()
        self.assertTrue(commands)
        is_prose = ci_parallel.load_snapshot().is_prose
        for reads, command in commands:
            with self.subTest(command), tempfile.TemporaryDirectory() as scratch:
                # One Python program, which the audit hook sees every read of, or a suite's
                # run-tests.sh, whose last line starts one.
                interpreter, *program = shlex.split(command)
                if interpreter == "bash":
                    self.assertEqual(Path(program[0]).name, "run-tests.sh")
                    last = (ROOT / program[0]).read_text().splitlines()[-1]
                    started = re.fullmatch(r'exec "\$PYTHON" (\S+\.py) "\$@"', last)
                    self.assertIsNotNone(started, last)
                    program[0] = started[1]
                else:
                    self.assertRegex(interpreter, r"^python3(\.12)?$")
                self.assertFalse(set(command) & set(";&|<>$`"), command)
                listed = Path(scratch, "opened.json")
                ended = subprocess.run(
                    [sys.executable, "-c", RECORDER, "recorder", *program],
                    cwd=ROOT, env=os.environ | {"OPENED": str(listed)},
                    capture_output=True, text=True, check=False, timeout=300,
                )  # fmt: skip
                self.assertEqual(ended.returncode, 0, ended.stdout + ended.stderr)
                events = [json.loads(line) for line in listed.read_text().splitlines()]
                started = [what for kind, what in events if kind == "started"]
                self.assertEqual([child for child in started if child not in CHILDREN], [])
                names = {what for kind, what in events if kind == "opened"}
                opened = {Path(ROOT, name).resolve() for name in names}
                inside = {path.relative_to(ROOT).as_posix() for path in opened if path.is_relative_to(ROOT)}
                self.assertEqual({path for path in inside if is_prose(path)}, set(reads) - {ci_parallel.NAMES})
                self.assertEqual(CHILDREN[1] in started, ci_parallel.NAMES in reads)

    def test_no_command_is_an_error(self):
        self.assertEqual(run().returncode, 2)


if __name__ == "__main__":
    unittest.main()
