"""Process exit without a completed ``shutdown`` (persistence spec section 17.6,
Connections at Process Exit).

Each case runs a ``python3.12`` child that opens an ``SCP`` over SQLCipher
storage, creates two contexts, calls ``restore_all_contexts``, and ends the
interpreter with the instance open: once without calling ``shutdown``, once
after a ``shutdown`` given 1 ms. The instance's connection pool fences every
connection before SQLCipher's and libcrypto's exit teardown, so every child
exits 0. A child that dies of a signal reports a negative return code. The
Rust-level tests in ``crates/scp-ffi/src/context.rs`` cover actors writing at
exit.

Requires the native ``_scp_core`` extension built with the ``testing`` feature
(``maturin develop --features testing``), for the in-memory identity.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from tests.conftest import skip_reason_if_extension_absent

try:
    from scp_sdk import _scp_core  # noqa: F401
except Exception as _exc:
    pytest.skip(skip_reason_if_extension_absent(_exc), allow_module_level=True)

#: Child interpreters per case.
_RUNS = 100

#: Child interpreters that run at once.
_PARALLEL = 8

#: The child: ``argv[1]`` is its storage directory, ``argv[2]`` the case.
_CHILD = """
import asyncio
import sys

from scp_sdk import SCP
from tests.harness_custody import create_in_memory_identity


async def main(path: str, case: str) -> None:
    scp = SCP(storage={"type": "sqlite", "path": path, "key": b"\\x43" * 32})
    creator = await create_in_memory_identity(scp)
    params = {
        "ceiling": ["messages:read", "messages:write"],
        "memory_scope": "full",
        "governance": "single_admin",
    }
    for _ in range(2):
        await scp.context_create(creator.did, params)
    await scp.restore_all_contexts()
    if case == "shutdown":
        try:
            await scp.shutdown(timeout=0.001)
        except Exception:
            pass


asyncio.run(main(sys.argv[1], sys.argv[2]))
"""

_ROOT = Path(__file__).resolve().parent.parent


def _run_child(parent: str, case: str) -> subprocess.CompletedProcess[bytes]:
    path = tempfile.mkdtemp(dir=parent)
    return subprocess.run(
        [sys.executable, "-c", _CHILD, path, case],
        cwd=_ROOT,
        capture_output=True,
        timeout=120,
        check=False,
    )


@pytest.mark.parametrize("case", ["drop", "shutdown"])
def test_exit_without_a_completed_shutdown_exits_cleanly(case: str) -> None:
    with tempfile.TemporaryDirectory() as parent, ThreadPoolExecutor(_PARALLEL) as pool:
        results = list(pool.map(lambda _: _run_child(parent, case), range(_RUNS)))
    failed = [r for r in results if r.returncode != 0]
    first = failed[0].stderr.decode(errors="replace") if failed else ""
    assert not failed, (
        f"{len(failed)} of {_RUNS} children of case {case} failed "
        f"(return codes {sorted({r.returncode for r in failed})}); the first:\n{first}"
    )


def windows_dll_host_exit() -> None:
    """Records, without asserting, how ``python.exe`` children end on Windows.

    On Windows the pool registers no exit handler, so a DLL host such as
    ``python.exe`` relies on process exit terminating every other thread
    before SQLCipher's ``DllMain`` runs. That reliance is a stated limit of
    spec section 17.6, so this prints the tally of return codes over
    ``_RUNS`` runs of the ``drop`` case and asserts nothing. CI runs it as
    ``python -m tests.test_exit_without_shutdown`` from ``bindings/python``.
    """
    with tempfile.TemporaryDirectory() as parent, ThreadPoolExecutor(_PARALLEL) as pool:
        results = list(pool.map(lambda _: _run_child(parent, "drop"), range(_RUNS)))
    tally: dict[int, int] = {}
    for result in results:
        tally[result.returncode] = tally.get(result.returncode, 0) + 1
    print(f"windows_dll_host_exit: {_RUNS} runs of case drop, return codes {tally}")
    failed = [r for r in results if r.returncode != 0]
    if failed:
        print(failed[0].stderr.decode(errors="replace"))


if __name__ == "__main__":
    windows_dll_host_exit()
