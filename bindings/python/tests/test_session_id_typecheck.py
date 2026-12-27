"""mypy rejects a raw ``str`` where an outlet ``SessionId`` is required.

SCP-OUT-006 requires the session verbs to take a ``SessionId`` distinct from
``str``, so a caller cannot pass an outlet id to ``ctx.outlets.sessions.close``
or ``ctx.outlets.sessions.invoke``. ``SessionId`` is a ``typing.NewType``, which
only a type checker enforces, so this test runs mypy over two snippets: one
passing a ``SessionId`` must type-check, and one passing a raw ``str`` must
fail with an ``arg-type`` error on each session call.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest
from mypy import api as mypy_api

_PACKAGE_ROOT = Path(__file__).resolve().parent.parent

_HEADER = textwrap.dedent(
    """
    from scp_sdk import SessionId
    from scp_sdk.context import Context


    async def use(ctx: Context, sid: {sid_type}) -> None:
        await ctx.outlets.sessions.invoke(sid, {{"q": 1}}, ucan_token="token")
        await ctx.outlets.sessions.close(sid)
    """
)


def _mypy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sid_type: str) -> tuple[str, int]:
    # mypy resolves `scp_sdk` from this checkout, stubs (`_scp_core.pyi`)
    # included, whatever the working directory.
    monkeypatch.setenv("MYPYPATH", str(_PACKAGE_ROOT))
    snippet = tmp_path / f"session_id_{sid_type.lower()}.py"
    snippet.write_text(_HEADER.format(sid_type=sid_type))
    stdout, _stderr, status = mypy_api.run(
        [
            "--follow-imports=silent",
            "--no-incremental",
            str(snippet),
        ]
    )
    return stdout, status


def test_a_session_id_type_checks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stdout, status = _mypy(tmp_path, monkeypatch, "SessionId")
    assert status == 0, stdout


def test_a_raw_string_session_id_fails_the_type_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stdout, status = _mypy(tmp_path, monkeypatch, "str")
    assert status == 1, stdout
    assert stdout.count("[arg-type]") == 2, stdout
