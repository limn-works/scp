"""mypy refuses a swapped or raw-string id anywhere the outlet namespace takes one.

``ContextId``, ``OutletId`` and ``SessionId`` are three distinct frozen
dataclasses, none a ``str`` subclass (SCP-OUT-006), so a type checker refuses
one where another is required. This test runs mypy over two snippets: one that
passes each id where it belongs must type-check, and one that passes a wrong
id on each marked line must fail with an ``arg-type`` error on exactly those
lines.
"""

from __future__ import annotations

import re
import textwrap
from pathlib import Path

import pytest
from mypy import api as mypy_api

_PACKAGE_ROOT = Path(__file__).resolve().parents[1]

_PRELUDE = textwrap.dedent(
    """
    from scp_sdk import ContextId, OutletId, SessionId
    from scp_sdk.context import Context


    async def use(ctx: Context, cid: ContextId, oid: OutletId, sid: SessionId) -> None:
    """
)

#: Every call takes each id where the namespace requires it.
_WELL_TYPED = textwrap.indent(
    textwrap.dedent(
        """
        await ctx.outlets.sessions.open(oid, cid)
        await ctx.outlets.offers.propose(oid, cid)
        ctx.outlets.invoke(oid, "{}", ucan_token="token")
        await ctx.outlets.sessions.invoke(sid, "{}", ucan_token="token")
        await ctx.outlets.sessions.close(sid)
        """
    ),
    "    ",
)

#: Each line ending ``# swap: N`` passes N wrong ids and must report N
#: ``arg-type`` errors on that line.
_MISTYPED = textwrap.indent(
    textwrap.dedent(
        """
        await ctx.outlets.sessions.open(cid, oid)  # swap: 2
        await ctx.outlets.offers.propose(cid, oid)  # swap: 2
        ctx.outlets.invoke(sid, "{}", ucan_token="token")  # swap: 1
        await ctx.outlets.sessions.invoke(oid, "{}", ucan_token="token")  # swap: 1
        await ctx.outlets.sessions.invoke("raw", "{}", ucan_token="token")  # swap: 1
        await ctx.outlets.sessions.close(oid)  # swap: 1
        await ctx.outlets.sessions.close("raw")  # swap: 1
        """
    ),
    "    ",
)

_SWAP_MARK = re.compile(r"# swap: (\d+)$")
_ARG_TYPE_LINE = re.compile(r"^[^:]+\.py:(\d+): error: .*\[arg-type\]$", re.MULTILINE)


def _mypy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, source: str
) -> tuple[str, int]:
    # mypy resolves `scp_sdk` from this checkout, stubs (`_scp_core.pyi`)
    # included, whatever the working directory.
    monkeypatch.setenv("MYPYPATH", str(_PACKAGE_ROOT))
    snippet = tmp_path / f"{name}.py"
    snippet.write_text(source)
    stdout, _stderr, status = mypy_api.run(
        [
            "--follow-imports=silent",
            "--no-incremental",
            str(snippet),
        ]
    )
    return stdout, status


def test_each_id_where_it_belongs_type_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stdout, status = _mypy(tmp_path, monkeypatch, "well_typed", _PRELUDE + _WELL_TYPED)
    assert status == 0, stdout


def test_a_swapped_or_raw_string_id_fails_the_type_check_on_its_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _PRELUDE + _MISTYPED
    expected: dict[int, int] = {}
    for number, line in enumerate(source.splitlines(), start=1):
        mark = _SWAP_MARK.search(line)
        if mark is not None:
            expected[number] = int(mark.group(1))

    stdout, status = _mypy(tmp_path, monkeypatch, "mistyped", source)

    reported: dict[int, int] = {}
    for match in _ARG_TYPE_LINE.finditer(stdout):
        number = int(match.group(1))
        reported[number] = reported.get(number, 0) + 1
    assert status == 1, stdout
    assert len(expected) == 7, source
    assert reported == expected, stdout
