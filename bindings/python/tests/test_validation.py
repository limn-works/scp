"""Client-side ContentPath, MimeType and deploy_id validation (SCP-297).

The Python SDK refuses an invalid content path, MIME type or deploy ID before
any bridge call, with the verdict every SDK and ``scp-protocol``'s
server-side validators give each case of
``tests/conformance/vectors/broadcast_content_inputs.json`` (spec §18.11.9).
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from scp_sdk.context import (
    CONTENT_PATH_ERROR_CODE,
    DEPLOY_ID_ERROR_CODE,
    MIME_TYPE_ERROR_CODE,
    SiteConfig,
    validate_content_path,
    validate_deploy_id,
    validate_mime_type,
)
from scp_sdk.errors import ValidationError
from scp_sdk.scp import SCP
from scp_sdk.server import Node

_TABLE_PATH = (
    Path(__file__).resolve().parents[3] / "tests/conformance/vectors/broadcast_content_inputs.json"
)
_TABLE: dict[str, Any] = json.loads(_TABLE_PATH.read_text(encoding="utf-8"))

_FIELDS: dict[str, tuple[Callable[[str], None], str, str]] = {
    "content_path": (validate_content_path, CONTENT_PATH_ERROR_CODE, "ContentPath"),
    "mime_type": (validate_mime_type, MIME_TYPE_ERROR_CODE, "MimeType"),
    "deploy_id": (validate_deploy_id, DEPLOY_ID_ERROR_CODE, "deploy_id"),
}


def _cases() -> list[Any]:
    return [
        pytest.param(field, case["input"], case["valid"], id=f"{field}-{index}")
        for field in _FIELDS
        for index, case in enumerate(_TABLE[field])
    ]


def test_table_codes_are_the_sdk_codes() -> None:
    assert _TABLE["codes"] == {field: code for field, (_, code, _) in _FIELDS.items()}
    for field in _FIELDS:
        verdicts = {case["valid"] for case in _TABLE[field]}
        assert verdicts == {True, False}, field


@pytest.mark.parametrize(("field", "value", "valid"), _cases())
def test_shared_table_case(field: str, value: str, valid: bool) -> None:
    validate, code, name = _FIELDS[field]
    if valid:
        validate(value)
        return
    with pytest.raises(ValidationError) as excinfo:
        validate(value)
    assert excinfo.value.code == code
    assert name in str(excinfo.value)


@pytest.mark.parametrize("field", list(_FIELDS))
def test_lone_surrogate_is_refused_with_the_field_code(field: str) -> None:
    """A lone surrogate has no UTF-8 form: the bridge cannot receive it, so
    the validator refuses it with the field's code instead of letting
    ``str.encode`` raise ``UnicodeEncodeError``."""
    validate, code, name = _FIELDS[field]
    with pytest.raises(ValidationError) as excinfo:
        validate("/a\ud800b" if field == "content_path" else "a\ud800b")
    assert excinfo.value.code == code
    assert name in str(excinfo.value)
    assert "U+D800" in str(excinfo.value)


@pytest.mark.parametrize("field", list(_FIELDS))
def test_non_str_is_refused_with_valid_7005(field: str) -> None:
    validate, _, name = _FIELDS[field]
    with pytest.raises(ValidationError) as excinfo:
        validate(b"/index.html")  # type: ignore[arg-type]
    assert excinfo.value.code == "SCP-VALID-7005"
    assert name in str(excinfo.value)


class _NoBridge:
    """An ``SCP`` or ``Node`` stand-in whose every attribute access fails, so
    a call that reached the bridge would raise ``AssertionError``."""

    def __getattr__(self, name: str) -> Any:
        raise AssertionError(f"the call reached the bridge through {name}")


_REFUSED_ASSETS = [
    ("/a/../b", "text/html", None, CONTENT_PATH_ERROR_CODE),
    ("/a", "text/html\r\nX: 1", None, MIME_TYPE_ERROR_CODE),
    ("/a", "text/html", "bad id", DEPLOY_ID_ERROR_CODE),
]


@pytest.mark.parametrize(("path", "content_type", "deploy_id", "code"), _REFUSED_ASSETS)
async def test_publish_asset_refuses_before_the_bridge(
    path: str, content_type: str, deploy_id: str | None, code: str
) -> None:
    with pytest.raises(ValidationError) as excinfo:
        await SCP.broadcast_publish_asset(
            _NoBridge(),  # type: ignore[arg-type]
            None,  # type: ignore[arg-type]
            "did:dht:author",
            path,
            content_type,
            b"",
            deploy_id,
        )
    assert excinfo.value.code == code
    with pytest.raises(ValidationError) as excinfo:
        await SCP.broadcast_publish_assets(
            _NoBridge(),  # type: ignore[arg-type]
            None,  # type: ignore[arg-type]
            "did:dht:author",
            [(path, content_type, b"")],
            deploy_id,
        )
    assert excinfo.value.code == code


@pytest.mark.parametrize("method", ["commit_deploy", "rollback_deploy"])
async def test_deploy_calls_refuse_an_invalid_deploy_id_before_the_bridge(method: str) -> None:
    with pytest.raises(ValidationError) as excinfo:
        await getattr(Node, method)(_NoBridge(), "ctx", "bad id")
    assert excinfo.value.code == DEPLOY_ID_ERROR_CODE


async def test_enable_site_projection_refuses_an_invalid_index_path_before_the_bridge() -> None:
    with pytest.raises(ValidationError) as excinfo:
        await Node.enable_site_projection(
            _NoBridge(),  # type: ignore[arg-type]
            "ctx",
            "open",
            SiteConfig(hostname="site.example.com", index_path="/a/../index.html"),
        )
    assert excinfo.value.code == CONTENT_PATH_ERROR_CODE
