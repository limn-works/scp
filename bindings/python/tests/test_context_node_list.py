"""The create params member ``node_list`` and the read ``context_node_list``.

Spec 05 §5.12.3.5 (the genesis member), §5.13.3 (the governance-state
field), spec 09 §9.6.3 "The record" (the rules a list must meet), and
``.docs/standards/sdk-common.md`` §A node list in the create params.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import MagicMock

import pytest

from scp_sdk import _scp_core
from scp_sdk.context import template_get_params, validate_against_template
from scp_sdk.errors import ValidationError
from scp_sdk.outlets import OutletRegistrationPolicy
from scp_sdk.scp import SCP
from scp_sdk.types import ContextNodeLists, NodeList
from tests.harness_custody import create_in_memory_identity

_ENTRIES = [
    "wss://node00.example.com/scp/v1",
    "wss://node01.example.com/scp/v1",
    "wss://node02.example.com/scp/v1",
]
_BOOTSTRAP = ["ws://8.8.8.1/scp/v1"]


def _params(node_list: Any) -> dict[str, Any]:
    """Encrypted single-admin create params whose ``node_list`` is ``node_list``."""
    return {
        "ceiling": ["messages:read"],
        "memory_scope": "ephemeral",
        "governance": {"model": "single_admin"},
        "epoch_retention": 8,
        "outlet_registration_policy": OutletRegistrationPolicy(rules=[]),
        "node_list": node_list,
    }


class _Sent(Exception):
    """Raised by the native double once it has recorded the params it got."""


def test_the_wrapper_lowers_a_node_list_to_its_wire_dict() -> None:
    """``context_create`` passes a ``NodeList`` to the bridge as the dict of
    ``entries`` and ``bootstrap``, and ``None`` as ``None``."""
    native = MagicMock()
    native.context_create.side_effect = _Sent
    scp = SCP.__new__(SCP)
    scp._native = native
    with pytest.raises(_Sent):
        asyncio.run(scp.context_create("did:dht:zCreator", _params(NodeList(_ENTRIES, _BOOTSTRAP))))
    sent = native.context_create.call_args.args[1]
    assert sent["node_list"] == {"entries": _ENTRIES, "bootstrap": _BOOTSTRAP}

    with pytest.raises(_Sent):
        asyncio.run(scp.context_create("did:dht:zCreator", _params(None)))
    assert native.context_create.call_args.args[1]["node_list"] is None


def test_a_node_list_of_another_type_is_refused_before_the_bridge() -> None:
    """A ``node_list`` that is neither ``None`` nor a ``NodeList`` raises
    ``ValidationError`` with ``SCP-VALID-7000`` and reaches no bridge call."""
    native = MagicMock()
    scp = SCP.__new__(SCP)
    scp._native = native
    for value in ({"entries": _ENTRIES, "bootstrap": _BOOTSTRAP}, _ENTRIES, "x"):
        with pytest.raises(ValidationError) as info:
            asyncio.run(scp.context_create("did:dht:zCreator", _params(value)))
        assert info.value.code == "SCP-VALID-7000"
    native.context_create.assert_not_called()


@pytest.mark.asyncio
async def test_a_supplied_node_list_is_committed_and_read_back(scp: SCP) -> None:
    """A create with a ``NodeList`` founds a context whose genesis member and
    governance-state field hold the list; ``params_hash`` is 64 lowercase hex
    digits. A create with none holds ``None`` in both."""
    creator = await create_in_memory_identity(scp)
    supplied = NodeList(entries=_ENTRIES, bootstrap=_BOOTSTRAP)
    context = await scp.context_create(creator.did, _params(supplied))
    read = await scp.context_node_list(context)
    assert isinstance(read, ContextNodeLists)
    assert read.genesis == supplied
    assert read.in_force == supplied
    assert len(read.params_hash) == 64
    assert read.params_hash == read.params_hash.lower()
    bytes.fromhex(read.params_hash)

    plain = await scp.context_create(creator.did, _params(None))
    read = await scp.context_node_list(plain)
    assert read.genesis is None
    assert read.in_force is None


@pytest.mark.asyncio
async def test_a_list_that_breaks_a_rule_raises_its_code(scp: SCP) -> None:
    """Two entries break the count rule (``SCP-VALID-7160``) and a bootstrap
    URL whose host is a name breaks the bootstrap-host rule
    (``SCP-VALID-7165``)."""
    creator = await create_in_memory_identity(scp)
    for node_list, code in (
        (NodeList(entries=_ENTRIES[:2], bootstrap=_BOOTSTRAP), "SCP-VALID-7160"),
        (
            NodeList(entries=_ENTRIES, bootstrap=["wss://boot.example.com/scp/v1"]),
            "SCP-VALID-7165",
        ),
    ):
        with pytest.raises(_scp_core.ValidationError, match=rf"^\[{code}\] "):
            await scp.context_create(creator.did, _params(node_list))


def test_a_template_refuses_a_node_list() -> None:
    """Every template fixes ``node_list`` to ``null``: a template's params
    validate, and the same params with a list fail naming ``node_list``."""
    params = template_get_params("PublicBroadcast", "did:dht:z6MkTemplateCreator", 8)
    assert validate_against_template(params) is None
    params["node_list"] = {"entries": _ENTRIES, "bootstrap": _BOOTSTRAP}
    refusal = validate_against_template(params)
    assert refusal is not None
    assert "node_list" in refusal
