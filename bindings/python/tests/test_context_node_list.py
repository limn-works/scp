"""The create params member ``node_list`` and the read ``context_node_list``.

Spec 05 §5.12.3.5 (the genesis member), §5.13.3 (the governance-state
field), spec 09 §9.6.3 "The record" (the rules a list must meet), and
``.docs/standards/sdk-common.md`` §A node list in the create params.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any
from unittest.mock import MagicMock

import pytest

import scp_sdk
from scp_sdk.context import template_get_params, validate_against_template
from scp_sdk.errors import ValidationError
from scp_sdk.outlets import OutletRegistrationPolicy
from scp_sdk.scp import SCP
from scp_sdk.types import ContextNodeList, ContextNodeLists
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


def _mocked_scp() -> tuple[SCP, MagicMock]:
    native = MagicMock()
    native.context_create.side_effect = _Sent
    scp = SCP.__new__(SCP)
    scp._native = native
    return scp, native


def test_entries_and_bootstrap_are_keyword_only() -> None:
    """``ContextNodeList`` takes no positional argument, so the two lists
    cannot change places."""
    with pytest.raises(TypeError):
        ContextNodeList(_ENTRIES, _BOOTSTRAP)  # type: ignore[misc]
    with pytest.raises(TypeError):
        ContextNodeLists(None, None, "00")  # type: ignore[misc]
    assert ContextNodeList(bootstrap=_BOOTSTRAP, entries=_ENTRIES).entries == _ENTRIES


def test_the_wrapper_lowers_a_node_list_to_its_wire_dict() -> None:
    """``context_create`` passes a ``ContextNodeList`` to the bridge as the
    dict of ``entries`` and ``bootstrap``, a dict and ``None`` as written."""
    scp, native = _mocked_scp()
    supplied = ContextNodeList(entries=_ENTRIES, bootstrap=_BOOTSTRAP)
    wire = {"entries": _ENTRIES, "bootstrap": _BOOTSTRAP}
    for value, sent in ((supplied, wire), (wire, wire), (None, None)):
        with pytest.raises(_Sent):
            asyncio.run(scp.context_create("did:dht:zCreator", _params(value)))
        assert native.context_create.call_args.args[1]["node_list"] == sent


def test_a_node_list_of_another_type_is_refused_before_the_bridge() -> None:
    """A ``node_list`` that is neither ``None``, a ``ContextNodeList`` nor a
    dict raises ``ValidationError`` with ``SCP-VALID-7000`` and reaches no
    bridge call."""
    scp, native = _mocked_scp()
    for value in (_ENTRIES, (_ENTRIES, _BOOTSTRAP), b"x", "x"):
        with pytest.raises(ValidationError) as info:
            asyncio.run(scp.context_create("did:dht:zCreator", _params(value)))
        assert info.value.code == "SCP-VALID-7000"
    native.context_create.assert_not_called()


def test_the_documented_example_is_the_list_a_create_commits() -> None:
    """The example in the ``ContextNodeList`` docstring evaluates to the list
    ``test_a_supplied_node_list_is_committed_and_read_back`` founds a context
    with, so the documented example passes every rule."""
    doc = ContextNodeList.__doc__ or ""
    example = doc.split("Example of a list that passes::", 1)[1].split("Attributes:", 1)[0]
    built = eval(example.strip(), {"ContextNodeList": ContextNodeList})
    assert built == ContextNodeList(entries=_ENTRIES, bootstrap=_BOOTSTRAP)


@pytest.mark.asyncio
async def test_a_supplied_node_list_is_committed_and_read_back(scp: SCP) -> None:
    """A create with a ``ContextNodeList`` founds a context whose genesis
    member and governance-state field hold the list; ``params_hash`` is 64
    lowercase hex digits. A create with the dict form commits the same list,
    and a create with none holds ``None`` in both."""
    creator = await create_in_memory_identity(scp)
    supplied = ContextNodeList(entries=_ENTRIES, bootstrap=_BOOTSTRAP)
    context = await scp.context_create(creator.did, _params(supplied))
    read = await scp.context_node_list(context)
    assert isinstance(read, ContextNodeLists)
    assert read.genesis == supplied
    assert read.in_force == supplied
    assert len(read.params_hash) == 64
    assert read.params_hash == read.params_hash.lower()
    bytes.fromhex(read.params_hash)

    as_dict = await scp.context_create(
        creator.did, _params({"entries": _ENTRIES, "bootstrap": _BOOTSTRAP})
    )
    assert (await scp.context_node_list(as_dict)).genesis == supplied

    plain = await scp.context_create(creator.did, _params(None))
    read = await scp.context_node_list(plain)
    assert read.genesis is None
    assert read.in_force is None


@pytest.mark.asyncio
async def test_a_rule_refusal_is_caught_by_the_exported_class(scp: SCP) -> None:
    """Two entries break the count rule (``SCP-VALID-7160``) and a bootstrap
    URL whose host is a name breaks the bootstrap-host rule
    (``SCP-VALID-7165``); each refusal is the exported
    ``scp_sdk.ValidationError`` carrying the rule's code."""
    creator = await create_in_memory_identity(scp)
    for node_list, code in (
        (ContextNodeList(entries=_ENTRIES[:2], bootstrap=_BOOTSTRAP), "SCP-VALID-7160"),
        (
            ContextNodeList(entries=_ENTRIES, bootstrap=["wss://boot.example.com/scp/v1"]),
            "SCP-VALID-7165",
        ),
    ):
        with pytest.raises(scp_sdk.ValidationError) as info:
            await scp.context_create(creator.did, _params(node_list))
        assert info.value.code == code


@pytest.mark.asyncio
async def test_a_malformed_list_is_refused_with_valid_7000(scp: SCP) -> None:
    """A tuple of entries, a ``bytes`` entry, an entry holding a lone
    surrogate, and a dict with a member other than ``entries`` and
    ``bootstrap`` each reach the bridge and are refused with
    ``SCP-VALID-7000``."""
    creator = await create_in_memory_identity(scp)
    for node_list in (
        ContextNodeList(entries=tuple(_ENTRIES), bootstrap=_BOOTSTRAP),  # type: ignore[arg-type]
        ContextNodeList(entries=[_ENTRIES[0].encode(), *_ENTRIES[1:]], bootstrap=_BOOTSTRAP),  # type: ignore[list-item]
        ContextNodeList(entries=[_ENTRIES[0] + "\ud800", *_ENTRIES[1:]], bootstrap=_BOOTSTRAP),
        {"entries": _ENTRIES, "bootstrap": _BOOTSTRAP, "extra": []},
    ):
        with pytest.raises(ValidationError) as info:
            await scp.context_create(creator.did, _params(node_list))
        assert info.value.code == "SCP-VALID-7000", info.value


@pytest.mark.asyncio
async def test_a_template_create_refuses_a_node_list(scp: SCP) -> None:
    """A create that names a ``template_id`` and carries a list is refused
    with ``SCP-VALID-7000`` naming ``node_list``."""
    creator = await create_in_memory_identity(scp)
    template = {**_params(ContextNodeList(entries=_ENTRIES, bootstrap=_BOOTSTRAP))}
    template["template_id"] = "GroupDiscussion"
    with pytest.raises(ValidationError) as info:
        await scp.context_create(creator.did, template)
    assert info.value.code == "SCP-VALID-7000"
    assert re.search(r"\bnode_list\b", info.value.message), info.value


def test_a_template_refuses_a_node_list() -> None:
    """Every template fixes ``node_list`` to ``null``: a template's params
    validate, and the same params with a list fail naming ``node_list``."""
    params = template_get_params("PublicBroadcast", "did:dht:z6MkTemplateCreator", 8)
    assert validate_against_template(params) is None
    params["node_list"] = {"entries": _ENTRIES, "bootstrap": _BOOTSTRAP}
    refusal = validate_against_template(params)
    assert refusal is not None
    assert "node_list" in refusal
