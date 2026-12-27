"""Tests for the ``ctx.outlets`` namespace (SCP-OUT-006, SCP-OUT-017).

Each test drives the public ``ctx.outlets`` verbs of a :class:`Context` bound
to a real :class:`SCP` wrapper whose ``_native`` bridge is a ``MagicMock``, the
fake-native pattern ``test_outlets.py`` uses. The fake sits on the far side of
the bridge boundary: the SDK namespace and the ``SCP.outlet_*`` forwarders it
calls run unchanged, and each test checks the arguments that reach the bridge
and the value or typed error that comes back.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock, call

import pytest

from scp_sdk import (
    InvokeCrossContextOptions,
    OutletDefinition,
    OutletKind,
    OutletMessageTemplate,
    OutletReadArea,
    RegisteredOutlet,
    SessionId,
)
from scp_sdk.context import Context
from scp_sdk.errors import ContextError, OutletError, ProtocolError
from scp_sdk.scp import SCP
from tests._native_doubles import native_context_handle

_CTX_ID = "ctx-source-01"
_TARGET_CTX_ID = "ctx-target-02"
_IDENTITY_DID = "did:dht:z6MkInvoker"
_OPERATOR_DID = "did:dht:z6MkOperator"
_UCAN = "ucan-token-abc"
_PROOFS = ["proof-1", "proof-2"]


def _bridge_error(code: str, message: str) -> Exception:
    """A bridge exception whose message carries the bridge's ``[code]`` prefix."""
    return type("OutletError", (Exception,), {})(f"[{code}] {message}")


def _terms(outlet_id: str = "recipe_search", **overrides: Any) -> dict[str, Any]:
    """An ``OutletRegistrationTerms`` JSON object in its serde form (spec 05 §5.4.1)."""
    terms: dict[str, Any] = {
        "outlet_id": outlet_id,
        "kind": "Query",
        "reads_context": ["messages"],
        "declared_capabilities": ["messages:read"],
        "name": outlet_id,
        "description": "Search recipes by ingredient",
        "operator_did": _OPERATOR_DID,
        "schema": {"input_schema": {"type": "object"}, "output_schema": {"type": "object"}},
        "implementation_hash": [7] * 32,
        "test_vectors": [],
        "cost": None,
        "message_catalog": [{"key": "recipe.found", "template": "Found {count}."}],
        "registered_at": 1_700_000_123,
    }
    terms.update(overrides)
    return terms


def _definition(name: str = "recipe_search") -> OutletDefinition:
    return OutletDefinition(
        name=name,
        description="Search recipes by ingredient",
        kind=OutletKind.Action,
        reads_context=frozenset({OutletReadArea.Messages}),
        declared_capabilities=["messages:read"],
        message_catalog=[OutletMessageTemplate("recipe.found", "Found {count}.")],
        input_schema={"type": "object"},
        output_schema={"type": "object"},
        implementation_hash=bytes(range(32)),
        operator=_OPERATOR_DID,
    )


def _scp_and_native() -> tuple[SCP, MagicMock]:
    scp = SCP.__new__(SCP)
    native = MagicMock()
    scp._native = native
    return scp, native


def _ctx(scp: SCP, context_id: str = _CTX_ID, identity_did: str = _IDENTITY_DID) -> Context:
    return Context(native_context_handle(context_id=context_id), identity_did=identity_did, scp=scp)


# ---------------------------------------------------------------------------
# register / update / deregister
# ---------------------------------------------------------------------------


class TestRegister:
    async def test_register_sends_the_definition_dict_and_surfaces_outlet_6036(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_register.side_effect = _bridge_error(
            "SCP-OUTLET-6036", "outlet registration unavailable"
        )
        definition = _definition()

        with pytest.raises(OutletError) as refused:
            await _ctx(scp).outlets.register(definition)

        assert refused.value.code == "SCP-OUTLET-6036"
        native.outlet_register.assert_called_once()
        context_id, payload = native.outlet_register.call_args.args
        assert context_id == _CTX_ID
        assert payload["name"] == "recipe_search"
        assert payload["kind"] == "Action"
        assert payload["operator_did"] == _OPERATOR_DID
        assert payload["implementation_hash"] == bytes(range(32)).hex()
        assert payload["reads_context"] == ["messages"]

    async def test_register_refuses_a_raw_dict_with_type_error(self) -> None:
        scp, native = _scp_and_native()
        raw = {"name": "recipe_search", "description": "no kind"}

        with pytest.raises(TypeError):
            await _ctx(scp).outlets.register(raw)

        assert native.mock_calls == []

    def test_outlet_definition_without_kind_raises_type_error(self) -> None:
        with pytest.raises(TypeError, match="kind"):
            OutletDefinition(
                name="recipe_search",
                description="Search recipes by ingredient",
                reads_context=frozenset(),
                declared_capabilities=[],
                message_catalog=[],
                input_schema={},
                output_schema={},
                implementation_hash=bytes(32),
                operator=_OPERATOR_DID,
            )


class TestUpdate:
    async def test_update_of_a_listed_name_reaches_outlet_register(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_list.return_value = [
            json.dumps(_terms("outlet-pantry", name="pantry_update")),
            json.dumps(_terms("outlet-recipe_search", name="recipe_search")),
        ]
        native.outlet_register.side_effect = _bridge_error(
            "SCP-OUTLET-6036", "outlet registration unavailable"
        )

        with pytest.raises(OutletError) as refused:
            await _ctx(scp).outlets.update(_definition("recipe_search"))

        assert refused.value.code == "SCP-OUTLET-6036"
        native.outlet_list.assert_called_once_with(_CTX_ID)
        context_id, payload = native.outlet_register.call_args.args
        assert context_id == _CTX_ID
        assert payload["name"] == "recipe_search"

    async def test_update_of_an_absent_name_refuses_with_outlet_6002(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_list.return_value = [
            json.dumps(_terms("outlet-recipe_search", name="recipe_search")),
        ]

        with pytest.raises(OutletError) as refused:
            await _ctx(scp).outlets.update(_definition("missing_outlet"))

        assert refused.value.code == "SCP-OUTLET-6002"
        assert native.mock_calls == [call.outlet_list(_CTX_ID)]


class TestDeregister:
    async def test_deregister_of_an_absent_outlet_refuses_with_outlet_6002(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_get.side_effect = _bridge_error("SCP-OUTLET-6002", "outlet not found")

        with pytest.raises(OutletError) as refused:
            await _ctx(scp).outlets.deregister("missing_outlet")

        assert refused.value.code == "SCP-OUTLET-6002"
        native.outlet_get.assert_called_once_with(_CTX_ID, "missing_outlet")

    async def test_deregister_of_a_registered_outlet_refuses_with_outlet_6036_and_no_other_call(
        self,
    ) -> None:
        scp, native = _scp_and_native()
        native.outlet_get.return_value = json.dumps(_terms("recipe_search"))

        with pytest.raises(OutletError) as refused:
            await _ctx(scp).outlets.deregister("recipe_search")

        assert refused.value.code == "SCP-OUTLET-6036"
        assert native.mock_calls == [call.outlet_get(_CTX_ID, "recipe_search")]


# ---------------------------------------------------------------------------
# get / list / verify
# ---------------------------------------------------------------------------


class TestGetAndList:
    async def test_get_parses_the_terms_json_into_a_registered_outlet(self) -> None:
        scp, native = _scp_and_native()
        terms = _terms("recipe_search")
        native.outlet_get.return_value = json.dumps(terms)

        outlet = await _ctx(scp).outlets.get("recipe_search")

        native.outlet_get.assert_called_once_with(_CTX_ID, "recipe_search")
        assert outlet == RegisteredOutlet(
            outlet_id="recipe_search",
            kind=OutletKind.Query,
            name="recipe_search",
            description="Search recipes by ingredient",
            operator_did=_OPERATOR_DID,
            registered_at=1_700_000_123,
            terms=terms,
        )

    @pytest.mark.parametrize(
        "raw",
        [
            pytest.param("not json", id="not-json"),
            pytest.param(json.dumps([_terms()]), id="not-an-object"),
            pytest.param(
                json.dumps({k: v for k, v in _terms().items() if k != "outlet_id"}),
                id="outlet-id-missing",
            ),
            pytest.param(json.dumps(_terms(name=42)), id="name-not-a-string"),
            pytest.param(json.dumps(_terms(description=None)), id="description-null"),
            pytest.param(json.dumps(_terms(operator_did=["did"])), id="operator-not-a-string"),
            pytest.param(json.dumps(_terms(kind="query")), id="kind-lowercase"),
            pytest.param(
                json.dumps({k: v for k, v in _terms().items() if k != "kind"}),
                id="kind-missing",
            ),
            pytest.param(json.dumps(_terms(registered_at="1700000123")), id="registered-at-str"),
            pytest.param(json.dumps(_terms(registered_at=True)), id="registered-at-bool"),
        ],
    )
    async def test_get_refuses_malformed_terms_with_outlet_6100(self, raw: str) -> None:
        scp, native = _scp_and_native()
        native.outlet_get.return_value = raw

        with pytest.raises(ProtocolError) as refused:
            await _ctx(scp).outlets.get("recipe_search")

        assert refused.value.code == "SCP-OUTLET-6100"

    async def test_list_parses_each_outlet_the_context_holds(self) -> None:
        scp, native = _scp_and_native()
        first = _terms("recipe_search")
        second = _terms("pantry_update", kind="Action", registered_at=1_700_000_456)
        native.outlet_list.return_value = [json.dumps(first), json.dumps(second)]

        outlets = await _ctx(scp).outlets.list()

        native.outlet_list.assert_called_once_with(_CTX_ID)
        assert [(o.outlet_id, o.kind, o.registered_at, o.terms) for o in outlets] == [
            ("recipe_search", OutletKind.Query, 1_700_000_123, first),
            ("pantry_update", OutletKind.Action, 1_700_000_456, second),
        ]

    async def test_list_refuses_when_one_terms_object_is_malformed(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_list.return_value = [
            json.dumps(_terms("recipe_search")),
            json.dumps(_terms("pantry_update", kind="Tool")),
        ]

        with pytest.raises(ProtocolError) as refused:
            await _ctx(scp).outlets.list()

        assert refused.value.code == "SCP-OUTLET-6100"

    async def test_verify_reaches_outlet_verify_and_surfaces_its_code(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_verify.side_effect = _bridge_error(
            "SCP-OUTLET-6037", "outlet verification unavailable"
        )

        with pytest.raises(OutletError) as refused:
            await _ctx(scp).outlets.verify("recipe_search")

        assert refused.value.code == "SCP-OUTLET-6037"
        native.outlet_verify.assert_called_once_with(_CTX_ID, "recipe_search")


# ---------------------------------------------------------------------------
# sessions
# ---------------------------------------------------------------------------


class TestSessions:
    async def test_open_sends_its_arguments_and_returns_the_bridge_session_id(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_session_create.return_value = "session-7f3a"

        session_id = await _ctx(scp).outlets.sessions.open("recipe_search", _TARGET_CTX_ID, 300)

        native.outlet_session_create.assert_called_once_with(
            _CTX_ID, "recipe_search", _TARGET_CTX_ID, 300
        )
        assert session_id == SessionId("session-7f3a")

    async def test_invoke_sends_the_session_id_and_the_bound_identity(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_session_invoke.return_value = {"answer": 3}

        result = await _ctx(scp).outlets.sessions.invoke(
            SessionId("session-7f3a"), {"query": "basil"}, ucan_token=_UCAN, proof_tokens=_PROOFS
        )

        native.outlet_session_invoke.assert_called_once_with(
            _CTX_ID, "session-7f3a", {"query": "basil"}, _IDENTITY_DID, _UCAN, _PROOFS
        )
        assert result == {"answer": 3}

    async def test_invoke_refuses_a_context_bound_to_no_identity(self) -> None:
        scp, native = _scp_and_native()

        with pytest.raises(ContextError) as refused:
            await _ctx(scp, identity_did="").outlets.sessions.invoke(
                SessionId("session-7f3a"), {"query": "basil"}, ucan_token=_UCAN
            )

        assert refused.value.code == "SCP-CTX-2000"
        assert native.mock_calls == []

    async def test_close_sends_the_session_id(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_session_close.return_value = None

        await _ctx(scp).outlets.sessions.close(SessionId("session-7f3a"))

        native.outlet_session_close.assert_called_once_with(_CTX_ID, "session-7f3a")


# ---------------------------------------------------------------------------
# offers
# ---------------------------------------------------------------------------


class TestOffers:
    async def test_propose_sends_its_arguments_to_outlet_interface_expose(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_interface_expose.return_value = '{"offer": 1}'

        offer = await _ctx(scp).outlets.offers.propose(
            "recipe_search", _TARGET_CTX_ID, '{"per_minute": 5}'
        )

        native.outlet_interface_expose.assert_called_once_with(
            _CTX_ID, "recipe_search", _TARGET_CTX_ID, '{"per_minute": 5}'
        )
        assert offer == '{"offer": 1}'

    async def test_accept_sends_the_offer_json_to_outlet_interface_accept(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_interface_accept.return_value = '{"interface": 2}'

        accepted = await _ctx(scp).outlets.offers.accept('{"offer": 1}')

        native.outlet_interface_accept.assert_called_once_with(_CTX_ID, '{"offer": 1}')
        assert accepted == '{"interface": 2}'

    async def test_revoke_sends_the_interface_id_to_outlet_interface_revoke(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_interface_revoke.return_value = '{"revoked": true}'
        interface_id = "ab" * 32

        revoked = await _ctx(scp).outlets.offers.revoke(interface_id)

        native.outlet_interface_revoke.assert_called_once_with(_CTX_ID, interface_id)
        assert revoked == '{"revoked": true}'

    async def test_list_returns_the_bridge_interface_strings(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_interface_list.return_value = ['{"interface": 1}', '{"interface": 2}']

        interfaces = await _ctx(scp).outlets.offers.list()

        native.outlet_interface_list.assert_called_once_with(_CTX_ID)
        assert interfaces == ['{"interface": 1}', '{"interface": 2}']


# ---------------------------------------------------------------------------
# invoke_cross_context
# ---------------------------------------------------------------------------


class TestInvokeCrossContext:
    async def test_options_reach_outlet_invoke_cross_context_from_the_own_context(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_invoke_cross_context.return_value = {"result": "ok"}
        target = _ctx(scp, context_id=_TARGET_CTX_ID, identity_did="did:dht:z6MkOther")

        result = await _ctx(scp).outlets.invoke_cross_context(
            InvokeCrossContextOptions(
                target=target,
                outlet_id="recipe_search",
                input={"query": "basil"},
                ucan_token=_UCAN,
                chain_depth=3,
                proof_tokens=_PROOFS,
            )
        )

        native.outlet_invoke_cross_context.assert_called_once_with(
            _CTX_ID,
            _TARGET_CTX_ID,
            "recipe_search",
            {"query": "basil"},
            _IDENTITY_DID,
            _UCAN,
            3,
            _PROOFS,
        )
        assert result == {"result": "ok"}

    async def test_keyword_form_without_options_raises_type_error(self) -> None:
        scp, native = _scp_and_native()
        target = _ctx(scp, context_id=_TARGET_CTX_ID)

        with pytest.raises(TypeError):
            await _ctx(scp).outlets.invoke_cross_context(
                target=target,
                outlet_id="recipe_search",
                input={},
                ucan_token=_UCAN,
                chain_depth=0,
            )

        assert native.mock_calls == []

    def test_options_reject_positional_construction(self) -> None:
        scp, _ = _scp_and_native()
        target = _ctx(scp, context_id=_TARGET_CTX_ID)

        with pytest.raises(TypeError):
            InvokeCrossContextOptions(target, "recipe_search", {}, _UCAN, 0)

    async def test_a_string_target_raises_type_error(self) -> None:
        scp, native = _scp_and_native()

        with pytest.raises(TypeError, match="target"):
            await _ctx(scp).outlets.invoke_cross_context(
                InvokeCrossContextOptions(
                    target=_TARGET_CTX_ID,
                    outlet_id="recipe_search",
                    input={},
                    ucan_token=_UCAN,
                    chain_depth=0,
                )
            )

        assert native.mock_calls == []
