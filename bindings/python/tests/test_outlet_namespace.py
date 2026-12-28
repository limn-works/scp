"""Tests for the ``ctx.outlets`` namespace (SCP-OUT-006, SCP-OUT-017).

Each test drives the public ``ctx.outlets`` verbs of a :class:`Context` bound
to a real :class:`SCP` wrapper whose ``_native`` bridge is a ``MagicMock``, the
fake-native pattern ``test_outlets.py`` uses. The fake sits on the far side of
the bridge boundary: the SDK namespace and the internal ``SCP._outlet_*``
forwarders it calls run unchanged, and each test checks the arguments that
reach the bridge and the value or typed error that comes back.
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, call

import pytest

from scp_sdk import (
    ContextId,
    InvokeCrossContextSagaOptions,
    InvokeCrossContextStreamingSagaOptions,
    OutletDefinition,
    OutletId,
    OutletKind,
    OutletMessageTemplate,
    OutletReadArea,
    RegisteredOutlet,
    SagaResult,
    SessionId,
    StreamingSagaHandle,
)
from scp_sdk.context import Context
from scp_sdk.errors import (
    ContextError,
    OutletError,
    OutletProtocolError,
    SagaAbortedError,
    ValidationError,
)
from scp_sdk.outlets import _StreamingSagaOpenParams, _StreamOpenParams
from scp_sdk.scp import SCP
from tests._native_doubles import native_context_handle

_CTX_ID = "ctx-source-01"
_TARGET_CTX_ID = "ctx-target-02"
_IDENTITY_DID = "did:dht:z6MkInvoker"
_OPERATOR_DID = "did:dht:z6MkOperator"
_UCAN = "ucan-token-abc"
_PROOFS = ["proof-1", "proof-2"]
_OUTLET = OutletId("recipe_search")
_TARGET = ContextId(_TARGET_CTX_ID)
_SESSION = SessionId("sched:abc123")
_NONCE_HEX = "00" * 16
_TIMESTAMP_MS = 1_700_000_123_000
_UCAN_PROOF_ID = "proof-id-1"
_SAGA_ID = "saga-0001"


def _bridge_error(code: str, message: str) -> Exception:
    """A bridge exception whose message carries the bridge's ``[code]`` prefix."""
    return type("OutletError", (Exception,), {})(f"[{code}] {message}")


def _terms(outlet_id: str = "recipe_search", **overrides: Any) -> dict[str, Any]:
    """An ``OutletRegistrationTerms`` JSON object in the bridge's form (spec 05
    §5.4.1), with ``registered_at`` as a decimal string."""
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
        "registered_at": "1700000123",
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


def _saga_options(**overrides: Any) -> InvokeCrossContextSagaOptions:
    fields: dict[str, Any] = {
        "target": _TARGET,
        "outlet_id": _OUTLET,
        "input_json": '{"query": "basil"}',
        "asserted_nonce_hex": _NONCE_HEX,
        "timestamp_ms": _TIMESTAMP_MS,
        "chain_depth": 3,
        "ucan_proof_id": _UCAN_PROOF_ID,
    }
    fields.update(overrides)
    return InvokeCrossContextSagaOptions(**fields)


def _streaming_options(**overrides: Any) -> InvokeCrossContextStreamingSagaOptions:
    fields: dict[str, Any] = {
        "target": _TARGET,
        "outlet_id": _OUTLET,
        "input_json": '{"query": "basil"}',
        "asserted_nonce_hex": _NONCE_HEX,
        "timestamp_ms": _TIMESTAMP_MS,
        "chain_depth": 3,
        "ucan_token": _UCAN,
        "ucan_proof_id": _UCAN_PROOF_ID,
        "proof_tokens": _PROOFS,
        "timeout_ms": 5_000,
        "estimated_chunk_count": 8,
    }
    fields.update(overrides)
    return InvokeCrossContextStreamingSagaOptions(**fields)


async def _drain_streaming_saga(ctx: Context, **overrides: Any) -> Any:
    """Open the streaming saga and drain it, so its bridge open runs."""
    return await ctx.outlets.invoke_cross_context_streaming_saga(_streaming_options(**overrides))


# ---------------------------------------------------------------------------
# Context.id
# ---------------------------------------------------------------------------


class TestContextId:
    def test_context_id_property_equals_the_context_id_of_its_id_string(self) -> None:
        scp, _ = _scp_and_native()
        ctx = _ctx(scp)

        assert ctx.id == ContextId(_CTX_ID)
        assert type(ctx.id) is ContextId


# ---------------------------------------------------------------------------
# ContextId / OutletId / SessionId
# ---------------------------------------------------------------------------


class TestIdentifierTypes:
    @pytest.mark.parametrize("id_type", [ContextId, OutletId, SessionId])
    def test_the_spec_example_id_round_trips_through_raw(self, id_type: type[Any]) -> None:
        assert id_type("sched:abc123").raw == "sched:abc123"

    @pytest.mark.parametrize("id_type", [ContextId, OutletId, SessionId])
    @pytest.mark.parametrize("raw", ["", None, 7, b"sched:abc123"])
    def test_an_empty_or_non_string_raw_refuses_with_valid_7001(
        self, id_type: type[Any], raw: object
    ) -> None:
        with pytest.raises(ValidationError) as refused:
            id_type(raw)

        assert refused.value.code == "SCP-VALID-7001"

    def test_the_three_types_are_distinct_and_none_is_a_str(self) -> None:
        context_id, outlet_id, session_id = (
            ContextId("same"),
            OutletId("same"),
            SessionId("same"),
        )

        assert len({type(context_id), type(outlet_id), type(session_id)}) == 3
        assert context_id != outlet_id
        assert outlet_id != session_id
        assert not any(isinstance(value, str) for value in (context_id, outlet_id, session_id))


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

    async def test_register_wraps_the_bridge_outlet_id(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_register.return_value = "outlet-recipe_search"

        outlet_id = await _ctx(scp).outlets.register(_definition())

        assert outlet_id == OutletId("outlet-recipe_search")

    async def test_an_empty_bridge_outlet_id_refuses_with_outlet_6100(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_register.return_value = ""

        with pytest.raises(OutletProtocolError) as refused:
            await _ctx(scp).outlets.register(_definition())

        assert refused.value.code == "SCP-OUTLET-6100"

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
    async def test_update_makes_one_outlet_update_call_and_surfaces_its_6036(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_update.side_effect = _bridge_error(
            "SCP-OUTLET-6036", "outlet registration unavailable"
        )
        definition = _definition("recipe_search")

        with pytest.raises(OutletError) as refused:
            await _ctx(scp).outlets.update(definition)

        assert refused.value.code == "SCP-OUTLET-6036"
        assert native.mock_calls == [call.outlet_update(_CTX_ID, definition.to_dict())]


class TestDeregister:
    async def test_deregister_makes_one_outlet_deregister_call_and_surfaces_its_6036(
        self,
    ) -> None:
        scp, native = _scp_and_native()
        native.outlet_deregister.side_effect = _bridge_error(
            "SCP-OUTLET-6036", "outlet registration unavailable"
        )

        with pytest.raises(OutletError) as refused:
            await _ctx(scp).outlets.deregister(_OUTLET)

        assert refused.value.code == "SCP-OUTLET-6036"
        assert native.mock_calls == [call.outlet_deregister(_CTX_ID, "recipe_search")]


# ---------------------------------------------------------------------------
# get / list / verify
# ---------------------------------------------------------------------------


class TestGetAndList:
    async def test_get_parses_the_terms_json_into_a_registered_outlet(self) -> None:
        scp, native = _scp_and_native()
        terms = _terms("recipe_search")
        native.outlet_get.return_value = json.dumps(terms)

        outlet = await _ctx(scp).outlets.get(_OUTLET)

        native.outlet_get.assert_called_once_with(_CTX_ID, "recipe_search")
        assert outlet == RegisteredOutlet(
            outlet_id=OutletId("recipe_search"),
            kind=OutletKind.Query,
            name="recipe_search",
            description="Search recipes by ingredient",
            operator_did=_OPERATOR_DID,
            registered_at=1_700_000_123,
            terms={**terms, "registered_at": 1_700_000_123},
        )

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            pytest.param("0", 0, id="zero"),
            pytest.param("18446744073709551615", 2**64 - 1, id="u64-max"),
        ],
    )
    async def test_get_parses_registered_at_at_both_bounds(self, raw: str, expected: int) -> None:
        scp, native = _scp_and_native()
        native.outlet_get.return_value = json.dumps(_terms(registered_at=raw))

        outlet = await _ctx(scp).outlets.get(_OUTLET)

        assert outlet.registered_at == expected

    @pytest.mark.parametrize("raw", ["0", "1700000123", "18446744073709551615"])
    async def test_terms_carry_registered_at_as_the_parsed_int(self, raw: str) -> None:
        scp, native = _scp_and_native()
        native.outlet_get.return_value = json.dumps(_terms(registered_at=raw))

        outlet = await _ctx(scp).outlets.get(_OUTLET)

        assert outlet.terms["registered_at"] == int(raw)
        assert type(outlet.terms["registered_at"]) is int
        assert outlet.terms["registered_at"] == outlet.registered_at

    @pytest.mark.parametrize(
        "raw",
        [
            pytest.param("not json", id="not-json"),
            pytest.param(json.dumps([_terms()]), id="not-an-object"),
            pytest.param(
                json.dumps({k: v for k, v in _terms().items() if k != "outlet_id"}),
                id="outlet-id-missing",
            ),
            pytest.param(json.dumps(_terms(outlet_id="")), id="outlet-id-empty"),
            pytest.param(json.dumps(_terms(name=42)), id="name-not-a-string"),
            pytest.param(json.dumps(_terms(description=None)), id="description-null"),
            pytest.param(json.dumps(_terms(operator_did=["did"])), id="operator-not-a-string"),
            pytest.param(json.dumps(_terms(kind="query")), id="kind-lowercase"),
            pytest.param(
                json.dumps({k: v for k, v in _terms().items() if k != "kind"}),
                id="kind-missing",
            ),
            pytest.param(json.dumps(_terms(registered_at=1_700_000_123)), id="registered-at-int"),
            pytest.param(json.dumps(_terms(registered_at=True)), id="registered-at-bool"),
            pytest.param(json.dumps(_terms(registered_at="-1")), id="registered-at-negative"),
            pytest.param(json.dumps(_terms(registered_at="+1")), id="registered-at-plus"),
            pytest.param(json.dumps(_terms(registered_at="01")), id="registered-at-leading-zero"),
            pytest.param(json.dumps(_terms(registered_at="")), id="registered-at-empty"),
            pytest.param(json.dumps(_terms(registered_at="1.0")), id="registered-at-fraction"),
            pytest.param(json.dumps(_terms(registered_at=" 1")), id="registered-at-space"),
            pytest.param(
                json.dumps(_terms(registered_at="\u0661")), id="registered-at-non-ascii-digit"
            ),
            pytest.param(
                json.dumps(_terms(registered_at="18446744073709551616")),
                id="registered-at-over-u64",
            ),
        ],
    )
    async def test_get_refuses_malformed_terms_with_outlet_6100(self, raw: str) -> None:
        scp, native = _scp_and_native()
        native.outlet_get.return_value = raw

        with pytest.raises(OutletProtocolError) as refused:
            await _ctx(scp).outlets.get(_OUTLET)

        assert refused.value.code == "SCP-OUTLET-6100"

    async def test_get_refuses_a_raw_string_id_before_the_bridge(self) -> None:
        scp, native = _scp_and_native()

        with pytest.raises(ValidationError) as refused:
            await _ctx(scp).outlets.get("recipe_search")

        assert refused.value.code == "SCP-VALID-7005"
        assert native.mock_calls == []

    async def test_list_parses_each_outlet_the_context_holds(self) -> None:
        scp, native = _scp_and_native()
        first = _terms("recipe_search")
        second = _terms("pantry_update", kind="Action", registered_at="1700000456")
        native.outlet_list.return_value = [json.dumps(first), json.dumps(second)]

        outlets = await _ctx(scp).outlets.list()

        native.outlet_list.assert_called_once_with(_CTX_ID)
        assert [(o.outlet_id, o.kind, o.registered_at, o.terms) for o in outlets] == [
            (
                OutletId("recipe_search"),
                OutletKind.Query,
                1_700_000_123,
                {**first, "registered_at": 1_700_000_123},
            ),
            (
                OutletId("pantry_update"),
                OutletKind.Action,
                1_700_000_456,
                {**second, "registered_at": 1_700_000_456},
            ),
        ]

    async def test_list_refuses_when_one_terms_object_is_malformed(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_list.return_value = [
            json.dumps(_terms("recipe_search")),
            json.dumps(_terms("pantry_update", kind="Tool")),
        ]

        with pytest.raises(OutletProtocolError) as refused:
            await _ctx(scp).outlets.list()

        assert refused.value.code == "SCP-OUTLET-6100"

    async def test_verify_reaches_outlet_verify_and_surfaces_its_6037(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_verify.side_effect = _bridge_error(
            "SCP-OUTLET-6037", "outlet verification unavailable"
        )

        with pytest.raises(OutletError) as refused:
            await _ctx(scp).outlets.verify(_OUTLET)

        assert refused.value.code == "SCP-OUTLET-6037"
        assert native.mock_calls == [call.outlet_verify(_CTX_ID, "recipe_search")]


# ---------------------------------------------------------------------------
# invoke
# ---------------------------------------------------------------------------


class TestInvoke:
    async def test_invoke_parses_input_json_into_the_stream_open_dict(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_stream_open.side_effect = _bridge_error("SCP-OUTLET-6002", "absent")

        handle = _ctx(scp).outlets.invoke(
            _OUTLET, '{"query": "basil"}', ucan_token=_UCAN, timeout_ms=5, estimated_chunk_count=9
        )
        with pytest.raises(OutletError):
            await handle

        assert native.mock_calls == [
            call.outlet_stream_open(
                _CTX_ID, "recipe_search", {"query": "basil"}, _IDENTITY_DID, _UCAN, None, None, 5, 9
            )
        ]

    @pytest.mark.parametrize(
        "input_json",
        [
            pytest.param("not json", id="not-json"),
            pytest.param("[1, 2]", id="array"),
            pytest.param("3", id="scalar"),
            pytest.param({"query": "basil"}, id="a-dict-not-text"),
        ],
    )
    def test_invoke_refuses_input_that_is_not_a_json_object_text(self, input_json: Any) -> None:
        scp, native = _scp_and_native()

        with pytest.raises(ValidationError) as refused:
            _ctx(scp).outlets.invoke(_OUTLET, input_json, ucan_token=_UCAN)

        assert refused.value.code == "SCP-VALID-7002"
        assert native.mock_calls == []


# ---------------------------------------------------------------------------
# sessions
# ---------------------------------------------------------------------------


class TestSessions:
    async def test_open_sends_its_arguments_and_returns_the_bridge_session_id(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_session_create.return_value = "sched:abc123"

        session_id = await _ctx(scp).outlets.sessions.open(_OUTLET, _TARGET, 300)

        native.outlet_session_create.assert_called_once_with(
            _CTX_ID, "recipe_search", _TARGET_CTX_ID, 300
        )
        assert session_id == SessionId("sched:abc123")

    async def test_open_refuses_an_empty_bridge_session_id_with_outlet_6100(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_session_create.return_value = ""

        with pytest.raises(OutletProtocolError) as refused:
            await _ctx(scp).outlets.sessions.open(_OUTLET, _TARGET)

        assert refused.value.code == "SCP-OUTLET-6100"

    async def test_open_refuses_swapped_ids_before_the_bridge(self) -> None:
        scp, native = _scp_and_native()

        with pytest.raises(ValidationError) as refused:
            await _ctx(scp).outlets.sessions.open(_TARGET, _OUTLET)

        assert refused.value.code == "SCP-VALID-7005"
        assert native.mock_calls == []

    async def test_invoke_sends_the_session_id_and_returns_the_bridge_text_unchanged(
        self,
    ) -> None:
        scp, native = _scp_and_native()
        # Spacing and key order a re-encode would change.
        bridge_text = '{"zeta":1,  "answer": 3}'
        native.outlet_session_invoke.return_value = bridge_text

        result = await _ctx(scp).outlets.sessions.invoke(
            _SESSION, '{"query": "basil"}', ucan_token=_UCAN, proof_tokens=_PROOFS
        )

        native.outlet_session_invoke.assert_called_once_with(
            _CTX_ID, "sched:abc123", {"query": "basil"}, _IDENTITY_DID, _UCAN, _PROOFS
        )
        assert result == bridge_text

    async def test_invoke_refuses_an_outlet_id_where_a_session_id_goes(self) -> None:
        scp, native = _scp_and_native()

        with pytest.raises(ValidationError) as refused:
            await _ctx(scp).outlets.sessions.invoke(
                _OUTLET,
                "{}",
                ucan_token=_UCAN,
            )

        assert refused.value.code == "SCP-VALID-7005"
        assert native.mock_calls == []

    async def test_invoke_refuses_a_context_bound_to_no_identity(self) -> None:
        scp, native = _scp_and_native()

        with pytest.raises(ContextError) as refused:
            await _ctx(scp, identity_did="").outlets.sessions.invoke(
                _SESSION, '{"query": "basil"}', ucan_token=_UCAN
            )

        assert refused.value.code == "SCP-CTX-2000"
        assert native.mock_calls == []

    async def test_close_sends_the_session_id(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_session_close.return_value = None

        await _ctx(scp).outlets.sessions.close(_SESSION)

        native.outlet_session_close.assert_called_once_with(_CTX_ID, "sched:abc123")


# ---------------------------------------------------------------------------
# offers
# ---------------------------------------------------------------------------


class TestOffers:
    async def test_propose_sends_its_arguments_to_outlet_interface_expose(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_interface_expose.return_value = '{"offer": 1}'

        offer = await _ctx(scp).outlets.offers.propose(_OUTLET, _TARGET, '{"per_minute": 5}')

        native.outlet_interface_expose.assert_called_once_with(
            _CTX_ID, "recipe_search", _TARGET_CTX_ID, '{"per_minute": 5}'
        )
        assert offer == '{"offer": 1}'

    async def test_propose_refuses_swapped_ids_before_the_bridge(self) -> None:
        scp, native = _scp_and_native()

        with pytest.raises(ValidationError) as refused:
            await _ctx(scp).outlets.offers.propose(_TARGET, _OUTLET)

        assert refused.value.code == "SCP-VALID-7005"
        assert native.mock_calls == []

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
# invoke_cross_context_saga / invoke_cross_context_streaming_saga
# ---------------------------------------------------------------------------

#: Every member either saga's options may hold: no source context and no
#: caller, because the namespace's own context and bound identity supply them.
_SAGA_FIELDS = {
    "target",
    "outlet_id",
    "input_json",
    "asserted_nonce_hex",
    "timestamp_ms",
    "chain_depth",
    "ucan_proof_id",
}
_STREAMING_SAGA_FIELDS = _SAGA_FIELDS | {
    "ucan_token",
    "proof_tokens",
    "timeout_ms",
    "estimated_chunk_count",
}

#: The ``outlet_invoke_cross_context_saga`` arguments ``_saga_options()``
#: produces from the context ``_CTX_ID`` bound to ``_IDENTITY_DID``.
_SAGA_BRIDGE_ARGS = (
    _CTX_ID,
    _TARGET_CTX_ID,
    _IDENTITY_DID,
    "recipe_search",
    {"query": "basil"},
    _NONCE_HEX,
    _TIMESTAMP_MS,
    3,
    _UCAN_PROOF_ID,
)

#: The ``outlet_streaming_saga_open`` arguments ``_streaming_options()``
#: produces from the same context.
_STREAMING_SAGA_BRIDGE_ARGS = (
    _CTX_ID,
    _TARGET_CTX_ID,
    _IDENTITY_DID,
    "recipe_search",
    {"query": "basil"},
    _NONCE_HEX,
    _TIMESTAMP_MS,
    3,
    _UCAN,
    _PROOFS,
    _UCAN_PROOF_ID,
    5_000,
    8,
)

_MISTYPED_IDS = [
    pytest.param({"target": _TARGET_CTX_ID}, id="string-target"),
    pytest.param({"target": _OUTLET}, id="outlet-id-target"),
    pytest.param({"outlet_id": "recipe_search"}, id="string-outlet-id"),
    pytest.param({"outlet_id": _TARGET}, id="context-id-outlet-id"),
]


class TestInvokeCrossContextSaga:
    def test_options_have_no_source_or_caller_member(self) -> None:
        names = {f.name for f in dataclasses.fields(InvokeCrossContextSagaOptions)}

        assert names == _SAGA_FIELDS

    async def test_one_bridge_call_from_the_own_context_as_the_bound_identity(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_invoke_cross_context_saga.return_value = SimpleNamespace(
            saga_id=_SAGA_ID, receipt=b"receipt", output=b'{"result":"ok"}'
        )

        result = await _ctx(scp).outlets.invoke_cross_context_saga(_saga_options())

        assert native.mock_calls == [call.outlet_invoke_cross_context_saga(*_SAGA_BRIDGE_ARGS)]
        assert result == SagaResult(saga_id=_SAGA_ID, receipt=b"receipt", output=b'{"result":"ok"}')

    async def test_a_saga_terminal_surfaces_as_its_saga_error(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_invoke_cross_context_saga.side_effect = type(
            "SagaAbortedError", (Exception,), {}
        )("[SCP-SAGA-13050] aborted", "SCP-SAGA-13050", 250)

        with pytest.raises(SagaAbortedError) as refused:
            await _ctx(scp).outlets.invoke_cross_context_saga(_saga_options())

        assert refused.value.code == "SCP-SAGA-13050"
        assert refused.value.retry_after_ms == 250

    async def test_keyword_form_without_options_raises_type_error(self) -> None:
        scp, native = _scp_and_native()

        with pytest.raises(TypeError):
            await _ctx(scp).outlets.invoke_cross_context_saga(
                target=_TARGET,
                outlet_id=_OUTLET,
            )

        assert native.mock_calls == []

    def test_options_reject_positional_construction(self) -> None:
        with pytest.raises(TypeError):
            InvokeCrossContextSagaOptions(_TARGET, _OUTLET, "{}", _NONCE_HEX, 0, 0)

    def test_options_require_chain_depth(self) -> None:
        with pytest.raises(TypeError, match="chain_depth"):
            InvokeCrossContextSagaOptions(
                target=_TARGET,
                outlet_id=_OUTLET,
                input_json="{}",
                asserted_nonce_hex=_NONCE_HEX,
                timestamp_ms=0,
            )

    @pytest.mark.parametrize("overrides", _MISTYPED_IDS)
    async def test_a_mistyped_id_refuses_before_the_bridge(self, overrides: dict[str, Any]) -> None:
        scp, native = _scp_and_native()

        with pytest.raises(ValidationError) as refused:
            await _ctx(scp).outlets.invoke_cross_context_saga(_saga_options(**overrides))

        assert refused.value.code == "SCP-VALID-7005"
        assert native.mock_calls == []

    async def test_a_context_bound_to_no_identity_refuses_before_the_bridge(self) -> None:
        scp, native = _scp_and_native()

        with pytest.raises(ContextError) as refused:
            await _ctx(scp, identity_did="").outlets.invoke_cross_context_saga(_saga_options())

        assert refused.value.code == "SCP-CTX-2000"
        assert native.mock_calls == []


class TestInvokeCrossContextStreamingSaga:
    def test_options_have_no_source_or_caller_member(self) -> None:
        names = {f.name for f in dataclasses.fields(InvokeCrossContextStreamingSagaOptions)}

        assert names == _STREAMING_SAGA_FIELDS

    async def test_the_first_drain_makes_one_open_call_from_the_own_context(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_streaming_saga_open.return_value = _SAGA_ID
        native.outlet_streaming_saga_poll_next.return_value = None

        handle = _ctx(scp).outlets.invoke_cross_context_streaming_saga(_streaming_options())

        assert isinstance(handle, StreamingSagaHandle)
        assert native.mock_calls == []
        chunks = [chunk async for chunk in handle]

        assert chunks == []
        assert native.mock_calls == [
            call.outlet_streaming_saga_open(*_STREAMING_SAGA_BRIDGE_ARGS),
            call.outlet_streaming_saga_poll_next(_SAGA_ID),
        ]
        assert handle.saga_id == _SAGA_ID

    def test_options_require_ucan_token(self) -> None:
        with pytest.raises(TypeError, match="ucan_token"):
            InvokeCrossContextStreamingSagaOptions(
                target=_TARGET,
                outlet_id=_OUTLET,
                input_json="{}",
                asserted_nonce_hex=_NONCE_HEX,
                timestamp_ms=0,
                chain_depth=0,
            )

    @pytest.mark.parametrize("overrides", _MISTYPED_IDS)
    async def test_a_mistyped_id_refuses_before_the_bridge(self, overrides: dict[str, Any]) -> None:
        scp, native = _scp_and_native()

        with pytest.raises(ValidationError) as refused:
            _ctx(scp).outlets.invoke_cross_context_streaming_saga(_streaming_options(**overrides))

        assert refused.value.code == "SCP-VALID-7005"
        assert native.mock_calls == []

    async def test_a_saga_terminal_on_open_surfaces_as_its_saga_error(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_streaming_saga_open.side_effect = type("SagaAbortedError", (Exception,), {})(
            "[SCP-SAGA-13050] aborted", "SCP-SAGA-13050", None
        )

        with pytest.raises(SagaAbortedError) as refused:
            await _drain_streaming_saga(_ctx(scp))

        assert refused.value.code == "SCP-SAGA-13050"
        native.outlet_streaming_saga_poll_next.assert_not_called()


# ---------------------------------------------------------------------------
# Every verb rejects with the typed SDK error carrying the bridge's code
# ---------------------------------------------------------------------------


async def _await_invocation(ctx: Context) -> Any:
    return await ctx.outlets.invoke(_OUTLET, "{}", ucan_token=_UCAN)


_VERBS: list[tuple[str, str, Callable[[Context], Awaitable[Any]]]] = [
    ("register", "outlet_register", lambda ctx: ctx.outlets.register(_definition())),
    ("update", "outlet_update", lambda ctx: ctx.outlets.update(_definition())),
    ("deregister", "outlet_deregister", lambda ctx: ctx.outlets.deregister(_OUTLET)),
    ("get", "outlet_get", lambda ctx: ctx.outlets.get(_OUTLET)),
    ("list", "outlet_list", lambda ctx: ctx.outlets.list()),
    ("verify", "outlet_verify", lambda ctx: ctx.outlets.verify(_OUTLET)),
    ("invoke", "outlet_stream_open", _await_invocation),
    (
        "invoke_cross_context_saga",
        "outlet_invoke_cross_context_saga",
        lambda ctx: ctx.outlets.invoke_cross_context_saga(_saga_options()),
    ),
    (
        "invoke_cross_context_streaming_saga",
        "outlet_streaming_saga_open",
        _drain_streaming_saga,
    ),
    (
        "sessions.open",
        "outlet_session_create",
        lambda ctx: ctx.outlets.sessions.open(_OUTLET, _TARGET),
    ),
    (
        "sessions.invoke",
        "outlet_session_invoke",
        lambda ctx: ctx.outlets.sessions.invoke(_SESSION, "{}", ucan_token=_UCAN),
    ),
    ("sessions.close", "outlet_session_close", lambda ctx: ctx.outlets.sessions.close(_SESSION)),
    (
        "offers.propose",
        "outlet_interface_expose",
        lambda ctx: ctx.outlets.offers.propose(_OUTLET, _TARGET),
    ),
    ("offers.accept", "outlet_interface_accept", lambda ctx: ctx.outlets.offers.accept("{}")),
    (
        "offers.revoke",
        "outlet_interface_revoke",
        lambda ctx: ctx.outlets.offers.revoke("ab" * 32),
    ),
    ("offers.list", "outlet_interface_list", lambda ctx: ctx.outlets.offers.list()),
]


class TestTypedRejection:
    @pytest.mark.parametrize(
        ("bridge_attr", "verb"),
        [pytest.param(attr, verb, id=name) for name, attr, verb in _VERBS],
    )
    async def test_a_bridge_refusal_surfaces_as_outlet_error_with_its_code(
        self, bridge_attr: str, verb: Callable[[Context], Awaitable[Any]]
    ) -> None:
        scp, native = _scp_and_native()
        getattr(native, bridge_attr).side_effect = _bridge_error(
            "SCP-OUTLET-6010", "context not active"
        )

        with pytest.raises(OutletError) as refused:
            await verb(_ctx(scp))

        assert refused.value.code == "SCP-OUTLET-6010"
        getattr(native, bridge_attr).assert_called_once()

    async def test_a_read_of_a_closed_context_surfaces_as_context_error_ctx_2001(self) -> None:
        scp, native = _scp_and_native()
        native.outlet_list.side_effect = _bridge_error("SCP-CTX-2001", "context not active")

        with pytest.raises(ContextError) as refused:
            await _ctx(scp).outlets.list()

        assert refused.value.code == "SCP-CTX-2001"


# ---------------------------------------------------------------------------
# Numeric options (each crosses PyO3 as an unsigned integer)
# ---------------------------------------------------------------------------


def _ttl_call(value: object) -> Callable[[Context], Awaitable[Any]]:
    return lambda ctx: ctx.outlets.sessions.open(_OUTLET, _TARGET, value)


def _saga_call(field: str) -> Callable[[object], Callable[[Context], Awaitable[Any]]]:
    return lambda value: (
        lambda ctx: ctx.outlets.invoke_cross_context_saga(_saga_options(**{field: value}))
    )


def _streaming_saga_call(field: str) -> Callable[[object], Callable[[Context], Awaitable[Any]]]:
    return lambda value: lambda ctx: _drain_streaming_saga(ctx, **{field: value})


async def _invoke_with(ctx: Context, **options: Any) -> Any:
    return await ctx.outlets.invoke(_OUTLET, "{}", ucan_token=_UCAN, **options)


def _timeout_call(value: object) -> Callable[[Context], Awaitable[Any]]:
    return lambda ctx: _invoke_with(ctx, timeout_ms=value)


def _chunk_count_call(value: object) -> Callable[[Context], Awaitable[Any]]:
    return lambda ctx: _invoke_with(ctx, estimated_chunk_count=value)


#: (field, largest bridge value, call, bridge export, the field's positional
#: index in that export's arguments).
_NUMERIC_FIELDS = [
    pytest.param(
        "chain_depth",
        2**8 - 1,
        _saga_call("chain_depth"),
        "outlet_invoke_cross_context_saga",
        7,
        id="saga-chain_depth",
    ),
    pytest.param(
        "timestamp_ms",
        2**64 - 1,
        _saga_call("timestamp_ms"),
        "outlet_invoke_cross_context_saga",
        6,
        id="saga-timestamp_ms",
    ),
    pytest.param(
        "chain_depth",
        2**8 - 1,
        _streaming_saga_call("chain_depth"),
        "outlet_streaming_saga_open",
        7,
        id="streaming-saga-chain_depth",
    ),
    pytest.param(
        "timestamp_ms",
        2**64 - 1,
        _streaming_saga_call("timestamp_ms"),
        "outlet_streaming_saga_open",
        6,
        id="streaming-saga-timestamp_ms",
    ),
    pytest.param(
        "timeout_ms",
        2**32 - 1,
        _streaming_saga_call("timeout_ms"),
        "outlet_streaming_saga_open",
        11,
        id="streaming-saga-timeout_ms",
    ),
    pytest.param(
        "estimated_chunk_count",
        2**32 - 1,
        _streaming_saga_call("estimated_chunk_count"),
        "outlet_streaming_saga_open",
        12,
        id="streaming-saga-estimated_chunk_count",
    ),
    pytest.param("ttl_seconds", 2**64 - 1, _ttl_call, "outlet_session_create", 3),
    pytest.param("timeout_ms", 2**32 - 1, _timeout_call, "outlet_stream_open", 7),
    pytest.param("estimated_chunk_count", 2**32 - 1, _chunk_count_call, "outlet_stream_open", 8),
]
_NUMERIC_NAMES = ("field", "maximum", "make_call", "bridge_attr", "index")


class TestNumericOptions:
    @pytest.mark.parametrize(_NUMERIC_NAMES, _NUMERIC_FIELDS)
    @pytest.mark.parametrize(
        "bad",
        [
            pytest.param(1.5, id="fraction"),
            pytest.param(2.0, id="integral-float"),
            pytest.param(-1, id="negative"),
            pytest.param("over", id="over-range"),
            pytest.param(True, id="bool-true"),
            pytest.param(False, id="bool-false"),
        ],
    )
    async def test_a_value_outside_the_bridge_range_refuses_with_valid_7002_before_the_bridge(
        self,
        field: str,
        maximum: int,
        make_call: Callable[[object], Callable[[Context], Awaitable[Any]]],
        bridge_attr: str,
        index: int,
        bad: object,
    ) -> None:
        value = maximum + 1 if bad == "over" else bad
        scp, native = _scp_and_native()

        with pytest.raises(ValidationError, match=field) as refused:
            await make_call(value)(_ctx(scp))

        assert refused.value.code == "SCP-VALID-7002"
        assert native.mock_calls == []

    @pytest.mark.parametrize(_NUMERIC_NAMES, _NUMERIC_FIELDS)
    @pytest.mark.parametrize("bound", ["zero", "maximum"])
    async def test_both_bounds_reach_the_bridge(
        self,
        field: str,
        maximum: int,
        make_call: Callable[[object], Callable[[Context], Awaitable[Any]]],
        bridge_attr: str,
        index: int,
        bound: str,
    ) -> None:
        value = 0 if bound == "zero" else maximum
        scp, native = _scp_and_native()
        getattr(native, bridge_attr).side_effect = _bridge_error("SCP-OUTLET-6002", "absent")

        with pytest.raises(OutletError):
            await make_call(value)(_ctx(scp))

        sent = getattr(native, bridge_attr).call_args.args[index]
        assert sent == value
        assert type(sent) is int


# ---------------------------------------------------------------------------
# Token redaction
# ---------------------------------------------------------------------------


class TestTokenRedaction:
    @pytest.mark.parametrize(
        "holder",
        [
            pytest.param(
                lambda: _streaming_options(ucan_token="SECRET-UCAN", proof_tokens=["SECRET-PROOF"]),
                id="InvokeCrossContextStreamingSagaOptions",
            ),
            pytest.param(
                lambda: _StreamOpenParams(
                    context_id=_CTX_ID,
                    outlet_id="recipe_search",
                    input={},
                    caller_did=_IDENTITY_DID,
                    ucan_token="SECRET-UCAN",
                    proof_tokens=["SECRET-PROOF"],
                    spending_ucan="SECRET-SPEND",
                ),
                id="_StreamOpenParams",
            ),
            pytest.param(
                lambda: _StreamingSagaOpenParams(
                    caller_context_id=_CTX_ID,
                    target_context_id=_TARGET_CTX_ID,
                    caller_did=_IDENTITY_DID,
                    outlet_registration_id="recipe_search",
                    input={},
                    asserted_nonce_hex="00" * 16,
                    timestamp_ms=1,
                    chain_depth=0,
                    ucan_token="SECRET-UCAN",
                    proof_tokens=["SECRET-PROOF"],
                ),
                id="_StreamingSagaOpenParams",
            ),
        ],
    )
    def test_repr_and_str_print_no_token(self, holder: Callable[[], object]) -> None:
        value = holder()

        for rendered in (repr(value), str(value)):
            assert "SECRET" not in rendered, rendered
            assert "ucan_token=<redacted>" in rendered
            assert "proof_tokens=<redacted>" in rendered
