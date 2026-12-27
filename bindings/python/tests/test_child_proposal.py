"""The child proposal record and the response it returns (spec 05 §5.13.3).

``.docs/standards/sdk-common.md`` §Child context proposals: the SDK hands the
bridge's ``governance_propose_child`` a dict whose ``params`` is the dict
``context_create`` sends, which the bridge lowers with root creation's
lowering, and returns ``child_params`` as an opaque :class:`ChildParams` that
prints redacted. These tests need no native extension: they read the dict the
SDK writes and the response it checks.
"""

from __future__ import annotations

import json
from typing import Any, cast

import pytest

from scp_sdk.errors import UnknownGovernanceOutcomeError, ValidationError
from scp_sdk.governance import (
    ChildContextOperator,
    ChildContextProposal,
    ChildParams,
    _check_child_proposal_response,
)
from scp_sdk.outlets import OutletRegistrationPolicy
from scp_sdk.scp import _child_proposal_dict

ADMIN = "scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq"


def _params(**extra: object) -> dict[str, object]:
    return {
        "ceiling": ["messages:read"],
        "governance": {"model": "single_admin"},
        "epoch_retention": 8,
        "outlet_registration_policy": OutletRegistrationPolicy(rules=[]),
        **extra,
    }


def _proposal(params: dict[str, object]) -> ChildContextProposal:
    return ChildContextProposal(
        params=params,
        creator=ADMIN,
        operator_threshold=1,
        operators=[ChildContextOperator(operator=ADMIN, role="admin")],
        leaf_operator=ADMIN,
        parents=["ab" * 32],
    )


def _response(**members: object) -> str:
    return json.dumps(
        {
            "proposal_id": "01" * 32,
            "status": "Approved",
            "execution_result": "ChildContextCreated",
            "child_params": "a1b2",
            "match_hash": "cd" * 32,
            **members,
        }
    )


def test_the_record_reaches_the_bridge_with_context_create_params() -> None:
    """``params`` is the dict ``context_create`` sends; no key is translated."""
    params = _params(ttl=0.5, memory_scope="full", min_protocol_version=(1, 0))
    sent = _child_proposal_dict(_proposal(params))
    assert sorted(sent) == [
        "creator",
        "leaf_operator",
        "operator_threshold",
        "operators",
        "params",
        "parents",
    ]
    assert sent["operators"] == [{"operator": ADMIN, "role": "admin"}]
    assert sent["parents"] == ["ab" * 32]
    assert sent["params"] == {
        **params,
        "outlet_registration_policy": OutletRegistrationPolicy(rules=[]).to_wire(),
    }
    assert "context_metadata_key" not in json.dumps(sent)


def test_a_record_of_another_type_is_refused_with_the_input_code() -> None:
    with pytest.raises(ValidationError) as refused:
        _child_proposal_dict(cast("Any", {"params": _params()}))
    assert refused.value.code == "SCP-CTX-2040"
    proposal = ChildContextProposal(
        params=_params(),
        creator=ADMIN,
        operator_threshold=1,
        operators=cast("Any", [{"operator": ADMIN, "role": "admin"}]),
        leaf_operator=ADMIN,
        parents=[],
    )
    with pytest.raises(ValidationError) as refused_operator:
        _child_proposal_dict(proposal)
    assert refused_operator.value.code == "SCP-CTX-2040"


def test_child_params_are_opaque_and_every_printed_form_is_redacted() -> None:
    response = _check_child_proposal_response(_response())
    assert response.proposal_id == "01" * 32
    assert response.match_hash == "cd" * 32
    assert isinstance(response.child_params, ChildParams)
    assert response.child_params.to_hex() == "a1b2"
    assert "child_params" not in json.loads(response.response)
    assert json.loads(response.response)["execution_result"] == "ChildContextCreated"
    for printed in (repr(response), str(response), repr(response.child_params), response.response):
        assert "a1b2" not in printed
    assert response.child_params == _check_child_proposal_response(_response()).child_params
    with pytest.raises(TypeError):
        ChildParams("a1b2", _mint=object())


def test_child_params_round_trip_through_their_serialized_form() -> None:
    sent = _check_child_proposal_response(_response()).child_params
    rebuilt = ChildParams.from_hex(sent.to_hex())
    assert rebuilt == sent
    assert "a1b2" not in repr(rebuilt)
    for malformed in ("A1B2", "a1b", "", "not hex"):
        with pytest.raises(ValidationError) as refused:
            ChildParams.from_hex(malformed)
        assert refused.value.code == "SCP-CTX-2040"
        assert "a1b2" not in str(refused.value)


@pytest.mark.parametrize(
    "raw",
    [
        json.dumps({"proposal_id": "01" * 32, "status": "Approved", "match_hash": "cd" * 32}),
        _response(child_params="A1B2"),
        _response(match_hash="cd" * 31),
        _response(status="SomethingNew"),
        "not json",
    ],
)
def test_child_response_without_readable_members_is_refused_without_the_bytes(raw: str) -> None:
    with pytest.raises(UnknownGovernanceOutcomeError) as refused:
        _check_child_proposal_response(raw)
    assert refused.value.code == "SCP-GOV-11040"
    assert "a1b2" not in str(refused.value)
    assert "a1b2" not in refused.value.raw_outcome
