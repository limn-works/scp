"""The child proposal record and its parameter form (spec 05 §5.13.3).

``.docs/standards/sdk-common.md`` §Child context proposals fixes the JSON the
bridge reads: the outer members in snake_case and ``params`` under the member
names the TypeScript ``ContextParams`` declares. These tests need no native
extension: they read the JSON the SDK writes and the response it checks.
"""

from __future__ import annotations

import json

import pytest

from scp_sdk.errors import UnknownGovernanceOutcomeError, ValidationError
from scp_sdk.governance import (
    ChildContextProposal,
    ChildOperator,
    check_child_proposal_response,
)
from scp_sdk.outlets import OutletRegistrationPolicy
from scp_sdk.scp import _child_params_wire, _encode_child_proposal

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
        operators=[ChildOperator(operator=ADMIN, role="admin")],
        leaf_operator=ADMIN,
        parents=["ab" * 32],
    )


def test_parameter_form_names_every_member_as_the_bridge_reads_it() -> None:
    wire = json.loads(
        _encode_child_proposal(
            _proposal(
                _params(
                    governance={
                        "model": "majority",
                        "voting_window_secs": 600,
                        "min_participation_bps": 5000,
                    },
                    pseudonym_rotation={"interval_secs": 900, "on_membership_change": True},
                    ttl=3600.0,
                    memory_scope="full",
                    min_protocol_version=(1, 0),
                    ceiling_policy="governed",
                )
            )
        )
    )
    child = wire["CreateChildContext"]
    assert sorted(child) == [
        "creator",
        "leaf_operator",
        "operator_threshold",
        "operators",
        "params",
        "parents",
    ]
    assert child["operators"] == [{"operator": ADMIN, "role": "admin"}]
    assert child["parents"] == ["ab" * 32]
    assert child["params"] == {
        "ceiling": ["messages:read"],
        "governance": {
            "model": "majority",
            "votingWindowSecs": 600,
            "minParticipationBps": 5000,
        },
        "epochRetention": 8,
        "outletRegistrationPolicy": {"rules": []},
        "pseudonymRotation": {"intervalSecs": 900, "onMembershipChange": True},
        "ttlSeconds": 3600,
        "memoryScope": "full",
        "minProtocolVersion": [1, 0],
        "ceilingPolicy": "governed",
    }
    assert "context_metadata_key" not in json.dumps(wire)


@pytest.mark.parametrize(
    "params",
    [
        _params(template_id="Coordination"),
        _params(context_metadata_key="5c" * 32),
        _params(ttl=1.5),
        _params(ttl=True),
        _params(mode="Encrypted"),
        _params(governance={"model": "majority", "votingWindowSecs": 600}),
        _params(pseudonym_rotation={"onMembershipChange": True}),
    ],
)
def test_params_the_sdk_cannot_translate_are_refused(params: dict[str, object]) -> None:
    with pytest.raises(ValidationError) as refused:
        _child_params_wire(params)
    assert refused.value.code == "SCP-VALID-7000"


def test_a_record_of_another_type_is_refused_with_the_input_code() -> None:
    with pytest.raises(ValidationError) as refused:
        _encode_child_proposal({"params": _params()})  # type: ignore[arg-type]
    assert refused.value.code == "SCP-CTX-2040"
    proposal = ChildContextProposal(
        params=_params(),
        creator=ADMIN,
        operator_threshold=1,
        operators=[{"operator": ADMIN, "role": "admin"}],  # type: ignore[list-item]
        leaf_operator=ADMIN,
        parents=[],
    )
    with pytest.raises(ValidationError) as refused_operator:
        _encode_child_proposal(proposal)
    assert refused_operator.value.code == "SCP-CTX-2040"


def test_child_response_exposes_its_bytes_and_keeps_them_out_of_repr() -> None:
    raw = json.dumps(
        {
            "proposal_id": "01" * 32,
            "status": "Approved",
            "execution_result": "ChildContextCreated",
            "child_params": "a1b2",
            "match_hash": "cd" * 32,
        }
    )
    response = check_child_proposal_response(raw)
    assert response.proposal_id == "01" * 32
    assert response.child_params == "a1b2"
    assert response.match_hash == "cd" * 32
    assert response.response == raw
    assert "a1b2" not in repr(response)


@pytest.mark.parametrize(
    "body",
    [
        {"proposal_id": "01" * 32, "status": "Approved", "match_hash": "cd" * 32},
        {
            "proposal_id": "01" * 32,
            "status": "Approved",
            "child_params": "A1B2",
            "match_hash": "cd" * 32,
        },
        {
            "proposal_id": "01" * 32,
            "status": "Approved",
            "child_params": "a1b2",
            "match_hash": "cd" * 31,
        },
    ],
)
def test_child_response_without_readable_bytes_is_refused(body: dict[str, str]) -> None:
    with pytest.raises(UnknownGovernanceOutcomeError) as refused:
        check_child_proposal_response(json.dumps(body))
    assert refused.value.code == "SCP-GOV-11040"
