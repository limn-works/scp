"""SCP Governance wrappers.

Provides idiomatic Python access to context governance operations exposed
by the ``_scp_core`` PyO3 bridge.  All governance actions are delegated
to ``ContextManager::execute_governance_action`` in the Rust engine.

Every bridge names a governance outcome, a proposal status, and a rejection
reason through the exhaustive name functions in
``crates/scp-ffi/common/src/governance_result.rs``. The three enums below carry
exactly those names, and each ``from_bridge`` raises
:class:`~scp_sdk.errors.UnknownGovernanceOutcomeError` (``SCP-GOV-11040``) for a
name it does not carry. ``crates/scp-testing/tests/governance_outcome_parity.rs``
fails when an enum here and its Rust name function list different names.

See ``.docs/specs/05-contexts.md`` section 5.9 and ADR-031.
"""

from __future__ import annotations

import enum
import json
import re
from dataclasses import dataclass, field
from typing import Any

from scp_sdk.errors import UnknownGovernanceOutcomeError


def _unknown(kind: str, raw: str, known: type[enum.Enum]) -> UnknownGovernanceOutcomeError:
    names = ", ".join(str(member.value) for member in known)
    return UnknownGovernanceOutcomeError(
        f"bridge reported {kind} {raw!r}, which this SDK version does not name; "
        f"known names: {names}. Upgrade scp-sdk to the version of the bridge it calls.",
        raw_outcome=raw,
    )


# ---------------------------------------------------------------------------
# GovernanceActionResult enum
# ---------------------------------------------------------------------------


class GovernanceActionResult(enum.Enum):
    """Result of executing a governance action (ADR-031).

    Each value is the name ``governance_action_result_name`` gives one variant
    of ``scp_core::context::state::GovernanceActionResult``.
    """

    MEMBER_ADDED = "MemberAdded"
    MEMBER_REMOVED = "MemberRemoved"
    ROLE_CHANGED = "RoleChanged"
    OUTLET_REGISTERED = "OutletRegistered"
    OUTLET_REMOVED = "OutletRemoved"
    CEILING_MODIFIED = "CeilingModified"
    CONTEXT_CLOSED = "ContextClosed"
    TTL_EXTENDED = "TtlExtended"
    PRUNING_POLICY_MODIFIED = "PruningPolicyModified"
    ADMIN_TRANSFERRED = "AdminTransferred"
    SIGNER_ADDED = "SignerAdded"
    SIGNER_REMOVED = "SignerRemoved"
    THRESHOLD_MODIFIED = "ThresholdModified"
    CHILD_CONTEXT_CREATED = "ChildContextCreated"
    OUTLET_INTERFACE_ESTABLISHED = "OutletInterfaceEstablished"
    MEMBER_RESET = "MemberReset"
    CONFLICT_RESOLVED = "ConflictResolved"
    CONTEXT_PROMOTED = "ContextPromoted"
    MEMBER_SUSPENDED = "MemberSuspended"
    ACCESS_REVOKED = "AccessRevoked"
    ACCESS_RESTORED = "AccessRestored"
    CONTENT_KEYS_ROTATED = "ContentKeysRotated"
    GOVERNANCE_RECONFIGURED = "GovernanceReconfigured"
    SUBSCRIBER_BANNED = "SubscriberBanned"
    SUBSCRIBER_UNBANNED = "SubscriberUnbanned"
    EXECUTED = "Executed"
    MIGRATION_PROPOSED = "MigrationProposed"
    MIGRATION_CANCELLED = "MigrationCancelled"
    CONTEXT_TOMBSTONED = "ContextTombstoned"

    @classmethod
    def from_bridge(cls, raw: str) -> GovernanceActionResult:
        """Return the member whose value equals ``raw``.

        Raises:
            UnknownGovernanceOutcomeError: ``raw`` names no member
                (``SCP-GOV-11040``). The action ran, and this SDK cannot say
                which action it was, so it never reports :attr:`EXECUTED` in
                its place.
        """
        for member in cls:
            if raw == member.value:
                return member
        raise _unknown("governance outcome", raw, cls)


class ProposalStatus(enum.Enum):
    """Lifecycle status of a governance proposal (ADR-031).

    Each value is the name ``proposal_status_name`` gives one variant of
    ``scp_core::context::governance::ProposalStatus``.
    """

    PENDING = "Pending"
    APPROVED = "Approved"
    REJECTED = "Rejected"
    EXPIRED = "Expired"
    CANCELLED = "Cancelled"
    INVALIDATED = "Invalidated"

    @classmethod
    def from_bridge(cls, raw: str) -> ProposalStatus:
        """Return the member whose value equals ``raw``.

        Raises:
            UnknownGovernanceOutcomeError: ``raw`` names no member
                (``SCP-GOV-11040``).
        """
        for member in cls:
            if raw == member.value:
                return member
        raise _unknown("proposal status", raw, cls)


class RejectionReason(enum.Enum):
    """Reason a governance proposal was rejected (ADR-031).

    Each value is the name ``rejection_reason_name`` gives one variant of
    ``scp_core::context::governance::RejectionReason``.
    """

    ADMIN_REJECTED = "AdminRejected"
    MAJORITY_REJECTED = "MajorityRejected"
    UNANIMITY_BROKEN = "UnanimityBroken"
    APPROVAL_IMPOSSIBLE = "ApprovalImpossible"
    INSUFFICIENT_PARTICIPATION = "InsufficientParticipation"

    @classmethod
    def from_bridge(cls, raw: str) -> RejectionReason:
        """Return the member whose value equals ``raw``.

        Raises:
            UnknownGovernanceOutcomeError: ``raw`` names no member
                (``SCP-GOV-11040``).
        """
        for member in cls:
            if raw == member.value:
                return member
        raise _unknown("rejection reason", raw, cls)


def check_proposal_response(raw: Any) -> Any:
    """Check every name in a governance proposal response and return ``raw``.

    ``governance_propose``, ``governance_approve``, ``governance_reject``, and
    ``governance_withdraw`` each return a JSON object
    ``{status, reason?, rejector?}``; ``governance_propose`` adds
    ``proposal_id`` and ``execution_result``, and for a child proposal
    ``child_params`` and ``match_hash``, which
    :func:`check_child_proposal_response` reads. This function parses ``status``
    into :class:`ProposalStatus`, a ``Rejected`` status's ``reason`` into
    :class:`RejectionReason`, and a non-null ``execution_result`` into
    :class:`GovernanceActionResult`.

    Raises:
        UnknownGovernanceOutcomeError: ``raw`` is not a JSON object, a
            required name is missing or is not a string, or a name matches no
            member of its enum (``SCP-GOV-11040``).
    """
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        parsed = None
    if not isinstance(parsed, dict):
        raise UnknownGovernanceOutcomeError(
            "governance proposal response is not a JSON object, so this SDK cannot read its status",
            raw_outcome=str(raw),
        )
    status_raw = parsed.get("status")
    if not isinstance(status_raw, str):
        raise UnknownGovernanceOutcomeError(
            "governance proposal response carries no string status",
            raw_outcome=str(raw),
        )
    status = ProposalStatus.from_bridge(status_raw)
    reason = parsed.get("reason")
    if status is ProposalStatus.REJECTED:
        if not isinstance(reason, str):
            raise UnknownGovernanceOutcomeError(
                "governance proposal response has status Rejected and no string reason",
                raw_outcome=str(raw),
            )
        RejectionReason.from_bridge(reason)
    elif status is ProposalStatus.INVALIDATED and not isinstance(reason, str):
        raise UnknownGovernanceOutcomeError(
            "governance proposal response has status Invalidated and no string reason",
            raw_outcome=str(raw),
        )
    execution_result = parsed.get("execution_result")
    if execution_result is not None:
        if not isinstance(execution_result, str):
            raise UnknownGovernanceOutcomeError(
                "governance proposal response carries an execution_result that is neither "
                "a string nor null",
                raw_outcome=str(raw),
            )
        GovernanceActionResult.from_bridge(execution_result)
    return raw


@dataclass(frozen=True)
class ChildOperator:
    """One founding operator of a child context and its role (spec 05 §5.13.3).

    Attributes:
        operator: The operator's ``scp:`` identifier in its 56-byte text form
            (spec 03 §3.1).
        role: The role the operator holds in the child.
    """

    operator: str
    role: str


@dataclass(frozen=True)
class ChildContextProposal:
    """A child context a parent proposes to create (spec 05 §5.13.3).

    :meth:`scp_sdk.SCP.governance_propose_child` takes it. The core builds the
    child's ``child_params`` from these fields and draws the child's
    ``context_metadata_key`` itself, as a root creation does, so no field
    carries a key. Each parent in ``parents`` takes the one configuration
    spec 05 §5.12.3.5 admits at creation. Operators may come in any order: the
    core sorts them by identifier bytes, each with its role, and refuses a
    repeated identifier.

    Attributes:
        params: The child's parameters, the dict
            :meth:`scp_sdk.SCP.context_create` takes, except that a child
            takes no ``template_id``.
        creator: The child's creator, an ``scp:`` identifier.
        operator_threshold: How many operators must sign for the child, an
            ``int`` from 0 to 4294967295.
        operators: The child's founding operators.
        leaf_operator: The operator that signs the child's first leaf, an
            ``scp:`` identifier.
        parents: The context identifier of every parent, the proposing
            context among them.
    """

    params: dict[str, Any]
    creator: str
    operator_threshold: int
    operators: list[ChildOperator]
    leaf_operator: str
    parents: list[str]


@dataclass(frozen=True)
class ChildProposalResponse:
    """What a child proposal returned.

    Attributes:
        proposal_id: The proposal's identifier, lowercase hexadecimal.
        child_params: The child's ``child_params``, lowercase hexadecimal. It
            holds the child's ``context_metadata_key``: hand it only to
            another parent's proposer, which passes it to
            :meth:`scp_sdk.SCP.governance_co_propose_child` (spec 05 §5.13.3
            step 1).
        match_hash: The ``match_hash`` of ``child_params``, 64 lowercase
            hexadecimal characters.
        response: The bridge's JSON response after
            :func:`check_proposal_response` checked it.
    """

    proposal_id: str
    child_params: str = field(repr=False)
    match_hash: str
    response: str = field(repr=False)


_LOWER_HEX = re.compile(r"(?:[0-9a-f]{2})+")


def check_child_proposal_response(raw: Any) -> ChildProposalResponse:
    """Check a child proposal's response and read its hexadecimal members.

    Runs :func:`check_proposal_response`, then reads ``proposal_id``,
    ``child_params`` and ``match_hash``.

    Raises:
        UnknownGovernanceOutcomeError: :func:`check_proposal_response` refuses
            ``raw``, or ``proposal_id``, ``child_params`` or ``match_hash`` is
            absent or not lowercase hexadecimal, or ``match_hash`` is not 32
            bytes (``SCP-GOV-11040``).
    """
    check_proposal_response(raw)
    body = json.loads(raw)

    def hex_member(name: str) -> str:
        value = body.get(name)
        if not isinstance(value, str) or _LOWER_HEX.fullmatch(value) is None:
            raise UnknownGovernanceOutcomeError(
                f"child proposal response carries no lowercase hexadecimal {name}",
                raw_outcome=str(raw),
            )
        return value

    proposal_id = hex_member("proposal_id")
    child_params = hex_member("child_params")
    match_hash = hex_member("match_hash")
    if len(match_hash) != 64:
        raise UnknownGovernanceOutcomeError(
            "child proposal response carries a match_hash that is not 32 bytes",
            raw_outcome=str(raw),
        )
    return ChildProposalResponse(
        proposal_id=proposal_id,
        child_params=child_params,
        match_hash=match_hash,
        response=str(raw),
    )


__all__ = [
    "ChildContextProposal",
    "ChildOperator",
    "ChildProposalResponse",
    "GovernanceActionResult",
    "ProposalStatus",
    "RejectionReason",
    "check_child_proposal_response",
    "check_proposal_response",
]
