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
from dataclasses import dataclass
from typing import Any

from scp_sdk.errors import UnknownGovernanceOutcomeError, ValidationError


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
    ``proposal_id`` and ``execution_result``, and a child call's response
    ``child_params`` and ``match_hash``, which
    :func:`_check_child_proposal_response` reads. This function parses ``status``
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
class ChildContextOperator:
    """One founding operator of a child context and its role (spec 05 §5.13.3).

    Attributes:
        operator: The operator's ``scp:`` identifier in its 56-byte text form
            (spec 03 §3.1).
        role: The operator's role, one the child's params define.
    """

    operator: str
    role: str


@dataclass(frozen=True)
class ChildContextProposal:
    """A child context a parent proposes to create (spec 05 §5.13.3).

    :meth:`scp_sdk.SCP.governance_propose_child` takes it
    (``.docs/standards/sdk-common.md`` §Child context proposals). The bridge
    lowers ``params`` with the function that lowers
    :meth:`scp_sdk.SCP.context_create`'s params, so a key the create params
    gain reaches a child with no SDK edit. The core builds the child's
    ``child_params`` from these fields and draws the child's
    ``context_metadata_key`` itself, as a root creation does, so no field
    carries a key. Each parent in ``parents`` takes the one configuration spec
    05 §5.12.3.5 admits at creation. Operators may come in any order: the core
    sorts them by identifier bytes, each with its role, and refuses a repeated
    identifier.

    Attributes:
        params: The child's parameters, the dict
            :meth:`scp_sdk.SCP.context_create` takes.
        creator: The child's creator, an ``scp:`` identifier.
        operator_threshold: How many operators must sign for the child: 1 to
            the number of operators. The operators number 1 to 16, and
            ``leaf_operator`` is one of them (spec 05 §5.12.3); a set outside
            that rule is ``SCP-CTX-2048``.
        operators: The child's founding operators, 1 to 16, in any order.
        leaf_operator: The operator that signs the child's first leaf, one of
            ``operators``.
        parents: The context identifier of every parent, the proposing
            context among them.
    """

    params: dict[str, Any]
    creator: str
    operator_threshold: int
    operators: list[ChildContextOperator]
    leaf_operator: str
    parents: list[str]


#: The text every printed form of a key-bearing value shows.
_REDACTED = "<redacted>"

#: The token only this module holds, so a :class:`ChildParams` is built only
#: through :meth:`ChildParams.from_hex`.
_CHILD_PARAMS_MINT = object()


class ChildParams:
    """A child's ``child_params`` (spec 05 §5.13.3).

    A child proposal's response produces one, and so does :meth:`from_hex` on
    the hexadecimal another parent's proposer sent;
    :meth:`scp_sdk.SCP.governance_co_propose_child` takes it. The bytes hold
    the child's ``context_metadata_key``, so its ``repr`` and ``str`` are
    redacted; :meth:`to_hex` returns the serialized form, the lowercase
    hexadecimal one parent's proposer sends another's inside an MLS-encrypted
    context both are members of (§5.13.3 step 1). A ``match_hash`` string is
    not a ``ChildParams``, so passing one where a co-propose wants it fails
    the type check.
    """

    __slots__ = ("_hex",)

    def __init__(self, hex_text: str, *, _mint: object) -> None:
        if _mint is not _CHILD_PARAMS_MINT:
            msg = "ChildParams is built with ChildParams.from_hex()"
            raise TypeError(msg)
        self._hex = hex_text

    @classmethod
    def from_hex(cls, hex_text: str) -> ChildParams:
        """The ``ChildParams`` whose serialized form is ``hex_text``.

        ``hex_text`` is the lowercase hexadecimal another parent's proposer
        sent; the co-propose call's bridge checks the bytes themselves.

        Raises:
            ValidationError: ``hex_text`` is not lowercase hexadecimal of a
                whole number of bytes (``SCP-CTX-2040``, the code the bridge
                gives that text). The error does not carry ``hex_text``.
        """
        if not isinstance(hex_text, str) or _LOWER_HEX.fullmatch(hex_text) is None:
            msg = "ChildParams.from_hex() takes the lowercase hexadecimal of child_params"
            raise ValidationError(msg, "SCP-CTX-2040")
        return cls(hex_text, _mint=_CHILD_PARAMS_MINT)

    def to_hex(self) -> str:
        """The serialized form: ``child_params`` in lowercase hexadecimal; it holds a key."""
        return self._hex

    def __eq__(self, other: object) -> bool:
        return isinstance(other, ChildParams) and other._hex == self._hex

    def __hash__(self) -> int:
        return hash(self._hex)

    def __repr__(self) -> str:
        return f"ChildParams({_REDACTED})"

    __str__ = __repr__


@dataclass(frozen=True)
class ChildProposalResponse:
    """What a child proposal returned.

    Attributes:
        proposal_id: The proposal's identifier, lowercase hexadecimal.
        child_params: The child's ``child_params``. It holds the child's
            ``context_metadata_key``: hand it only to another parent's
            proposer, which passes it to
            :meth:`scp_sdk.SCP.governance_co_propose_child` (spec 05 §5.13.3
            step 1).
        match_hash: The ``match_hash`` of ``child_params``, 64 lowercase
            hexadecimal characters.
        response: The bridge's JSON response without ``child_params``, after
            :func:`check_proposal_response` checked it, so no printed form of
            the response carries the key.
    """

    proposal_id: str
    child_params: ChildParams
    match_hash: str
    response: str


_LOWER_HEX = re.compile(r"(?:[0-9a-f]{2})+")


def _check_child_proposal_response(raw: Any) -> ChildProposalResponse:
    """Read a child proposal's response.

    Takes ``child_params`` out of ``raw``, checks the rest with
    :func:`check_proposal_response`, then reads ``proposal_id``,
    ``child_params`` and ``match_hash``. Only the two child calls of
    :class:`scp_sdk.SCP` call it. No error it raises carries the
    ``child_params`` bytes.

    Raises:
        UnknownGovernanceOutcomeError: ``raw`` is not a JSON object,
            :func:`check_proposal_response` refuses it, or ``proposal_id``,
            ``child_params`` or ``match_hash`` is absent or not lowercase
            hexadecimal, or ``match_hash`` is not 32 bytes
            (``SCP-GOV-11040``).
    """
    try:
        body = json.loads(raw)
    except (TypeError, ValueError):
        body = None
    if not isinstance(body, dict):
        raise UnknownGovernanceOutcomeError(
            "child proposal response is not a JSON object", raw_outcome=_REDACTED
        )
    child_params_hex = body.pop("child_params", None)
    response = json.dumps(body)
    check_proposal_response(response)

    def hex_member(name: str, value: Any) -> str:
        if not isinstance(value, str) or _LOWER_HEX.fullmatch(value) is None:
            raise UnknownGovernanceOutcomeError(
                f"child proposal response carries no lowercase hexadecimal {name}",
                raw_outcome=response,
            )
        return value

    proposal_id = hex_member("proposal_id", body.get("proposal_id"))
    child_params = ChildParams.from_hex(hex_member("child_params", child_params_hex))
    match_hash = hex_member("match_hash", body.get("match_hash"))
    if len(match_hash) != 64:
        raise UnknownGovernanceOutcomeError(
            "child proposal response carries a match_hash that is not 32 bytes",
            raw_outcome=response,
        )
    return ChildProposalResponse(
        proposal_id=proposal_id,
        child_params=child_params,
        match_hash=match_hash,
        response=response,
    )


__all__ = [
    "ChildContextOperator",
    "ChildContextProposal",
    "ChildParams",
    "ChildProposalResponse",
    "GovernanceActionResult",
    "ProposalStatus",
    "RejectionReason",
    "check_proposal_response",
]
