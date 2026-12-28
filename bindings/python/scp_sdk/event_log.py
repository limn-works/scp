"""Event log data types for the SCP Python SDK.

Phase 4 PR 5 Agent B+C (#1549) deleted the :class:`EventLog` namespace
class. Every event-log operation — query, verify, checkpoint, signed
checkpoint — lives on :class:`scp_sdk.SCP` as
:meth:`~scp_sdk.SCP.event_log_query`,
:meth:`~scp_sdk.SCP.event_log_verify`, and
:meth:`~scp_sdk.SCP.event_log_checkpoint`.

Only the data classes (:class:`Event`, :class:`Proof`, :class:`Checkpoint`,
:class:`SignedCheckpoint`) and the claim shapes (:class:`InclusionClaim`,
:class:`AbsenceClaim`) remain. They hold no :class:`SCP` reference
and can be safely passed across API boundaries.

See ``.docs/adrs/phase-3.md`` ADR-014 acceptance criterion 8 for the
underlying design and ADR-048 for the façade consolidation rationale.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Literal, TypedDict

logger = logging.getLogger("scp_sdk")

# Standard library practice: add NullHandler so that library logging
# never causes "No handlers could be found" warnings when the
# application hasn't configured logging.
logger.addHandler(logging.NullHandler())


# ---------------------------------------------------------------------------
# Internal helpers for bridge payload extraction
# ---------------------------------------------------------------------------

_EMPTY_ROOT_HASH = "0" * 64


def _extract_root_hash(events: list[Any]) -> str:
    """Extract the Merkle root hash from bridge query results.

    The bridge ``event_log_query`` returns a single ``LogSummary`` event
    whose ``payload`` dict contains a ``merkle_root`` key with the
    hex-encoded Merkle root of the event log (RFC 6962 structure).

    Returns the hex-encoded root hash, or the empty-tree sentinel
    (64 zero characters) if the root cannot be extracted.
    """
    for event in events:
        payload = getattr(event, "payload", None)
        if payload is None:
            continue

        if isinstance(payload, dict):
            root = payload.get("merkle_root")
            if isinstance(root, str) and len(root) == 64:
                return root

    return _EMPTY_ROOT_HASH


def _extract_event_count(events: list[Any]) -> int:
    """Extract the total event count from bridge query results.

    The bridge ``event_log_query`` returns a ``LogSummary`` event whose
    ``payload`` dict contains an ``event_count`` key with the total
    number of events in the log.

    Returns the event count, or ``len(events)`` as a fallback.
    """
    for event in events:
        payload = getattr(event, "payload", None)
        if payload is None:
            continue

        if isinstance(payload, dict):
            count = payload.get("event_count")
            if isinstance(count, int):
                return count

    return len(events)


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass
class Event:
    """A single protocol event from the context event log.

    Each event records a protocol action: what happened
    (``event_type``), who did it (``actor_did``), when (``timestamp``),
    the event data (``payload``), and its position in the log
    (``sequence``).

    Mirrors ``PyEvent`` from ``_scp_core``.
    """

    #: The event type (e.g., ``"ContextCreated"``, ``"MemberJoined"``,
    #: ``"GovernanceActionExecuted"``).
    event_type: str

    #: The DID of the actor who produced this event.
    actor_did: str

    #: Unix timestamp (seconds since epoch).
    timestamp: float

    #: Event-specific data as a JSON-compatible object.
    payload: Any

    #: Monotonic sequence number within the log (0-indexed).
    sequence: int


class InclusionClaim(TypedDict):
    """An ``event_log_verify`` claim that a leaf is in the log at a head.

    The head (``tree_size`` and ``root``) comes from the caller, from a
    checkpoint or a member it trusts, never from the prover; every key is
    required (``07-trust-validation-and-capabilities.md`` §7.3.1; ADR-011
    criteria 3 to 5).
    """

    #: ``"inclusion"``.
    type: Literal["inclusion"]

    #: The claimed leaf's index in the append-order log.
    leaf_index: int

    #: The head's leaf count.
    tree_size: int

    #: The head's Merkle root, 32 bytes as lowercase hex.
    root: str


class AbsenceClaim(TypedDict):
    """An ``event_log_verify`` claim that an event is not in the log at a head.

    ``event`` is the hex of the event's exact bytes ``rmp_serde(Event)``;
    bytes that are not canonical are refused with ``SCP-VALID-7022``. The
    head (``tree_size`` and ``root``) comes from the caller; every key is
    required (``07-trust-validation-and-capabilities.md`` §7.3.1, "Proof of
    absence").
    """

    #: ``"absence"``.
    type: Literal["absence"]

    #: The claimed-absent event's bytes ``rmp_serde(Event)``, as hex.
    event: str

    #: The head's leaf count.
    tree_size: int

    #: The head's Merkle root, 32 bytes as lowercase hex.
    root: str


@dataclass
class Proof:
    """A verification proof from the event log.

    Contains the verification result, the type of proof (inclusion or
    absence), and proof details.

    Mirrors ``PyProof`` from ``_scp_core``.
    """

    #: ``True`` if the claim was verified successfully.
    verified: bool

    #: The proof type: ``"inclusion"`` or ``"absence"``.
    proof_type: str

    #: Proof details. Inclusion: ``{leaf_index, tree_size, leaf_hash, path}``,
    #: where ``path`` is the RFC 6962 audit path as hex, nearest sibling
    #: first. Absence: ``{sequence, tree_size, occupant}``, where
    #: ``occupant`` is ``None`` when ``sequence`` is ``tree_size`` or more and
    #: otherwise ``{leaf_index, leaf_hash, path}`` of the leaf at ``sequence``.
    details: Any


@dataclass
class Checkpoint:
    """A snapshot of the event log state at a point in time.

    Used for incremental synchronization and consistency verification.
    """

    #: The context this checkpoint belongs to.
    context_id: str

    #: The sequence number of the last event included in this checkpoint.
    sequence: int

    #: Unix timestamp when the checkpoint was created.
    timestamp: float

    #: Root hash of the event log Merkle tree at this point.
    root_hash: str

    #: Total number of events in the log at checkpoint time.
    event_count: int = 0


@dataclass
class SignedCheckpoint:
    """A cryptographically signed consistency checkpoint.

    Generated by the Rust bridge via ``event_log_checkpoint``. Contains
    an Ed25519 signature over the canonical checkpoint fields, enabling
    equivocation detection between context members.

    See ADR-011 acceptance criterion 8 and ADR-030.
    """

    #: The context this checkpoint belongs to.
    context_id: str

    #: The DID of the member who generated this checkpoint.
    sender_did: str

    #: The number of events in the log at checkpoint time.
    event_count: int

    #: The Merkle root hash at checkpoint time, hex-encoded.
    merkle_root: str

    #: Current MLS epoch. ``None`` for Broadcast contexts.
    epoch: int | None

    #: Unix timestamp (seconds) when the checkpoint was generated.
    timestamp: int

    #: Ed25519 signature over the canonical checkpoint fields, hex-encoded.
    signature: str


__all__ = [
    "Checkpoint",
    "Event",
    "Proof",
    "SignedCheckpoint",
]
