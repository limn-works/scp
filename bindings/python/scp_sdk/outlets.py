"""Outlet types and the single-verb streaming invocation surface for the SCP Python SDK.

Registration / definition types:

- :class:`OutletDefinition` -- an outlet registered in a context (§5.4.1).
- :class:`OutletKind` -- Query vs Action semantic class (§5.4.2).
- :class:`OutletCost` -- per-invocation cost metadata (§5.4.1).
- :class:`TestVector` -- an input/output pair for outlet verification.
- :class:`SagaResult` -- the committed terminal of a §6.2.4 cross-context saga.

The streaming invocation surface (§5.4.5, SCP-OUT-006 / SCP-OUT-038) — the
SINGLE public verb ``ctx.outlets.invoke(...)`` and the objects it returns:

- :class:`OutletNamespace` -- the ``ctx.outlets`` accessor holding
  :meth:`OutletNamespace.invoke` and the register / update / get / list /
  verify / deregister verbs and the two cross-context sagas
  (:meth:`OutletNamespace.invoke_cross_context_saga`,
  :meth:`OutletNamespace.invoke_cross_context_streaming_saga`), with
  :class:`SessionsNamespace` (``ctx.outlets.sessions``) and
  :class:`OffersNamespace` (``ctx.outlets.offers``).
- :class:`RegisteredOutlet` -- an outlet the context holds.
- :class:`~scp_sdk.types.ContextId`, :class:`~scp_sdk.types.OutletId` and
  :class:`~scp_sdk.types.SessionId` -- the opaque ids the namespace takes.
- :class:`InvokeCrossContextSagaOptions` and
  :class:`InvokeCrossContextStreamingSagaOptions` -- the options of the two
  cross-context sagas.
- :class:`InvocationHandle` -- awaitable (aggregated ``End`` result) + async-iterable
  (per-chunk) handle with :meth:`~InvocationHandle.grant_credit` /
  :meth:`~InvocationHandle.cancel` control-plane methods.
- :class:`Credit` -- validated non-zero ``u32`` credit-grant newtype.
- :class:`OutletStreamChunk` -- one decoded stream chunk.
- :class:`Aggregate` -- the aggregated terminal result of an invocation.

The streaming FFI ops are wrapped BEHIND :class:`InvocationHandle`: the SDK
exposes no separate stream-invocation, poll, or credit-grant free function.

See ``.docs/adrs/phase-3.md`` ADR-014 acceptance criterion 3,
``.docs/standards/python.md`` for conventions, spec §5.4 for outlets, and
§5.4.5 for progressive output (streaming).
"""

from __future__ import annotations

import asyncio
import builtins
import dataclasses
import enum
import json
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, TypeAlias, TypeVar, final

from scp_sdk.errors import (
    BRIDGE_ERROR_MAP,
    ContextError,
    InvalidGrant,
    OutletError,
    OutletProtocolError,
    ScpError,
    StreamAlreadyClosed,
    StreamGap,
    ValidationError,
    _bridge_cause,
    _coded_bridge_error,
    _outlet_error_for_code,
    _require_type,
    _saga_terminal_from_bridge,
)
from scp_sdk.types import ContextId, OutletId, SessionId

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable, Generator

    from scp_sdk._scp_core import OutletVerificationResult
    from scp_sdk.context import Context
    from scp_sdk.identity import Identity
    from scp_sdk.scp import SCP


#: Matches the leading ``[SCP-CAT-NNNN]`` code the bridge's ``ScpPyError``
#: ``Display`` prepends to its message (``[SCP-PERM-3001] context error: ...``).
#: Anchored at the start so only the bridge's own code prefix is extracted; an
#: unbracketed message yields no match and the SDK class default stands.
_LEADING_BRIDGE_CODE: Final = re.compile(r"^\[(SCP-[A-Z]+-\d+)\]")


def _translate_bridge_error(exc: Exception) -> Exception:
    """Translate a ``_scp_core`` bridge exception to an SDK exception.

    Uses :data:`~scp_sdk.errors.BRIDGE_ERROR_MAP` to look up the SDK type by
    the bridge exception's class name (falling back to
    :class:`~scp_sdk.errors.ContextError` for unmapped types), and preserves
    the bridge's structured ``SCP-CAT-NNNN`` code as the SDK exception's
    ``.code`` so a caller can branch on it — not merely read it out of the
    message text. The bridge's ``ScpPyError`` ``Display`` prepends the code in
    brackets (``[SCP-PERM-3001] ...``); that leading code is extracted and
    passed through, so a money-moving rejection (e.g. a non-invoker
    grant/cancel/recover) surfaces ``.code == "SCP-PERM-3001"`` rather than the
    receiving SDK class's generic default. An unbracketed bridge message carries
    no recoverable code, so the SDK class default applies. A code in
    ``SCP-OUTLET-6100..6179`` builds the spec 05 §5.4.4 class subclass only
    when the whole bridge text is ``[<code>] <class>: <slug>``, and the generic
    :class:`~scp_sdk.errors.OutletError` otherwise, as
    :func:`~scp_sdk.errors._coded_bridge_error` does.
    An SDK
    :class:`~scp_sdk.errors.ScpError`, which :mod:`scp_sdk._extension` has
    already translated, is returned as it is.
    """
    if isinstance(exc, ScpError):
        return exc
    sdk_cls = BRIDGE_ERROR_MAP.get(type(exc).__name__, ContextError)
    message = str(exc)
    match = _LEADING_BRIDGE_CODE.match(message)
    code = match.group(1) if match is not None else None
    if code is not None:
        # A spec 05 §5.4.4 outlet code builds its class subclass.
        classed = _outlet_error_for_code(message, message, code)
        if classed is not None:
            return classed
    return sdk_cls(message, code)


# ---------------------------------------------------------------------------
# OutletKind — outlet semantic class (Query vs Action), §5.4.2.
# ---------------------------------------------------------------------------


class OutletKind(enum.Enum):
    """Outlet semantic class (§5.4.2).

    ``Query`` outlets are read-only and idempotent (UCAN stem
    ``outlet_query:{id}``); ``Action`` outlets may mutate state (UCAN stem
    ``outlet_call:{id}``).

    Required at the SDK surface across all 4 bindings. Crosses the bridge
    boundary as the variant name ``"Query"`` / ``"Action"``, the one string
    form spec 05 §5.4.1 states.
    """

    Query = "Query"
    Action = "Action"

    @classmethod
    def parse(cls, value: OutletKind | str) -> OutletKind:
        """Coerce ``value`` to an :class:`OutletKind` instance.

        Accepts an existing :class:`OutletKind` (returned unchanged) or
        the variant name ``"Query"`` / ``"Action"`` (spec 05 §5.4.1). Other
        values, the lowercase spellings included, raise
        :class:`~scp_sdk.errors.ValidationError` (code ``SCP-VALID-7050``).
        """
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            try:
                return cls(value)
            except ValueError as exc:
                raise ValidationError(
                    f"OutletKind must be 'Query' or 'Action' (spec 05 §5.4.1), got {value!r}",
                    code="SCP-VALID-7050",
                ) from exc
        raise ValidationError(
            f"OutletKind must be an OutletKind or str, got {type(value).__name__}",
            code="SCP-VALID-7050",
        )


class OutletReadArea(enum.Enum):
    """An area of context content an outlet's executor reads (§5.4.1
    ``reads_context``).

    A definition names its read areas as a set; the bridge turns the set into
    the ``reads_context`` bit set the registration signs.
    """

    Messages = "messages"
    EventLog = "event_log"
    Membership = "membership"
    OutletRegistry = "outlet_registry"


#: The ``reads_context`` bit of each :class:`OutletReadArea` (spec 05 §5.4.1).
_READ_AREA_BITS: Final = {
    OutletReadArea.Messages: 0x01,
    OutletReadArea.EventLog: 0x02,
    OutletReadArea.Membership: 0x04,
    OutletReadArea.OutletRegistry: 0x08,
}

#: The code a malformed outlet registration policy carries, the bridge's
#: refusal code for a create parameter.
INVALID_POLICY_CODE: Final = "SCP-VALID-7000"


def _policy_error(detail: str) -> ValidationError:
    return ValidationError(
        f"invalid outlet registration policy: {detail}", code=INVALID_POLICY_CODE
    )


class OutletChange(enum.Enum):
    """A kind of outlet change (spec 05 §5.4)."""

    Add = "Add"
    Update = "Update"
    Remove = "Remove"


class OutletField(enum.Enum):
    """A term of a registration header an Update can change (spec 05 §5.4)."""

    Kind = "Kind"
    ReadsContext = "ReadsContext"
    DeclaredCapabilities = "DeclaredCapabilities"
    Name = "Name"
    Description = "Description"
    Operator = "Operator"
    Schema = "Schema"
    Implementation = "Implementation"
    TestVectors = "TestVectors"
    Cost = "Cost"
    Catalog = "Catalog"


#: The largest ``u64``: the largest amount a price floor carries, and the
#: bound of every ``u64`` bridge parameter a namespace option crosses as.
_U64_MAX: Final = 2**64 - 1


@dataclass(frozen=True)
class OutletPriceFloor:
    """The price a rule's ``price_above`` compares a cost against (spec 05 §5.4)."""

    #: The ISO 4217 or §19.15.1 currency code, such as ``"USD"``.
    currency: str
    #: The amount, in the currency's smallest unit.
    amount: int


@dataclass(frozen=True)
class OutletApprovalVote:
    """A change the rule matches executes only as a governance action."""


@dataclass(frozen=True)
class OutletApprovalRole:
    """A committer holding one of ``roles`` commits the change; anyone else's
    change executes only as a governance action."""

    #: The roles that may commit the change.
    roles: list[str]


#: What a change a rule matches needs (spec 05 §5.4).
OutletApproval: TypeAlias = OutletApprovalVote | OutletApprovalRole


@dataclass(frozen=True, kw_only=True)
class OutletRegistrationRule:
    """One rule of an :class:`OutletRegistrationPolicy` (spec 05 §5.4).

    Every condition is required, with no default (``construction.md``:
    required choices are required fields). An empty list, ``False``, or
    ``None`` holds for every change. Lists may come in any order; the bridge
    sorts them and refuses a repeat.
    """

    #: What a change the rule matches needs.
    requires: OutletApproval
    #: The changes the rule reads; empty reads every change.
    changes: list[OutletChange]
    #: An Update matches only when it changes one of these terms.
    updated_fields: list[OutletField]
    #: Holds for a header of one of these kinds; empty holds for either.
    kinds: list[OutletKind]
    #: Holds for a header that reads one of these areas; empty holds for any.
    reads_any: list[OutletReadArea]
    #: Holds for a header declaring a capability one of these covers or is
    #: covered by; each is a canonical §5.3.1 name.
    capabilities_any: list[str]
    #: Holds for a positive cost above the floor or in another currency.
    price_above: OutletPriceFloor | None
    #: Holds for a cost whose payee is not the header's operator.
    payee_differs: bool
    #: Holds for a cost that carries a cost formula.
    dynamic_price: bool
    #: Holds for a header whose operator is not listed; each entry is an
    #: identifier in its ``scp:`` text form (spec 03 §3.1).
    operator_not_in: list[str] | None

    def to_wire(self) -> dict[str, Any]:
        """The rule's wire form (spec 05 §5.4)."""
        if isinstance(self.requires, OutletApprovalVote):
            requires: Any = "Vote"
        elif isinstance(self.requires, OutletApprovalRole):
            requires = {"Role": list(self.requires.roles)}
        else:
            raise _policy_error(f"requires must be an OutletApproval, got {self.requires!r}")
        bits = 0
        for area in self.reads_any:
            bits |= _READ_AREA_BITS[area]
        floor = self.price_above
        if floor is not None and (
            isinstance(floor.amount, bool)
            or not isinstance(floor.amount, int)
            or not 0 <= floor.amount <= _U64_MAX
        ):
            raise _policy_error(
                f"a price floor's amount is an int from 0 to 2**64 - 1, got {floor.amount!r}"
            )
        return {
            "capabilities_any": list(self.capabilities_any),
            "changes": [c.value for c in self.changes],
            "dynamic_price": self.dynamic_price,
            "kinds": [k.value for k in self.kinds],
            "operator_not_in": None if self.operator_not_in is None else list(self.operator_not_in),
            "payee_differs": self.payee_differs,
            "price_above": None
            if floor is None
            else {"amount": str(floor.amount), "currency": floor.currency},
            "reads_any": bits,
            "requires": requires,
            "updated_fields": [f.value for f in self.updated_fields],
        }

    @classmethod
    def from_wire(cls, data: Any) -> OutletRegistrationRule:
        """Decode a rule from its wire form."""
        if not isinstance(data, dict):
            raise _policy_error(f"a rule must be an object, got {data!r}")
        try:
            requires_wire = data["requires"]
            if requires_wire == "Vote":
                requires: OutletApproval = OutletApprovalVote()
            else:
                requires = OutletApprovalRole(roles=list(requires_wire["Role"]))
            floor = data["price_above"]
            return cls(
                requires=requires,
                changes=[OutletChange(c) for c in data["changes"]],
                updated_fields=[OutletField(f) for f in data["updated_fields"]],
                kinds=[OutletKind(k) for k in data["kinds"]],
                reads_any=[a for a, bit in _READ_AREA_BITS.items() if data["reads_any"] & bit],
                capabilities_any=list(data["capabilities_any"]),
                price_above=None
                if floor is None
                else OutletPriceFloor(currency=floor["currency"], amount=int(floor["amount"])),
                payee_differs=bool(data["payee_differs"]),
                dynamic_price=bool(data["dynamic_price"]),
                operator_not_in=None
                if data["operator_not_in"] is None
                else list(data["operator_not_in"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise _policy_error(f"malformed rule {data!r}: {exc}") from exc


@dataclass(frozen=True)
class OutletRegistrationPolicy:
    """Which outlet changes need a vote (spec 05 §5.4).

    A required member of every context's parameters, with no default:
    ``OutletRegistrationPolicy(rules=[])`` lets every ``outlet:register``
    holder commit every change. Every matching rule applies and none loosens
    another.
    """

    #: The rules.
    rules: list[OutletRegistrationRule]

    def to_wire(self) -> dict[str, Any]:
        """The policy's wire form ``{"rules": [...]}``, which the bridge decodes."""
        return {"rules": [rule.to_wire() for rule in self.rules]}

    @classmethod
    def from_wire(cls, data: Any) -> OutletRegistrationPolicy:
        """Decode a policy from its wire form ``{"rules": [...]}``."""
        if (
            not isinstance(data, dict)
            or set(data) != {"rules"}
            or not isinstance(data["rules"], list)
        ):
            raise _policy_error(f'expected {{"rules": [...]}}, got {data!r}')
        return cls(rules=[OutletRegistrationRule.from_wire(rule) for rule in data["rules"]])


@dataclass(frozen=True)
class OutletMessageTemplate:
    """One entry of an outlet's message catalog (§5.4.1, §5.4.4).

    ``key`` matches ``^[a-z][a-z0-9-]{0,63}(\\.[a-z][a-z0-9-]{0,63})*$`` and
    ``template`` is at most 1,024 UTF-8 bytes; the bridge refuses any other.
    """

    #: The catalog key.
    key: str

    #: The template text.
    template: str


@dataclass
class TestVector:
    """A single test vector for outlet verification.

    Test vectors define expected input/output pairs that an outlet
    implementation must satisfy.  They are used during outlet registration
    to verify that the implementation matches its declared behaviour.
    """

    #: Input data to feed the outlet (JSON-compatible dict).
    input: dict[str, Any]

    #: Expected output from the outlet (JSON-compatible dict).
    expected_output: dict[str, Any]

    #: Human-readable description of what this vector tests.
    description: str = ""


@dataclass
class OutletCost:
    """Per-invocation cost metadata for an outlet (spec section 5.4.1).

    All monetary values are in the smallest currency unit (e.g., cents
    for USD, satoshis for BTC).
    """

    #: Cost per invocation in the smallest currency unit.
    amount: int

    #: ISO 4217 or protocol-defined currency code.
    currency: str

    #: DID of the payment recipient.  May differ from the outlet operator.
    payee: str

    #: Optional pricing formula identifier for dynamic pricing (spec section 19.4).
    cost_formula: str | None = None


@dataclass(kw_only=True)
class OutletDefinition:
    """Definition of an outlet registered in an SCP context (§5.4.1).

    Mirrors ADR-014 acceptance criterion 3.  The ``operator`` field
    accepts either an ``Identity`` object (from ``scp_sdk.identity``,
    defined in a separate story) or a plain DID string.

    ``kind``, ``reads_context``, ``declared_capabilities``,
    ``message_catalog`` and ``implementation_hash`` are REQUIRED, with no
    default: each is a term of the registration the operator signs (§5.4.1),
    so the caller chooses it. The dataclass is keyword-only, so omitting one
    raises :class:`TypeError`. ``kind`` selects the outlet's UCAN capability
    stem (``outlet_query:{id}`` for :attr:`OutletKind.Query`,
    ``outlet_call:{id}`` for :attr:`OutletKind.Action`; §5.4.2).

    Example::

        outlet = OutletDefinition(
            name="recipe_search",
            description="Search recipes by ingredients",
            kind=OutletKind.Query,
            reads_context=frozenset({OutletReadArea.Messages}),
            declared_capabilities=["messages:read"],
            message_catalog=[OutletMessageTemplate("recipe.found", "Found {count} recipes.")],
            input_schema={"type": "object", "properties": {"query": {"type": "string"}}},
            output_schema={"type": "object", "properties": {"results": {"type": "array"}}},
            implementation_hash=hashlib.sha256(source_bytes).digest(),
            operator="did:dht:z6MkOperator",
        )
    """

    #: Unique outlet name within the context.
    name: str

    #: Human-readable description of the outlet's purpose.
    description: str

    #: Outlet semantic class (Query vs Action, §5.4.2). REQUIRED — selects the
    #: outlet's UCAN capability stem.
    kind: OutletKind

    #: The areas of context content the executor reads (§5.4.1). An empty set:
    #: it reads none.
    reads_context: frozenset[OutletReadArea]

    #: §5.3.1 capability names the executor exercises through the invoker's
    #: handle, with no repeats, in any order: the bridge sorts them ascending
    #: by UTF-8 bytes (§5.4.1).
    declared_capabilities: list[str]

    #: The outlet's message catalog, in the order the registration commits.
    message_catalog: list[OutletMessageTemplate]

    #: JSON Schema describing the outlet's input.
    input_schema: dict[str, Any]

    #: JSON Schema describing the outlet's output.
    output_schema: dict[str, Any]

    #: The 32-byte SHA-256 of the outlet's implementation artifact (§5.4.1).
    implementation_hash: bytes

    #: DID string or :class:`~scp_sdk.identity.Identity` object of the
    #: outlet operator.
    operator: Identity | str | None

    #: JSON Schema of a streamed invocation's terminal aggregate (§5.4.5), or
    #: ``None`` when the outlet declares none.
    aggregate_schema: dict[str, Any] | None = None

    #: Optional test vectors for verification.
    test_vectors: list[TestVector] | None = None

    #: Optional per-invocation cost metadata (spec section 5.4.1).
    cost: OutletCost | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to the registration dict the PyO3 bridge expects.

        Produces the exact key shape consumed by
        ``scp-ffi/src/outlets.rs::registration_terms`` and its
        ``extract_*`` helpers:

        - ``name`` / ``description`` — strings.
        - ``kind`` — the variant name spec 05 §5.4.1 states (``self.kind.value``).
        - ``operator_did`` — the operator's DID: ``operator.did`` when
          ``operator`` is an :class:`~scp_sdk.identity.Identity`, otherwise
          the string itself.
        - ``reads_context`` — the read-area names, sorted.
        - ``declared_capabilities`` — the list as given.
        - ``message_catalog`` — list of ``{key, template}`` dicts, in order.
        - ``schema`` — ``{"input_schema": …, "output_schema": …}``, with
          ``aggregate_schema`` when set.
        - ``test_vectors`` — list of ``{input, expected_output, description}``
          dicts (present only when set).
        - ``implementation_hash`` — 64-char lowercase hex string (the bridge's
          ``extract_implementation_hash`` decodes hex, not raw bytes).
        - ``cost`` — ``{amount, currency, payee, cost_formula}`` (present only
          when set).
        """
        operator = self.operator
        # ``operator`` is an Identity (has ``.did``), a plain DID string, or None.
        operator_did = operator if operator is None or isinstance(operator, str) else operator.did
        schema: dict[str, Any] = {
            "input_schema": self.input_schema,
            "output_schema": self.output_schema,
        }
        if self.aggregate_schema is not None:
            schema["aggregate_schema"] = self.aggregate_schema
        result: dict[str, Any] = {
            "name": self.name,
            "description": self.description,
            "kind": self.kind.value,
            "reads_context": sorted(area.value for area in self.reads_context),
            "declared_capabilities": list(self.declared_capabilities),
            "message_catalog": [
                {"key": entry.key, "template": entry.template} for entry in self.message_catalog
            ],
            "operator_did": operator_did,
            "schema": schema,
            "implementation_hash": self.implementation_hash.hex(),
        }
        if self.test_vectors is not None:
            result["test_vectors"] = [
                {
                    "input": tv.input,
                    "expected_output": tv.expected_output,
                    "description": tv.description,
                }
                for tv in self.test_vectors
            ]
        if self.cost is not None:
            result["cost"] = {
                "amount": self.cost.amount,
                "currency": self.cost.currency,
                "payee": self.cost.payee,
                "cost_formula": self.cost.cost_formula,
            }
        return result


# ---------------------------------------------------------------------------
# Cross-context outlet invocation (spec section 6.2)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SagaResult:
    """The committed terminal of a §6.2.4 cross-context outlet-invocation saga.

    Returned by :meth:`OutletNamespace.invoke_cross_context_saga` only on a
    ``Committed`` terminal — every non-committed terminal raises a typed saga
    exception (:class:`~scp_sdk.errors.SagaAbortedError`,
    :class:`~scp_sdk.errors.SagaNeedsRepairError`, or
    :class:`~scp_sdk.errors.SagaBusyError`) instead.

    The fields are a faithful pass-through of the bridge result: ``receipt``
    and ``output`` are surfaced exactly as the bridge returns them (``None``
    when absent — never synthesized). See spec §6.2.4 and ADR-049 §3a.
    """

    #: The durable saga identifier (supervisor-minted, never a caller input).
    saga_id: str

    #: The target's signed ``CrossContextOutletReceipt`` bytes (JCS), or ``None``.
    receipt: bytes | None = None

    #: The captured outlet output bytes (the receipt's canonical ``output_jcs``),
    #: or ``None``.
    output: bytes | None = None


# ---------------------------------------------------------------------------
# Stateful outlet sessions (spec section 6.2.1)
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Progressive output (streaming) — the single public invoke() verb (§5.4.5)
# ---------------------------------------------------------------------------
#
# SCP-OUT-006 / SCP-OUT-038: the public SDK surface exposes EXACTLY ONE verb —
# ``ctx.outlets.invoke(...)`` — returning an :class:`InvocationHandle` that is
# BOTH awaitable (drains to the aggregated ``End`` result) and async-iterable
# (yields each :class:`OutletStreamChunk` as it arrives). There is no public
# ``invoke_stream`` / ``poll_next`` / ``grant_credit`` free function: the
# streaming FFI ops (``outlet_stream_open`` / ``outlet_stream_poll_next`` /
# ``outlet_stream_grant_credit`` / ``outlet_stream_cancel``) are wrapped
# BEHIND the handle. A non-streaming outlet is the degenerate two-chunk case
# (``Data`` then ``End``); the wire contract is always the streaming form
# (§5.4.5 "Non-streaming invocation").

#: Exclusive upper bound of the ``u32`` credit-grant range. A grant must be a
#: non-zero ``u32``: ``1 <= grant < 2**32``.
_U32_CEIL: Final[int] = 2**32


@final
class Credit:
    """A validated, non-zero ``u32`` stream-credit grant (§5.4.5).

    Construct with ``Credit(n)``. ``n`` MUST be an ``int`` in the half-open
    interval ``[1, 2**32)``. Any other value — ``0``, a negative, ``>= 2**32``,
    a ``bool``, a ``float``, or a non-int — raises
    :class:`~scp_sdk.errors.InvalidGrant` at construction (the SCP-OUT-031
    round-6 uniform rule; never a bare ``TypeError`` / ``ValueError``).

    :meth:`InvocationHandle.grant_credit` consumes a :class:`Credit`, never a
    raw ``int`` — passing ``handle.grant_credit(10)`` is a ``mypy --strict``
    type error (there is no implicit ``int`` -> ``Credit`` coercion), forcing
    the caller through the validating constructor.

    Example::

        await handle.grant_credit(Credit(4))
    """

    __slots__ = ("value",)

    #: The validated grant magnitude (a non-zero ``u32``).
    value: int

    def __init__(self, value: int) -> None:
        # ``bool`` is an ``int`` subclass — reject it explicitly so ``Credit(True)``
        # does not silently become ``Credit(1)``.
        if isinstance(value, bool) or not isinstance(value, int):
            raise InvalidGrant(
                f"Credit must be an int in [1, 2**32), got {value!r}",
            )
        if value < 1 or value >= _U32_CEIL:
            raise InvalidGrant(
                f"Credit must be a non-zero u32 in [1, 2**32), got {value}",
            )
        self.value = value

    def __repr__(self) -> str:
        return f"Credit({self.value})"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Credit) and other.value == self.value

    def __hash__(self) -> int:
        return hash((Credit, self.value))


def _bytes_to_hex(raw: Any) -> str:
    """Render a bridge byte field (JSON array of ``u8``, or a hex string) as hex.

    ``serde_bytes`` fields (``request_id``, ``sig``) serialize to a JSON array
    of integers under ``serde_json``; a hardened bridge or a fixture may instead
    emit a hex string. Both are coerced to a lowercase hex string so the SDK
    surface is stable regardless of the encoding.
    """
    if isinstance(raw, str):
        return raw
    if isinstance(raw, (list, tuple)):
        return bytes(int(b) & 0xFF for b in raw).hex()
    return str(raw)


@dataclass(frozen=True)
class OutletStreamChunk:
    """One chunk in an outlet stream (§5.4.5).

    Yielded by iterating an :class:`InvocationHandle`. ``Progress`` chunks are
    surfaced (not filtered), so a consumer sees the full ``Data`` / ``Progress``
    / ``End`` / ``Error`` sequence in order.
    """

    #: Strictly monotonic per-stream sequence number, starting at ``0``.
    sequence: int

    #: Payload variant tag: ``"data"``, ``"progress"``, ``"end"``, or
    #: ``"error"`` (the wire ``@type``).
    kind: str

    #: The variant's fields, minus the ``@type`` tag. For ``data``:
    #: ``{"value": ...}``; ``progress``: ``{"pct": int, "note": str | None}``;
    #: ``end``: ``{"aggregate": ..., "provenance": ..., "execution_time_ms":
    #: int}``; ``error``: ``{"code": str, "message": str, "terminal": bool}``.
    payload: dict[str, Any]

    #: Stream identifier as a lowercase hex string (opaque to the SDK).
    request_id: str

    #: Operator's per-chunk Ed25519 signature as a lowercase hex string
    #: (opaque to the SDK; verified runtime-side per §5.4.5).
    signature: str

    @property
    def is_terminal(self) -> bool:
        """``True`` for the chunk that closes the stream (``End``, or an
        ``Error`` with ``terminal: true``)."""
        if self.kind == "end":
            return True
        if self.kind == "error":
            return bool(self.payload.get("terminal", False))
        return False

    @classmethod
    def _from_bridge_bytes(cls, raw: bytes) -> OutletStreamChunk:
        """Parse the JSON-serialized ``OutletStreamChunk`` returned by
        ``outlet_stream_poll_next``.

        Raises :class:`~scp_sdk.errors.OutletProtocolError` if the bytes are not a
        well-formed chunk (a bridge/transport invariant violation).
        """
        try:
            obj = json.loads(raw)
        except (ValueError, TypeError) as exc:
            raise OutletProtocolError(
                f"malformed outlet stream chunk from bridge: {exc}",
                code="SCP-OUTLET-6100",
            ) from exc
        if not isinstance(obj, dict):
            raise OutletProtocolError(
                "malformed outlet stream chunk from bridge: expected an object",
                code="SCP-OUTLET-6100",
            )
        payload = obj.get("payload")
        if not isinstance(payload, dict) or "@type" not in payload:
            raise OutletProtocolError(
                "malformed outlet stream chunk from bridge: missing payload/@type",
                code="SCP-OUTLET-6100",
            )
        variant = {k: v for k, v in payload.items() if k != "@type"}
        return cls(
            sequence=int(obj.get("sequence", 0)),
            kind=str(payload["@type"]),
            payload=variant,
            request_id=_bytes_to_hex(obj.get("request_id", "")),
            signature=_bytes_to_hex(obj.get("sig", "")),
        )


@dataclass(frozen=True)
class Aggregate:
    """The aggregated terminal result of an outlet invocation (§5.4.5 ``End``).

    Returned by ``await handle`` / :meth:`InvocationHandle.aggregate`. Carries
    the full ``End`` chunk payload: the aggregate output value (matching the
    outlet's ``aggregate_schema``, validated executor-side per §5.4.5), the
    provenance record for the stream output, and the summed wall-clock
    execution time.
    """

    #: Aggregate output value — the ``End.aggregate`` field (matches the
    #: outlet's ``aggregate_schema``, or the last ``Data`` value when the
    #: outlet declares none, per §5.4.5).
    value: Any

    #: Provenance metadata for the full stream output (§5.4.5 ``End.provenance``).
    provenance: dict[str, Any]

    #: Total wall-clock execution time in milliseconds, summed across the
    #: stream's lifetime.
    execution_time_ms: int


#: The token fields of the stream-open parameter sets their ``repr`` redacts.
_STREAM_OPEN_SECRET_FIELDS: Final = frozenset({"ucan_token", "proof_tokens", "spending_ucan"})


@dataclass(repr=False)
class _StreamOpenParams:
    """The immutable ``outlet_stream_open`` argument set, captured at
    :meth:`OutletNamespace.invoke` and replayed on the (lazy) first open.
    ``repr`` prints every token field as ``<redacted>``."""

    context_id: str
    outlet_id: str
    input: dict[str, Any]
    caller_did: str
    ucan_token: str
    proof_tokens: list[str] | None = None
    spending_ucan: str | None = None
    timeout_ms: int | None = None
    estimated_chunk_count: int | None = None

    def __repr__(self) -> str:
        return _redacted_repr(self, _STREAM_OPEN_SECRET_FIELDS)


class InvocationHandle:
    """The single object returned by ``ctx.outlets.invoke(...)`` (SCP-OUT-038).

    An ``InvocationHandle`` is simultaneously:

    - **Awaitable** — ``await handle`` (equivalently ``await handle.aggregate()``)
      drains the stream to its terminal and returns the :class:`Aggregate`
      built from the ``End`` chunk. A terminal ``Error`` chunk raises a typed
      :class:`~scp_sdk.errors.OutletError` carrying the chunk's
      ``SCP-OUTLET-NNNN`` code.
    - **Async-iterable** — ``async for chunk in handle`` yields each
      :class:`OutletStreamChunk` (``Data`` and ``Progress`` included) up to and
      including the terminal chunk.

    **One shared drain, three directions.** Both surfaces consume the SAME
    underlying stream and share one terminal-capture; the executor's chunk
    sequence is drained exactly once. So:

    1. **iterate then aggregate** — after ``async for`` runs to the terminal,
       ``await handle`` / :meth:`aggregate` returns the CACHED ``Aggregate``
       (no re-drain).
    2. **aggregate then iterate** — after ``await handle``, a subsequent
       ``async for`` yields NOTHING (the stream is already fully drained).
    3. **partial-iterate then aggregate** — ``aggregate`` drains the REMAINING
       chunks to the terminal and returns the executor's ``End.aggregate``.

    A stream has a single consumer: draining it from two coroutines
    concurrently (e.g. two ``async for`` loops, or ``await`` racing iteration)
    raises :class:`~scp_sdk.errors.OutletProtocolError` on the second driver rather
    than silently splitting the chunk sequence between them.

    Two control-plane methods extend the handle:

    - :meth:`grant_credit` — extend the executor's billable credit window.
    - :meth:`cancel` — request stream cancellation.

    Both raise :class:`~scp_sdk.errors.StreamAlreadyClosed` once the stream has
    reached a terminal chunk (the §5.4.5 lifecycle guard).

    The stream is opened lazily — ``invoke`` returns immediately without
    blocking, and the ``outlet_stream_open`` FFI call happens on first
    iteration, ``await``, or ``grant_credit`` (a grant needs a live stream).
    ``cancel`` on a never-opened handle is a local no-op close — it does NOT
    open the stream (no escrow reservation / admission slot) just to cancel it.
    The blocking PyO3 calls (``open`` / ``poll_next`` / ``grant_credit`` /
    ``cancel`` run ``block_on`` internally) are dispatched via
    :func:`asyncio.to_thread` so they never block the event loop, and any
    bridge rejection they raise is translated to the matching SDK exception
    type (``UcanPermissionError`` / ``ValidationError`` / ``ContextError`` /
    …) on every surface — data plane and control plane alike.
    """

    __slots__ = (
        "_aggregate",
        "_closed",
        "_draining",
        "_error",
        "_expected_sequence",
        "_handle_id",
        "_native",
        "_open_lock",
        "_params",
    )

    def __init__(self, native: Any, params: _StreamOpenParams) -> None:
        self._native = native
        self._params = params
        self._handle_id: str | None = None
        self._open_lock = asyncio.Lock()
        # Set once a terminal chunk (End / terminal Error) is observed, or the
        # sender drops without a terminal. Gates the control-plane lifecycle.
        self._closed = False
        # In-flight re-entrancy guard: True while a ``__anext__`` poll is
        # outstanding, so a second concurrent driver fails loud instead of
        # stealing chunks from the shared single-consumer drain.
        self._draining = False
        # Captured terminal state, read back by aggregate().
        self._aggregate: Aggregate | None = None
        self._error: OutletError | None = None
        # §5.4.5 receiver-side monotonicity cursor: the sequence the NEXT chunk
        # must carry. Strictly monotonic per request_id, starting at 0; a chunk
        # whose sequence differs is a StreamGap (defense-in-depth — same-context
        # streams never gap over their lossless ordered channel).
        self._expected_sequence = 0

    async def _ensure_open(self) -> str:
        """Open the stream exactly once (idempotent), returning the bridge
        handle id. Guarded by a lock so concurrent first-touches (e.g. a
        ``grant_credit`` racing the first ``__anext__``) open only one stream.
        """
        if self._handle_id is not None:
            return self._handle_id
        async with self._open_lock:
            if self._handle_id is None:
                p = self._params
                try:
                    handle_id = await asyncio.to_thread(
                        self._native.outlet_stream_open,
                        p.context_id,
                        p.outlet_id,
                        p.input,
                        p.caller_did,
                        p.ucan_token,
                        p.proof_tokens,
                        p.spending_ucan,
                        p.timeout_ms,
                        p.estimated_chunk_count,
                    )
                except Exception as exc:
                    # Open rejections (UCAN denial, input-schema violation,
                    # escrow InsufficientFunds/overflow) surface on the first
                    # await / iteration / control call as the matching SDK type.
                    raise _coded_bridge_error(exc) from _bridge_cause(exc)
                self._handle_id = str(handle_id)
            return self._handle_id

    def __aiter__(self) -> AsyncIterator[OutletStreamChunk]:
        return self

    async def __anext__(self) -> OutletStreamChunk:
        if self._closed:
            raise StopAsyncIteration
        if self._draining:
            raise OutletProtocolError(
                "InvocationHandle is already being drained by another consumer; "
                "an outlet stream has a single shared drain — do not iterate or "
                "await it from two coroutines concurrently",
                code="SCP-OUTLET-6100",
            )
        self._draining = True
        try:
            handle_id = await self._ensure_open()
            try:
                raw = await asyncio.to_thread(self._native.outlet_stream_poll_next, handle_id)
            except Exception as exc:
                # A mid-drain bridge rejection (unknown handle, transport fault)
                # surfaces on `async for` / `aggregate` as the matching SDK type.
                raise _coded_bridge_error(exc) from _bridge_cause(exc)
            if raw is None:
                # Abnormal terminal: sender dropped without a terminal chunk.
                self._closed = True
                raise StopAsyncIteration
            chunk = OutletStreamChunk._from_bridge_bytes(bytes(raw))
            if chunk.sequence != self._expected_sequence:
                # §5.4.5 "Ordering and gaps": a non-contiguous sequence (a hole,
                # or a regression) is a receiver-detected StreamGap. Mark the
                # drain terminal, cancel the stream through the SAME bridge path
                # public cancel() uses, and raise — WITHOUT yielding the offending
                # chunk. The check spans all chunk kinds (Data/Progress/End/Error)
                # since sequences are strictly monotonic across them.
                self._closed = True
                gap = StreamGap(
                    f"outlet stream sequence gap: expected {self._expected_sequence}, "
                    f"got {chunk.sequence} (§5.4.5)",
                )
                self._error = gap
                # Best-effort receiver cancel: the StreamGap is the reported
                # terminal, so a cancel-path failure must not mask it.
                try:
                    await self._send_cancel(handle_id)
                except Exception:  # best-effort teardown
                    pass
                raise gap
            self._expected_sequence += 1
            if chunk.is_terminal:
                # Terminal chunk closes the stream. Capture the terminal state
                # for aggregate(), mark closed, then still YIELD the terminal
                # chunk so an iterating consumer observes it (End counts toward
                # the visible chunk sequence).
                self._closed = True
                if chunk.kind == "end":
                    self._aggregate = Aggregate(
                        value=chunk.payload.get("aggregate"),
                        provenance=_as_dict(chunk.payload.get("provenance")),
                        execution_time_ms=int(chunk.payload.get("execution_time_ms", 0)),
                    )
                elif chunk.kind == "error":
                    self._error = _terminal_chunk_error(chunk.payload)
            return chunk
        finally:
            self._draining = False

    def __await__(self) -> Generator[Any, None, Aggregate]:
        return self.aggregate().__await__()

    async def aggregate(self) -> Aggregate:
        """Drain the stream to its terminal and return the :class:`Aggregate`.

        Idempotent: if the stream has already been drained (by ``await`` or by
        full iteration), the captured :class:`Aggregate` is returned without
        re-draining. A terminal ``Error`` chunk raises the typed
        :class:`~scp_sdk.errors.OutletError` it carried; a stream that ends
        without an ``End`` chunk raises :class:`~scp_sdk.errors.OutletProtocolError`.

        The returned ``value`` matches the outlet's ``aggregate_schema``:
        conformance is enforced executor-side at ``End`` emission (§5.4.5), so
        the SDK surfaces the validated aggregate faithfully rather than
        re-running JSON-Schema validation the executor already performed.
        """
        while not self._closed:
            try:
                await self.__anext__()
            except StopAsyncIteration:
                break
        if self._error is not None:
            raise self._error
        if self._aggregate is None:
            raise OutletProtocolError(
                "outlet stream closed without an End chunk",
                code="SCP-OUTLET-6100",
            )
        return self._aggregate

    async def grant_credit(self, grant: Credit) -> None:
        """Grant ``grant`` additional billable chunks of credit to the live
        stream (§5.4.5 credit-based backpressure).

        ``grant`` is a validated :class:`Credit`, never a raw ``int``. The FFI
        bridge signs the ``OutletStreamCredit`` internally under the pinned
        invoker's custody key and auto-assigns the strictly-monotonic
        ``monotonic_seq`` — the SDK never touches the invoker key or a
        replay counter (ADR-006).

        Raises :class:`~scp_sdk.errors.StreamAlreadyClosed` if the stream has
        already reached a terminal chunk; otherwise propagates any bridge
        rejection (e.g. ``SCP-PERM-3001`` for a non-invoker caller, or an
        escrow ``InsufficientFunds`` / ``EscrowOverflow``).
        """
        if not isinstance(grant, Credit):
            # Defense in depth: mypy --strict already rejects a raw int, but a
            # dynamically-typed caller must still fail loud and uniform.
            raise InvalidGrant(
                f"grant_credit requires a Credit, got {type(grant).__name__}",
            )
        if self._closed:
            raise StreamAlreadyClosed(
                "cannot grant credit: the outlet stream has already closed",
            )
        handle_id = await self._ensure_open()
        try:
            await asyncio.to_thread(
                self._native.outlet_stream_grant_credit,
                handle_id,
                self._params.caller_did,
                grant.value,
            )
        except Exception as exc:
            raise _coded_bridge_error(exc) from _bridge_cause(exc)

    async def cancel(self) -> None:
        """Request cancellation of the live stream (§5.4.5 cancellation).

        The FFI bridge signs the ``OutletCancel`` internally under the pinned
        invoker's custody key at the runtime-derived cursor (the SDK never
        supplies a ``next_seq``). The executor emits exactly one terminal
        cancel-ack chunk within ``stream_cancel_ack_secs``; billing reflects
        the ``cancel_ack_seq``.

        Cancelling a handle whose stream was never opened is a local no-op
        close: it marks the handle closed WITHOUT opening the stream, so a
        cancel never reserves escrow / an admission slot (and never surfaces an
        open-time rejection) just to tear the stream down.

        Raises :class:`~scp_sdk.errors.StreamAlreadyClosed` if the stream has
        already reached a terminal chunk; otherwise propagates any bridge
        rejection (e.g. ``SCP-PERM-3001`` for a non-invoker caller).
        """
        if self._closed:
            raise StreamAlreadyClosed(
                "cannot cancel: the outlet stream has already closed",
            )
        handle_id = self._handle_id
        if handle_id is None:
            # Never opened — cancel is a local close, not a bridge round-trip.
            self._closed = True
            return
        await self._send_cancel(handle_id)

    async def _send_cancel(self, handle_id: str) -> None:
        """Sign and send an ``OutletCancel`` through the bridge (§5.4.5).

        The single bridge cancel round-trip shared by the public
        :meth:`cancel` and the drain's StreamGap teardown, so both cancel
        through the identical signed path.
        """
        try:
            await asyncio.to_thread(
                self._native.outlet_stream_cancel,
                handle_id,
                self._params.caller_did,
            )
        except Exception as exc:
            raise _coded_bridge_error(exc) from _bridge_cause(exc)


def _as_dict(value: Any) -> dict[str, Any]:
    """Coerce a bridge-supplied provenance field to a dict (empty when absent)."""
    return value if isinstance(value, dict) else {}


def _terminal_chunk_error(payload: dict[str, Any]) -> OutletError:
    """The SDK error a terminal ``Error`` chunk carries (§5.4.5).

    The chunk's message goes through the one bridge-text rule
    (``.docs/standards/sdk-common.md``, outlet error contract): a code in
    ``SCP-OUTLET-6100..6179`` builds the spec 05 §5.4.4 class subclass only
    when the message is exactly ``[<code>] <class>: <slug>``. An operator
    message, and any code outside that range, builds the generic
    :class:`~scp_sdk.errors.OutletError`, with its message redacted.
    """
    message = str(payload.get("message", "outlet stream error"))
    code = str(payload.get("code", "SCP-OUTLET-6000"))
    classed = _outlet_error_for_code(message, message, code)
    return classed if classed is not None else OutletError(message, code=code)


#: The code a malformed bridge reply carries: a ``Protocol``-class outlet
#: violation (spec 05 §5.4.4).
_PROTOCOL_VIOLATION_CODE: Final = "SCP-OUTLET-6100"

#: The code a namespace argument outside its bridge parameter's range or
#: form carries.
_INVALID_ARGUMENT_CODE: Final = "SCP-VALID-7002"

#: The largest value of each unsigned bridge parameter type a namespace
#: option crosses as: ``chain_depth`` is a ``u8``, ``timeout_ms`` and
#: ``estimated_chunk_count`` are ``u32``; ``ttl_seconds`` and
#: ``timestamp_ms`` are ``u64`` (:data:`_U64_MAX`).
_U8_MAX: Final = 2**8 - 1
_U32_MAX: Final = 2**32 - 1

#: The one ``registered_at`` form every SDK accepts from the bridge: a
#: decimal string of ASCII digits with no sign and no leading zero except
#: ``"0"`` itself.
_DECIMAL_U64: Final = re.compile(r"0|[1-9][0-9]*")

#: What a UCAN token or proof-token field prints as in a ``repr``.
_REDACTED: Final = "<redacted>"

_T = TypeVar("_T")


def _redacted_repr(obj: Any, secret_fields: frozenset[str]) -> str:
    """The dataclass ``repr`` of ``obj`` with every field in ``secret_fields``
    printed as ``<redacted>``, so logging the object logs no token."""
    parts = ", ".join(
        f"{f.name}={_REDACTED if f.name in secret_fields else repr(getattr(obj, f.name))}"
        for f in dataclasses.fields(obj)
    )
    return f"{type(obj).__name__}({parts})"


def _require_uint(value: object, name: str, maximum: int) -> int:
    """Return ``value`` when it is an ``int`` in ``0..maximum``, else raise
    :class:`~scp_sdk.errors.ValidationError` ``SCP-VALID-7002``.

    Refuses ``bool`` (an ``int`` subclass) and every ``float``, so no value
    is truncated or wrapped where the bridge converts it.
    """
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
        raise ValidationError(
            f"{name} must be an integer in range 0-{maximum}, got {value!r}",
            code=_INVALID_ARGUMENT_CODE,
        )
    return value


def _parse_input_json(input_json: object, where: str) -> dict[str, Any]:
    """Parse an outlet input JSON text into the object the PyO3 bridge takes.

    Raises :class:`~scp_sdk.errors.ValidationError` ``SCP-VALID-7002`` for a
    non-string, for text that is not JSON, and for JSON that is not an
    object, before any bridge call.
    """
    if not isinstance(input_json, str):
        raise ValidationError(
            f"{where}: input_json must be a JSON text string, got {type(input_json).__name__}",
            code=_INVALID_ARGUMENT_CODE,
        )
    try:
        value = json.loads(input_json)
    except ValueError as exc:
        raise ValidationError(
            f"{where}: input_json is not JSON: {exc}",
            code=_INVALID_ARGUMENT_CODE,
        ) from exc
    if not isinstance(value, dict):
        raise ValidationError(
            f"{where}: input_json must be a JSON object, got {type(value).__name__}",
            code=_INVALID_ARGUMENT_CODE,
        )
    return value


def _id_from_bridge(make: Callable[[str], _T], raw: object, what: str) -> _T:
    """Wrap a bridge-returned id in its SDK type, refusing an empty or
    non-string value with :class:`~scp_sdk.errors.OutletProtocolError`
    ``SCP-OUTLET-6100``."""
    if not isinstance(raw, str) or raw == "":
        raise OutletProtocolError(
            f"the bridge returned {what} {raw!r}; expected a non-empty string",
            code=_PROTOCOL_VIOLATION_CODE,
        )
    return make(raw)


def _malformed_terms(detail: str) -> OutletProtocolError:
    return OutletProtocolError(
        f"malformed outlet registration terms from bridge: {detail}",
        code=_PROTOCOL_VIOLATION_CODE,
    )


def _terms_str(terms: dict[str, Any], field: str) -> str:
    value = terms.get(field)
    if not isinstance(value, str):
        raise _malformed_terms(f"{field!r} must be a string, got {value!r}")
    return value


def _parse_registered_at(value: object) -> int:
    """Parse the bridge's ``registered_at`` decimal string into an ``int``.

    Accepts only ASCII digits with no sign and no leading zero except
    ``"0"``, at most ``2**64 - 1``; anything else raises
    :class:`~scp_sdk.errors.OutletProtocolError` ``SCP-OUTLET-6100``.
    """
    if not isinstance(value, str) or _DECIMAL_U64.fullmatch(value) is None:
        raise _malformed_terms(f"'registered_at' must be a decimal string, got {value!r}")
    parsed = int(value)
    if parsed > _U64_MAX:
        raise _malformed_terms(f"'registered_at' exceeds 2**64 - 1, got {value!r}")
    return parsed


@dataclass(frozen=True, kw_only=True)
class RegisteredOutlet:
    """An outlet the context holds, parsed from its ``OutletRegistrationTerms``
    JSON (spec 05 §5.4.1).

    Returned by :meth:`OutletNamespace.get` and :meth:`OutletNamespace.list`.
    ``terms`` is the whole decoded terms object, so no term is dropped; the
    named fields are read from it. ``terms["registered_at"]`` holds the same
    parsed ``int`` as :attr:`registered_at`, not the bridge's decimal string.
    A field missing or mistyped in the JSON
    raises :class:`~scp_sdk.errors.OutletProtocolError` (``SCP-OUTLET-6100``),
    never a default.
    """

    #: The outlet's registration id, unique within the context.
    outlet_id: OutletId

    #: Query or Action (§5.4.2).
    kind: OutletKind

    #: Human-readable name.
    name: str

    #: Operator-authored description.
    description: str

    #: The identity accountable for the outlet.
    operator_did: str

    #: Unix seconds of registration, operator-declared. The bridge carries it
    #: as a decimal string so no 64-bit value loses precision.
    registered_at: int

    #: The whole decoded ``OutletRegistrationTerms`` JSON object, with
    #: ``registered_at`` as the parsed ``int``.
    terms: dict[str, Any]

    @classmethod
    def _from_terms_json(cls, raw: str) -> RegisteredOutlet:
        """Parse one ``OutletRegistrationTerms`` JSON text from the bridge."""
        try:
            terms = json.loads(raw)
        except (ValueError, TypeError) as exc:
            raise _malformed_terms(str(exc)) from exc
        if not isinstance(terms, dict):
            raise _malformed_terms("expected a JSON object")
        kind = terms.get("kind")
        if kind not in (OutletKind.Query.value, OutletKind.Action.value):
            raise _malformed_terms(f"'kind' must be 'Query' or 'Action', got {kind!r}")
        outlet_id = _terms_str(terms, "outlet_id")
        if outlet_id == "":
            raise _malformed_terms("'outlet_id' is empty")
        registered_at = _parse_registered_at(terms.get("registered_at"))
        terms["registered_at"] = registered_at
        return cls(
            outlet_id=OutletId(outlet_id),
            kind=OutletKind(kind),
            name=_terms_str(terms, "name"),
            description=_terms_str(terms, "description"),
            operator_did=_terms_str(terms, "operator_did"),
            registered_at=registered_at,
            terms=terms,
        )


@dataclass(frozen=True, kw_only=True)
class InvokeCrossContextSagaOptions:
    """The options of :meth:`OutletNamespace.invoke_cross_context_saga`, the
    §6.2.4 atomic cross-context outlet-invocation saga; one flat named-field
    object per ADR-052.

    Keyword-only, and ``target`` and ``outlet_id`` are distinct types, so
    neither can stand for the other. No member names the source context or
    the caller: the source is the namespace's own context and the caller is
    the identity that context is bound to.
    """

    #: The target context that holds the outlet (spec 06 §6.2
    #: ``target_context: ContextId``).
    target: ContextId

    #: Registration id of the outlet in ``target``.
    outlet_id: OutletId

    #: The input, a JSON object as text.
    input_json: str

    #: The caller-asserted freshness nonce, hex.
    asserted_nonce_hex: str

    #: The caller-asserted timestamp in Unix milliseconds, an integer in
    #: ``0..2**64 - 1``.
    timestamp_ms: int

    #: The cross-context chain depth, an integer in ``0..255``. Required.
    chain_depth: int

    #: Optional id of the UCAN proof the saga presents.
    ucan_proof_id: str | None = None


#: The fields of :class:`InvokeCrossContextStreamingSagaOptions` its
#: ``repr`` redacts.
_STREAMING_SAGA_SECRET_FIELDS: Final = frozenset({"ucan_token", "proof_tokens"})


@dataclass(frozen=True, kw_only=True, repr=False)
class InvokeCrossContextStreamingSagaOptions:
    """The options of
    :meth:`OutletNamespace.invoke_cross_context_streaming_saga`, the §5.4.5 /
    §6.2.4 cross-context streaming saga; one flat named-field object per
    ADR-052.

    The members of :class:`InvokeCrossContextSagaOptions` plus the stream
    members. Keyword-only, and ``target`` and ``outlet_id`` are distinct
    types. No member names the source context or the caller: the source is
    the namespace's own context and the caller is the identity that context
    is bound to. ``repr`` prints ``ucan_token`` and ``proof_tokens`` as
    ``<redacted>``.
    """

    #: The target context that holds the outlet.
    target: ContextId

    #: Registration id of the outlet in ``target``.
    outlet_id: OutletId

    #: The input, a JSON object as text.
    input_json: str

    #: The caller-asserted freshness nonce, hex.
    asserted_nonce_hex: str

    #: The caller-asserted timestamp in Unix milliseconds, an integer in
    #: ``0..2**64 - 1``.
    timestamp_ms: int

    #: The cross-context chain depth, an integer in ``0..255``. Required.
    chain_depth: int

    #: The invoker's authorizing UCAN. Required.
    ucan_token: str

    #: Optional id of the UCAN proof the saga presents.
    ucan_proof_id: str | None = None

    #: Optional UCAN delegation-chain proof tokens.
    proof_tokens: list[str] | None = None

    #: Optional per-stream timeout in milliseconds, an integer in
    #: ``0..2**32 - 1``.
    timeout_ms: int | None = None

    #: Optional invoker-declared upper bound on billable chunks (the credit
    #: ceiling, §6.2.5), an integer in ``0..2**32 - 1``.
    estimated_chunk_count: int | None = None

    def __repr__(self) -> str:
        return _redacted_repr(self, _STREAMING_SAGA_SECRET_FIELDS)


class _BoundContext:
    """The SCP instance and context one outlet namespace is bound to."""

    __slots__ = ("_context", "_scp")

    def __init__(self, scp: SCP, context: Context) -> None:
        self._scp = scp
        self._context = context

    @property
    def _context_id(self) -> str:
        return self._context.context_id

    def _invoker_did(self) -> str:
        """The DID of the identity this context is bound to."""
        did = self._context.identity_did
        if not did:
            raise ContextError(
                "Context is bound to no identity; obtain the context from an "
                "SCP factory method that names its identity",
                code="SCP-CTX-2000",
            )
        return did


class SessionsNamespace(_BoundContext):
    """``ctx.outlets.sessions`` — stateful outlet sessions (spec 06 §6.2.1).

    ``sessions.invoke`` routes an invocation through an existing session and
    is distinct from ``ctx.outlets.invoke``, which opens a non-session stream.
    """

    __slots__ = ()

    async def open(
        self,
        outlet_id: OutletId,
        source_context_id: ContextId,
        ttl_seconds: int | None = None,
    ) -> SessionId:
        """Open a session on ``outlet_id`` for ``source_context_id`` (bridge
        ``outlet_session_create``) and return its :class:`SessionId`.

        Omit ``ttl_seconds`` and the session persists for the lifetime of the
        context; set it and the outlet's context garbage-collects the session
        once it expires (spec 06 §6.2.1). ``ttl_seconds`` is an integer in
        ``0..2**64 - 1``; any other value, ``bool`` and ``float`` included,
        raises :class:`~scp_sdk.errors.ValidationError` ``SCP-VALID-7002``
        before the bridge call.
        """
        _require_type(outlet_id, OutletId, "SessionsNamespace.open(): outlet_id")
        _require_type(source_context_id, ContextId, "SessionsNamespace.open(): source_context_id")
        if ttl_seconds is not None:
            _require_uint(ttl_seconds, "ttl_seconds", _U64_MAX)
        raw = await self._scp._outlet_session_create(
            self._context_id, outlet_id.raw, source_context_id.raw, ttl_seconds
        )
        return _id_from_bridge(SessionId, raw, "session id")

    async def invoke(
        self,
        session_id: SessionId,
        input_json: str,
        *,
        ucan_token: str,
        proof_tokens: builtins.list[str] | None = None,
    ) -> str:
        """Invoke the session's outlet (bridge ``outlet_session_invoke``) as
        the identity this context is bound to; returns the output JSON text.

        ``input_json`` is a JSON object as text; anything else raises
        :class:`~scp_sdk.errors.ValidationError` ``SCP-VALID-7002`` before
        the bridge call. The result is the bridge's JSON text unchanged, as
        every SDK returns it.
        """
        _require_type(session_id, SessionId, "SessionsNamespace.invoke(): session_id")
        payload = _parse_input_json(input_json, "SessionsNamespace.invoke()")
        return await self._scp._outlet_session_invoke(
            self._context_id,
            session_id.raw,
            payload,
            self._invoker_did(),
            ucan_token,
            proof_tokens,
        )

    async def close(self, session_id: SessionId) -> None:
        """Close the session (bridge ``outlet_session_close``)."""
        _require_type(session_id, SessionId, "SessionsNamespace.close(): session_id")
        await self._scp._outlet_session_close(self._context_id, session_id.raw)


class OffersNamespace(_BoundContext):
    """``ctx.outlets.offers`` — cross-context outlet interfaces (spec 06
    §6.2.0.1)."""

    __slots__ = ()

    async def propose(
        self,
        outlet_id: OutletId,
        target_context_id: ContextId,
        rate_limit_json: str | None = None,
    ) -> str:
        """Offer ``outlet_id`` to ``target_context_id`` (bridge
        ``outlet_interface_expose``); returns the offer JSON text."""
        _require_type(outlet_id, OutletId, "OffersNamespace.propose(): outlet_id")
        _require_type(target_context_id, ContextId, "OffersNamespace.propose(): target_context_id")
        return str(
            await self._scp._outlet_interface_expose(
                self._context_id, outlet_id.raw, target_context_id.raw, rate_limit_json
            )
        )

    async def accept(self, offer_json: str) -> str:
        """Accept an offer made to this context (bridge
        ``outlet_interface_accept``); returns the interface JSON text."""
        return str(await self._scp._outlet_interface_accept(self._context_id, offer_json))

    async def revoke(self, interface_id_hex: str) -> str:
        """Revoke an interface (bridge ``outlet_interface_revoke``); returns
        the revocation JSON text."""
        return str(await self._scp._outlet_interface_revoke(self._context_id, interface_id_hex))

    async def list(self) -> builtins.list[str]:
        """The ``OutletInterface`` JSON text of every interface this context
        has established (bridge ``outlet_interface_list``)."""
        return await self._scp._outlet_interface_list(self._context_id)


class OutletNamespace(_BoundContext):
    """``ctx.outlets`` — every outlet verb of one context (spec 05 §5.4).

    Bound to one :class:`~scp_sdk.context.Context` and its owning
    :class:`~scp_sdk.SCP`. Construct via
    :attr:`scp_sdk.context.Context.outlets`, never directly.
    :attr:`sessions` holds the session verbs and :attr:`offers` the
    cross-context interface verbs. Every verb raises the typed SDK error
    (:class:`~scp_sdk.errors.OutletError`,
    :class:`~scp_sdk.errors.ContextError`, ...) carrying the bridge's code.
    """

    __slots__ = ("offers", "sessions")

    def __init__(self, scp: SCP, context: Context) -> None:
        super().__init__(scp, context)
        #: Stateful outlet sessions (spec 06 §6.2.1).
        self.sessions = SessionsNamespace(scp, context)
        #: Cross-context outlet interfaces (spec 06 §6.2.0.1).
        self.offers = OffersNamespace(scp, context)

    async def register(self, definition: OutletDefinition) -> OutletId:
        """Register ``definition`` in this context (bridge ``outlet_register``).

        The bridge validates the registration, then refuses with
        :class:`~scp_sdk.errors.OutletError` code ``SCP-OUTLET-6036``: no
        outlet Commit can be built yet (SCP-342).
        """
        if not isinstance(definition, OutletDefinition):
            raise TypeError(
                f"register takes an OutletDefinition, got {type(definition).__name__}",
            )
        raw = await self._scp._outlet_register(self._context_id, definition)
        return _id_from_bridge(OutletId, raw, "outlet id")

    async def update(self, definition: OutletDefinition) -> OutletId:
        """Update the registered outlet ``definition`` names (bridge
        ``outlet_update``).

        The bridge validates the registration, then refuses with
        :class:`~scp_sdk.errors.OutletError` code ``SCP-OUTLET-6036`` before
        any name lookup: no outlet Commit can be built yet (SCP-342).
        """
        if not isinstance(definition, OutletDefinition):
            raise TypeError(
                f"update takes an OutletDefinition, got {type(definition).__name__}",
            )
        raw = await self._scp._outlet_update(self._context_id, definition)
        return _id_from_bridge(OutletId, raw, "outlet id")

    async def deregister(self, outlet_id: OutletId) -> None:
        """Remove the registered outlet ``outlet_id`` (bridge
        ``outlet_deregister``).

        The bridge validates the id, then refuses with
        :class:`~scp_sdk.errors.OutletError` code ``SCP-OUTLET-6036`` before
        any lookup: removal is an outlet Commit carrying ``OutletRemoved``,
        and none can be built yet (SCP-342).
        """
        _require_type(outlet_id, OutletId, "OutletNamespace.deregister(): outlet_id")
        await self._scp._outlet_deregister(self._context_id, outlet_id.raw)

    async def get(self, outlet_id: OutletId) -> RegisteredOutlet:
        """The registered outlet ``outlet_id`` (bridge ``outlet_get``).

        Raises :class:`~scp_sdk.errors.OutletError` code ``SCP-OUTLET-6002``
        for an outlet the context does not hold.
        """
        _require_type(outlet_id, OutletId, "OutletNamespace.get(): outlet_id")
        raw = await self._scp._outlet_get(self._context_id, outlet_id.raw)
        return RegisteredOutlet._from_terms_json(raw)

    async def list(self) -> builtins.list[RegisteredOutlet]:
        """Every outlet the context holds (bridge ``outlet_list``)."""
        raws = await self._scp._outlet_list(self._context_id)
        return [RegisteredOutlet._from_terms_json(raw) for raw in raws]

    async def verify(self, outlet_id: OutletId) -> OutletVerificationResult:
        """Verify ``outlet_id`` against its test vectors (bridge
        ``outlet_verify``).

        Raises :class:`~scp_sdk.errors.OutletError` code ``SCP-OUTLET-6002``
        for an outlet the context does not hold, and ``SCP-OUTLET-6037`` for
        a registered one: no executor runs test vectors until SCP-026, so no
        result is returned today.
        """
        _require_type(outlet_id, OutletId, "OutletNamespace.verify(): outlet_id")
        return await self._scp._outlet_verify(self._context_id, outlet_id.raw)

    async def invoke_cross_context_saga(self, options: InvokeCrossContextSagaOptions) -> SagaResult:
        """Run the §6.2.4 atomic cross-context outlet-invocation saga from
        this context against ``options.target`` (bridge
        ``outlet_invoke_cross_context_saga``).

        The source context is this namespace's context and the caller is the
        identity it is bound to. Returns the :class:`SagaResult` of a
        ``Committed`` terminal; every other terminal raises
        :class:`~scp_sdk.errors.SagaAbortedError`,
        :class:`~scp_sdk.errors.SagaNeedsRepairError` or
        :class:`~scp_sdk.errors.SagaBusyError`, and any other bridge refusal
        raises the typed SDK error carrying the bridge's code.

        Raises :class:`~scp_sdk.errors.ValidationError` ``SCP-VALID-7002``,
        before the bridge call, for a ``chain_depth`` outside ``0..255``, a
        ``timestamp_ms`` outside ``0..2**64 - 1`` (``bool`` and ``float``
        included), and an ``input_json`` that is not a JSON object as text.
        See spec §6.2.4 and ADR-049 §3a.
        """
        if not isinstance(options, InvokeCrossContextSagaOptions):
            raise TypeError(
                "invoke_cross_context_saga takes an InvokeCrossContextSagaOptions, got "
                f"{type(options).__name__}",
            )
        _require_type(options.target, ContextId, "InvokeCrossContextSagaOptions.target")
        _require_type(options.outlet_id, OutletId, "InvokeCrossContextSagaOptions.outlet_id")
        timestamp_ms = _require_uint(options.timestamp_ms, "timestamp_ms", _U64_MAX)
        chain_depth = _require_uint(options.chain_depth, "chain_depth", _U8_MAX)
        payload = _parse_input_json(
            options.input_json, "OutletNamespace.invoke_cross_context_saga()"
        )
        return await self._scp._outlet_invoke_cross_context_saga(
            self._context_id,
            options.target.raw,
            self._invoker_did(),
            options.outlet_id.raw,
            payload,
            options.asserted_nonce_hex,
            timestamp_ms,
            chain_depth,
            options.ucan_proof_id,
        )

    def invoke_cross_context_streaming_saga(
        self, options: InvokeCrossContextStreamingSagaOptions
    ) -> StreamingSagaHandle:
        """Open the §5.4.5 / §6.2.4 cross-context streaming saga from this
        context against ``options.target`` and return its
        :class:`StreamingSagaHandle`.

        The source context is this namespace's context and the caller is the
        identity it is bound to. This method performs no I/O: the handle's
        first ``await`` or iteration calls the bridge
        ``outlet_streaming_saga_open``, and an open refusal raises there as
        the matching SDK type (a saga terminal, or the typed error carrying
        the bridge's code). There is no live control plane (§6.2.5): the
        credit window is fixed at open by ``estimated_chunk_count``.

        Raises :class:`~scp_sdk.errors.ValidationError` ``SCP-VALID-7002``,
        before any bridge call, for a ``chain_depth`` outside ``0..255``, a
        ``timestamp_ms`` outside ``0..2**64 - 1``, a ``timeout_ms`` or
        ``estimated_chunk_count`` outside ``0..2**32 - 1`` (``bool`` and
        ``float`` included), and an ``input_json`` that is not a JSON object
        as text. See spec §6.2.4, §5.4.5 and ADR-049 §3a.
        """
        if not isinstance(options, InvokeCrossContextStreamingSagaOptions):
            raise TypeError(
                "invoke_cross_context_streaming_saga takes an "
                f"InvokeCrossContextStreamingSagaOptions, got {type(options).__name__}",
            )
        _require_type(options.target, ContextId, "InvokeCrossContextStreamingSagaOptions.target")
        _require_type(
            options.outlet_id, OutletId, "InvokeCrossContextStreamingSagaOptions.outlet_id"
        )
        timestamp_ms = _require_uint(options.timestamp_ms, "timestamp_ms", _U64_MAX)
        chain_depth = _require_uint(options.chain_depth, "chain_depth", _U8_MAX)
        if options.timeout_ms is not None:
            _require_uint(options.timeout_ms, "timeout_ms", _U32_MAX)
        if options.estimated_chunk_count is not None:
            _require_uint(options.estimated_chunk_count, "estimated_chunk_count", _U32_MAX)
        payload = _parse_input_json(
            options.input_json, "OutletNamespace.invoke_cross_context_streaming_saga()"
        )
        params = _StreamingSagaOpenParams(
            caller_context_id=self._context_id,
            target_context_id=options.target.raw,
            caller_did=self._invoker_did(),
            outlet_registration_id=options.outlet_id.raw,
            input=payload,
            asserted_nonce_hex=options.asserted_nonce_hex,
            timestamp_ms=timestamp_ms,
            chain_depth=chain_depth,
            ucan_token=options.ucan_token,
            proof_tokens=options.proof_tokens,
            ucan_proof_id=options.ucan_proof_id,
            timeout_ms=options.timeout_ms,
            estimated_chunk_count=options.estimated_chunk_count,
        )
        return StreamingSagaHandle(self._scp._native, params)

    def invoke(
        self,
        outlet_id: OutletId,
        input_json: str,
        *,
        ucan_token: str,
        caller_did: str | None = None,
        proof_tokens: builtins.list[str] | None = None,
        spending_ucan: str | None = None,
        timeout_ms: int | None = None,
        estimated_chunk_count: int | None = None,
    ) -> InvocationHandle:
        """Invoke ``outlet_id`` and return its :class:`InvocationHandle`.

        The returned handle is both awaitable (``await handle`` ->
        :class:`Aggregate`) and async-iterable (``async for chunk in
        handle``); the streaming FFI ops are wrapped behind it. ``invoke``
        itself performs no I/O and does not block — the stream opens lazily
        on first ``await`` / iteration / control-plane call, and an open
        refusal raises there as the typed SDK error carrying the bridge's
        code. It opens a non-session stream; :meth:`SessionsNamespace.invoke`
        routes through an existing session.

        Args:
            outlet_id: Registration id of the target outlet.
            input_json: The input, a JSON object as text (validated against
                the outlet's ``input_schema`` at open).
            ucan_token: The invoker's authorizing UCAN (required).
            caller_did: The invoking DID. Defaults to the context's
                ``identity_did`` when omitted; must equal the DID pinned as the
                stream invoker for the control-plane methods to authorize.
            proof_tokens: Optional UCAN delegation-chain proof tokens.
            spending_ucan: Optional spending-authorization UCAN for a paid
                (Action) outlet.
            timeout_ms: Optional per-stream timeout in milliseconds, an
                integer in ``0..2**32 - 1``.
            estimated_chunk_count: Optional invoker-declared upper bound on
                billable chunks (feeds the §5.4.5 ``caveats_binding``), an
                integer in ``0..2**32 - 1``.

        Raises:
            ValidationError: ``SCP-VALID-7002`` for ``input_json`` that is not
                a JSON object as text, or a ``timeout_ms`` or
                ``estimated_chunk_count`` outside its range (``bool`` and
                ``float`` included), before any bridge call.
        """
        _require_type(outlet_id, OutletId, "OutletNamespace.invoke(): outlet_id")
        payload = _parse_input_json(input_json, "OutletNamespace.invoke()")
        if timeout_ms is not None:
            _require_uint(timeout_ms, "timeout_ms", _U32_MAX)
        if estimated_chunk_count is not None:
            _require_uint(estimated_chunk_count, "estimated_chunk_count", _U32_MAX)
        params = _StreamOpenParams(
            context_id=self._context_id,
            outlet_id=outlet_id.raw,
            input=payload,
            caller_did=caller_did if caller_did is not None else self._context.identity_did,
            ucan_token=ucan_token,
            proof_tokens=proof_tokens,
            spending_ucan=spending_ucan,
            timeout_ms=timeout_ms,
            estimated_chunk_count=estimated_chunk_count,
        )
        return InvocationHandle(self._scp._native, params)


# ---------------------------------------------------------------------------
# Cross-context STREAMING saga (§5.4.5 / §6.2.4, SCP-OUT-047)
# ---------------------------------------------------------------------------
#
# The STREAMING sibling of the unary block-until-terminal
# :meth:`OutletNamespace.invoke_cross_context_saga`. Per the ADR-049 §3a
# streaming wait-model amendment, the streaming saga returns its chunk receiver
# PROMPTLY at the Commit-transition (the caller consumes chunks as produced) and
# reaches ``Committed`` ASYNCHRONOUSLY at seal-close — it MUST NOT block until
# the stream terminates (an LLM stream can exceed the unary saga's ~95s bound;
# the credit ceiling bounds chunk count, not wall-clock). The bridge open
# (``outlet_streaming_saga_open``) returns a durable ``saga_id`` promptly, and
# the SDK drives the stream by polling ``outlet_streaming_saga_poll_next(saga_id)``
# behind :class:`StreamingSagaHandle` — modelled on the same-context
# :class:`InvocationHandle` async iterator.
#
# There is NO live control plane (grant_credit / cancel) for the cross-context
# saga stream: per §6.2.5 / SCP-OUT-046 the cross-context stream runs with
# ``cancel_ack_ceiling = u64::MAX`` (no live mid-stream OutletCancel channel).
# The handle is therefore async-iterable + awaitable ONLY — the credit window is
# fixed at open via ``estimated_chunk_count``.


def _translate_saga_open_error(exc: Exception) -> Exception:
    """Translate an ``outlet_streaming_saga_open`` bridge exception to an SDK type.

    The streaming-saga open can reject at the §6.2.4 caller-principal binding or
    a Prepare/Commit-transition as one of the three saga terminals
    (:class:`~scp_sdk.errors.SagaAbortedError` — e.g. an unhosted / non-member
    ``caller_did`` with ``SCP-SAGA-13050``; :class:`~scp_sdk.errors.SagaBusyError`;
    :class:`~scp_sdk.errors.SagaNeedsRepairError`), OR with a plain input / UCAN
    rejection (``ValidationError`` / ``UcanError`` / ``ContextError``). Saga
    terminals are mapped STRUCTURALLY via
    :func:`~scp_sdk.errors._saga_terminal_from_bridge` (preserving the
    ``retry_after_ms`` / ``saga_id`` / ``contended_context`` datum); anything
    else falls through to :data:`~scp_sdk.errors.BRIDGE_ERROR_MAP`.
    """
    translated = _saga_terminal_from_bridge(exc)
    return translated if translated is not None else _translate_bridge_error(exc)


@dataclass(repr=False)
class _StreamingSagaOpenParams:
    """The immutable ``outlet_streaming_saga_open`` argument set, captured at
    :meth:`OutletNamespace.invoke_cross_context_streaming_saga` and replayed
    on the (lazy) first open. Mirrors the FFI open param order exactly.
    ``repr`` prints every token field as ``<redacted>``."""

    caller_context_id: str
    target_context_id: str
    caller_did: str
    outlet_registration_id: str
    input: dict[str, Any]
    asserted_nonce_hex: str
    timestamp_ms: int
    chain_depth: int
    ucan_token: str
    proof_tokens: list[str] | None = None
    ucan_proof_id: str | None = None
    timeout_ms: int | None = None
    estimated_chunk_count: int | None = None

    def __repr__(self) -> str:
        return _redacted_repr(self, _STREAM_OPEN_SECRET_FIELDS)


class StreamingSagaHandle:
    """The async-iterable + awaitable handle for a §6.2.4 cross-context
    STREAMING saga (SCP-OUT-047).

    Returned by
    :meth:`OutletNamespace.invoke_cross_context_streaming_saga`. Modelled on
    the same-context :class:`InvocationHandle`, minus the live control plane
    (there is no cross-context grant_credit / cancel — §6.2.5 / SCP-OUT-046).
    It is simultaneously:

    - **Async-iterable** — ``async for chunk in handle`` opens the saga on the
      first pull (``outlet_streaming_saga_open`` returns the durable ``saga_id``
      PROMPTLY at the Commit-transition, NOT block-until-terminal), then yields
      each :class:`OutletStreamChunk` polled from
      ``outlet_streaming_saga_poll_next(saga_id)`` up to and including the
      terminal. Iteration stops on a terminal-flagged chunk (``End`` / terminal
      ``Error``) OR on ``None`` (an abnormal sender-drop terminal).
    - **Awaitable** — ``await handle`` (equivalently
      :meth:`~StreamingSagaHandle.aggregate`) drains to the terminal and returns
      the :class:`Aggregate` from the ``End`` chunk; a terminal ``Error`` chunk
      raises the typed :class:`~scp_sdk.errors.OutletError` it carried.

    The saga is opened LAZILY — the ``invoke_cross_context_streaming_saga``
    call returns immediately without starting the saga; the open (which drives
    the saga to the Commit-transition and reserves escrow) happens on first
    iteration / ``await``. The blocking PyO3 calls (``open`` runs the saga to the
    Commit-transition; ``poll_next`` blocks on ``recv()``) are dispatched via
    :func:`asyncio.to_thread` so they never block the event loop, and any bridge
    rejection is translated to the matching SDK type — saga terminals
    (:class:`~scp_sdk.errors.SagaAbortedError` /
    :class:`~scp_sdk.errors.SagaBusyError` /
    :class:`~scp_sdk.errors.SagaNeedsRepairError`) on the open, and
    ``ContextError`` for an unknown / evicted ``saga_id`` on a poll.

    A stream has a single consumer: draining it from two coroutines
    concurrently raises :class:`~scp_sdk.errors.OutletProtocolError` on the second
    driver rather than silently splitting the chunk sequence.
    """

    __slots__ = (
        "_aggregate",
        "_closed",
        "_draining",
        "_error",
        "_expected_sequence",
        "_native",
        "_open_lock",
        "_params",
        "_saga_id",
    )

    def __init__(self, native: Any, params: _StreamingSagaOpenParams) -> None:
        self._native = native
        self._params = params
        # The durable saga id, minted by the supervisor and returned by open.
        # Doubles as the poll_next key. ``None`` until the (lazy) first open.
        self._saga_id: str | None = None
        self._open_lock = asyncio.Lock()
        # Set once a terminal chunk (End / terminal Error) is observed, or the
        # sender drops without a terminal (poll_next -> None).
        self._closed = False
        # In-flight re-entrancy guard: True while a poll is outstanding, so a
        # second concurrent driver fails loud instead of stealing chunks.
        self._draining = False
        # Captured terminal state, read back by aggregate().
        self._aggregate: Aggregate | None = None
        self._error: OutletError | None = None
        # §5.4.5 receiver-side monotonicity cursor: the sequence the NEXT chunk
        # must carry. The bridge forwards A's operator-signed chunks VERBATIM
        # over a lossless ordered mpsc channel (no re-sequencing), so a
        # non-contiguous sequence is a StreamGap (defense-in-depth). There is no
        # live cancel plane, so the gap is a local terminal — the SDK does not
        # sign a receiver cancel (unlike the same-context handle).
        self._expected_sequence = 0

    @property
    def saga_id(self) -> str | None:
        """The durable supervisor-minted saga id, available once the saga has
        been opened (after the first iteration / ``await``); ``None`` before."""
        return self._saga_id

    async def _ensure_open(self) -> str:
        """Open the saga exactly once (idempotent), returning the durable
        ``saga_id``. Guarded by a lock so concurrent first-touches open only one
        saga.
        """
        if self._saga_id is not None:
            return self._saga_id
        async with self._open_lock:
            if self._saga_id is None:
                p = self._params
                try:
                    saga_id = await asyncio.to_thread(
                        self._native.outlet_streaming_saga_open,
                        p.caller_context_id,
                        p.target_context_id,
                        p.caller_did,
                        p.outlet_registration_id,
                        p.input,
                        p.asserted_nonce_hex,
                        p.timestamp_ms,
                        p.chain_depth,
                        p.ucan_token,
                        p.proof_tokens,
                        p.ucan_proof_id,
                        p.timeout_ms,
                        p.estimated_chunk_count,
                    )
                except Exception as exc:
                    # Open rejections — the §6.2.4 caller-principal binding
                    # (unhosted / non-member caller_did), a Prepare/Commit saga
                    # terminal, or an input/UCAN rejection — surface on the first
                    # await / iteration as the matching SDK type. The receiver is
                    # NEVER handed out (self._saga_id stays None).
                    raise _translate_saga_open_error(exc) from _bridge_cause(exc)
                self._saga_id = str(saga_id)
            return self._saga_id

    def __aiter__(self) -> AsyncIterator[OutletStreamChunk]:
        return self

    async def __anext__(self) -> OutletStreamChunk:
        if self._closed:
            raise StopAsyncIteration
        if self._draining:
            raise OutletProtocolError(
                "StreamingSagaHandle is already being drained by another consumer; "
                "a cross-context streaming saga has a single shared drain — do not "
                "iterate or await it from two coroutines concurrently",
                code="SCP-OUTLET-6100",
            )
        self._draining = True
        try:
            saga_id = await self._ensure_open()
            try:
                raw = await asyncio.to_thread(self._native.outlet_streaming_saga_poll_next, saga_id)
            except Exception as exc:
                # A mid-drain bridge rejection (unknown / evicted saga_id,
                # serialization fault) surfaces as the matching SDK type.
                raise _translate_bridge_error(exc) from _bridge_cause(exc)
            if raw is None:
                # Abnormal terminal: the sender dropped without a terminal chunk.
                self._closed = True
                raise StopAsyncIteration
            chunk = OutletStreamChunk._from_bridge_bytes(bytes(raw))
            if chunk.sequence != self._expected_sequence:
                # §5.4.5 "Ordering and gaps": a non-contiguous sequence is a
                # receiver-detected StreamGap. There is NO live cross-context
                # cancel plane (§6.2.5 / SCP-OUT-046), so the gap is a purely
                # local terminal — mark closed and raise WITHOUT yielding the
                # offending chunk and WITHOUT a bridge cancel round-trip.
                self._closed = True
                gap = StreamGap(
                    f"cross-context streaming-saga sequence gap: expected "
                    f"{self._expected_sequence}, got {chunk.sequence} (§5.4.5)",
                )
                self._error = gap
                raise gap
            self._expected_sequence += 1
            if chunk.is_terminal:
                # Terminal chunk closes the stream. Capture the terminal state
                # for aggregate(), mark closed, then still YIELD the terminal
                # chunk so an iterating consumer observes it.
                self._closed = True
                if chunk.kind == "end":
                    self._aggregate = Aggregate(
                        value=chunk.payload.get("aggregate"),
                        provenance=_as_dict(chunk.payload.get("provenance")),
                        execution_time_ms=int(chunk.payload.get("execution_time_ms", 0)),
                    )
                elif chunk.kind == "error":
                    self._error = _terminal_chunk_error(chunk.payload)
            return chunk
        finally:
            self._draining = False

    def __await__(self) -> Generator[Any, None, Aggregate]:
        return self.aggregate().__await__()

    async def aggregate(self) -> Aggregate:
        """Drain the saga stream to its terminal and return the :class:`Aggregate`.

        Idempotent: if the stream has already been drained (by ``await`` or by
        full iteration), the captured :class:`Aggregate` is returned without
        re-draining. A terminal ``Error`` chunk raises the typed
        :class:`~scp_sdk.errors.OutletError` it carried; a stream that ends
        without an ``End`` chunk (an abnormal sender-drop) raises
        :class:`~scp_sdk.errors.OutletProtocolError`.
        """
        while not self._closed:
            try:
                await self.__anext__()
            except StopAsyncIteration:
                break
        if self._error is not None:
            raise self._error
        if self._aggregate is None:
            raise OutletProtocolError(
                "cross-context streaming saga closed without an End chunk",
                code="SCP-OUTLET-6100",
            )
        return self._aggregate


# ---------------------------------------------------------------------------
# Bidirectional consent protocol (spec section 6.2.0.1)
# ---------------------------------------------------------------------------


__all__ = [
    "Aggregate",
    "Credit",
    "InvocationHandle",
    "InvokeCrossContextSagaOptions",
    "InvokeCrossContextStreamingSagaOptions",
    "OffersNamespace",
    "OutletCost",
    "OutletDefinition",
    "OutletKind",
    "OutletMessageTemplate",
    "OutletNamespace",
    "OutletReadArea",
    "OutletStreamChunk",
    "RegisteredOutlet",
    "SagaResult",
    "SessionsNamespace",
    "StreamingSagaHandle",
    "TestVector",
]
