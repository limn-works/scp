"""SCP exception hierarchy.

All SCP SDK exceptions are rooted at :class:`ScpError`. Each subclass
corresponds to a specific error domain and carries a human-readable
``message`` and a machine-readable ``code`` following the format
``SCP-{CATEGORY}-{NUMBER}`` (see ``.docs/standards/sdk-common.md``).

The hierarchy wraps bridge-level ``ScpPyError`` variants from the
``_scp_core`` PyO3 extension when available, adding Pythonic ergonomics
and additional context.

Exception hierarchy::

    ScpError (root)
    +-- IdentityError         -- DID creation, resolution, key rotation
    +-- ContextError          -- Context lifecycle (create, join, leave, close)
    +-- UcanPermissionError   -- UCAN capability validation
    +-- CryptoError           -- Encryption, decryption, signature
    +-- TransportError        -- Network, relay, connection
    +-- OutletError           -- Outlet registration, invocation, verification
    |   +-- OutletProtocolError       -- spec 05 §5.4.4 class, SCP-OUTLET-6100..6109
    |   +-- OutletAuthorizationError  -- SCP-OUTLET-6110..6119
    |   +-- OutletInputError          -- SCP-OUTLET-6120..6129
    |   +-- OutletExecutionError      -- SCP-OUTLET-6130..6139
    |   +-- OutletOutputError         -- SCP-OUTLET-6140..6149
    |   +-- OutletEconomicError       -- SCP-OUTLET-6150..6159
    |   +-- OutletTransportError      -- SCP-OUTLET-6160..6169
    |   +-- OutletGovernanceError     -- SCP-OUTLET-6170..6179
    +-- ValidationError       -- Input validation, schema, parameters
    +-- StorageError          -- Persistent-storage operation failures
    +-- AttestationError      -- Device and identity attestation failures
    +-- McpError              -- MCP protocol and tool-invocation failures
    +-- GovernanceError       -- Context governance proposal and voting failures
    +-- EconomyError          -- Payment, budget, and economic-policy failures

Note: The permission error is named ``UcanPermissionError`` to avoid
shadowing Python's built-in ``PermissionError``.
"""

from __future__ import annotations

import dataclasses
import enum
import re
import string
from collections.abc import Mapping
from dataclasses import dataclass
from typing import ClassVar, Final, TypeAlias, TypeVar, final

_T = TypeVar("_T")


class ScpError(Exception):
    """Base exception for all SCP errors.

    Attributes:
        message: Human-readable description of the error.
        code: Machine-readable error code (format: ``SCP-{CATEGORY}-{NUMBER}``).
    """

    #: Default error code for the base class.
    _default_code: str = "SCP-UNKNOWN-0000"

    def __init__(self, message: str, code: str | None = None) -> None:
        self.message = message
        self.code = code if code is not None else self._default_code
        super().__init__(self.message)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(message={self.message!r}, code={self.code!r})"

    def __str__(self) -> str:
        return f"[{self.code}] {self.message}"


class IdentityError(ScpError):
    """Identity creation, resolution, or key management failure."""

    _default_code: str = "SCP-IDENT-1000"


class ContextError(ScpError):
    """Context lifecycle errors (create, join, leave, close)."""

    _default_code: str = "SCP-CTX-2000"


class UcanPermissionError(ScpError):
    """UCAN capability validation failure.

    Named ``UcanPermissionError`` instead of ``PermissionError`` to avoid
    shadowing Python's built-in ``PermissionError``.
    """

    _default_code: str = "SCP-PERM-3000"


class CryptoError(ScpError):
    """Encryption, decryption, or signature failure.

    Error messages from this class never leak key material or internal
    crypto state.
    """

    _default_code: str = "SCP-CRYPTO-4000"


class KeyNotFoundError(CryptoError):
    """A ``KeyCustodyProvider`` has no key for the given key id.

    The custody-provider protocol's typed not-found: a provider raises it when
    it holds no key for the key id it was given. The native bridge reads the
    exception's ``code``, ``SCP-CRYPTO-4006``, and reports ``KeyNotFound``, as
    it does for any exception carrying that code; any other exception a
    provider raises is a custody error. The match is by code, never by message
    text.
    """

    _default_code: str = "SCP-CRYPTO-4006"


class TransportError(ScpError):
    """Network or relay communication failure."""

    _default_code: str = "SCP-TRANS-5000"


class OutletErrorClass(enum.Enum):
    """The eight root classes of the spec 05 §5.4.4 outlet error taxonomy.

    Each class owns one decimal code range inside ``SCP-OUTLET-6100..6179``, in
    member order: ``PROTOCOL`` owns ``6100..6109``, ``AUTHORIZATION`` owns
    ``6110..6119``, and so on to ``GOVERNANCE``, which owns ``6170..6179``. The
    member value is the lowercase wire name the envelope's ``class`` field
    carries.
    """

    PROTOCOL = "protocol"
    AUTHORIZATION = "authorization"
    INPUT = "input"
    EXECUTION = "execution"
    OUTPUT = "output"
    ECONOMIC = "economic"
    TRANSPORT = "transport"
    GOVERNANCE = "governance"


class RelayUrlKind(enum.Enum):
    """The relay URL category a Transport-class detail names (§5.4.4).

    The detail carries this category and never the URL, because §5.4.4 treats
    a relay URL as sensitive.
    """

    WSS = "wss"
    WS_LOOPBACK = "ws-loopback"
    UNKNOWN = "unknown"


#: A §5.4.4 outlet code: ``SCP-OUTLET-`` and four decimal digits.
_OUTLET_CODE_RE: Final = re.compile(r"SCP-OUTLET-([0-9]{4})")

#: The Rust ``validate_outlet_error_code`` form: any code in ``6100..6199``.
_OUTLET_SUB_BLOCK_CODE_RE: Final = re.compile(r"SCP-OUTLET-(?:61[0-9]{2})")

#: The §5.4.4 slug and catalog-key regex. Every segment starts with a
#: lowercase letter and holds 1 to 64 ASCII characters.
_CATALOG_KEY_RE: Final = re.compile(r"[a-z][a-z0-9-]{0,63}(?:\.[a-z][a-z0-9-]{0,63})*")

#: Rust ``CATALOG_KEY_MAX_BYTES``: the byte cap on a catalog key or slug.
CATALOG_KEY_MAX_BYTES: Final = 256

#: Rust ``MESSAGE_MAX_BYTES``: the byte cap on the plaintext catalog message.
_MESSAGE_MAX_BYTES: Final = 1024

#: Rust ``MAX_TRAIL_PAD_DEPTH``: §5.4.4 receivers reject a longer source chain.
_MAX_SOURCE_CHAIN_LEN: Final = 16

#: The byte cap on each string field of a per-class detail
#: (``.docs/standards/sdk-common.md``, outlet error contract, descriptor caps).
_DETAIL_STRING_MAX_BYTES: Final = 1024

#: A hop's ``context_id``: a context id as 64 lowercase hex characters.
_CONTEXT_ID_RE: Final = re.compile(r"[0-9a-f]{64}")

#: The 15 allocated §5.4.4 codes, the Rust registry's ``ALL_CODES``
#: (``crates/scp-protocol/src/context/outlets/error_codes.rs``). A bridge text
#: builds a class error only for one of these.
_ALLOCATED_OUTLET_CODES: Final = frozenset(
    {
        "SCP-OUTLET-6100",
        "SCP-OUTLET-6101",
        "SCP-OUTLET-6110",
        "SCP-OUTLET-6114",
        "SCP-OUTLET-6115",
        "SCP-OUTLET-6120",
        "SCP-OUTLET-6130",
        "SCP-OUTLET-6131",
        "SCP-OUTLET-6132",
        "SCP-OUTLET-6133",
        "SCP-OUTLET-6135",
        "SCP-OUTLET-6140",
        "SCP-OUTLET-6150",
        "SCP-OUTLET-6160",
        "SCP-OUTLET-6170",
    }
)

#: Rust ``PAD_NONCE_LEN`` and ``REGISTRATION_EVENT_ID_LEN``.
_PAD_NONCE_LEN: Final = 16
_REGISTRATION_EVENT_ID_LEN: Final = 32

#: The byte length of an Execution-class panic-location hash.
_PANIC_HASH_LEN: Final = 32

_U16_MAX: Final = 2**16 - 1
_U32_MAX: Final = 2**32 - 1
_U64_MAX: Final = 2**64 - 1
_NANOS_PER_SEC: Final = 1_000_000_000

#: The characters of an email's domain, ``[A-Za-z0-9.-]``.
_EMAIL_DOMAIN_CHARS: Final = frozenset(string.ascii_letters + string.digits + ".-")
#: The characters of an email's local part, ``[A-Za-z0-9._%+-]``.
_EMAIL_LOCAL_CHARS: Final = _EMAIL_DOMAIN_CHARS | frozenset("_%+")
_ASCII_LETTERS: Final = frozenset(string.ascii_letters)

#: A DID: ``did:<method>:<method-specific id>``. Linear in the text: a match
#: starts only at a ``did:`` literal, the method run holds no ``:`` so it ends
#: before the next ``did:`` begins, and a match consumes its id run.
_DID_RE: Final = re.compile(r"did:[a-z0-9]+:[A-Za-z0-9._:%-]+")


def _email_domain_end(text: str, start: int) -> int:
    """Return the end of the email whose domain starts at ``start`` (just
    after its ``@``), or ``-1``.

    The domain is the longest ``[A-Za-z0-9.-]+\\.[A-Za-z]{2,}`` prefix of the
    run of domain characters at ``start``: the run's last ``.`` that has a
    character before it in the run and two letters after it, then every
    letter that follows. One backward pass over the run.
    """
    run = start
    while run < len(text) and text[run] in _EMAIL_DOMAIN_CHARS:
        run += 1
    for dot in range(run - 3, start, -1):
        if text[dot] == "." and text[dot + 1] in _ASCII_LETTERS and text[dot + 2] in _ASCII_LETTERS:
            end = dot + 1
            while end < run and text[end] in _ASCII_LETTERS:
                end += 1
            return end
    return -1


def _redact_emails(text: str) -> str:
    """Return ``text`` with every match of the SCP-OUT-031 email pattern
    ``[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}`` replaced by
    ``[redacted]``, leftmost first, as the regular expression replaces them.

    One forward pass, so the time is linear in the length of ``text``: the
    regular expression itself backtracks over every start in a long run of
    local-part characters.
    """
    parts: list[str] = []
    kept = 0
    i = 0
    while i < len(text):
        if text[i] not in _EMAIL_LOCAL_CHARS:
            i += 1
            continue
        local_start = i
        while i < len(text) and text[i] in _EMAIL_LOCAL_CHARS:
            i += 1
        if i < len(text) and text[i] == "@":
            end = _email_domain_end(text, i + 1)
            if end >= 0:
                parts.append(text[kept:local_start])
                parts.append(REDACTED)
                kept = end
                i = end
    parts.append(text[kept:])
    return "".join(parts)


#: The text that replaces each redacted email and identifier.
REDACTED: Final = "[redacted]"


def redact_pii(text: str) -> str:
    """Return ``text`` with every email address and every DID replaced by
    ``[redacted]``.

    SCP-OUT-031 requires this pass on the developer-facing outlet message
    before any log line prints it. The :class:`OutletError` constructor applies
    it for every outlet error and saga terminal, so ``str(err)``, ``repr(err)``,
    ``err.message`` and ``err.args`` carry the redacted text.
    """
    return _DID_RE.sub(REDACTED, _redact_emails(text))


def _outlet_class_for_code(code: str) -> OutletErrorClass | None:
    """Return the §5.4.4 class whose code range holds ``code``.

    Returns ``None`` for a string that is not ``SCP-OUTLET-NNNN`` and for a
    code outside ``6100..6179``, which no class owns.
    """
    match = _OUTLET_CODE_RE.fullmatch(code)
    if match is None:
        return None
    offset = int(match.group(1)) - 6100
    if offset < 0 or offset >= 80:
        return None
    return tuple(OutletErrorClass)[offset // 10]


def _is_catalog_key(raw: str) -> bool:
    """Apply Rust ``validate_catalog_key``: the regex and the 256-byte cap."""
    return (
        len(raw.encode("utf-8")) <= CATALOG_KEY_MAX_BYTES
        and _CATALOG_KEY_RE.fullmatch(raw) is not None
    )


def _require_uint(value: object, maximum: int, where: str) -> int:
    """Return ``value`` when it is an ``int`` (not a ``bool``) in
    ``0..=maximum``; otherwise raise :class:`OutletDescriptorError`."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
        raise OutletDescriptorError(
            f"{where} must be an int in 0..={maximum}, got {value!r}", "SCP-VALID-7005"
        )
    return value


def _require_str(value: object, where: str) -> str:
    """Return ``value`` when it is a ``str``; otherwise raise
    :class:`OutletDescriptorError`."""
    if not isinstance(value, str):
        raise OutletDescriptorError(
            f"{where} must be a str, got {type(value).__name__}", "SCP-VALID-7005"
        )
    return value


def _require_detail_str(value: object, where: str) -> str:
    """Return ``value`` when it is a ``str`` of at most
    :data:`_DETAIL_STRING_MAX_BYTES` UTF-8 bytes; otherwise raise
    :class:`OutletDescriptorError`."""
    text = _require_str(value, where)
    if len(text.encode("utf-8")) > _DETAIL_STRING_MAX_BYTES:
        raise OutletDescriptorError(
            f"{where} exceeds {_DETAIL_STRING_MAX_BYTES} UTF-8 bytes", "SCP-VALID-7005"
        )
    return text


@final
class CatalogKey:
    """A validated §5.4.4 message-catalog key (Rust ``CatalogKey``).

    ``CatalogKey(raw)`` accepts exactly what Rust ``CatalogKey::try_new``
    accepts: a string matching ``^[a-z][a-z0-9-]{0,63}(\\.[a-z][a-z0-9-]{0,63})*$``
    of at most 256 bytes. Any other value raises :class:`MalformedCatalogKey`.
    """

    __slots__ = ("value",)

    #: The validated key.
    value: str

    def __init__(self, value: str) -> None:
        if not isinstance(value, str) or not _is_catalog_key(value):
            raise MalformedCatalogKey(
                f"malformed catalog key {value!r}: it must match "
                "^[a-z][a-z0-9-]{0,63}(\\.[a-z][a-z0-9-]{0,63})*$ and hold at most "
                f"{CATALOG_KEY_MAX_BYTES} bytes",
                "SCP-VALID-7005",
            )
        self.value = value

    def __repr__(self) -> str:
        return f"CatalogKey({self.value!r})"

    def __str__(self) -> str:
        return self.value

    def __eq__(self, other: object) -> bool:
        return isinstance(other, CatalogKey) and other.value == self.value

    def __hash__(self) -> int:
        return hash((CatalogKey, self.value))


@final
@dataclass(frozen=True, kw_only=True)
class RetryDelay:
    """A Rust ``Duration`` as the §5.4.4 retry policy serializes it:
    ``{"secs": u64, "nanos": u32}`` with ``nanos`` below one second."""

    secs: int
    nanos: int

    def __post_init__(self) -> None:
        _require_uint(self.secs, _U64_MAX, "RetryDelay.secs")
        _require_uint(self.nanos, _NANOS_PER_SEC - 1, "RetryDelay.nanos")


@final
@dataclass(frozen=True)
class RetryNever:
    """Retry policy ``Never``: the same request reproduces the error."""


@final
@dataclass(frozen=True)
class RetryImmediate:
    """Retry policy ``Immediate``: the operation is idempotent; retry now."""


@final
@dataclass(frozen=True, kw_only=True)
class RetryAfter:
    """Retry policy ``After``: retry once ``delay`` has passed."""

    delay: RetryDelay


@final
@dataclass(frozen=True, kw_only=True)
class RetryWithBackoff:
    """Retry policy ``WithBackoff``: back off between ``min`` and ``max``,
    with ``min`` at most ``max``."""

    min: RetryDelay
    max: RetryDelay

    def __post_init__(self) -> None:
        if not isinstance(self.min, RetryDelay) or not isinstance(self.max, RetryDelay):
            raise OutletDescriptorError(
                f"RetryWithBackoff min and max must be RetryDelay values, got {self.min!r} "
                f"and {self.max!r}",
                "SCP-VALID-7005",
            )
        if (self.min.secs, self.min.nanos) > (self.max.secs, self.max.nanos):
            raise OutletDescriptorError(
                f"RetryWithBackoff min {self.min!r} exceeds max {self.max!r}", "SCP-VALID-7005"
            )


#: The §5.4.4 ``RetryPolicy`` an envelope carries (tag 5).
RetryPolicy: TypeAlias = RetryNever | RetryImmediate | RetryAfter | RetryWithBackoff


@final
@dataclass(frozen=True, kw_only=True)
class OutletProtocolDetail:
    """Protocol-class detail ``{"shape": "protocol", "rule": str}``."""

    rule: str

    def __post_init__(self) -> None:
        _require_detail_str(self.rule, "protocol detail rule")


@final
@dataclass(frozen=True, kw_only=True)
class OutletAuthorizationDetail:
    """Authorization-class detail ``{"shape": "authorization", "capability": str}``."""

    capability: str

    def __post_init__(self) -> None:
        _require_detail_str(self.capability, "authorization detail capability")


@final
@dataclass(frozen=True, kw_only=True)
class OutletFieldViolationDetail:
    """Input-class and Output-class detail
    ``{"shape": "field-violation", "field_path": str, "violation": str}``."""

    field_path: str
    violation: str

    def __post_init__(self) -> None:
        _require_detail_str(self.field_path, "field-violation detail field_path")
        _require_detail_str(self.violation, "field-violation detail violation")


@final
@dataclass(frozen=True, kw_only=True)
class OutletExecutionTimeoutDetail:
    """Execution-class detail ``{"shape": "execution-timeout", "elapsed_ms": u64}``."""

    elapsed_ms: int

    def __post_init__(self) -> None:
        _require_uint(self.elapsed_ms, _U64_MAX, "execution-timeout detail elapsed_ms")


@final
@dataclass(frozen=True, kw_only=True)
class OutletExecutionPanicDetail:
    """Execution-class detail
    ``{"shape": "execution-panic", "panic_location_hash": [32 bytes]}``."""

    panic_location_hash: bytes

    def __post_init__(self) -> None:
        if (
            not isinstance(self.panic_location_hash, bytes)
            or len(self.panic_location_hash) != _PANIC_HASH_LEN
        ):
            raise OutletDescriptorError(
                f"execution-panic detail panic_location_hash must be {_PANIC_HASH_LEN} "
                f"bytes, got {self.panic_location_hash!r}",
                "SCP-VALID-7005",
            )


@final
@dataclass(frozen=True, kw_only=True)
class OutletEconomicInsufficientDetail:
    """Economic-class detail
    ``{"shape": "economic-insufficient", "needed": u64, "currency": str}``."""

    needed: int
    currency: str

    def __post_init__(self) -> None:
        _require_uint(self.needed, _U64_MAX, "economic-insufficient detail needed")
        _require_detail_str(self.currency, "economic-insufficient detail currency")


@final
@dataclass(frozen=True, kw_only=True)
class OutletEconomicAdapterDetail:
    """Economic-class detail ``{"shape": "economic-adapter", "adapter_id": str}``."""

    adapter_id: str

    def __post_init__(self) -> None:
        _require_detail_str(self.adapter_id, "economic-adapter detail adapter_id")


@final
@dataclass(frozen=True, kw_only=True)
class OutletTransportRateLimitDetail:
    """Transport-class detail
    ``{"shape": "transport-rate-limit", "retry_after_secs": u32}``."""

    retry_after_secs: int

    def __post_init__(self) -> None:
        _require_uint(self.retry_after_secs, _U32_MAX, "transport-rate-limit retry_after_secs")


@final
@dataclass(frozen=True, kw_only=True)
class OutletTransportRelayDetail:
    """Transport-class detail
    ``{"shape": "transport-relay", "relay_url_kind": RelayUrlKind}``."""

    relay_url_kind: RelayUrlKind

    def __post_init__(self) -> None:
        if not isinstance(self.relay_url_kind, RelayUrlKind):
            raise OutletDescriptorError(
                f"transport-relay detail relay_url_kind must be a RelayUrlKind, got "
                f"{self.relay_url_kind!r}",
                "SCP-VALID-7005",
            )


@final
@dataclass(frozen=True, kw_only=True)
class OutletGovernanceDetail:
    """Governance-class detail ``{"shape": "governance", "action": str}``."""

    action: str

    def __post_init__(self) -> None:
        _require_detail_str(self.action, "governance detail action")


#: The typed per-class ``detail`` (tag 6) of a §5.4.4 envelope.
OutletErrorDetail: TypeAlias = (
    OutletProtocolDetail
    | OutletAuthorizationDetail
    | OutletFieldViolationDetail
    | OutletExecutionTimeoutDetail
    | OutletExecutionPanicDetail
    | OutletEconomicInsufficientDetail
    | OutletEconomicAdapterDetail
    | OutletTransportRateLimitDetail
    | OutletTransportRelayDetail
    | OutletGovernanceDetail
)


def _detail_type_for_shape(shape: str) -> type[OutletErrorDetail] | None:
    """Return the detail type whose wire ``shape`` tag is ``shape``."""
    match shape:
        case "protocol":
            return OutletProtocolDetail
        case "authorization":
            return OutletAuthorizationDetail
        case "field-violation":
            return OutletFieldViolationDetail
        case "execution-timeout":
            return OutletExecutionTimeoutDetail
        case "execution-panic":
            return OutletExecutionPanicDetail
        case "economic-insufficient":
            return OutletEconomicInsufficientDetail
        case "economic-adapter":
            return OutletEconomicAdapterDetail
        case "transport-rate-limit":
            return OutletTransportRateLimitDetail
        case "transport-relay":
            return OutletTransportRelayDetail
        case "governance":
            return OutletGovernanceDetail
    return None


def _shape_of(detail: OutletErrorDetail) -> str:
    """Return the wire ``shape`` tag of ``detail``."""
    match detail:
        case OutletProtocolDetail():
            return "protocol"
        case OutletAuthorizationDetail():
            return "authorization"
        case OutletFieldViolationDetail():
            return "field-violation"
        case OutletExecutionTimeoutDetail():
            return "execution-timeout"
        case OutletExecutionPanicDetail():
            return "execution-panic"
        case OutletEconomicInsufficientDetail():
            return "economic-insufficient"
        case OutletEconomicAdapterDetail():
            return "economic-adapter"
        case OutletTransportRateLimitDetail():
            return "transport-rate-limit"
        case OutletTransportRelayDetail():
            return "transport-relay"
        case OutletGovernanceDetail():
            return "governance"
    raise OutletDescriptorError(f"{detail!r} is not an OutletErrorDetail", "SCP-VALID-7005")


def _expected_detail_types(
    error_class: OutletErrorClass,
) -> tuple[type[OutletErrorDetail], ...]:
    """The §5.4.4 per-class detail table (Rust ``OutletErrorClass::expected_detail``)."""
    match error_class:
        case OutletErrorClass.PROTOCOL:
            return (OutletProtocolDetail,)
        case OutletErrorClass.AUTHORIZATION:
            return (OutletAuthorizationDetail,)
        case OutletErrorClass.INPUT | OutletErrorClass.OUTPUT:
            return (OutletFieldViolationDetail,)
        case OutletErrorClass.EXECUTION:
            return (OutletExecutionTimeoutDetail, OutletExecutionPanicDetail)
        case OutletErrorClass.ECONOMIC:
            return (OutletEconomicInsufficientDetail, OutletEconomicAdapterDetail)
        case OutletErrorClass.TRANSPORT:
            return (OutletTransportRateLimitDetail, OutletTransportRelayDetail)
        case OutletErrorClass.GOVERNANCE:
            return (OutletGovernanceDetail,)
    raise OutletDescriptorError(f"{error_class!r} is not an OutletErrorClass", "SCP-VALID-7005")


@final
@dataclass(frozen=True, kw_only=True)
class ContextHop:
    """One entry of an envelope's cross-context ``source_chain`` (§5.4.4 tag 8).

    ``context_id`` is 64 lowercase hex characters. ``hop_index`` is the
    entry's slot: ``0`` is the outermost caller's own context, and the chain
    reads inward from there. ``wrapped_code`` is the code the caller at this
    hop received, in ``SCP-OUTLET-6100..6199``.
    """

    context_id: str
    hop_index: int
    wrapped_code: str

    def __post_init__(self) -> None:
        if (
            not isinstance(self.context_id, str)
            or _CONTEXT_ID_RE.fullmatch(self.context_id) is None
        ):
            raise OutletDescriptorError(
                f"ContextHop.context_id must be 64 lowercase hex characters, got "
                f"{self.context_id!r}",
                "SCP-VALID-7005",
            )
        _require_uint(self.hop_index, _U16_MAX, "ContextHop.hop_index")
        if (
            not isinstance(self.wrapped_code, str)
            or _OUTLET_SUB_BLOCK_CODE_RE.fullmatch(self.wrapped_code) is None
        ):
            raise OutletDescriptorError(
                f"ContextHop.wrapped_code must be an outlet code in the 6100..6199 sub-block, got "
                f"{self.wrapped_code!r}",
                "SCP-VALID-7005",
            )


class OutletError(ScpError):
    """Outlet registration, invocation, or verification failure.

    Every spec 05 §5.4.4 failure is one of the eight class subclasses
    (:class:`OutletProtocolError` through :class:`OutletGovernanceError`); each
    carries the envelope fields as attributes:

    - ``code``: the outlet code, inside the class's code range.
    - ``slug``: the fine-grained condition name, or ``None`` when the source of
      the error did not name one.
    - ``class_``: the :class:`OutletErrorClass`.
    - ``retry``: the :data:`RetryPolicy`, or ``None`` when the source did not
      carry one (a bridge message carries only the code, class and slug).
    - ``detail``: the typed per-class :data:`OutletErrorDetail`, or ``None``.
    - ``source_chain``: the cross-context hops, outermost first; empty for an
      error built from a bridge message.
    - ``pad_nonce`` and ``registration_event_id``: the envelope's 16-byte and
      32-byte opacity fields, or ``None`` when the source did not carry them.
    - ``message``: the developer-facing message after :func:`redact_pii`.

    An ``OutletError`` that is none of the eight is the generic outlet error:
    a failure outside the §5.4.4 taxonomy (the ``SCP-OUTLET-6000`` band and
    the §6.2.4 saga terminals), or a bridge error whose text is not exactly
    ``[<code>] <class>: <slug>`` (``.docs/standards/sdk-common.md``, outlet
    error contract). Its ``class_``, ``slug``, ``retry``, ``detail``,
    ``pad_nonce`` and ``registration_event_id`` are ``None`` and its
    ``source_chain`` is empty.

    The constructor redacts the message for every outlet error and saga
    terminal. No public attribute or method returns the unredacted text.
    """

    _default_code: str = "SCP-OUTLET-6000"

    #: The §5.4.4 class a subclass renders, or ``None`` outside the taxonomy.
    _error_class: ClassVar[OutletErrorClass | None] = None

    #: The slug a subclass names when the caller passes none.
    _default_slug: ClassVar[str | None] = None

    def __init__(
        self,
        message: str,
        code: str | None = None,
        *,
        slug: str | None = None,
        retry: RetryPolicy | None = None,
        detail: OutletErrorDetail | None = None,
        source_chain: tuple[ContextHop, ...] = (),
        pad_nonce: bytes | None = None,
        registration_event_id: bytes | None = None,
    ) -> None:
        error_class = type(self)._error_class
        self.class_: OutletErrorClass | None = error_class
        self.slug: str | None = slug if slug is not None else type(self)._default_slug
        self.retry: RetryPolicy | None = retry
        self.detail: OutletErrorDetail | None = detail
        self.source_chain: tuple[ContextHop, ...] = source_chain
        self.pad_nonce: bytes | None = pad_nonce
        self.registration_event_id: bytes | None = registration_event_id
        # The plaintext catalog message, before redaction. Only _to_descriptor
        # reads it, because a descriptor must reproduce its input exactly.
        self._unredacted_message = message
        if error_class is None:
            if (
                slug is not None
                or retry is not None
                or detail is not None
                or source_chain
                or pad_nonce is not None
                or registration_event_id is not None
            ):
                raise OutletDescriptorError(
                    f"{type(self).__name__} is outside the §5.4.4 taxonomy and carries no "
                    "slug, retry, detail, source chain, pad nonce or registration event id; "
                    "construct one of the eight Outlet*Error classes instead",
                    "SCP-VALID-7005",
                )
            super().__init__(redact_pii(message), code)
            return
        resolved = code if code is not None else self._default_code
        _check_envelope(
            error_class,
            resolved,
            self.slug,
            message,
            retry,
            detail,
            source_chain,
            pad_nonce,
            registration_event_id,
        )
        super().__init__(redact_pii(message), resolved)

    @classmethod
    def from_descriptor(cls, descriptor: Mapping[str, object]) -> OutletError:
        """Build the §5.4.4 class error a fixture descriptor describes.

        ``descriptor`` has the object shape of one entry in
        ``tests/conformance/vectors/outlet_error_fixtures.json``: ``code``,
        ``slug``, ``class``, ``message``, ``retry``, ``pad_nonce`` and
        ``registration_event_id`` are required, and ``detail`` and
        ``source_chain`` are optional. Raises :class:`OutletDescriptorError`
        for a missing or unknown key, a value of the wrong type, a ``class``
        that does not own the code's range, and a ``detail.shape`` the class
        does not take. Called on a class subclass, it also refuses a
        descriptor of another class.
        """
        if not isinstance(descriptor, Mapping):
            raise OutletDescriptorError(
                f"an outlet error descriptor must be a mapping, got {type(descriptor).__name__}",
                "SCP-VALID-7005",
            )
        unknown = sorted(set(descriptor) - _DESCRIPTOR_KEYS)
        if unknown:
            raise OutletDescriptorError(
                f"outlet error descriptor carries unknown keys {unknown}", "SCP-VALID-7005"
            )
        missing = sorted(_DESCRIPTOR_REQUIRED_KEYS - set(descriptor))
        if missing:
            raise OutletDescriptorError(
                f"outlet error descriptor lacks required keys {missing}", "SCP-VALID-7005"
            )
        wire_class = _require_str(descriptor["class"], "descriptor class")
        try:
            error_class = OutletErrorClass(wire_class)
        except ValueError:
            raise OutletDescriptorError(
                f"descriptor class {wire_class!r} is not one of the eight §5.4.4 classes",
                "SCP-VALID-7005",
            ) from None
        error_type = _outlet_error_type(error_class)
        if not issubclass(error_type, cls):
            raise OutletDescriptorError(
                f"descriptor class {wire_class!r} does not build a {cls.__name__}",
                "SCP-VALID-7005",
            )
        raw_detail = descriptor.get("detail")
        raw_chain = descriptor.get("source_chain", [])
        if not isinstance(raw_chain, list):
            raise OutletDescriptorError("descriptor source_chain must be a list", "SCP-VALID-7005")
        message = _require_str(descriptor["message"], "descriptor message")
        if len(message.encode("utf-8")) > _MESSAGE_MAX_BYTES:
            raise OutletDescriptorError(
                f"descriptor message exceeds {_MESSAGE_MAX_BYTES} bytes", "SCP-VALID-7005"
            )
        return error_type(
            message,
            _require_str(descriptor["code"], "descriptor code"),
            slug=_require_str(descriptor["slug"], "descriptor slug"),
            retry=_retry_from_descriptor(descriptor["retry"]),
            detail=None if raw_detail is None else _detail_from_descriptor(raw_detail),
            source_chain=tuple(_hop_from_descriptor(hop) for hop in raw_chain),
            pad_nonce=_hex_bytes(descriptor["pad_nonce"], _PAD_NONCE_LEN, "pad_nonce"),
            registration_event_id=_hex_bytes(
                descriptor["registration_event_id"],
                _REGISTRATION_EVENT_ID_LEN,
                "registration_event_id",
            ),
        )

    def _to_descriptor(self) -> dict[str, object]:
        """Write this error back as a fixture descriptor.

        Internal to the SDK and its tests: ``message`` is the plaintext
        catalog message before redaction, because the descriptor must
        reproduce its input, and no public API returns that text
        (``.docs/standards/sdk-common.md``, outlet error contract).

        The inverse of :meth:`from_descriptor`: for every descriptor that
        method accepts, ``OutletError.from_descriptor(d)._to_descriptor()``
        equals ``d``, except that a ``detail`` of ``None`` and an empty
        ``source_chain`` are left out. Raises :class:`OutletDescriptorError`
        for an error outside the taxonomy, and for one that lacks the slug,
        retry policy, pad nonce or registration event id a descriptor
        requires (an error the bridge surfaced carries none of the last
        three).
        """
        error_class = self.class_
        if (
            error_class is None
            or self.slug is None
            or self.retry is None
            or self.pad_nonce is None
            or self.registration_event_id is None
        ):
            raise OutletDescriptorError(
                f"{type(self).__name__} {self.code} lacks the class, slug, retry policy, pad "
                "nonce or registration event id a descriptor requires",
                "SCP-VALID-7005",
            )
        descriptor: dict[str, object] = {
            "code": self.code,
            "slug": self.slug,
            "class": error_class.value,
            "message": self._unredacted_message,
            "retry": _retry_to_descriptor(self.retry),
            "pad_nonce": self.pad_nonce.hex(),
            "registration_event_id": self.registration_event_id.hex(),
        }
        if self.detail is not None:
            descriptor["detail"] = _detail_to_descriptor(self.detail)
        if self.source_chain:
            descriptor["source_chain"] = [
                {
                    "context_id": hop.context_id,
                    "hop_index": hop.hop_index,
                    "wrapped_code": hop.wrapped_code,
                }
                for hop in self.source_chain
            ]
        return descriptor


#: The keys a descriptor may carry, and the subset it must carry.
_DESCRIPTOR_KEYS: Final = frozenset(
    {
        "code",
        "slug",
        "class",
        "message",
        "retry",
        "detail",
        "source_chain",
        "pad_nonce",
        "registration_event_id",
    }
)
_DESCRIPTOR_REQUIRED_KEYS: Final = _DESCRIPTOR_KEYS - {"detail", "source_chain"}


def _check_envelope(
    error_class: OutletErrorClass,
    code: str,
    slug: str | None,
    message: str,
    retry: RetryPolicy | None,
    detail: OutletErrorDetail | None,
    source_chain: tuple[ContextHop, ...],
    pad_nonce: bytes | None,
    registration_event_id: bytes | None,
) -> None:
    """Raise :class:`OutletDescriptorError` unless the fields form a §5.4.4
    envelope of ``error_class``."""
    if not isinstance(code, str) or _outlet_class_for_code(code) is not error_class:
        raise OutletDescriptorError(
            f"code {code!r} is not in the {error_class.value} class's code range",
            "SCP-VALID-7005",
        )
    if slug is not None and (not isinstance(slug, str) or not _is_catalog_key(slug)):
        raise OutletDescriptorError(
            f"slug {slug!r} does not match the §5.4.4 slug regex or exceeds "
            f"{CATALOG_KEY_MAX_BYTES} bytes",
            "SCP-VALID-7005",
        )
    if not isinstance(message, str):
        raise OutletDescriptorError(
            f"an outlet message must be a str, got {type(message).__name__}", "SCP-VALID-7005"
        )
    if retry is not None and not isinstance(
        retry, RetryNever | RetryImmediate | RetryAfter | RetryWithBackoff
    ):
        raise OutletDescriptorError(f"retry must be a RetryPolicy, got {retry!r}", "SCP-VALID-7005")
    if detail is not None and not isinstance(detail, _expected_detail_types(error_class)):
        raise OutletDescriptorError(
            f"the {error_class.value} class takes no {type(detail).__name__} detail "
            "(spec 05 §5.4.4 per-class detail table)",
            "SCP-VALID-7005",
        )
    if not isinstance(source_chain, tuple) or len(source_chain) > _MAX_SOURCE_CHAIN_LEN:
        raise OutletDescriptorError(
            f"source_chain must be a tuple of at most {_MAX_SOURCE_CHAIN_LEN} hops",
            "SCP-VALID-7005",
        )
    for slot, hop in enumerate(source_chain):
        if not isinstance(hop, ContextHop) or hop.hop_index != slot:
            raise OutletDescriptorError(
                f"source_chain entry {slot} must be a ContextHop whose hop_index is {slot}",
                "SCP-VALID-7005",
            )
    for value, length, name in (
        (pad_nonce, _PAD_NONCE_LEN, "pad_nonce"),
        (registration_event_id, _REGISTRATION_EVENT_ID_LEN, "registration_event_id"),
    ):
        if value is not None and (not isinstance(value, bytes) or len(value) != length):
            raise OutletDescriptorError(
                f"{name} must be {length} bytes, got {value!r}", "SCP-VALID-7005"
            )


def _require_mapping(value: object, where: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise OutletDescriptorError(
            f"{where} must be an object, got {type(value).__name__}", "SCP-VALID-7005"
        )
    return value


def _require_exact_keys(raw: Mapping[str, object], keys: frozenset[str], where: str) -> None:
    if set(raw) != keys:
        raise OutletDescriptorError(
            f"{where} must carry exactly the keys {sorted(keys)}, got {sorted(raw)}",
            "SCP-VALID-7005",
        )


def _delay_from_descriptor(value: object, where: str) -> RetryDelay:
    raw = _require_mapping(value, where)
    _require_exact_keys(raw, frozenset({"secs", "nanos"}), where)
    return RetryDelay(
        secs=_require_uint(raw["secs"], _U64_MAX, f"{where} secs"),
        nanos=_require_uint(raw["nanos"], _NANOS_PER_SEC - 1, f"{where} nanos"),
    )


def _retry_from_descriptor(value: object) -> RetryPolicy:
    raw = _require_mapping(value, "descriptor retry")
    policy = raw.get("policy")
    match policy:
        case "never":
            _require_exact_keys(raw, frozenset({"policy"}), "retry never")
            return RetryNever()
        case "immediate":
            _require_exact_keys(raw, frozenset({"policy"}), "retry immediate")
            return RetryImmediate()
        case "after":
            _require_exact_keys(raw, frozenset({"policy", "delay"}), "retry after")
            return RetryAfter(delay=_delay_from_descriptor(raw["delay"], "retry after delay"))
        case "with-backoff":
            _require_exact_keys(raw, frozenset({"policy", "min", "max"}), "retry with-backoff")
            return RetryWithBackoff(
                min=_delay_from_descriptor(raw["min"], "retry with-backoff min"),
                max=_delay_from_descriptor(raw["max"], "retry with-backoff max"),
            )
    raise OutletDescriptorError(
        f"retry policy {policy!r} is not never, immediate, after or with-backoff",
        "SCP-VALID-7005",
    )


def _delay_to_descriptor(delay: RetryDelay) -> dict[str, object]:
    return {"secs": delay.secs, "nanos": delay.nanos}


def _retry_to_descriptor(retry: RetryPolicy) -> dict[str, object]:
    match retry:
        case RetryNever():
            return {"policy": "never"}
        case RetryImmediate():
            return {"policy": "immediate"}
        case RetryAfter(delay=delay):
            return {"policy": "after", "delay": _delay_to_descriptor(delay)}
        case RetryWithBackoff(min=low, max=high):
            return {
                "policy": "with-backoff",
                "min": _delay_to_descriptor(low),
                "max": _delay_to_descriptor(high),
            }
    raise OutletDescriptorError(f"{retry!r} is not a RetryPolicy", "SCP-VALID-7005")


def _detail_from_descriptor(value: object) -> OutletErrorDetail:
    raw = _require_mapping(value, "descriptor detail")
    shape = raw.get("shape")
    detail_type = _detail_type_for_shape(shape) if isinstance(shape, str) else None
    if detail_type is None:
        raise OutletDescriptorError(
            f"detail shape {shape!r} is not a §5.4.4 detail shape", "SCP-VALID-7005"
        )
    names = frozenset(field.name for field in dataclasses.fields(detail_type))
    _require_exact_keys(raw, names | {"shape"}, f"{shape} detail")
    where = f"{shape} detail"
    if detail_type is OutletProtocolDetail:
        return OutletProtocolDetail(rule=_require_str(raw["rule"], f"{where} rule"))
    if detail_type is OutletAuthorizationDetail:
        return OutletAuthorizationDetail(
            capability=_require_str(raw["capability"], f"{where} capability")
        )
    if detail_type is OutletFieldViolationDetail:
        return OutletFieldViolationDetail(
            field_path=_require_str(raw["field_path"], f"{where} field_path"),
            violation=_require_str(raw["violation"], f"{where} violation"),
        )
    if detail_type is OutletExecutionTimeoutDetail:
        return OutletExecutionTimeoutDetail(
            elapsed_ms=_require_uint(raw["elapsed_ms"], _U64_MAX, f"{where} elapsed_ms")
        )
    if detail_type is OutletExecutionPanicDetail:
        return OutletExecutionPanicDetail(
            panic_location_hash=_byte_list(
                raw["panic_location_hash"], f"{where} panic_location_hash"
            )
        )
    if detail_type is OutletEconomicInsufficientDetail:
        return OutletEconomicInsufficientDetail(
            needed=_require_uint(raw["needed"], _U64_MAX, f"{where} needed"),
            currency=_require_str(raw["currency"], f"{where} currency"),
        )
    if detail_type is OutletEconomicAdapterDetail:
        return OutletEconomicAdapterDetail(
            adapter_id=_require_str(raw["adapter_id"], f"{where} adapter_id")
        )
    if detail_type is OutletTransportRateLimitDetail:
        return OutletTransportRateLimitDetail(
            retry_after_secs=_require_uint(
                raw["retry_after_secs"], _U32_MAX, f"{where} retry_after_secs"
            )
        )
    if detail_type is OutletTransportRelayDetail:
        kind = raw["relay_url_kind"]
        try:
            return OutletTransportRelayDetail(relay_url_kind=RelayUrlKind(kind))
        except ValueError:
            raise OutletDescriptorError(
                f"{where} relay_url_kind {kind!r} is not wss, ws-loopback or unknown",
                "SCP-VALID-7005",
            ) from None
    return OutletGovernanceDetail(action=_require_str(raw["action"], f"{where} action"))


def _detail_to_descriptor(detail: OutletErrorDetail) -> dict[str, object]:
    descriptor: dict[str, object] = {"shape": _shape_of(detail)}
    for field in dataclasses.fields(detail):
        value = getattr(detail, field.name)
        if isinstance(value, bytes):
            descriptor[field.name] = list(value)
        elif isinstance(value, RelayUrlKind):
            descriptor[field.name] = value.value
        else:
            descriptor[field.name] = value
    return descriptor


def _byte_list(value: object, where: str) -> bytes:
    """Decode a JSON array of ``u8`` (the Rust ``serde_hash_32`` form)."""
    if not isinstance(value, list):
        raise OutletDescriptorError(f"{where} must be a list of byte values", "SCP-VALID-7005")
    return bytes(_require_uint(byte, 255, where) for byte in value)


def _hex_bytes(value: object, length: int, where: str) -> bytes:
    """Decode a lowercase hex string of exactly ``length`` bytes."""
    if (
        not isinstance(value, str)
        or len(value) != 2 * length
        or _LOWER_HEX_RE.fullmatch(value) is None
    ):
        raise OutletDescriptorError(
            f"descriptor {where} must be {2 * length} lowercase hex characters, got {value!r}",
            "SCP-VALID-7005",
        )
    return bytes.fromhex(value)


_LOWER_HEX_RE: Final = re.compile(r"[0-9a-f]*")


def _hop_from_descriptor(value: object) -> ContextHop:
    raw = _require_mapping(value, "descriptor source_chain entry")
    _require_exact_keys(
        raw, frozenset({"context_id", "hop_index", "wrapped_code"}), "source_chain entry"
    )
    return ContextHop(
        context_id=_require_str(raw["context_id"], "source_chain entry context_id"),
        hop_index=_require_uint(raw["hop_index"], _U16_MAX, "source_chain entry hop_index"),
        wrapped_code=_require_str(raw["wrapped_code"], "source_chain entry wrapped_code"),
    )


class OutletProtocolError(OutletError):
    """Protocol-class outlet failure (``SCP-OUTLET-6100..6109``, §5.4.4):
    registration, validation, classification, and session-lifecycle
    violations."""

    _default_code: str = "SCP-OUTLET-6100"
    _error_class: ClassVar[OutletErrorClass | None] = OutletErrorClass.PROTOCOL


class OutletAuthorizationError(OutletError):
    """Authorization-class outlet failure (``SCP-OUTLET-6110..6119``, §5.4.4):
    UCAN, caveat, capability, attenuation, and amplification denials."""

    _default_code: str = "SCP-OUTLET-6110"
    _error_class: ClassVar[OutletErrorClass | None] = OutletErrorClass.AUTHORIZATION


class OutletInputError(OutletError):
    """Input-class outlet failure (``SCP-OUTLET-6120..6129``, §5.4.4): input
    schema, size, type, and range violations."""

    _default_code: str = "SCP-OUTLET-6120"
    _error_class: ClassVar[OutletErrorClass | None] = OutletErrorClass.INPUT


class OutletExecutionError(OutletError):
    """Execution-class outlet failure (``SCP-OUTLET-6130..6139``, §5.4.4):
    handler panic, timeout, non-determinism, credit and stream exhaustion,
    and cancel-ack timeout."""

    _default_code: str = "SCP-OUTLET-6130"
    _error_class: ClassVar[OutletErrorClass | None] = OutletErrorClass.EXECUTION


class OutletOutputError(OutletError):
    """Output-class outlet failure (``SCP-OUTLET-6140..6149``, §5.4.4): output
    schema, size, and serialization violations."""

    _default_code: str = "SCP-OUTLET-6140"
    _error_class: ClassVar[OutletErrorClass | None] = OutletErrorClass.OUTPUT


class OutletEconomicError(OutletError):
    """Economic-class outlet failure (``SCP-OUTLET-6150..6159``, §5.4.4):
    budget, insufficient funds, adapter failure, pricing, and escrow
    overflow."""

    _default_code: str = "SCP-OUTLET-6150"
    _error_class: ClassVar[OutletErrorClass | None] = OutletErrorClass.ECONOMIC


class OutletTransportError(OutletError):
    """Transport-class outlet failure (``SCP-OUTLET-6160..6169``, §5.4.4):
    relay unavailable, cross-context bridge failure, rate limiting, and
    concurrency caps."""

    _default_code: str = "SCP-OUTLET-6160"
    _error_class: ClassVar[OutletErrorClass | None] = OutletErrorClass.TRANSPORT


class OutletGovernanceError(OutletError):
    """Governance-class outlet failure (``SCP-OUTLET-6170..6179``, §5.4.4):
    deregistration, suspension, ceiling exceeded, and active consequence."""

    _default_code: str = "SCP-OUTLET-6170"
    _error_class: ClassVar[OutletErrorClass | None] = OutletErrorClass.GOVERNANCE


def _outlet_error_type(error_class: OutletErrorClass) -> type[OutletError]:
    """Return the SDK class that renders ``error_class``."""
    match error_class:
        case OutletErrorClass.PROTOCOL:
            return OutletProtocolError
        case OutletErrorClass.AUTHORIZATION:
            return OutletAuthorizationError
        case OutletErrorClass.INPUT:
            return OutletInputError
        case OutletErrorClass.EXECUTION:
            return OutletExecutionError
        case OutletErrorClass.OUTPUT:
            return OutletOutputError
        case OutletErrorClass.ECONOMIC:
            return OutletEconomicError
        case OutletErrorClass.TRANSPORT:
            return OutletTransportError
        case OutletErrorClass.GOVERNANCE:
            return OutletGovernanceError
    raise OutletDescriptorError(f"{error_class!r} is not an OutletErrorClass", "SCP-VALID-7005")


#: The ``ContextError::Outlet`` bridge text, ``[<code>] <class>: <slug>``, as
#: the whole string. Applied with ``fullmatch`` only.
_BRIDGE_OUTLET_SURFACE_RE: Final = re.compile(r"\[(SCP-OUTLET-[0-9]{4})\] ([a-z]+): (\S+)")

#: The PyO3 ``ScpPyError::ContextError`` display, ``[<code>] context error:
#: <message>``, which wraps the bridge text of an outlet error. Applied with
#: ``fullmatch`` only.
_PYO3_CONTEXT_ERROR_RE: Final = re.compile(
    r"\[(SCP-OUTLET-[0-9]{4})\] context error: (.*)", re.DOTALL
)


def _outlet_error_for_code(raw_message: str, message: str, code: str) -> OutletError | None:
    """Build the SDK error for a bridge error carrying ``code``
    (``.docs/standards/sdk-common.md``, outlet error contract).

    Returns ``None`` when ``code`` lies outside ``SCP-OUTLET-6100..6179``, so
    the caller keeps its own mapping for the ``SCP-OUTLET-6000`` band and every
    other family. ``raw_message`` is the bridge message as it arrived: the
    bridge text itself, or that text inside the PyO3 ``[<code>] context error:
    `` display. One of the eight class errors is built only when the whole
    bridge text is ``[<code>] <class>: <slug>`` with ``code`` allocated, the
    class the wire name of the class that owns the code's range, and the slug
    a §5.4.4 catalog key; any other text yields the generic
    :class:`OutletError` with ``code`` and no class, slug, retry, detail or
    chain. ``message`` is the developer-facing text, which the constructor
    redacts.
    """
    error_class = _outlet_class_for_code(code)
    if error_class is None:
        return None
    envelope = _PYO3_CONTEXT_ERROR_RE.fullmatch(raw_message)
    text = envelope.group(2) if envelope is not None and envelope.group(1) == code else raw_message
    surface = _BRIDGE_OUTLET_SURFACE_RE.fullmatch(text)
    if (
        surface is not None
        and code in _ALLOCATED_OUTLET_CODES
        and surface.group(1) == code
        and surface.group(2) == error_class.value
        and _is_catalog_key(surface.group(3))
    ):
        return _outlet_error_type(error_class)(message, code, slug=surface.group(3))
    return OutletError(message, code)


class InvalidGrant(OutletInputError):
    """A stream-credit grant outside the non-zero ``u32`` range (§5.4.4, §5.4.5).

    :class:`~scp_sdk.outlets.Credit` raises it for ``Credit(0)``, a negative,
    a value of ``2**32`` or more, a ``bool`` and a non-``int``. It is an Input
    failure with code ``SCP-OUTLET-6120`` and slug ``input.invalid-grant``,
    because a caller-supplied scalar outside its range is an input range
    violation (spec 05 §5.4.4).
    """

    _default_code: str = "SCP-OUTLET-6120"
    _default_slug: ClassVar[str | None] = "input.invalid-grant"


class StreamAlreadyClosed(OutletProtocolError):
    """A control-plane call on a handle whose stream already reached a terminal.

    :meth:`~scp_sdk.outlets.InvocationHandle.grant_credit` and
    :meth:`~scp_sdk.outlets.InvocationHandle.cancel` raise it when the stream
    has already delivered a terminal chunk (an ``End`` or a terminal
    ``Error``), the §5.4.5 ``InvocationHandle`` lifecycle guard. It carries
    code ``SCP-OUTLET-6101`` and slug ``protocol.stream-already-closed``, the
    pair the §5.4.4 registry files under the Protocol session code.
    """

    _default_code: str = "SCP-OUTLET-6101"
    _default_slug: ClassVar[str | None] = "protocol.stream-already-closed"


class StreamGap(OutletExecutionError):
    """A missing or regressed sequence in an outlet stream's chunks (§5.4.5).

    Sequence values are strictly monotonic per ``request_id``. A receiver that
    observes a gap cancels the stream and surfaces this error (spec 05 §5.4.5
    "Ordering and gaps"). The SDK ``InvocationHandle`` drain is that receiver:
    on a non-contiguous chunk it signs an ``OutletCancel`` through the bridge
    and raises this error. It carries code ``SCP-OUTLET-6131`` and slug
    ``execution.stream-gap``.
    """

    _default_code: str = "SCP-OUTLET-6131"
    _default_slug: ClassVar[str | None] = "execution.stream-gap"


class ValidationError(ScpError):
    """Input validation failure (schema, parameters)."""

    _default_code: str = "SCP-VALID-7000"


class OutletDescriptorError(ValidationError):
    """A value that does not form a spec 05 §5.4.4 outlet error envelope.

    :meth:`OutletError.from_descriptor` raises it with ``SCP-VALID-7005`` for
    every malformed descriptor: a missing or unknown key, a ``class`` that
    does not own the code's range, a ``detail.shape`` the class does not
    take, a field of the wrong type or range, and every descriptor cap of
    ``.docs/standards/sdk-common.md`` (outlet error contract): at most 16
    hops, each ``hop_index`` equal to its slot, each ``wrapped_code`` in
    ``SCP-OUTLET-6100..6199``, each ``context_id`` 64 lowercase hex
    characters, a message of at most 1024 UTF-8 bytes, each detail string of
    at most 1024 UTF-8 bytes, and a backoff ``min`` at most its ``max``. The
    class error constructors, the detail, hop and retry types, and the
    internal descriptor export raise it for the same defects.
    """

    _default_code: str = "SCP-VALID-7005"


class MalformedCatalogKey(ValidationError):
    """A string that Rust ``CatalogKey::try_new`` would refuse (§5.4.4).

    :class:`CatalogKey` raises it for a string that fails the catalog-key
    regex or exceeds 256 bytes, and for a non-``str``.
    """

    _default_code: str = "SCP-VALID-7005"


def _require_type(value: object, expected: type[_T], where: str) -> _T:
    """Return ``value`` when it is an ``expected``, else raise ``SCP-VALID-7005``.

    The one place an SDK entry point rejects a value of the wrong type, so every
    such rejection carries the same code and message shape. ``where`` names the
    parameter, such as ``"SCP.node_start(): config"``.
    """
    if isinstance(value, expected):
        return value
    raise ValidationError(
        f"{where} must be a scp_sdk.{expected.__name__}, got "
        f"{type(value).__module__}.{type(value).__qualname__}",
        "SCP-VALID-7005",
    )


class StorageError(ScpError):
    """Persistent-storage operation failure (SCP-STORAGE range, 8000-8999)."""

    _default_code: str = "SCP-STORAGE-8000"


class AttestationError(ScpError):
    """Device or identity attestation failure (SCP-ATTEST range, 9000-9999)."""

    _default_code: str = "SCP-ATTEST-9000"


class McpError(ScpError):
    """MCP protocol or tool-invocation failure (SCP-MCP range, 10000-10999)."""

    _default_code: str = "SCP-MCP-10000"


class GovernanceError(ScpError):
    """Context governance proposal or voting failure (SCP-GOV range, 11000-11999)."""

    _default_code: str = "SCP-GOV-11000"


class UnknownGovernanceOutcomeError(GovernanceError):
    """A bridge reported a governance name this SDK version does not enumerate.

    Every bridge names what a governance call did through one shared mapping in
    ``scp_ffi_common::governance_result``: an action outcome
    (:class:`~scp_sdk.governance.GovernanceActionResult`), a proposal status
    (:class:`~scp_sdk.governance.ProposalStatus`), and a rejection reason
    (:class:`~scp_sdk.governance.RejectionReason`). An SDK older than its bridge
    reads a name none of those enums carries. :meth:`~scp_sdk.types.MemberRole.from_bridge`
    raises it too, for a role name that is neither built in nor a name
    ``validate_role_name`` admits for a custom role. This error reports that name
    instead of substituting a known one, because governance decides
    authorization and a substituted name would report an action or status the
    engine never reported.

    Attributes:
        raw_outcome: The name the bridge reported, or the whole response when
            the response carried no readable name.
    """

    _default_code: str = "SCP-GOV-11040"

    def __init__(self, message: str, raw_outcome: str, code: str | None = None) -> None:
        super().__init__(message, code)
        self.raw_outcome = raw_outcome


class EconomyError(ScpError):
    """Payment, budget, or economic-policy failure (SCP-ECON range, 12000-12999)."""

    _default_code: str = "SCP-ECON-12000"


# ---------------------------------------------------------------------------
# Cross-context outlet-invocation saga (§6.2.4 / ADR-049 §3a) terminal errors.
# ---------------------------------------------------------------------------
#
# These three subclasses surface the typed terminal space of the §6.2.4
# cross-context outlet-invocation saga. Each carries the structured terminal
# datum the contract makes load-bearing as a NAMED attribute, read
# structurally from the bridge exception's ``args`` (never re-parsed from
# the message text). The bridge (``_scp_core``) raises exception classes
# that share these names; :func:`_saga_terminal_from_bridge` translates a
# bridge terminal into the matching SDK class below, preserving the datum.


class SagaAbortedError(OutletError):
    """A §6.2.4 saga that ended in an ``Aborted`` terminal, with the code
    ``decompose_saga_error`` (crates/scp-ffi/common/src/saga_errors.rs) gives it.

    An ``Aborted`` terminal may be a PERMANENT rejection the caller must not
    blindly retry, OR a RETRYABLE transient (rate limit / participant-actor
    unavailable).

    Attributes:
        retry_after_ms: Rate-limit back-off hint in milliseconds when the
            tripped limiter can compute one, or ``None`` when no precise
            back-off instant exists. NEVER ``0`` — ``0`` would read as
            "retry immediately" and re-trip the same hard limit.
    """

    _default_code: str = "SCP-SAGA-13067"

    def __init__(
        self,
        message: str,
        code: str | None = None,
        retry_after_ms: int | None = None,
    ) -> None:
        super().__init__(message, code)
        #: Rate-limit back-off hint in ms, or ``None`` (never ``0``).
        self.retry_after_ms: int | None = retry_after_ms


class SagaNeedsRepairError(OutletError):
    """A §6.2.4 saga exhausted its Commit retries and may have diverged
    (a partial commit requiring operator repair).

    Attributes:
        saga_id: The durable operator-repair handle for the diverged saga.
    """

    _default_code: str = "SCP-SAGA-13065"

    def __init__(
        self,
        message: str,
        code: str | None = None,
        saga_id: str = "",
    ) -> None:
        super().__init__(message, code)
        #: Durable operator-repair handle for the diverged saga.
        self.saga_id: str = saga_id


class SagaBusyError(OutletError):
    """A §6.2.4 saga's participant context set overlapped an in-flight saga
    (per-participant-context-set gating, §5.15.4).

    Attributes:
        contended_context: The shared context id that overlapped an
            in-flight saga.
    """

    _default_code: str = "SCP-SAGA-13066"

    def __init__(
        self,
        message: str,
        code: str | None = None,
        contended_context: str = "",
    ) -> None:
        super().__init__(message, code)
        #: The shared context id that overlapped an in-flight saga.
        self.contended_context: str = contended_context


def _saga_terminal_from_bridge(exc: BaseException) -> ScpError | None:
    """Translate a bridge saga terminal exception into its SDK class.

    Dispatches on the bridge exception's class *name* (so a mocked bridge
    works without the native extension) and reads the structured terminal
    datum positionally from ``exc.args`` — ``args[0]`` is the message,
    ``args[1]`` the code, and ``args[2]`` the typed
    datum (``retry_after_ms`` / ``saga_id`` / ``contended_context``). The
    datum is read STRUCTURALLY, never parsed from the message string.

    Returns the matching SDK exception, or ``None`` if ``exc`` is not one
    of the three saga terminals (so the caller re-raises it unchanged). An
    exception that is already an SDK :class:`ScpError` is returned as it is
    when it is a saga terminal and gives ``None`` otherwise, because its
    ``args`` hold only the message.
    """
    if isinstance(exc, ScpError):
        return (
            exc
            if isinstance(exc, SagaAbortedError | SagaNeedsRepairError | SagaBusyError)
            else None
        )
    args = exc.args
    raw_message = str(args[0]) if len(args) > 0 else str(exc)
    code = args[1] if len(args) > 1 and isinstance(args[1], str) else None
    # Strip any leading "[SCP-CAT-NNNN] " prefix from the raw message so
    # ScpError.__str__ (which prepends f"[{code}] ") does not double-bracket.
    _msg_match = _SCP_CODE_RE.search(raw_message)
    message = raw_message[_msg_match.end() :].lstrip() if _msg_match is not None else raw_message
    datum = args[2] if len(args) > 2 else None

    name = type(exc).__name__
    if name == "SagaAbortedError":
        # retry_after_ms is an int of milliseconds or None (never 0).
        retry_after_ms = datum if isinstance(datum, int) and not isinstance(datum, bool) else None
        return SagaAbortedError(message, code=code, retry_after_ms=retry_after_ms)
    if name == "SagaNeedsRepairError":
        return SagaNeedsRepairError(
            message, code=code, saga_id=str(datum) if datum is not None else ""
        )
    if name == "SagaBusyError":
        return SagaBusyError(
            message, code=code, contended_context=str(datum) if datum is not None else ""
        )
    return None


# ---------------------------------------------------------------------------
# Mapping from bridge error variant names to SDK exceptions.
# ---------------------------------------------------------------------------

#: Maps ``ScpPyError`` variant names (from ``_scp_core``) to SDK exception
#: classes.  Used by :func:`_coded_bridge_error` as a fallback when no
#: ``SCP-CAT-NNNN`` code is present in the bridge error message.
BRIDGE_ERROR_MAP: dict[str, type[ScpError]] = {
    "IdentityError": IdentityError,
    "ContextError": ContextError,
    "UcanError": UcanPermissionError,
    "CryptoError": CryptoError,
    "TransportError": TransportError,
    "OutletError": OutletError,
    "ValidationError": ValidationError,
}

#: Maps the ``SCP-CATEGORY`` prefix (the code without its trailing ``-NNNNN``
#: suffix) to the matching SDK exception class.  Primary classification path
#: in :func:`_coded_bridge_error`: when a code is present, the prefix is
#: extracted via ``rsplit("-", 1)[0]`` and looked up here.  Mirrors the
#: TypeScript ``ERROR_PREFIX_MAP`` in ``src/errors.ts``.
CODE_PREFIX_MAP: dict[str, type[ScpError]] = {
    "SCP-IDENT": IdentityError,
    "SCP-CTX": ContextError,
    "SCP-PERM": UcanPermissionError,
    "SCP-CRYPTO": CryptoError,
    "SCP-TRANS": TransportError,
    "SCP-OUTLET": OutletError,
    "SCP-VALID": ValidationError,
    "SCP-STORAGE": StorageError,
    "SCP-ATTEST": AttestationError,
    "SCP-MCP": McpError,
    "SCP-GOV": GovernanceError,
    "SCP-ECON": EconomyError,
}


#: Extracts a ``[SCP-CAT-NNNN]`` code from a bridge exception's string form. The
#: PyO3 bridge formats native exceptions as ``[{code}] {category} error: ...``.
#: Anchored to the start so a code-like substring embedded in {message} cannot
#: masquerade as the real code (same discipline as the TS mapBridgeError anchor).
_SCP_CODE_RE = re.compile(r"^\s*\[(SCP-[A-Z]+-\d+)\]")


def _coded_bridge_error(exc: Exception) -> ScpError:
    """Translate a native ``_scp_core`` exception into a coded SDK exception.

    When the bridge error message carries a ``[SCP-CAT-NNNN]`` code, the
    prefix (e.g. ``SCP-ECON`` from ``SCP-ECON-12010``) is looked up in
    :data:`CODE_PREFIX_MAP` to select the SDK class.  When no code is
    present, the bridge exception's class name is looked up in
    :data:`BRIDGE_ERROR_MAP` as a fallback. A code in ``SCP-OUTLET-6100..6179``
    goes through :func:`_outlet_error_for_code`: the spec 05 §5.4.4 class
    subclass when the whole bridge text is ``[<code>] <class>: <slug>``, and
    the generic :class:`OutletError` otherwise.  Unknown codes and class names
    both fall back to the base :class:`ScpError`.  An already-typed
    :class:`ScpError` is returned unchanged.
    """
    if isinstance(exc, ScpError):
        return exc
    raw_msg = str(exc)
    match = _SCP_CODE_RE.search(raw_msg)
    code = match.group(1) if match is not None else None
    # Strip the leading "[SCP-xxx-nnn] " prefix so ScpError.__str__ (which
    # prepends f"[{code}] ") does not double the bracket when the bridge has
    # already embedded the code at the start of the message.
    message = raw_msg[match.end() :].lstrip() if match is not None else raw_msg
    if code is not None:
        # A §5.4.4 outlet code builds the class subclass whose range holds it.
        classed = _outlet_error_for_code(raw_msg, message, code)
        if classed is not None:
            return classed
        # Classify by code prefix — e.g. "SCP-ECON-12010" → "SCP-ECON".
        prefix = code.rsplit("-", 1)[0]
        sdk_cls = CODE_PREFIX_MAP.get(prefix, ScpError)
    else:
        # No code in message: fall back to bridge exception class name.
        sdk_cls = BRIDGE_ERROR_MAP.get(type(exc).__name__, ScpError)
    return sdk_cls(message, code=code)


def _bridge_cause(exc: BaseException) -> BaseException | None:
    """Return the exception a translated bridge error chains to, or ``None``.

    ``exc`` is what a wrapper's ``except`` caught. An SDK :class:`ScpError`
    that :mod:`scp_sdk._extension` translated already carries the chain it
    may keep, so its ``__cause__`` is returned (``None`` when it has none) and
    a wrapper's ``raise ... from _bridge_cause(exc)`` keeps that chain instead
    of making the error its own cause. Any other exception is returned only
    when its text and every argument hold no email and no DID; otherwise
    ``None``, because the SDK error redacts that text and a cause holding it
    would print it in every traceback (``.docs/standards/sdk-common.md``,
    outlet error contract).
    """
    if isinstance(exc, ScpError):
        return exc.__cause__
    texts = (str(exc), *map(str, exc.args))
    return exc if all(redact_pii(text) == text for text in texts) else None


def _native_error_to_sdk(exc: Exception) -> ScpError:
    """Translate any native ``_scp_core`` exception into its SDK class.

    A saga terminal keeps its structured datum through
    :func:`_saga_terminal_from_bridge`; every other native exception goes
    through :func:`_coded_bridge_error`. :mod:`scp_sdk._extension` applies
    this to every call it forwards to the extension.
    """
    saga = _saga_terminal_from_bridge(exc)
    return saga if saga is not None else _coded_bridge_error(exc)


__all__ = [
    "BRIDGE_ERROR_MAP",
    "CATALOG_KEY_MAX_BYTES",
    "CODE_PREFIX_MAP",
    "REDACTED",
    "AttestationError",
    "CatalogKey",
    "ContextError",
    "ContextHop",
    "CryptoError",
    "EconomyError",
    "GovernanceError",
    "IdentityError",
    "InvalidGrant",
    "MalformedCatalogKey",
    "McpError",
    "OutletAuthorizationDetail",
    "OutletAuthorizationError",
    "OutletDescriptorError",
    "OutletEconomicAdapterDetail",
    "OutletEconomicError",
    "OutletEconomicInsufficientDetail",
    "OutletError",
    "OutletErrorClass",
    "OutletErrorDetail",
    "OutletExecutionError",
    "OutletExecutionPanicDetail",
    "OutletExecutionTimeoutDetail",
    "OutletFieldViolationDetail",
    "OutletGovernanceDetail",
    "OutletGovernanceError",
    "OutletInputError",
    "OutletOutputError",
    "OutletProtocolDetail",
    "OutletProtocolError",
    "OutletTransportError",
    "OutletTransportRateLimitDetail",
    "OutletTransportRelayDetail",
    "RelayUrlKind",
    "RetryAfter",
    "RetryDelay",
    "RetryImmediate",
    "RetryNever",
    "RetryPolicy",
    "RetryWithBackoff",
    "SagaAbortedError",
    "SagaBusyError",
    "SagaNeedsRepairError",
    "ScpError",
    "StorageError",
    "StreamAlreadyClosed",
    "StreamGap",
    "TransportError",
    "UcanPermissionError",
    "UnknownGovernanceOutcomeError",
    "ValidationError",
    "redact_pii",
]
