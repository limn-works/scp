"""SCP Context types.

Phase 4 PR 5 Agent B+C (#1549) collapsed :class:`Context` into a pure
handle wrapper. Every lifecycle/messaging/governance operation that used
to live on :class:`Context` is now a method on :class:`scp_sdk.SCP`.

Typical call-sites shape::

    from scp_sdk import SCP, CustodyType

    with SCP(storage={"type": "in_memory"}) as scp:
        identity = await scp.identity_create(CustodyType.ENCRYPTED_FILE)
        ctx = await scp.context_create(
            identity.did,
            {
                "governance": {"model": "single_admin"},
                "epoch_retention": 8,
                "outlet_registration_policy": OutletRegistrationPolicy(rules=[]),
                "ceiling": ["core:send_message"],
            },
        )
        await scp.context_send(ctx, identity.did, b"hello")

Data classes (:class:`AssetEntry`, :class:`BatchPublishResult`,
:class:`Membership`, :class:`PublishResult`, :class:`SiteConfig`) and
pure validators (``validate_admission``, ``validate_content_path``,
``validate_mime_type``, ``validate_deploy_id``,
``validate_broadcast_key_hex``) remain at module scope — they take no
:class:`SCP` argument.

See ``.docs/adrs/phase-3.md`` ADR-014 for the underlying API design and
ADR-048 for the façade consolidation rationale.
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from scp_sdk._extension import native_module
from scp_sdk.errors import ContextError, ValidationError
from scp_sdk.types import ContextId

if TYPE_CHECKING:
    from scp_sdk._scp_core import PyContextHandle
    from scp_sdk.outlets import OutletNamespace
    from scp_sdk.scp import SCP


# ---------------------------------------------------------------------------
# Bridge accessor
# ---------------------------------------------------------------------------


def _bridge() -> Any:
    """Return the ``_scp_core`` extension module, imported lazily.

    Used by the pure-function bridge operations at module scope
    (``validate_capability_declaration``, ``metadata_record_to_json``,
    ``metadata_record_from_json``, ``template_get_params``,
    ``validate_against_template``, ``validate_context_params``), none of which
    takes an :class:`SCP` instance.

    Raises:
        ScpError: ``SCP-VALID-7081`` (a ``ValidationError``) when no extension
            is installed, ``SCP-VALID-7082`` when one is installed and failed
            to load. A
            bare ``import _scp_core`` here would instead raise
            ``ModuleNotFoundError`` for both causes, which every other entry
            point on this SDK does not.
    """
    return native_module()


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Maximum content path length in bytes.
_MAX_CONTENT_PATH_BYTES: int = 1024

#: Maximum deploy ID length in bytes.
_MAX_DEPLOY_ID_BYTES: int = 128

#: The code a refused content path raises (``.docs/standards/sdk-common.md``).
CONTENT_PATH_ERROR_CODE: str = "SCP-VALID-7500"

#: The code a refused MIME type raises (``.docs/standards/sdk-common.md``).
MIME_TYPE_ERROR_CODE: str = "SCP-VALID-7501"

#: The code a refused deploy ID raises (``.docs/standards/sdk-common.md``).
DEPLOY_ID_ERROR_CODE: str = "SCP-VALID-7502"


# ---------------------------------------------------------------------------
# Client-side validation helpers (SCP-297, spec §18.11.9)
#
# Each validator applies the rule spec §18.11.9 gives the node's
# ``ContentPath::new``, ``MimeType::new`` and ``validate_deploy_id``. The cases
# in ``tests/conformance/vectors/broadcast_content_inputs.json`` pin the
# verdicts.
# ---------------------------------------------------------------------------


def _is_unicode_formatting(ch: str) -> bool:
    """Return True for Unicode formatting/invisible characters.

    Mirrors the Rust ``is_unicode_formatting`` helper. Covers NBSP, Ogham
    space, typographic spaces, zero-width chars, bidi controls, word joiners,
    invisible operators, BOM, and non-characters.
    """
    cp = ord(ch)
    return (
        cp == 0x00A0  # NBSP
        or cp == 0x1680  # Ogham space mark
        or 0x2000 <= cp <= 0x200F  # Typographic spaces + ZWSP..RLM
        or cp in (0x2028, 0x2029)  # Line/paragraph separators
        or 0x202A <= cp <= 0x202F  # Bidi controls + narrow no-break space
        or cp == 0x205F  # Medium mathematical space
        or 0x2060 <= cp <= 0x206F  # Word joiner, invisible operators
        or cp == 0x3000  # Ideographic space
        or cp == 0xFEFF  # BOM / ZWNBSP
        or cp in (0xFFFE, 0xFFFF)  # Non-characters
    )


def _is_control(ch: str) -> bool:
    """Return True for a C0 control, DEL, or a C1 control."""
    cp = ord(ch)
    return cp <= 0x1F or cp == 0x7F or 0x80 <= cp <= 0x9F


def _utf8_length(value: str, field: str, code: str) -> int:
    """Return the UTF-8 length of ``value``.

    Raises:
        ValidationError: ``SCP-VALID-7005`` when ``value`` is not a ``str``,
            or ``code`` when it holds a lone surrogate, which has no UTF-8
            form.
    """
    if not isinstance(value, str):
        raise ValidationError(
            f"{field} must be a str, got {type(value).__qualname__}", code="SCP-VALID-7005"
        )
    try:
        return len(value.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ValidationError(
            f"{field} must be valid UTF-8, but it holds the unpaired surrogate "
            f"U+{ord(value[exc.start]):04X}",
            code=code,
        ) from None


def _content_path_refusal(path: str) -> str | None:
    """Return the rule ``path`` breaks as a content path, or None."""
    if not path.startswith("/"):
        return "ContentPath must start with '/'"
    if _utf8_length(path, "ContentPath", CONTENT_PATH_ERROR_CODE) > _MAX_CONTENT_PATH_BYTES:
        return f"ContentPath exceeds {_MAX_CONTENT_PATH_BYTES} bytes"
    for needle, message in (
        ("\\", "ContentPath must not contain backslashes"),
        ("%", "ContentPath must not contain percent-encoded bytes"),
        ("?", "ContentPath must not contain query strings ('?')"),
        ("#", "ContentPath must not contain fragments ('#')"),
        ("\0", "ContentPath must not contain null bytes"),
    ):
        if needle in path:
            return message
    for ch in path:
        if _is_control(ch):
            return f"ContentPath must not contain control character U+{ord(ch):04X}"
    for ch in path:
        if not ch.isascii() and (unicodedata.category(ch) == "Zs" or _is_unicode_formatting(ch)):
            return f"ContentPath must not contain non-ASCII whitespace/formatting U+{ord(ch):04X}"
    if "//" in path:
        return "ContentPath must not contain '//'"
    if len(path) > 1 and path.endswith("/"):
        return "ContentPath must not have trailing slash (except root '/')"
    for segment in path.split("/")[1:]:
        if segment == ".":
            return "ContentPath must not contain '.' segments"
        if segment == "..":
            return "ContentPath must not contain '..' segments (directory traversal)"
    return None


def validate_content_path(path: str) -> None:
    """Validate a content path before any bridge call (SCP-297).

    Applies the rule spec §18.11.9 gives the node's ``ContentPath::new``,
    after the same NFC normalization.

    Raises:
        ValidationError: With ``SCP-VALID-7500`` if the path is invalid,
            naming the rule it breaks.
    """
    _utf8_length(path, "ContentPath", CONTENT_PATH_ERROR_CODE)
    refusal = _content_path_refusal(unicodedata.normalize("NFC", path))
    if refusal is not None:
        raise ValidationError(refusal, code=CONTENT_PATH_ERROR_CODE)


def _is_mime_tchar(ch: str) -> bool:
    """Return True if ``ch`` is a valid RFC 7230 tchar (minus ``%``).

    tchar = ALPHA / DIGIT / ``!`` / ``#`` / ``$`` / ``&`` / ``'`` /
    ``*`` / ``+`` / ``-`` / ``.`` / ``^`` / ``_`` / backtick / ``|`` / ``~``
    """
    return ch.isascii() and (ch.isalnum() or ch in "!#$&'*+-.^_`|~")


def _mime_type_refusal(content_type: str) -> str | None:
    """Return the rule ``content_type`` breaks as a MIME type, or None."""
    if not content_type:
        return "MimeType must not be empty"
    for ch in content_type:
        if _is_control(ch):
            return f"MimeType must not contain control character U+{ord(ch):04X}"
    if ";" in content_type:
        return "MimeType must not contain parameters (';' not allowed)"
    if content_type.count("/") != 1:
        return "MimeType must be 'type/subtype' (exactly one '/')"
    type_part, subtype_part = content_type.split("/", 1)
    if not type_part or not subtype_part:
        return "MimeType type and subtype must both be non-empty"
    if not all(_is_mime_tchar(c) for c in type_part):
        return "MimeType type part contains invalid characters"
    if not all(_is_mime_tchar(c) for c in subtype_part):
        return "MimeType subtype part contains invalid characters"
    return None


def validate_mime_type(content_type: str) -> None:
    """Validate a MIME type before any bridge call (SCP-297).

    Applies the rule spec §18.11.9 gives the node's ``MimeType::new``:
    exactly ``type/subtype``, each part RFC 7230 token characters, no
    parameters, no control characters.

    Raises:
        ValidationError: With ``SCP-VALID-7501`` if the MIME type is invalid,
            naming the rule it breaks.
    """
    _utf8_length(content_type, "MimeType", MIME_TYPE_ERROR_CODE)
    refusal = _mime_type_refusal(content_type)
    if refusal is not None:
        raise ValidationError(refusal, code=MIME_TYPE_ERROR_CODE)


def validate_deploy_id(deploy_id: str) -> None:
    """Validate a deploy ID before any bridge call (SCP-297).

    Applies the rule spec §18.11.9 gives the node's ``validate_deploy_id``:
    1 to 128 bytes of ASCII letters, digits, ``-`` and ``_``.

    Raises:
        ValidationError: With ``SCP-VALID-7502`` if the deploy ID is invalid,
            naming the rule it breaks.
    """
    length = _utf8_length(deploy_id, "deploy_id", DEPLOY_ID_ERROR_CODE)
    if length == 0:
        raise ValidationError("deploy_id must not be empty", code=DEPLOY_ID_ERROR_CODE)
    if length > _MAX_DEPLOY_ID_BYTES:
        raise ValidationError(
            f"deploy_id exceeds {_MAX_DEPLOY_ID_BYTES} bytes", code=DEPLOY_ID_ERROR_CODE
        )
    if not all(c.isascii() and (c.isalnum() or c in "-_") for c in deploy_id):
        raise ValidationError(
            "deploy_id must be ASCII alphanumeric, '-', or '_'", code=DEPLOY_ID_ERROR_CODE
        )


# ---------------------------------------------------------------------------
# Membership dataclass
# ---------------------------------------------------------------------------


@dataclass
class Membership:
    """Represents a participant's membership in a context.

    Returned by :meth:`scp_sdk.SCP.context_join`.
    """

    #: DID of the member.
    did: str

    #: Role assigned to the member within the context.
    role: str

    #: Identifier of the context the member joined.
    context_id: str


# ---------------------------------------------------------------------------
# AssetEntry and PublishResult — broadcast content delivery (SCP-290)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AssetEntry:
    """An asset to publish to a broadcast context (SCP-290, spec §18.11.8).

    Typed struct to prevent positional transposition of path/content_type/body.
    """

    #: Validated URL path (e.g., ``/index.html``, ``/styles.css``).
    path: str

    #: Validated MIME type (e.g., ``text/html``, ``text/css``).
    content_type: str

    #: Raw content bytes.
    body: bytes


@dataclass(frozen=True)
class PublishResult:
    """Result of publishing an asset to a broadcast context (SCP-290).

    Returned by :meth:`scp_sdk.SCP.broadcast_publish_asset` and
    :meth:`scp_sdk.SCP.broadcast_publish_assets`.
    """

    #: Hex-encoded SHA-256 of the serialized broadcast envelope.
    blob_id: str

    #: Hex-encoded SHA-256 of the asset body.
    etag: str

    #: Deploy ID grouping this asset into an atomic deploy.
    deploy_id: str


@dataclass(frozen=True)
class BatchPublishResult:
    """Result of publishing multiple assets to a broadcast context (SCP-292).

    Returned by :meth:`scp_sdk.SCP.broadcast_publish_assets`.
    """

    #: Individual publish results for each asset.
    results: list[PublishResult]

    #: Shared deploy ID for the batch.
    deploy_id: str


# ---------------------------------------------------------------------------
# SiteConfig — broadcast projection site configuration
# ---------------------------------------------------------------------------

# RFC 1123 label pattern: alphanumeric + hyphens, 1-63 chars, no leading/trailing hyphens.
_HOSTNAME_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")

# CSP keywords that must never appear in a CSP override.
_CSP_FORBIDDEN_KEYWORDS: tuple[str, ...] = (
    "unsafe-eval",
    "unsafe-inline",
    "unsafe-hashes",
)


def _validate_hostname(hostname: str) -> None:
    """Validate *hostname* per RFC 1123.

    Raises :class:`ValueError` if the hostname is invalid.
    """
    if not hostname:
        raise ValueError("hostname must not be empty")
    if len(hostname) > 253:
        raise ValueError("hostname exceeds 253 characters")
    for label in hostname.split("."):
        if not label or len(label) > 63:
            raise ValueError(f"invalid hostname label: '{label}'")
        if not _HOSTNAME_LABEL_RE.match(label):
            raise ValueError(f"hostname label contains invalid characters: '{label}'")


def _validate_csp(csp: str) -> None:
    """Validate a CSP override string.

    Rejects ``unsafe-eval``, ``unsafe-inline``, ``unsafe-hashes``, bare
    ``*``, ``data:``, and ``blob:`` as sources.

    Raises :class:`ValueError` if the CSP is invalid.
    """
    lower = csp.lower()
    for keyword in _CSP_FORBIDDEN_KEYWORDS:
        if keyword in lower:
            raise ValueError(f"CSP must not contain '{keyword}'")
    for token in lower.split():
        if token == "*":
            raise ValueError("CSP must not contain bare wildcard '*'")
        if token == "data:":
            raise ValueError("CSP must not contain 'data:' source")
        if token == "blob:":
            raise ValueError("CSP must not contain 'blob:' source")


@dataclass(frozen=True)
class SiteConfig:
    """Node-local site configuration for broadcast projection (spec §18.11.12).

    Passed to ``enable_site_projection`` to configure path-based HTTP serving
    of broadcast content.  NOT part of governance — deployment concern only.

    Mirrors ``scp_node::projection::SiteConfig``.

    Construction validates ``hostname``, ``deploy_retention_count``, and
    ``csp_override``.  Invalid values raise :class:`ValueError`.
    """

    #: Virtual host hostname (e.g., ``"mysite.example.com"``).
    #: RFC 1123 validated.
    hostname: str

    #: Default path for directory requests (default: ``"/index.html"``).
    index_path: str = "/index.html"

    #: Maximum assets per deploy (default: 10,000).
    max_assets_per_deploy: int = 10_000

    #: Maximum total deploy size in bytes (default: 536,870,912 = 512 MiB).
    max_deploy_size_bytes: int = 536_870_912

    #: Number of deploys to retain (default: 2, max 8).
    deploy_retention_count: int = 2

    #: Optional CSP override. Validated: no ``unsafe-eval``, ``unsafe-inline``,
    #: ``unsafe-hashes``, bare ``*``, ``data:``, ``blob:``.
    csp_override: str | None = None

    def __post_init__(self) -> None:
        _validate_hostname(self.hostname)
        if self.max_assets_per_deploy < 1:
            raise ValueError("max_assets_per_deploy must be >= 1")
        if self.max_deploy_size_bytes < 1:
            raise ValueError("max_deploy_size_bytes must be >= 1")
        if not isinstance(self.deploy_retention_count, int) or not (
            1 <= self.deploy_retention_count <= 8
        ):
            raise ValueError(
                f"deploy_retention_count must be an integer between 1 and 8, "
                f"got {self.deploy_retention_count}"
            )
        if self.csp_override is not None:
            _validate_csp(self.csp_override)


# ---------------------------------------------------------------------------
# Projection parameter validation
# ---------------------------------------------------------------------------

#: Regex for a valid 64-character hex string (32 bytes).
_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")

#: Valid admission policy values accepted by the FFI bridge (lowercase canonical).
_VALID_ADMISSION_POLICIES: frozenset[str] = frozenset({"open", "gated"})


def validate_admission(admission: str) -> None:
    """Validate an admission policy string before FFI.

    Accepts both casings (``"open"``/``"Open"``, ``"gated"``/``"Gated"``)
    because the Rust bridge normalizes via ``.to_lowercase()``.

    Args:
        admission: Must be ``"open"``/``"Open"`` or ``"gated"``/``"Gated"``.

    Raises:
        ValueError: If *admission* is not a recognized policy.
    """
    if admission.lower() not in _VALID_ADMISSION_POLICIES:
        msg = f'admission must be "open" or "gated" (case-insensitive), got "{admission}"'
        raise ValueError(msg)


def validate_broadcast_key_hex(broadcast_key_hex: str) -> None:
    """Validate a broadcast key hex string before FFI.

    The broadcast key must be exactly 64 hex characters (32 bytes).

    Args:
        broadcast_key_hex: Hex-encoded 32-byte AES-256 broadcast key.

    Raises:
        ValueError: If the string is not a valid 64-char hex string.
    """
    if not _HEX_64_RE.match(broadcast_key_hex):
        raise ValueError("broadcast_key_hex must be exactly 64 hex characters (32 bytes)")


# ---------------------------------------------------------------------------
# Context handle wrapper
# ---------------------------------------------------------------------------


class Context:
    """An SCP context handle.

    Pure handle wrapper. The underlying ``PyContextHandle`` is produced by
    :meth:`scp_sdk.SCP.context_create` (and related factory methods). All
    lifecycle, messaging, outlet, broadcast, and governance operations now
    live on :class:`scp_sdk.SCP` and take the ``Context`` object itself.

    Attributes:
        context_id: Unique identifier for this context.
        state: Lifecycle state (``'creating'``, ``'active'``,
            ``'closing'``, ``'closed'``, ``'expired'``).
        identity_did: DID of the identity this context is scoped to —
            typically the creator's DID, but callers can set it via
            :meth:`_from_handle` to track a different actor.
    """

    __slots__ = ("_raw_handle", "_scp", "identity_did")

    def __init__(self, handle: Any, identity_did: str = "", scp: SCP | None = None) -> None:
        """Wrap a ``PyContextHandle`` bridge handle.

        Users should not call this directly. Use
        :meth:`scp_sdk.SCP.context_create`,
        :meth:`scp_sdk.SCP.context_join_from_welcome`, or related factories.

        Raises :class:`~scp_sdk.errors.ValidationError` (``SCP-VALID-7005``)
        unless ``handle`` is the extension's ``PyContextHandle``.

        ``scp`` is the owning :class:`scp_sdk.SCP` instance; it backs the
        :attr:`outlets` accessor (whose control plane dispatches to the SCP
        native bridge). Factory methods pass it; a bare ``Context(handle)`` for
        pure handle inspection may omit it.
        """
        native_class = native_module().PyContextHandle
        if not isinstance(handle, native_class):
            raise ValidationError(
                "Context(): handle must be a native PyContextHandle, got "
                f"{type(handle).__module__}.{type(handle).__qualname__}",
                "SCP-VALID-7005",
            )
        self._raw_handle: PyContextHandle = handle
        self.identity_did = identity_did
        self._scp = scp

    @classmethod
    def _from_handle(cls, _scp: SCP | None, raw: Any, identity_did: str = "") -> Context:
        """Internal constructor used by :class:`scp_sdk.SCP` methods."""
        return cls(raw, identity_did=identity_did, scp=_scp)

    @property
    def context_id(self) -> str:
        """Unique identifier for this context."""
        return self._raw_handle.context_id

    @property
    def id(self) -> ContextId:
        """This context's id as a :class:`~scp_sdk.types.ContextId`, the type
        every outlet verb takes for a context, so a caller never wraps
        :attr:`context_id` by hand."""
        return ContextId(self._raw_handle.context_id)

    @property
    def state(self) -> str:
        """Current lifecycle state of the context."""
        return self._raw_handle.state

    @property
    def outlets(self) -> OutletNamespace:
        """The outlet namespace of this context (spec 05 §5.4, SCP-OUT-006).

        Holds ``register`` / ``update`` / ``get`` / ``list`` / ``verify`` /
        ``deregister`` / ``invoke_cross_context_saga`` /
        ``invoke_cross_context_streaming_saga`` and the single streaming
        verb ``ctx.outlets.invoke(outlet_id, input, ucan_token=...)``, which
        returns an :class:`~scp_sdk.outlets.InvocationHandle` that is both
        awaitable (the aggregated result) and async-iterable (per-chunk
        streaming). ``ctx.outlets.sessions`` holds the session verbs and
        ``ctx.outlets.offers`` the cross-context interface verbs.

        Raises :class:`~scp_sdk.errors.ContextError` if this ``Context`` was
        created without an owning :class:`scp_sdk.SCP` instance (a bare
        ``Context(handle)`` used only for handle inspection).
        """
        from scp_sdk.outlets import OutletNamespace

        if self._scp is None:
            raise ContextError(
                "Context has no bound SCP instance; obtain the context from an "
                "SCP factory method (e.g. scp.context_create) to use ctx.outlets",
                code="SCP-CTX-2000",
            )
        return OutletNamespace(self._scp, self)

    def __repr__(self) -> str:
        return f"Context(context_id={self.context_id!r}, state={self.state!r})"


# ---------------------------------------------------------------------------
# Helpers that remain module-scoped — pure Rust-bridge utilities
# ---------------------------------------------------------------------------


def validate_capability_declaration(
    declaration_json: str,
    ceiling_capabilities: list[str],
    role_capabilities: list[str],
) -> dict[str, Any]:
    """Validate a capability declaration against a context ceiling and role.

    Returns a dict with ``valid`` (bool), ``granted_capabilities`` (list of str),
    ``error`` (str or None), and ``app_did`` (str).

    See spec sections 8.4.1 and 8.4.2. This helper touches only static
    validation state in the Rust bridge — it does not depend on an
    :class:`SCP` instance.
    """
    _scp_core = _bridge()

    result_json = _scp_core.py_validate_capability_declaration(
        declaration_json, ceiling_capabilities, role_capabilities
    )
    return json.loads(result_json)


def metadata_record_to_json(
    context_id: str,
    sequence: int,
    signer_did: str,
    timestamp: int,
    structural: dict[str, Any],
    operational: dict[str, Any],
    signature_hex: str,
) -> str:
    """Serialize a MetadataRecord to a JSON string (spec section 5.7.2).

    Args:
        context_id: The context this metadata describes.
        sequence: Monotonically increasing sequence number (starts at 1).
        signer_did: DID of the admin who signed this record.
        timestamp: Unix timestamp in milliseconds.
        structural: Structural metadata dict (always visible).
        operational: Operational metadata dict (visibility-governed).
        signature_hex: Ed25519 signature as hex string (128 hex chars).

    Returns:
        JSON string of the MetadataRecord.

    Raises:
        ValidationError: If any input is malformed.
    """
    _scp_core = _bridge()

    return _scp_core.metadata_record_to_json(
        context_id,
        sequence,
        signer_did,
        timestamp,
        json.dumps(structural),
        json.dumps(operational),
        signature_hex,
    )


def metadata_record_from_json(json_str: str) -> dict[str, Any]:
    """Deserialize a MetadataRecord from a JSON string (spec section 5.7.2).

    Args:
        json_str: JSON string of a MetadataRecord.

    Returns:
        Parsed MetadataRecord as a dict.

    Raises:
        ValidationError: If the JSON is malformed or does not match the schema.
    """
    _scp_core = _bridge()

    validated = _scp_core.metadata_record_from_json(json_str)
    return json.loads(validated)


def template_get_params(template_id: str, creator_did: str, epoch_retention: int) -> dict[str, Any]:
    """Get the canonical ContextParams for a well-known template (spec section 5.12.1).

    Args:
        template_id: One of ``BilateralEphemeral``, ``BilateralPersistent``,
            ``Coordination``, ``GroupDiscussion``, ``PublicBroadcast``,
            ``GatedBroadcast``, ``scp:template/outlet-interface``,
            ``PaidService``, ``PaidBroadcast``, ``HandleRegistry``.
        creator_did: The DID creating the context. A template's governance is
            ``SingleAdmin`` with the creator as admin (spec 05 §5.13.3).
        epoch_retention: How many epochs the context keeps (spec 05 §5.16.2
            item 11), the one member a template leaves to the creator; an
            ``int`` from 1 to 4294967295.

    Returns:
        ContextParams as a dict. It holds no ``context_metadata_key``: the
        creator draws the key when it creates the context.

    Raises:
        ValidationError: If the template ID is not recognized,
            ``creator_did`` is not a valid DID, or ``epoch_retention`` is
            out of range (``SCP-VALID-7000``).
    """
    _scp_core = _bridge()

    result = _scp_core.template_get_params(template_id, creator_did, epoch_retention)
    return json.loads(result)


def validate_against_template(params: dict[str, Any]) -> str | None:
    """Validate that ContextParams match their template definition.

    When ``params`` contains a ``template_id``, every field is compared
    against the canonical template definition.

    Args:
        params: ContextParams dict to validate.

    Returns:
        ``None`` on success, or a string error message on validation failure.

    Raises:
        ValidationError: If the params dict cannot be serialized to JSON.
    """
    _scp_core = _bridge()

    return _scp_core.validate_against_template(json.dumps(params))


def validate_context_params(params: dict[str, Any]) -> str | None:
    """Validate cross-field invariants for ContextParams regardless of template.

    Currently enforces: ``projection_policy`` must be ``None`` for
    ``Encrypted`` contexts.

    Args:
        params: ContextParams dict to validate.

    Returns:
        ``None`` on success, or a string error message on validation failure.

    Raises:
        ValidationError: If the params dict cannot be serialized to JSON.
    """
    _scp_core = _bridge()

    return _scp_core.validate_context_params(json.dumps(params))


__all__ = [
    "AssetEntry",
    "BatchPublishResult",
    "Context",
    "Membership",
    "PublishResult",
    "SiteConfig",
    "metadata_record_from_json",
    "metadata_record_to_json",
    "template_get_params",
    "validate_admission",
    "validate_against_template",
    "validate_broadcast_key_hex",
    "validate_capability_declaration",
    "validate_content_path",
    "validate_context_params",
    "validate_deploy_id",
    "validate_mime_type",
]
