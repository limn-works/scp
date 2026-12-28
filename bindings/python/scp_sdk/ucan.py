"""UCAN token and invocation-caveat data types for the SCP Python SDK.

This module holds the :class:`UcanToken` dataclass and the
:class:`InvocationCaveats` / :class:`RateWindow` dataclasses a mint or a
delegation signs into a token's ``nb``. Every UCAN operation (mint, revoke,
delegate, validate) now lives on :class:`scp_sdk.SCP` as
:meth:`~scp_sdk.SCP.ucan_mint`, :meth:`~scp_sdk.SCP.ucan_revoke`,
:meth:`~scp_sdk.SCP.ucan_delegate`, and
:meth:`~scp_sdk.SCP.ucan_validate`.

UCAN (User Controlled Authorization Networks) tokens are the capability
enforcement mechanism for SCP. Every protocol action — message send,
outlet invocation, member management — requires a valid UCAN token.

See ``.docs/adrs/phase-3.md`` ADR-016 for the full UCAN validation
specification and ADR-048 for the façade consolidation rationale.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from typing import Any

from scp_sdk.outlets import OutletKind


@dataclass(frozen=True)
class RateWindow:
    """A sliding-window rate cap (spec 07 §7.3.8 ``RateWindow``).

    Attributes:
        max: Maximum calls within the window.
        window_secs: Sliding window length in seconds, in ``[1, 86400]``.
    """

    max: int
    window_secs: int


@dataclass(frozen=True, kw_only=True)
class InvocationCaveats:
    """The invocation caveats a UCAN mint or delegation signs into ``nb``.

    Spec 07 §7.3.8 ("Caller-supplied caveats at mint"): pass one to
    :meth:`scp_sdk.SCP.ucan_mint` to sign it into a root token, or to
    :meth:`scp_sdk.SCP.ucan_delegate` as the child's overlay, where each field
    it sets replaces the parent's value and must narrow it and each field it
    leaves ``None`` inherits the parent's value. Every field crosses the
    bridge unchanged; the Rust core checks the mint limits and refuses a
    violation with ``SCP-OUTLET-6114``.

    Attributes:
        amount_max_per_call: Per-invocation economic ceiling, in the smallest
            currency unit.
        amount_max_cumulative: Cumulative ceiling across invocations.
        valid_from: Unix seconds before which the token is not valid.
        valid_until: Unix seconds after which the token is not valid.
        hours_of_day: 24-bit UTC-hour mask (bit 0 is 00:00 UTC).
        days_of_week: 7-bit weekday mask (bit 0 is Sunday).
        max_calls: Absolute invocation cap.
        rate_window: Sliding-window rate cap.
        input_schema: The JSON text of a JSON Schema narrowing the parent's
            ``input_schema``.
        allowed_adapters: Payment adapter identifiers the invocation may use.
        allowed_target_dids: Peer DIDs a cross-context invocation may target.
        origin_kind: The Query/Action amplification pin.
    """

    amount_max_per_call: int | None = None
    amount_max_cumulative: int | None = None
    valid_from: int | None = None
    valid_until: int | None = None
    hours_of_day: int | None = None
    days_of_week: int | None = None
    max_calls: int | None = None
    rate_window: RateWindow | None = None
    input_schema: str | None = None
    allowed_adapters: list[str] | None = None
    allowed_target_dids: list[str] | None = None
    origin_kind: OutletKind | None = None

    def _to_bridge(self) -> dict[str, Any]:
        """Return the dict ``_scp_core.SCP.ucan_mint`` / ``ucan_delegate`` take.

        Every set field is copied under its own name; ``rate_window`` becomes
        a ``{"max", "window_secs"}`` dict and ``origin_kind`` its variant
        name. A field left ``None`` is left out.
        """
        out: dict[str, Any] = {}
        for f in fields(self):
            value = getattr(self, f.name)
            if value is None:
                continue
            if isinstance(value, RateWindow):
                value = {"max": value.max, "window_secs": value.window_secs}
            elif isinstance(value, OutletKind):
                value = value.value
            elif isinstance(value, list):
                value = list(value)
            out[f.name] = value
        return out


def _caveats_to_bridge(caveats: InvocationCaveats | None) -> dict[str, Any] | None:
    """Return the bridge dict for ``caveats``, refusing any other type."""
    if caveats is None:
        return None
    if not isinstance(caveats, InvocationCaveats):
        raise TypeError(f"caveats must be an InvocationCaveats, got {type(caveats).__name__}")
    return caveats._to_bridge()


@dataclass(frozen=True)
class UcanToken:
    """A UCAN token with metadata.

    Mirrors the ``_scp_core.UcanToken`` (``PyUcanToken``) returned by
    :meth:`scp_sdk.SCP.ucan_mint` and
    :meth:`scp_sdk.SCP.ucan_delegate`. Holds the same fields exposed by
    the Rust bridge as a frozen Python dataclass — no :class:`SCP`
    reference is stored.

    Attributes:
        token_id: Unique token identifier (derived from the UCAN nonce).
        issuer: Issuer DID — the entity that created and signed this token.
        audience: Audience DID — the entity this token is delegated to.
        capabilities: List of capability URIs granted by this token.
        expires_at: Expiry timestamp (seconds since Unix epoch), or
            ``None`` if the token does not expire.
        proofs: The CID of this token's direct parent; each ancestor is
            named only by its own child. Empty for root tokens.
        encoded: The encoded JWT string (``header.payload.signature``).
            Pass this back into :meth:`scp_sdk.SCP.ucan_validate`,
            :meth:`scp_sdk.SCP.ucan_evaluate`, or
            :meth:`scp_sdk.SCP.ucan_delegate`.
    """

    #: Unique token identifier (derived from the UCAN nonce).
    token_id: str

    #: Issuer DID — the entity that created and signed this token.
    issuer: str

    #: Audience DID — the entity this token is delegated to.
    audience: str

    #: List of capability URIs granted by this token.
    capabilities: list[str] = field(default_factory=list)

    #: Expiry timestamp (seconds since Unix epoch), or ``None``.
    expires_at: float | None = None

    #: The CID of this token's direct parent; each ancestor is named only by
    #: its own child. Empty for root tokens.
    proofs: list[str] = field(default_factory=list)

    #: Encoded JWT string (``header.payload.signature``) — the wire form of
    #: the token, suitable for passing back into ``ucan_validate`` /
    #: ``ucan_evaluate`` / ``ucan_delegate``.
    encoded: str = ""

    @classmethod
    def _from_bridge(cls, bridge_token: object) -> UcanToken:
        """Construct a :class:`UcanToken` from a ``_scp_core.UcanToken``.

        Args:
            bridge_token: A ``PyUcanToken`` instance returned by the Rust
                bridge layer.

        Returns:
            A new :class:`UcanToken` with fields copied from the bridge
            object.
        """
        return cls(
            token_id=bridge_token.token_id,  # type: ignore[attr-defined]
            issuer=bridge_token.issuer,  # type: ignore[attr-defined]
            audience=bridge_token.audience,  # type: ignore[attr-defined]
            capabilities=list(bridge_token.capabilities),  # type: ignore[attr-defined]
            expires_at=bridge_token.expires_at,  # type: ignore[attr-defined]
            proofs=list(bridge_token.proofs),  # type: ignore[attr-defined]
            encoded=bridge_token.encoded,  # type: ignore[attr-defined]
        )


__all__ = [
    "InvocationCaveats",
    "RateWindow",
    "UcanToken",
]
